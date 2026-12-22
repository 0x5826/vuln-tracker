#!/usr/bin/env python3
"""Progressive-disclosure CLI for daily vulnerability triage, backlog enrichment, QA checks, and maintenance."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

from db import BASE_DIR, DB_PATH, get_conn, is_internal_timeline_noise
from fetch_feeds import CONSUMER_NOISE_KEYWORDS, RAW_DIR
from publish_daily_data import _BAD_VER_RE, _has_zh

DEFAULT_LIMIT = 15
ENRICH_FIELDS = ("affected_versions", "remediation", "exploit_conditions", "detection_and_hunting", "mitigation")
TRANSLATE_FIELDS = ("title", "summary", "remediation")


def _today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def _connect_ro() -> sqlite3.Connection:
    if not DB_PATH.is_file():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _truncate(text: str | None, limit: int = 320) -> str:
    s = str(text or "").strip()
    if len(s) <= limit:
        return s
    return s[:limit].rstrip() + "..."


def _missing_hot_fields(row: sqlite3.Row) -> list[str]:
    return [f for f in ENRICH_FIELDS if not (row[f] or "").strip()]


def _priority_key(row: sqlite3.Row) -> tuple:
    return (
        -int(row["is_kev"] or 0),
        -int(row["poc_available"] or 0),
        -(float(row["cvss"]) if row["cvss"] is not None else -1.0),
        -(float(row["epss"]) if row["epss"] is not None else -1.0),
        str(row["published_date"] or ""),
    )


def _find_clues_file(date_str: str | None) -> Path | None:
    if date_str:
        p = RAW_DIR / f"news_clues_{date_str}.json"
        return p if p.is_file() else None
    today_p = RAW_DIR / f"news_clues_{_today_str()}.json"
    if today_p.is_file():
        return today_p
    candidates = sorted(RAW_DIR.glob("news_clues_*.json"), reverse=True)
    return candidates[0] if candidates else None


def _collect_qa_issues(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
    tl_rows = conn.execute("SELECT id, cve_id, event_date, event_type, title, detail FROM timeline").fetchall()

    bad_ver = [
        {"cve_id": r["cve_id"], "affected_versions": _truncate(r["affected_versions"], 160)}
        for r in rows
        if _BAD_VER_RE.search(r["affected_versions"] or "")
    ]
    bad_meta = [
        {"cve_id": r["cve_id"], "vendor": r["vendor"] or "", "product": r["product"] or ""}
        for r in rows
        if not (r["vendor"] or "").strip()
        or not (r["product"] or "").strip()
        or (r["vendor"] or "").lower() == "n/a"
        or (r["product"] or "").lower() == "n/a"
    ]
    en_vuln_map: dict[str, list[str]] = {}
    for r in rows:
        missing_zh = [f for f in TRANSLATE_FIELDS if (r[f] or "").strip() and not _has_zh(r[f])]
        if missing_zh:
            en_vuln_map[r["cve_id"]] = missing_zh
    en_tl = [
        r
        for r in tl_rows
        if ((r["title"] or "").strip() and not _has_zh(r["title"]))
        or ((r["detail"] or "").strip() and not _has_zh(r["detail"]))
    ]
    return {
        "total_vulns": len(rows),
        "total_timeline": len(tl_rows),
        "rows": rows,
        "bad_ver": bad_ver,
        "bad_meta": bad_meta,
        "en_vuln_map": en_vuln_map,
        "en_tl": en_tl,
    }


def _match_consumer_noise(row: sqlite3.Row) -> str | None:
    if row["is_kev"]:
        return None
    subs = json.loads(row["matched_subs"] or "[]")
    if subs:
        return None
    blob = f"{row['title'] or ''} {row['vendor'] or ''} {row['product'] or ''} {row['summary'] or ''}".lower()
    return next((kw for kw in CONSUMER_NOISE_KEYWORDS if kw in blob), None)


def _find_noise_candidates(rows: list[sqlite3.Row], date_filter: str | None = None) -> list[dict]:
    hits: list[dict] = []
    for r in rows:
        if date_filter:
            first_seen = str(r["first_seen_at"] or "")[:10]
            last_upd = str(r["last_updated_at"] or "")[:10]
            if first_seen != date_filter and last_upd != date_filter:
                continue
        matched_kw = _match_consumer_noise(r)
        if matched_kw:
            hits.append({
                "cve_id": r["cve_id"],
                "vendor": r["vendor"] or "",
                "product": r["product"] or "",
                "cvss": r["cvss"],
                "title": _truncate(r["title"], 140),
                "matched_keyword": matched_kw,
            })
    return hits


def _load_clues_summary(date_str: str | None) -> dict:
    clues_file = _find_clues_file(date_str)
    if not clues_file:
        return {"file": "", "total": 0, "actionable": 0}
    payload = json.loads(clues_file.read_text(encoding="utf-8"))
    items = payload.get("items") or []
    actionable = [
        it for it in items
        if (it.get("untracked_cves") or [])
        or (not it.get("cve_ids") and (it.get("signal_keywords") or []))
    ]
    return {
        "file": str(clues_file.relative_to(BASE_DIR)),
        "total": len(items),
        "actionable": len(actionable),
    }


def cmd_summary(args: argparse.Namespace) -> int:
    target_date = args.date or _today_str()
    conn = _connect_ro()
    try:
        qa = _collect_qa_issues(conn)
        rows = qa["rows"]
        last_run_row = conn.execute("SELECT * FROM daily_runs ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()

    new_today = sum(1 for r in rows if str(r["first_seen_at"] or "")[:10] == target_date)
    updated_existing = sum(
        1
        for r in rows
        if str(r["first_seen_at"] or "")[:10] < target_date
        and (
            str(r["last_updated_at"] or "")[:10] == target_date
            or (target_date == _today_str() and bool(r["has_recent_update"]))
        )
    )
    touched_today = sum(
        1
        for r in rows
        if str(r["first_seen_at"] or "")[:10] == target_date
        or str(r["last_updated_at"] or "")[:10] == target_date
    )

    today_missing_hot = 0
    backlog_buckets = {"kev": 0, "poc": 0, "crit_95": 0, "crit_90": 0}
    for r in rows:
        if r["status"] == "IGNORED" or _match_consumer_noise(r):
            continue
        is_hot = bool(r["is_kev"] or r["poc_available"] or (r["cvss"] is not None and float(r["cvss"]) >= 9.0))
        if not is_hot or not _missing_hot_fields(r):
            continue
        is_today = (
            str(r["first_seen_at"] or "")[:10] == target_date
            or str(r["last_updated_at"] or "")[:10] == target_date
        )
        if is_today:
            today_missing_hot += 1
        elif r["is_kev"]:
            backlog_buckets["kev"] += 1
        elif r["poc_available"]:
            backlog_buckets["poc"] += 1
        elif r["cvss"] is not None and float(r["cvss"]) >= 9.5:
            backlog_buckets["crit_95"] += 1
        else:
            backlog_buckets["crit_90"] += 1

    noise_hits = _find_noise_candidates(rows, date_filter=target_date if args.today_noise else None)
    clues_meta = _load_clues_summary(args.date)

    out = {
        "date": target_date,
        "db": {
            "total_vulns": qa["total_vulns"],
            "total_timeline": qa["total_timeline"],
            "new_today": new_today,
            "updated_existing": updated_existing,
            "touched_today": touched_today,
            "last_run": dict(last_run_row) if last_run_row else None,
        },
        "qa_issues": {
            "bad_ver": len(qa["bad_ver"]),
            "bad_meta": len(qa["bad_meta"]),
            "en_vuln": len(qa["en_vuln_map"]),
            "en_tl": len(qa["en_tl"]),
        },
        "queues": {
            "translate_vuln": len(qa["en_vuln_map"]),
            "translate_tl": len(qa["en_tl"]),
            "noise_suspect": len(noise_hits),
            "today_missing_hot": today_missing_hot,
            "backlog_missing_hot": {
                **backlog_buckets,
                "total": sum(backlog_buckets.values()),
            },
        },
        "news_clues": clues_meta,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _queue_translate(qa: dict, kind: str, offset: int, limit: int) -> dict:
    row_by_cve = {r["cve_id"]: r for r in qa["rows"]}
    vuln_items = []
    for cve_id, fields in qa["en_vuln_map"].items():
        r = row_by_cve[cve_id]
        entry: dict = {
            "cve_id": cve_id,
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "missing_zh_fields": fields,
        }
        for f in fields:
            entry[f] = _truncate(r[f], 420)
        vuln_items.append(entry)

    tl_items = [
        {
            "id": r["id"],
            "cve_id": r["cve_id"],
            "event_date": r["event_date"],
            "event_type": r["event_type"],
            "title": r["title"] or "",
            "detail": _truncate(r["detail"], 300),
        }
        for r in qa["en_tl"]
    ]

    result: dict = {"type": "translate", "kind": kind}
    if kind in ("all", "vuln"):
        result["vuln_total"] = len(vuln_items)
        result["vuln_items"] = vuln_items[offset : offset + limit]
    if kind in ("all", "timeline"):
        result["timeline_total"] = len(tl_items)
        result["timeline_items"] = tl_items[offset : offset + limit]
    return result


def _queue_updated(conn: sqlite3.Connection, target_date: str, scope: str, offset: int, limit: int) -> dict:
    if target_date == _today_str():
        rows = conn.execute(
            """
            SELECT * FROM vulnerabilities
            WHERE substr(last_updated_at, 1, 10) = ? OR has_recent_update = 1
            ORDER BY is_kev DESC, poc_available DESC, COALESCE(cvss, 0) DESC, last_updated_at DESC
            """,
            (target_date,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM vulnerabilities
            WHERE substr(last_updated_at, 1, 10) = ?
            ORDER BY is_kev DESC, poc_available DESC, COALESCE(cvss, 0) DESC, last_updated_at DESC
            """,
            (target_date,),
        ).fetchall()
    if scope != "all":
        rows = [r for r in rows if str(r["first_seen_at"] or "")[:10] < target_date]

    prev_day = (datetime.strptime(target_date, "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d")
    slice_rows = rows[offset : offset + limit]
    items = []
    for r in slice_rows:
        tl = conn.execute(
            """
            SELECT event_date, event_type, title, detail, source_url
            FROM timeline
            WHERE cve_id = ? AND (substr(created_at, 1, 10) = ? OR event_date >= ?)
            ORDER BY event_date DESC, id DESC
            LIMIT 4
            """,
            (r["cve_id"], target_date, prev_day),
        ).fetchall()
        refs = json.loads(r["references_json"] or "[]")
        items.append({
            "cve_id": r["cve_id"],
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "severity": r["severity"],
            "cvss": r["cvss"],
            "epss": r["epss"],
            "status": r["status"],
            "is_kev": bool(r["is_kev"]),
            "poc_available": bool(r["poc_available"]),
            "missing_fields": _missing_hot_fields(r),
            "recent_events": [
                {
                    "event_date": ev["event_date"],
                    "event_type": ev["event_type"],
                    "title": ev["title"],
                    "detail": _truncate(ev["detail"], 180),
                    "source_url": ev["source_url"],
                }
                for ev in tl
            ],
            "refs_top2": refs[:2],
        })
    return {
        "type": "updated",
        "scope": scope,
        "total": len(rows),
        "offset": offset,
        "limit": limit,
        "items": items,
    }


def _queue_enrich(
    rows: list[sqlite3.Row],
    target_date: str,
    scope: str,
    priority: str,
    offset: int,
    limit: int,
) -> dict:
    allowed_prios = {p.strip().lower() for p in priority.split(",") if p.strip()}
    candidates: list[sqlite3.Row] = []
    for r in rows:
        if r["status"] == "IGNORED" or _match_consumer_noise(r):
            continue
        is_hot = bool(r["is_kev"] or r["poc_available"] or (r["cvss"] is not None and float(r["cvss"]) >= 9.0))
        if not is_hot or not _missing_hot_fields(r):
            continue
        is_today = (
            str(r["first_seen_at"] or "")[:10] == target_date
            or str(r["last_updated_at"] or "")[:10] == target_date
        )
        if scope == "today" and not is_today:
            continue
        if scope == "backlog" and is_today:
            continue
        bucket = (
            "kev"
            if r["is_kev"]
            else ("poc" if r["poc_available"] else ("crit95" if (r["cvss"] or 0) >= 9.5 else "crit90"))
        )
        if allowed_prios and bucket not in allowed_prios:
            continue
        candidates.append(r)

    candidates.sort(key=_priority_key)
    items = []
    for r in candidates[offset : offset + limit]:
        refs = json.loads(r["references_json"] or "[]")
        items.append({
            "cve_id": r["cve_id"],
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "title": _truncate(r["title"], 140),
            "severity": r["severity"],
            "cvss": r["cvss"],
            "status": r["status"],
            "is_kev": bool(r["is_kev"]),
            "poc_available": bool(r["poc_available"]),
            "published_date": r["published_date"] or "",
            "missing_fields": _missing_hot_fields(r),
            "affected_versions": _truncate(r["affected_versions"], 160),
            "official_url": r["official_url"] or "",
            "refs_top2": refs[:2],
        })
    return {
        "type": "enrich",
        "scope": scope,
        "priority": priority,
        "total": len(candidates),
        "offset": offset,
        "limit": limit,
        "items": items,
    }


def cmd_queue(args: argparse.Namespace) -> int:
    target_date = args.date or _today_str()
    conn = _connect_ro()
    try:
        if args.type == "translate":
            qa = _collect_qa_issues(conn)
            out = _queue_translate(qa, args.kind, args.offset, args.limit)
        elif args.type == "updated":
            out = _queue_updated(conn, target_date, args.scope, args.offset, args.limit)
        elif args.type == "enrich":
            rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
            out = _queue_enrich(rows, target_date, args.scope, args.priority, args.offset, args.limit)
        elif args.type == "noise":
            rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
            date_filter = target_date if args.scope == "today" else None
            hits = _find_noise_candidates(rows, date_filter=date_filter)
            out = {
                "type": "noise",
                "scope": args.scope,
                "total": len(hits),
                "offset": args.offset,
                "limit": args.limit,
                "items": hits[args.offset : args.offset + args.limit],
            }
        else:
            raise ValueError(f"Unsupported queue type: {args.type}")
    finally:
        conn.close()
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_clues(args: argparse.Namespace) -> int:
    clues_file = _find_clues_file(args.date)
    if not clues_file:
        print(json.dumps({"file": "", "total_raw": 0, "returned": 0, "items": []}, ensure_ascii=False, indent=2))
        return 0
    payload = json.loads(clues_file.read_text(encoding="utf-8"))
    raw_items = payload.get("items") or []
    if args.all:
        selected = raw_items
    else:
        selected = [
            it for it in raw_items
            if (it.get("untracked_cves") or [])
            or (not it.get("cve_ids") and (it.get("signal_keywords") or []))
        ]
    compact = [
        {
            "published_date": it.get("published_date", ""),
            "title": it.get("title", ""),
            "untracked_cves": it.get("untracked_cves") or [],
            "tracked_cves": it.get("already_tracked_cves") or [],
            "signals": (it.get("signal_keywords") or [])[:6],
            "excerpt": _truncate(it.get("summary_excerpt"), 220),
            "url": it.get("url", ""),
        }
        for it in selected[: args.limit]
    ]
    out = {
        "file": str(clues_file.relative_to(BASE_DIR)),
        "total_raw": len(raw_items),
        "filtered_count": len(selected),
        "returned": len(compact),
        "items": compact,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    cves = [c.strip().upper() for c in args.cves if c.strip()]
    if not cves:
        raise ValueError("Provide at least one CVE/vuln ID.")
    wanted_fields = {f.strip() for f in (args.fields or "").split(",") if f.strip()}
    raw_date = args.date or _today_str()
    raw_map: dict[str, dict] = {}
    if args.with_raw:
        raw_path = RAW_DIR / f"feeds_{raw_date}.json"
        if raw_path.is_file():
            raw_payload = json.loads(raw_path.read_text(encoding="utf-8"))
            for item in raw_payload.get("vulnerabilities") or []:
                cid = str(item.get("cve_id") or "").upper()
                if cid in cves:
                    raw_map[cid] = item

    conn = _connect_ro()
    try:
        items = []
        for cid in cves:
            row = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,)).fetchone()
            if row is None:
                entry = {"cve_id": cid, "in_db": False}
            else:
                tl = conn.execute(
                    "SELECT id, event_date, event_type, title, detail, source_url FROM timeline WHERE cve_id = ? ORDER BY event_date DESC, id DESC LIMIT ?",
                    (cid, args.tl_limit),
                ).fetchall()
                all_refs = json.loads(row["references_json"] or "[]")
                refs = all_refs if args.refs_limit < 0 else all_refs[: args.refs_limit]
                full_entry = {
                    "cve_id": row["cve_id"],
                    "in_db": True,
                    "title": row["title"],
                    "vendor": row["vendor"],
                    "product": row["product"],
                    "severity": row["severity"],
                    "cvss": row["cvss"],
                    "epss": row["epss"],
                    "status": row["status"],
                    "is_kev": bool(row["is_kev"]),
                    "kev_date": row["kev_date"],
                    "poc_available": bool(row["poc_available"]),
                    "attack_vector": row["attack_vector"],
                    "affected_versions": row["affected_versions"],
                    "cpe_purl": row["cpe_purl"],
                    "exploit_conditions": row["exploit_conditions"],
                    "detection_and_hunting": row["detection_and_hunting"],
                    "summary": row["summary"],
                    "remediation": row["remediation"],
                    "mitigation": row["mitigation"],
                    "official_url": row["official_url"],
                    "references": refs,
                    "references_total": len(all_refs),
                    "poc_urls": json.loads((row["poc_urls_json"] if "poc_urls_json" in row.keys() else "[]") or "[]"),
                    "published_date": row["published_date"],
                    "first_seen_at": row["first_seen_at"],
                    "last_updated_at": row["last_updated_at"],
                    "missing_fields": _missing_hot_fields(row),
                    "timeline": [dict(ev) for ev in tl],
                }
                if wanted_fields:
                    entry = {k: v for k, v in full_entry.items() if k in wanted_fields or k in ("cve_id", "in_db")}
                else:
                    entry = full_entry
            if args.with_raw:
                if cid in raw_map:
                    entry["raw_feed"] = raw_map[cid]
                else:
                    entry["raw_feed_note"] = f"not found in feeds_{raw_date}.json"
            items.append(entry)
    finally:
        conn.close()
    print(json.dumps({"items": items}, ensure_ascii=False, indent=2))
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    q = f"%{args.query.strip()}%"
    params: list = [q, q, q, q, q]
    where = "(cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR title LIKE ? OR summary LIKE ?)"
    if args.status:
        where += " AND status = ?"
        params.append(args.status.strip().upper())

    conn = _connect_ro()
    try:
        rows = conn.execute(
            f"""
            SELECT * FROM vulnerabilities
            WHERE {where}
            ORDER BY is_kev DESC, poc_available DESC, COALESCE(cvss, 0) DESC, published_date DESC
            LIMIT ?
            """,
            (*params, args.limit),
        ).fetchall()
    finally:
        conn.close()

    items = [
        {
            "cve_id": r["cve_id"],
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "title": _truncate(r["title"], 140),
            "severity": r["severity"],
            "cvss": r["cvss"],
            "status": r["status"],
            "is_kev": bool(r["is_kev"]),
            "poc_available": bool(r["poc_available"]),
            "published_date": r["published_date"] or "",
            "missing_fields": _missing_hot_fields(r),
        }
        for r in rows
    ]
    print(json.dumps({"query": args.query, "returned": len(items), "items": items}, ensure_ascii=False, indent=2))
    return 0


def cmd_qa(args: argparse.Namespace) -> int:
    conn = _connect_ro()
    try:
        qa = _collect_qa_issues(conn)
    finally:
        conn.close()

    bv = len(qa["bad_ver"])
    bm = len(qa["bad_meta"])
    ev = len(qa["en_vuln_map"])
    et = len(qa["en_tl"])
    print(f"TOTAL={qa['total_vulns']} TIMELINE={qa['total_timeline']} BAD_VER={bv} BAD_META={bm} EN_VULN={ev} EN_TL={et}")
    if not any((bv, bm, ev, et)):
        return 0

    cap = None if args.verbose else 25
    details = {
        "bad_ver": qa["bad_ver"][:cap],
        "bad_meta": qa["bad_meta"][:cap],
        "en_vuln": dict(list(qa["en_vuln_map"].items())[:cap]),
        "en_tl_ids": [r["id"] for r in qa["en_tl"][:cap]],
    }
    print(json.dumps(details, ensure_ascii=False, indent=2))
    return 1


def cmd_patch_timeline(args: argparse.Namespace) -> int:
    payload = json.loads(args.json_path.read_text(encoding="utf-8"))
    items = payload if isinstance(payload, list) else payload.get("timeline_patches", [])
    if not items:
        print(json.dumps({"updated": 0, "dedup_deleted": 0, "skipped": 0}))
        return 0

    conn = get_conn()
    updated = 0
    dedup_deleted = 0
    skipped = 0
    try:
        for item in items:
            tl_id = item.get("id")
            if tl_id is None:
                skipped += 1
                continue
            row = conn.execute("SELECT * FROM timeline WHERE id = ?", (tl_id,)).fetchone()
            if row is None:
                skipped += 1
                continue
            new_title = str(item.get("title") if item.get("title") is not None else (row["title"] or "")).strip()
            new_detail = str(item.get("detail") if item.get("detail") is not None else (row["detail"] or "")).strip()
            if is_internal_timeline_noise(new_title):
                skipped += 1
                continue
            if new_title == (row["title"] or "") and new_detail == (row["detail"] or ""):
                skipped += 1
                continue
            try:
                conn.execute(
                    "UPDATE timeline SET title = ?, detail = ? WHERE id = ?",
                    (new_title, new_detail, tl_id),
                )
                updated += 1
            except sqlite3.IntegrityError:
                # Duplicate of an already translated (cve_id, event_date, event_type, title) row
                conn.execute("DELETE FROM timeline WHERE id = ?", (tl_id,))
                dedup_deleted += 1
        conn.commit()
    finally:
        conn.close()
    print(json.dumps({"updated": updated, "dedup_deleted": dedup_deleted, "skipped": skipped}))
    return 0


def cmd_delete_cves(args: argparse.Namespace) -> int:
    targets = [c.strip().upper() for c in args.cves if c.strip()]
    if not targets:
        raise ValueError("Provide at least one CVE ID to delete.")
    conn = get_conn()
    deleted: list[str] = []
    blocked_kev: list[str] = []
    not_found: list[str] = []
    try:
        for cid in targets:
            row = conn.execute("SELECT cve_id, is_kev FROM vulnerabilities WHERE cve_id = ?", (cid,)).fetchone()
            if row is None:
                not_found.append(cid)
                continue
            if row["is_kev"] and not args.allow_kev:
                blocked_kev.append(cid)
                continue
            conn.execute("DELETE FROM timeline WHERE cve_id = ?", (cid,))
            conn.execute("DELETE FROM vulnerabilities WHERE cve_id = ?", (cid,))
            deleted.append(cid)
        conn.commit()
    finally:
        conn.close()
    print(json.dumps({"deleted": deleted, "blocked_kev": blocked_kev, "not_found": not_found}, ensure_ascii=False))
    return 1 if blocked_kev and not deleted else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Progressive-disclosure CLI for vuln-tracker daily triage and backlog maintenance."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sum = sub.add_parser("summary", help="L0 overview: counts of QA issues, updates, backlog, and news clues")
    p_sum.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today)")
    p_sum.add_argument("--today-noise", action="store_true", help="Count consumer noise only on target date instead of full DB")

    p_q = sub.add_parser("queue", help="L1 paginated work queues (translate | updated | enrich | noise)")
    p_q.add_argument("--type", required=True, choices=("translate", "updated", "enrich", "noise"))
    p_q.add_argument("--kind", default="all", choices=("all", "vuln", "timeline"), help="For translate queue")
    p_q.add_argument("--scope", default="today", choices=("today", "backlog", "all"), help="Time scope")
    p_q.add_argument("--priority", default="kev,poc,crit95,crit90", help="Comma-separated enrich priority buckets")
    p_q.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today)")
    p_q.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    p_q.add_argument("--offset", type=int, default=0)

    p_cl = sub.add_parser("clues", help="L1 compact view of recent The Hacker News triage clues")
    p_cl.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today or latest)")
    p_cl.add_argument("--all", action="store_true", help="Include already-tracked and low-signal items")
    p_cl.add_argument("--limit", type=int, default=20)

    p_sh = sub.add_parser("show", help="L2 drill-down for 1-5 specific CVE records")
    p_sh.add_argument("cves", nargs="+", help="CVE/GHSA/VULN IDs to inspect")
    p_sh.add_argument("--tl-limit", type=int, default=6)
    p_sh.add_argument("--refs-limit", type=int, default=10, help="Cap reference URLs (-1 for all)")
    p_sh.add_argument("--fields", default="", help="Comma-separated subset of fields to return")
    p_sh.add_argument("--with-raw", action="store_true", help="Also include raw feed entry if present")
    p_sh.add_argument("--date", default=None, help="Feed date for --with-raw")

    p_srch = sub.add_parser("search", help="Search existing DB vulnerabilities by vendor/product/keyword")
    p_srch.add_argument("query", help="Keyword or CVE/vendor/product substring")
    p_srch.add_argument("--status", default="", help="Optional status filter (NEW/POC_PUBLIC/EXPLOITED/PATCHED)")
    p_srch.add_argument("--limit", type=int, default=15)

    p_qa = sub.add_parser("qa", help="Zero-exception QA gate (BAD_VER, BAD_META, EN_VULN, EN_TL)")
    p_qa.add_argument("--verbose", action="store_true", help="Print all failing IDs without cap")

    p_pt = sub.add_parser("patch-timeline", help="Apply translated title/detail patches from a JSON file")
    p_pt.add_argument("json_path", type=Path, help="JSON file with list or {timeline_patches: [...]}")

    p_del = sub.add_parser("delete-cves", help="Delete confirmed consumer-noise records cleanly")
    p_del.add_argument("cves", nargs="+", help="CVE IDs to remove")
    p_del.add_argument("--allow-kev", action="store_true", help="Allow deleting KEV records (explicit override)")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    handlers = {
        "summary": cmd_summary,
        "queue": cmd_queue,
        "clues": cmd_clues,
        "show": cmd_show,
        "search": cmd_search,
        "qa": cmd_qa,
        "patch-timeline": cmd_patch_timeline,
        "delete-cves": cmd_delete_cves,
    }
    try:
        return handlers[args.cmd](args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
