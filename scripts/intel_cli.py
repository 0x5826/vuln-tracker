#!/usr/bin/env python3
"""Progressive-disclosure CLI for daily vulnerability triage, backlog enrichment, QA checks, and maintenance."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

from db import BASE_DIR, DB_PATH, apply_timeline_patches, get_conn, is_internal_timeline_noise
from fetch_feeds import CONSUMER_NOISE_KEYWORDS, GHSA_RE, RAW_DIR
from publish_daily_data import _BAD_VER_RE, _has_zh

import re

_CLUE_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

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


def _set_preview(obj: dict, key: str, value: str | None, limit: int) -> None:
    """Write preview string with explicit *_truncated and *_raw_len markers when shortened."""
    s = str(value or "").strip()
    if len(s) <= limit:
        obj[key] = s
        return
    obj[key] = s[:limit].rstrip() + "..."
    obj[f"{key}_truncated"] = True
    obj[f"{key}_raw_len"] = len(s)


def _emit_json(payload: dict, pretty: bool = False) -> None:
    if pretty:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def _tsv_cell(val: object) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (list, tuple)):
        if val and isinstance(val[0], dict):
            return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
        return "; ".join(str(x) for x in val)
    if isinstance(val, dict):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    return str(val).replace("\t", " ").replace("\r", " ").replace("\n", "\\n")


def _emit_records(payload: dict, items: list[dict], fmt: str, pretty: bool) -> None:
    if fmt == "json":
        _emit_json(payload, pretty=pretty)
        return
    meta = {k: v for k, v in payload.items() if k not in ("items", "vuln_items", "timeline_items")}
    if fmt == "jsonl":
        print(json.dumps({"_meta": meta}, ensure_ascii=False, separators=(",", ":")))
        for item in items:
            print(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
        return
    if fmt == "tsv":
        if not items:
            print("# empty")
            return
        cols = list(dict.fromkeys(k for item in items for k in item.keys()))
        print("\t".join(cols))
        for item in items:
            print("\t".join(_tsv_cell(item.get(col)) for col in cols))
        return
    raise ValueError(f"Unsupported format: {fmt}")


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
            item = {
                "cve_id": r["cve_id"],
                "vendor": r["vendor"] or "",
                "product": r["product"] or "",
                "cvss": r["cvss"],
                "matched_keyword": matched_kw,
            }
            _set_preview(item, "title", r["title"], 140)
            hits.append(item)
    return hits


def _eval_clue(it: dict, db_ids: set[str]) -> tuple[bool, list[str], list[str]]:
    """Evaluate a news clue against live DB IDs and filter weak generic-only signal noise."""
    blob = f"{it.get('title', '')} {it.get('summary_excerpt', '')} {it.get('url', '')}"
    all_ids = list(dict.fromkeys([
        *(str(c).upper() for c in (it.get("cve_ids") or []) if c),
        *(m.upper() for m in _CLUE_CVE_RE.findall(blob)),
        *(m.upper() for m in GHSA_RE.findall(blob)),
    ]))
    tracked = [c for c in all_ids if c in db_ids]
    untracked = [c for c in all_ids if c not in db_ids]
    signals = [str(s) for s in (it.get("signal_keywords") or []) if s]
    strong_signal = len(signals) >= 2 or any(s.lower() != "vulnerability" for s in signals)
    actionable = bool(untracked) or (not all_ids and strong_signal)
    return actionable, untracked, tracked


def _load_clues_summary(date_str: str | None, db_ids: set[str] | None = None) -> dict:
    clues_file = _find_clues_file(date_str)
    if not clues_file:
        return {"file": "", "total": 0, "actionable": 0}
    payload = json.loads(clues_file.read_text(encoding="utf-8"))
    items = payload.get("items") or []
    known = db_ids or set()
    actionable_count = sum(1 for it in items if _eval_clue(it, known)[0])
    return {
        "file": str(clues_file.relative_to(BASE_DIR)),
        "total": len(items),
        "actionable": actionable_count,
    }


def _updated_rows_for_date(conn: sqlite3.Connection, target_date: str, scope: str = "today") -> list[sqlite3.Row]:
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
    return rows


def _load_exclude_cves(path: Path | None) -> set[str]:
    if path is None:
        return set()
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return set()
    excluded: set[str] = set()
    if raw.startswith("{") or raw.startswith("["):
        try:
            obj = json.loads(raw)
            if isinstance(obj, list):
                for item in obj:
                    cid = item.get("cve_id") or item.get("vuln_id") if isinstance(item, dict) else item
                    if cid:
                        excluded.add(str(cid).strip().upper())
                return excluded
            if isinstance(obj, dict):
                for key in ("vulnerabilities", "items", "cves"):
                    if isinstance(obj.get(key), list):
                        for item in obj[key]:
                            cid = item.get("cve_id") or item.get("vuln_id") if isinstance(item, dict) else item
                            if cid:
                                excluded.add(str(cid).strip().upper())
                        return excluded
        except json.JSONDecodeError:
            pass

    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                cid = obj.get("cve_id") or obj.get("vuln_id")
                if cid:
                    excluded.add(str(cid).strip().upper())
                continue
            except json.JSONDecodeError:
                pass
        excluded.add(s.split()[0].strip(",").upper())
    return excluded


def cmd_summary(args: argparse.Namespace) -> int:
    target_date = args.date or _today_str()
    conn = _connect_ro()
    try:
        qa = _collect_qa_issues(conn)
        rows = qa["rows"]
        last_run_row = conn.execute("SELECT * FROM daily_runs ORDER BY id DESC LIMIT 1").fetchone()
        updated_cves = {r["cve_id"] for r in _updated_rows_for_date(conn, target_date, scope="today")}
    finally:
        conn.close()

    new_today = sum(1 for r in rows if str(r["first_seen_at"] or "")[:10] == target_date)
    updated_existing = len(updated_cves)
    touched_today = sum(
        1
        for r in rows
        if str(r["first_seen_at"] or "")[:10] == target_date
        or str(r["last_updated_at"] or "")[:10] == target_date
    )

    today_missing_hot = 0
    today_missing_hot_excl_updated = 0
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
            if r["cve_id"] not in updated_cves:
                today_missing_hot_excl_updated += 1
        elif r["is_kev"]:
            backlog_buckets["kev"] += 1
        elif r["poc_available"]:
            backlog_buckets["poc"] += 1
        elif r["cvss"] is not None and float(r["cvss"]) >= 9.5:
            backlog_buckets["crit_95"] += 1
        else:
            backlog_buckets["crit_90"] += 1

    noise_hits = _find_noise_candidates(rows, date_filter=target_date if args.today_noise else None)
    db_ids = {str(r["cve_id"]).upper() for r in rows}
    clues_meta = _load_clues_summary(args.date, db_ids=db_ids)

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
            "today_missing_hot_excl_updated": today_missing_hot_excl_updated,
            "backlog_missing_hot": {
                **backlog_buckets,
                "total": sum(backlog_buckets.values()),
            },
        },
        "news_clues": clues_meta,
    }
    _emit_json(out, pretty=args.pretty)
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
        # Never truncate untranslated source text so translations preserve full technical fidelity.
        for f in fields:
            entry[f] = str(r[f] or "").strip()
        vuln_items.append(entry)

    tl_items = [
        {
            "id": r["id"],
            "cve_id": r["cve_id"],
            "event_date": r["event_date"],
            "event_type": r["event_type"],
            "title": str(r["title"] or "").strip(),
            "detail": str(r["detail"] or "").strip(),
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
    rows = _updated_rows_for_date(conn, target_date, scope=scope)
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
        events = []
        for ev in tl:
            ev_obj = {
                "event_date": ev["event_date"],
                "event_type": ev["event_type"],
                "title": ev["title"],
                "source_url": ev["source_url"],
            }
            _set_preview(ev_obj, "detail", ev["detail"], 180)
            events.append(ev_obj)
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
            "recent_events": events,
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
    updated_cves: set[str],
    exclude_updated: bool = False,
    exclude_file_cves: set[str] | None = None,
) -> dict:
    allowed_prios = {p.strip().lower() for p in priority.split(",") if p.strip()}
    excluded_updated_count = 0
    excluded_file_count = 0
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
        if exclude_updated and r["cve_id"] in updated_cves:
            excluded_updated_count += 1
            continue
        if exclude_file_cves and r["cve_id"] in exclude_file_cves:
            excluded_file_count += 1
            continue
        candidates.append(r)

    candidates.sort(key=_priority_key)
    items = []
    for r in candidates[offset : offset + limit]:
        refs = json.loads(r["references_json"] or "[]")
        item: dict = {
            "cve_id": r["cve_id"],
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "severity": r["severity"],
            "cvss": r["cvss"],
            "status": r["status"],
            "is_kev": bool(r["is_kev"]),
            "poc_available": bool(r["poc_available"]),
            "in_updated_queue": r["cve_id"] in updated_cves,
            "published_date": r["published_date"] or "",
            "missing_fields": _missing_hot_fields(r),
            "official_url": r["official_url"] or "",
            "refs_top2": refs[:2],
        }
        _set_preview(item, "title", r["title"], 140)
        _set_preview(item, "affected_versions", r["affected_versions"], 160)
        items.append(item)

    return {
        "type": "enrich",
        "scope": scope,
        "priority": priority,
        "exclude_updated": exclude_updated,
        "excluded_updated_count": excluded_updated_count,
        "excluded_file_count": excluded_file_count,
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
            if args.format != "json":
                items = out.get("vuln_items") if args.kind == "vuln" else (
                    out.get("timeline_items") if args.kind == "timeline" else (out.get("vuln_items", []) + out.get("timeline_items", []))
                )
                _emit_records(out, items, args.format, args.pretty)
            else:
                _emit_json(out, pretty=args.pretty)
            return 0
        if args.type == "updated":
            out = _queue_updated(conn, target_date, args.scope, args.offset, args.limit)
        elif args.type == "enrich":
            rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
            updated_cves = {r["cve_id"] for r in _updated_rows_for_date(conn, target_date, scope="today")}
            exclude_file_cves = _load_exclude_cves(args.exclude_cve_file)
            out = _queue_enrich(
                rows,
                target_date,
                args.scope,
                args.priority,
                args.offset,
                args.limit,
                updated_cves=updated_cves,
                exclude_updated=args.exclude_updated,
                exclude_file_cves=exclude_file_cves,
            )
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
    _emit_records(out, out.get("items", []), args.format, args.pretty)
    return 0


def cmd_clues(args: argparse.Namespace) -> int:
    clues_file = _find_clues_file(args.date)
    if not clues_file:
        out = {"file": "", "total_raw": 0, "returned": 0, "items": []}
        _emit_records(out, [], args.format, args.pretty)
        return 0
    payload = json.loads(clues_file.read_text(encoding="utf-8"))
    raw_items = payload.get("items") or []
    db_ids: set[str] = set()
    if DB_PATH.is_file():
        conn = _connect_ro()
        try:
            db_ids = {str(r[0]).upper() for r in conn.execute("SELECT cve_id FROM vulnerabilities").fetchall()}
        finally:
            conn.close()

    evaluated: list[tuple[dict, list[str], list[str]]] = []
    for it in raw_items:
        actionable, untracked, tracked = _eval_clue(it, db_ids)
        if args.all or actionable:
            evaluated.append((it, untracked, tracked))

    compact = []
    for it, untracked, tracked in evaluated[: args.limit]:
        entry = {
            "published_date": it.get("published_date", ""),
            "title": it.get("title", ""),
            "untracked_cves": untracked,
            "tracked_cves": tracked,
            "signals": (it.get("signal_keywords") or [])[:6],
            "url": it.get("url", ""),
        }
        _set_preview(entry, "excerpt", it.get("summary_excerpt"), 220)
        compact.append(entry)
    out = {
        "file": str(clues_file.relative_to(BASE_DIR)),
        "total_raw": len(raw_items),
        "filtered_count": len(evaluated),
        "returned": len(compact),
        "items": compact,
    }
    _emit_records(out, compact, args.format, args.pretty)
    return 0


def _find_raw_feed_entries(cves: set[str], raw_date: str | None) -> tuple[dict[str, dict], dict[str, str]]:
    """Locate raw feed entries on target date or search recent feeds_*.json files as fallback."""
    raw_map: dict[str, dict] = {}
    raw_source: dict[str, str] = {}
    candidate_files: list[Path] = []
    if raw_date:
        p = RAW_DIR / f"feeds_{raw_date}.json"
        if p.is_file():
            candidate_files.append(p)
    else:
        today_p = RAW_DIR / f"feeds_{_today_str()}.json"
        if today_p.is_file():
            candidate_files.append(today_p)
        for p in sorted(RAW_DIR.glob("feeds_*.json"), reverse=True)[:7]:
            if p not in candidate_files:
                candidate_files.append(p)

    remaining = set(cves)
    for fp in candidate_files:
        if not remaining:
            break
        try:
            raw_payload = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        for item in raw_payload.get("vulnerabilities") or []:
            cid = str(item.get("cve_id") or "").upper()
            if cid in remaining:
                raw_map[cid] = item
                try:
                    raw_source[cid] = str(fp.relative_to(BASE_DIR))
                except ValueError:
                    raw_source[cid] = str(fp)
                remaining.discard(cid)
    return raw_map, raw_source


def cmd_show(args: argparse.Namespace) -> int:
    cves = [c.strip().upper() for c in args.cves if c.strip()]
    if not cves:
        raise ValueError("Provide at least one CVE/vuln ID.")
    wanted_fields = {f.strip() for f in (args.fields or "").split(",") if f.strip()}
    raw_fields: list[str] = []
    for rf in args.raw_field or []:
        for part in rf.split(","):
            p = part.strip()
            if p and p not in raw_fields:
                raw_fields.append(p)

    raw_map: dict[str, dict] = {}
    raw_source: dict[str, str] = {}
    if args.with_raw or raw_fields:
        raw_map, raw_source = _find_raw_feed_entries(set(cves), args.date)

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
                    entry["raw_feed_source"] = raw_source[cid]
                    entry["raw_feed"] = raw_map[cid]
                else:
                    entry["raw_feed_note"] = "not found in raw feeds"
            elif raw_fields:
                if cid in raw_map:
                    entry["raw_feed_source"] = raw_source[cid]
                    entry["raw_fields"] = {rf: raw_map[cid].get(rf) for rf in raw_fields}
                else:
                    entry["raw_feed_note"] = "not found in raw feeds"
            items.append(entry)
    finally:
        conn.close()
    _emit_json({"items": items}, pretty=args.pretty)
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

    items = []
    for r in rows:
        item = {
            "cve_id": r["cve_id"],
            "vendor": r["vendor"] or "",
            "product": r["product"] or "",
            "severity": r["severity"],
            "cvss": r["cvss"],
            "status": r["status"],
            "is_kev": bool(r["is_kev"]),
            "poc_available": bool(r["poc_available"]),
            "published_date": r["published_date"] or "",
            "missing_fields": _missing_hot_fields(r),
        }
        _set_preview(item, "title", r["title"], 140)
        items.append(item)
    out = {"query": args.query, "returned": len(items), "items": items}
    _emit_records(out, items, args.format, args.pretty)
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    """Bundle compact DB fields plus selected raw feed fields for a batch of CVEs in one call."""
    cves = list(dict.fromkeys(c.strip().upper() for c in args.cves if c.strip()))
    if not cves:
        raise ValueError("Provide at least one CVE/vuln ID.")
    raw_fields: list[str] = []
    for rf in args.raw_field or []:
        for part in rf.split(","):
            p = part.strip()
            if p and p not in raw_fields:
                raw_fields.append(p)

    raw_map: dict[str, dict] = {}
    if raw_fields:
        raw_map, _ = _find_raw_feed_entries(set(cves), args.date)

    conn = _connect_ro()
    try:
        items: list[dict] = []
        for cid in cves:
            row = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,)).fetchone()
            if row is None:
                entry: dict = {"cve_id": cid, "in_db": False}
            else:
                all_refs = json.loads(row["references_json"] or "[]")
                poc_urls = json.loads((row["poc_urls_json"] if "poc_urls_json" in row.keys() else "[]") or "[]")
                entry = {
                    "cve_id": row["cve_id"],
                    "title": row["title"] or "",
                    "vendor": row["vendor"] or "",
                    "product": row["product"] or "",
                    "severity": row["severity"] or "",
                    "cvss": row["cvss"],
                    "status": row["status"] or "",
                    "is_kev": bool(row["is_kev"]),
                    "poc_available": bool(row["poc_available"]),
                    "missing_fields": _missing_hot_fields(row),
                }
                for opt_k in ("attack_vector", "affected_versions", "summary", "remediation", "mitigation", "exploit_conditions", "detection_and_hunting", "official_url", "published_date", "kev_date"):
                    val = (row[opt_k] or "").strip() if opt_k in row.keys() else ""
                    if val:
                        entry[opt_k] = val
                if all_refs:
                    entry["refs"] = all_refs[: args.refs_limit] if args.refs_limit >= 0 else all_refs
                if poc_urls:
                    entry["poc_urls"] = poc_urls[:5]
                if args.tl_limit > 0:
                    tl = conn.execute(
                        "SELECT id, event_date, event_type, title, detail FROM timeline WHERE cve_id = ? ORDER BY event_date DESC, id DESC LIMIT ?",
                        (cid, args.tl_limit),
                    ).fetchall()
                    if tl:
                        entry["tl"] = [dict(ev) for ev in tl]
            if raw_fields and cid in raw_map:
                picked = {rf: raw_map[cid].get(rf) for rf in raw_fields if raw_map[cid].get(rf) not in (None, "", [])}
                if picked:
                    entry["raw"] = picked
            items.append(entry)
    finally:
        conn.close()

    out = {"count": len(items), "items": items}
    _emit_records(out, items, args.format, args.pretty)
    return 0


def cmd_validate_staging(args: argparse.Namespace) -> int:
    """Validate staging .json/.jsonl file(s) before ingestion to avoid ad-hoc python -c checks."""
    from ingest_intel import load_intel_sources

    vulns, tl_patches, loaded_files = load_intel_sources(args.path)
    bad_ver: list[dict] = []
    bad_meta: list[dict] = []
    en_vuln: list[dict] = []
    en_tl: list[dict] = []
    noise_tl: list[dict] = []
    missing_id = 0

    for item in vulns:
        cid = str(item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
        if not cid:
            missing_id += 1
            continue
        aff = str(item.get("affected_versions") or "").strip()
        if aff and _BAD_VER_RE.search(aff):
            bad_ver.append({"cve_id": cid, "affected_versions": _truncate(aff, 160)})
        if "vendor" in item or "product" in item:
            v = str(item.get("vendor") or "").strip()
            p = str(item.get("product") or "").strip()
            if ("vendor" in item and (not v or v.lower() == "n/a")) or ("product" in item and (not p or p.lower() == "n/a")):
                bad_meta.append({"cve_id": cid, "vendor": v, "product": p})
        en_fields = [f for f in TRANSLATE_FIELDS if str(item.get(f) or "").strip() and not _has_zh(str(item[f]))]
        if en_fields:
            en_vuln.append({"cve_id": cid, "fields": en_fields})
        for ev in item.get("timeline") or []:
            if not isinstance(ev, dict):
                continue
            ev_t = str(ev.get("title") or "").strip()
            ev_d = str(ev.get("detail") or "").strip()
            if is_internal_timeline_noise(ev_t):
                noise_tl.append({"cve_id": cid, "title": ev_t})
            elif (ev_t and not _has_zh(ev_t)) or (ev_d and not _has_zh(ev_d)):
                en_tl.append({"cve_id": cid, "title": _truncate(ev_t, 80)})

    for p in tl_patches:
        tl_id = p.get("id")
        if tl_id is None:
            missing_id += 1
            continue
        t = str(p.get("title") or "").strip()
        d = str(p.get("detail") or "").strip()
        if is_internal_timeline_noise(t):
            noise_tl.append({"id": tl_id, "title": t})
        elif (t and not _has_zh(t)) or (d and not _has_zh(d)):
            en_tl.append({"id": tl_id, "title": _truncate(t, 80)})

    ok = not any((missing_id, bad_ver, bad_meta, en_vuln, en_tl, noise_tl))
    out: dict = {
        "ok": ok,
        "files": loaded_files,
        "vuln_rows": len(vulns),
        "tl_rows": len(tl_patches),
        "counts": {
            "missing_id": missing_id,
            "bad_ver": len(bad_ver),
            "bad_meta": len(bad_meta),
            "en_vuln": len(en_vuln),
            "en_tl": len(en_tl),
            "noise_tl": len(noise_tl),
        },
    }
    if not ok:
        out["issues"] = {
            "bad_ver": bad_ver[:25],
            "bad_meta": bad_meta[:25],
            "en_vuln": en_vuln[:25],
            "en_tl": en_tl[:25],
            "noise_tl": noise_tl[:25],
        }
    _emit_json(out, pretty=args.pretty)
    return 0 if ok else 1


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
    _emit_json(details, pretty=args.pretty)
    return 1


def _load_timeline_patch_file(path: Path) -> list[dict]:
    if path.suffix.lower() == ".jsonl":
        items: list[dict] = []
        for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL in {path}:{idx}: {exc}") from exc
            if isinstance(obj, dict) and isinstance(obj.get("timeline_patches"), list):
                items.extend(obj["timeline_patches"])
            elif isinstance(obj, dict) and "id" in obj:
                items.append(obj)
        return items
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    return list(payload.get("timeline_patches") or [])


def load_timeline_patches(target_path: Path) -> list[dict]:
    if target_path.is_dir():
        files = sorted(
            p for p in target_path.iterdir()
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in (".json", ".jsonl")
        )
        items: list[dict] = []
        for fp in files:
            items.extend(_load_timeline_patch_file(fp))
        return items
    return _load_timeline_patch_file(target_path)


def cmd_patch_timeline(args: argparse.Namespace) -> int:
    items = load_timeline_patches(args.json_path)
    summary = apply_timeline_patches(items)
    _emit_json(summary, pretty=args.pretty)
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
    _emit_json({"deleted": deleted, "blocked_kev": blocked_kev, "not_found": not_found}, pretty=args.pretty)
    return 1 if blocked_kev and not deleted else 0


def build_parser() -> argparse.ArgumentParser:
    fmt_parent = argparse.ArgumentParser(add_help=False)
    fmt_parent.add_argument("--pretty", action="store_true", help="Pretty-print JSON with indent=2 for debugging")

    parser = argparse.ArgumentParser(
        description="Progressive-disclosure CLI for vuln-tracker daily triage and backlog maintenance."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sum = sub.add_parser("summary", parents=[fmt_parent], help="L0 overview: counts of QA issues, updates, backlog, and news clues")
    p_sum.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today)")
    p_sum.add_argument("--today-noise", action="store_true", help="Count consumer noise only on target date instead of full DB")

    p_q = sub.add_parser("queue", parents=[fmt_parent], help="L1 paginated work queues (translate | updated | enrich | noise)")
    p_q.add_argument("--type", required=True, choices=("translate", "updated", "enrich", "noise"))
    p_q.add_argument("--kind", default="all", choices=("all", "vuln", "timeline"), help="For translate queue")
    p_q.add_argument("--scope", default="today", choices=("today", "backlog", "all"), help="Time scope")
    p_q.add_argument("--priority", default="kev,poc,crit95,crit90", help="Comma-separated enrich priority buckets")
    p_q.add_argument("--exclude-updated", action="store_true", help="Exclude CVEs already present in today's updated queue")
    p_q.add_argument("--exclude-cve-file", type=Path, default=None, help="Path to CVE list / JSON / JSONL file to exclude")
    p_q.add_argument("--format", default="json", choices=("json", "jsonl", "tsv"), help="Output serialization format")
    p_q.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today)")
    p_q.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    p_q.add_argument("--offset", type=int, default=0)

    p_cl = sub.add_parser("clues", parents=[fmt_parent], help="L1 compact view of recent The Hacker News triage clues")
    p_cl.add_argument("--date", default=None, help="Target YYYY-MM-DD (default: today or latest)")
    p_cl.add_argument("--all", action="store_true", help="Include already-tracked and low-signal items")
    p_cl.add_argument("--format", default="json", choices=("json", "jsonl", "tsv"), help="Output serialization format")
    p_cl.add_argument("--limit", type=int, default=20)

    p_sh = sub.add_parser("show", parents=[fmt_parent], help="L2 drill-down for 1-5 specific CVE records")
    p_sh.add_argument("cves", nargs="+", help="CVE/GHSA/VULN IDs to inspect")
    p_sh.add_argument("--tl-limit", type=int, default=6)
    p_sh.add_argument("--refs-limit", type=int, default=10, help="Cap reference URLs (-1 for all)")
    p_sh.add_argument("--fields", default="", help="Comma-separated subset of DB fields to return")
    p_sh.add_argument("--raw-field", action="append", default=[], help="Losslessly extract specific raw feed field(s) only")
    p_sh.add_argument("--with-raw", action="store_true", help="Include full raw feed entry if present")
    p_sh.add_argument("--date", default=None, help="Feed date for --with-raw / --raw-field")

    p_srch = sub.add_parser("search", parents=[fmt_parent], help="Search existing DB vulnerabilities by vendor/product/keyword")
    p_srch.add_argument("query", help="Keyword or CVE/vendor/product substring")
    p_srch.add_argument("--status", default="", help="Optional status filter (NEW/POC_PUBLIC/EXPLOITED/PATCHED)")
    p_srch.add_argument("--format", default="json", choices=("json", "jsonl", "tsv"), help="Output serialization format")
    p_srch.add_argument("--limit", type=int, default=15)

    p_pk = sub.add_parser("pack", parents=[fmt_parent], help="Bundle compact DB + selected raw feed fields for a batch of CVEs")
    p_pk.add_argument("cves", nargs="+", help="CVE/GHSA/VULN IDs to pack")
    p_pk.add_argument("--raw-field", action="append", default=[], help="Losslessly attach specific raw feed field(s)")
    p_pk.add_argument("--tl-limit", type=int, default=4, help="Max timeline rows per CVE (0 to omit)")
    p_pk.add_argument("--refs-limit", type=int, default=5, help="Cap reference URLs (-1 for all)")
    p_pk.add_argument("--format", default="json", choices=("json", "jsonl", "tsv"), help="Output serialization format")
    p_pk.add_argument("--date", default=None, help="Feed date for --raw-field")

    p_vs = sub.add_parser("validate-staging", parents=[fmt_parent], help="Validate staging .json/.jsonl file(s) before ingestion")
    p_vs.add_argument("path", type=Path, help="Path to staging .json, .jsonl, or directory")

    p_qa = sub.add_parser("qa", parents=[fmt_parent], help="Zero-exception QA gate (BAD_VER, BAD_META, EN_VULN, EN_TL)")
    p_qa.add_argument("--verbose", action="store_true", help="Print all failing IDs without cap")

    p_pt = sub.add_parser("patch-timeline", parents=[fmt_parent], help="Apply translated title/detail patches from JSON, JSONL, or directory")
    p_pt.add_argument("json_path", type=Path, help="Path to JSON, JSONL, or staging directory")

    p_del = sub.add_parser("delete-cves", parents=[fmt_parent], help="Delete confirmed consumer-noise records cleanly")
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
        "pack": cmd_pack,
        "validate-staging": cmd_validate_staging,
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
