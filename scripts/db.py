#!/usr/bin/env python3
"""SQLite storage and progress-diff engine for vuln-tracker."""

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "vulns.db"
WATCHLIST_PATH = BASE_DIR / "config" / "watchlist.json"

_CIRCLED_NUM_RE = re.compile(r"[\u2460-\u2473]")


def normalize_numbered_list(text: str) -> str:
    """Normalize inline or circled numbered lists into newline-separated `1. ` lines."""
    s = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not s:
        return ""

    # 1) Convert circled numerals (①-⑳) to newline-separated "N. "
    def _replace_circled(m):
        num = ord(m.group(0)) - 0x2460 + 1
        return f"\n{num}. "

    s = _CIRCLED_NUM_RE.sub(_replace_circled, s)

    # 2) Convert inline or line-leading 1) / 1、 / (1) / （1） markers to "N. "
    has_alt_list = bool(
        re.search(
            r"(?:^|[\s：:；;。])(?:[（(]1[）)]|1[)、])[ \t]*[\u4e00-\u9fffA-Za-z<\[]",
            s,
        )
    )
    s = re.sub(
        r"(?m)^[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*(?=[\u4e00-\u9fffA-Za-z<\[]|\S)",
        lambda m: f"{m.group(1) or m.group(2)}. ",
        s,
    )
    s = re.sub(
        r"([：:;；。])[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*(?=[\u4e00-\u9fffA-Za-z<\[])",
        lambda m: f"{m.group(1)}\n{m.group(2) or m.group(3)}. ",
        s,
    )

    # 3) Insert line breaks before inline "1. " / "N. " items without touching version numbers (e.g. 4.0.32)
    s = re.sub(
        r"([：:])[ \t]*(?=1\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
        r"\1\n",
        s,
    )
    s = re.sub(
        r"([；;。])[ \t]*(?=(?:\d{1,2})\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
        r"\1\n",
        s,
    )
    if re.search(r"(?:^|[\s：:；;。])1\.(?!\d)", s):
        s = re.sub(
            r"([^\n\d])[ \t]+(?=(?:[2-9]|1\d|20)\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
            r"\1\n",
            s,
        )
    if has_alt_list:
        s = re.sub(
            r"([^\n\d])[ \t]+(?=(?:[（(](?:[2-9]|1\d|20)[）)]|(?:[2-9]|1\d|20)[)、])[ \t]*[\u4e00-\u9fffA-Za-z<\[])",
            r"\1\n",
            s,
        )
        s = re.sub(
            r"(?m)^[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*",
            lambda m: f"{m.group(1) or m.group(2)}. ",
            s,
        )

    # 4) Normalize spacing on numbered list lines and strip trailing spaces per line
    lines = []
    for raw_line in s.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"^(\d{1,2})\.(?!\d)[ \t]*", r"\1. ", line)
        lines.append(line)
    return "\n".join(lines)


_INTERNAL_TIMELINE_NOISE_RE = re.compile(
    r"^(?:AI\s*(?:巡检|补盲|补全|研判)|THN\s*线索复核|补[全齐]|梳理|核验|回填|修正状态为)|状态更新为\s*NEW$",
    re.I,
)


def is_internal_timeline_noise(title: str) -> bool:
    """Filter internal tooling/enrichment meta-logs that are not real vulnerability progress."""
    return bool(_INTERNAL_TIMELINE_NOISE_RE.search(str(title or "").strip()))


_ROLLING_DEDUP_TYPES = frozenset({"POC_PUBLIC", "PUBLISHED", "PATCH_RELEASED", "UPDATE"})
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s,)，;；\]\"'<>]+")


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _has_zh(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in str(text or ""))


def _is_same_source_text(tl_detail: str, old_ref: str) -> bool:
    """Return True when an English timeline detail is derived from the old summary/remediation."""
    nd = _norm_ws(tl_detail)
    nr = _norm_ws(old_ref)
    if not nd or not nr:
        return False
    if nd == nr:
        return True
    nd_trim = nd.rstrip(".…")
    if len(nd_trim) >= 20 and (nd in nr or nr.startswith(nd_trim)):
        return True
    prefix_len = min(60, len(nd), len(nr))
    if prefix_len >= 20 and nd[:prefix_len] == nr[:prefix_len]:
        return True
    return False


def _sync_derived_timeline_details(
    conn: sqlite3.Connection,
    cve_id: str,
    old_summary: str,
    new_summary: str,
    old_remediation: str,
    new_remediation: str,
) -> int:
    """Sync English timeline.detail rows that were copied from old summary/remediation into their curated Chinese text."""
    synced = 0
    sync_summary = bool(new_summary and _has_zh(new_summary) and old_summary and not _has_zh(old_summary))
    sync_rem = bool(new_remediation and _has_zh(new_remediation) and old_remediation and not _has_zh(old_remediation))
    if not sync_summary and not sync_rem:
        return 0

    rows = conn.execute(
        "SELECT id, event_type, detail FROM timeline WHERE cve_id = ? AND event_type IN ('PUBLISHED', 'POC_PUBLIC', 'PATCH_RELEASED', 'KEV_ADDED')",
        (cve_id,),
    ).fetchall()
    for r in rows:
        old_d = (r["detail"] or "").strip()
        if not old_d or _has_zh(old_d):
            continue
        ev_type = r["event_type"]
        target_text = ""
        if ev_type == "KEV_ADDED" and sync_rem and _is_same_source_text(old_d, old_remediation):
            target_text = new_remediation
        elif ev_type in ("PUBLISHED", "POC_PUBLIC", "PATCH_RELEASED") and sync_summary and _is_same_source_text(old_d, old_summary):
            target_text = new_summary
        if target_text:
            conn.execute("UPDATE timeline SET detail = ? WHERE id = ?", (target_text, r["id"]))
            synced += 1
    return synced


def _insert_or_merge_timeline(
    conn: sqlite3.Connection,
    cve_id: str,
    event_date: str,
    event_type: str,
    title: str,
    detail: str,
    source_url: str,
    ts: str,
) -> bool:
    """
    Insert a timeline event while preventing cross-date rolling duplicates
    (e.g. PoC-in-GitHub / Cisco PSIRT / NVD revision re-bumps) and same-day text duplicates.
    Returns True when a new row was inserted (i.e. genuine new progress).
    """
    ev_title = str(title or "进展更新").strip()
    if is_internal_timeline_noise(ev_title):
        return False
    ev_type = str(event_type or "UPDATE").strip().upper()
    ev_date = str(event_date or ts[:10]).strip()[:10] or ts[:10]
    ev_detail = str(detail or "").strip()
    ev_src = str(source_url or "").strip()

    exact = conn.execute(
        "SELECT id, detail, source_url FROM timeline WHERE cve_id = ? AND event_date = ? AND event_type = ? AND title = ?",
        (cve_id, ev_date, ev_type, ev_title),
    ).fetchone()
    if exact is not None:
        old_d = (exact["detail"] or "").strip()
        old_s = (exact["source_url"] or "").strip()
        if (not old_d and ev_detail) or (not old_s and ev_src):
            conn.execute(
                "UPDATE timeline SET detail = ?, source_url = ? WHERE id = ?",
                (old_d or ev_detail, old_s or ev_src, exact["id"]),
            )
        return False

    if ev_type in _ROLLING_DEDUP_TYPES:
        same_title = conn.execute(
            "SELECT id, event_date, detail, source_url FROM timeline WHERE cve_id = ? AND event_type = ? AND title = ? ORDER BY event_date ASC, id ASC LIMIT 1",
            (cve_id, ev_type, ev_title),
        ).fetchone()
        if same_title is not None:
            old_d = (same_title["detail"] or "").strip()
            old_urls = set(_URL_IN_TEXT_RE.findall(old_d))
            new_urls = [u for u in _URL_IN_TEXT_RE.findall(ev_detail) if u not in old_urls]
            if new_urls and "PoC-in-GitHub" in ev_detail:
                merged_d = f"{old_d}；新增仓库：{', '.join(new_urls[:2])}" if old_d else ev_detail
                conn.execute(
                    "UPDATE timeline SET detail = ? WHERE id = ?",
                    (merged_d[:600], same_title["id"]),
                )
                return False
            elif not old_d and ev_detail:
                conn.execute(
                    "UPDATE timeline SET detail = ? WHERE id = ?",
                    (ev_detail, same_title["id"]),
                )
                return False
            elif ev_type in ("POC_PUBLIC", "PUBLISHED") or not ev_detail or ev_detail == old_d or ev_detail in old_d:
                return False

    if ev_type == "PUBLISHED" and len(ev_detail) >= 25:
        same_day_detail = conn.execute(
            "SELECT id FROM timeline WHERE cve_id = ? AND event_date = ? AND event_type = 'PUBLISHED' AND trim(detail) = ?",
            (cve_id, ev_date, ev_detail),
        ).fetchone()
        if same_day_detail is not None:
            return False

    cur = conn.execute(
        "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (cve_id, ev_date, ev_type, ev_title, ev_detail, ev_src, ts),
    )
    return cur.rowcount > 0


def normalize_affected_versions(text: str) -> str:
    """Split top-level semicolon-delimited version branches into clean newline-separated lines."""
    s = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not s:
        return ""
    parts = []
    buf = []
    depth = 0
    for ch in s:
        if ch in "(（[":
            depth += 1
        elif ch in ")）]" and depth > 0:
            depth -= 1
        if depth == 0 and ch in ";；\n":
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return "\n".join(parts)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    vendor TEXT DEFAULT '',
    product TEXT DEFAULT '',
    matched_subs TEXT DEFAULT '[]',
    severity TEXT DEFAULT 'MEDIUM',
    cvss REAL,
    epss REAL,
    status TEXT DEFAULT 'NEW',
    is_kev INTEGER DEFAULT 0,
    kev_date TEXT DEFAULT '',
    poc_available INTEGER DEFAULT 0,
    affected_versions TEXT DEFAULT '',
    attack_vector TEXT DEFAULT '',
    exploit_conditions TEXT DEFAULT '',
    detection_and_hunting TEXT DEFAULT '',
    cpe_purl TEXT DEFAULT '',
    official_url TEXT DEFAULT '',
    agent_prompt TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    mitigation TEXT DEFAULT '',
    references_json TEXT DEFAULT '[]',
    poc_urls_json TEXT DEFAULT '[]',
    published_date TEXT DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_updated_at TEXT NOT NULL,
    has_recent_update INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    event_date TEXT NOT NULL,
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    source_url TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(cve_id, event_date, event_type, title)
);

CREATE TABLE IF NOT EXISTS daily_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at TEXT NOT NULL,
    source TEXT NOT NULL,
    total_processed INTEGER DEFAULT 0,
    new_count INTEGER DEFAULT 0,
    updated_count INTEGER DEFAULT 0,
    notes TEXT DEFAULT ''
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(vulnerabilities)")}
    for col_name in ("attack_vector", "exploit_conditions", "detection_and_hunting", "cpe_purl", "official_url", "agent_prompt", "mitigation", "poc_urls_json"):
        if col_name not in cols:
            conn.execute(f"ALTER TABLE vulnerabilities ADD COLUMN {col_name} TEXT DEFAULT ''")
            conn.commit()
    return conn


def load_watchlist() -> dict:
    with open(WATCHLIST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def match_subscriptions(item: dict, watchlist: dict) -> list[str]:
    haystack = " ".join([
        item.get("cve_id", ""),
        item.get("title", ""),
        item.get("vendor", ""),
        item.get("product", ""),
        item.get("summary", ""),
    ]).lower()
    matched = []
    for sub in watchlist.get("subscriptions", []):
        kws = sub.get("keywords", [])
        if any(kw.lower() in haystack for kw in kws):
            cvss = item.get("cvss")
            min_cvss = sub.get("min_cvss", watchlist.get("settings", {}).get("default_min_cvss", 0))
            if item.get("is_kev") or cvss is None or cvss >= min_cvss:
                matched.append(sub["id"])
    return matched


def severity_from_cvss(cvss, fallback="HIGH"):
    if cvss is None:
        return fallback
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def upsert_vulnerability(conn: sqlite3.Connection, item: dict, watchlist: dict) -> tuple[str, list[str]]:
    """
    Insert or update a vulnerability record (supports CVE, GHSA, CNVD, ZDI, or custom ITW-* IDs)
    and automatically detect progress diffs.
    Returns (action, changes) where action is 'new' | 'updated' | 'unchanged' | 'skipped'.
    """
    cve_id = (item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
    if not cve_id:
        return "skipped", []

    ts = now_iso()
    today = ts[:10]
    cur = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id,))
    existing = cur.fetchone()

    matched = item.get("matched_subs") or match_subscriptions(item, watchlist)
    settings = watchlist.get("settings", {})
    always_kev = settings.get("always_include_kev", True)
    always_itw = settings.get("always_include_itw", True)
    crit_floor = settings.get("always_include_critical_cvss", 9.0)
    epss_floor = float(settings.get("epss_alert_threshold", 0.5))
    is_itw = bool(item.get("is_kev") or item.get("is_in_the_wild") or item.get("status") == "EXPLOITED")
    cvss_val = item.get("cvss")
    epss_val = item.get("epss")
    is_high_epss = bool(epss_val is not None and float(epss_val) >= epss_floor)
    is_poc_high = bool(item.get("poc_available") and cvss_val is not None and float(cvss_val) >= 8.5)
    is_global_critical = bool(
        crit_floor is not None
        and (
            (cvss_val is not None and float(cvss_val) >= float(crit_floor))
            or (cvss_val is None and str(item.get("severity", "")).upper() == "CRITICAL")
        )
    )

    if (
        existing is None
        and not matched
        and not (always_kev and item.get("is_kev"))
        and not (always_itw and is_itw)
        and not is_global_critical
        and not is_high_epss
        and not is_poc_high
        and not item.get("force_include")
    ):
        return "skipped", []

    cvss = item.get("cvss")
    epss = item.get("epss")
    severity = (item.get("severity") or severity_from_cvss(cvss)).upper()
    is_kev = 1 if item.get("is_kev") else 0
    poc_available = 1 if item.get("poc_available") else 0
    status = item.get("status")
    if not status:
        if is_kev:
            status = "EXPLOITED"
        elif poc_available:
            status = "POC_PUBLIC"
        else:
            status = "NEW"

    refs = [u for u in (item.get("references") or []) if u]
    poc_urls = [u for u in (item.get("poc_urls") or []) if u]
    changes = []

    if existing is None:
        conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, vendor, product, matched_subs, severity, cvss, epss,
                status, is_kev, kev_date, poc_available, affected_versions, attack_vector, exploit_conditions,
                detection_and_hunting, cpe_purl, official_url, agent_prompt,
                summary, remediation, mitigation, references_json, poc_urls_json, published_date,
                first_seen_at, last_updated_at, has_recent_update
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                cve_id,
                item.get("title", cve_id),
                item.get("vendor", ""),
                item.get("product", ""),
                json.dumps(matched, ensure_ascii=False),
                severity,
                cvss,
                epss,
                status,
                is_kev,
                item.get("kev_date", ""),
                poc_available,
                normalize_affected_versions(item.get("affected_versions", "")),
                item.get("attack_vector", ""),
                normalize_numbered_list(item.get("exploit_conditions", "")),
                normalize_numbered_list(item.get("detection_and_hunting", "")),
                item.get("cpe_purl", ""),
                item.get("official_url", ""),
                item.get("agent_prompt", ""),
                item.get("summary", ""),
                normalize_numbered_list(item.get("remediation", "")),
                normalize_numbered_list(item.get("mitigation", "")),
                json.dumps(refs, ensure_ascii=False),
                json.dumps(poc_urls, ensure_ascii=False),
                item.get("published_date", today),
                ts,
                ts,
            ),
        )
        # Insert initial timeline events if provided, otherwise create default discovery event
        provided_events = [ev for ev in (item.get("timeline") or []) if not is_internal_timeline_noise(ev.get("title", ""))]
        if provided_events:
            for ev in provided_events:
                _insert_or_merge_timeline(
                    conn,
                    cve_id,
                    ev.get("event_date", today),
                    ev.get("event_type", "UPDATE"),
                    ev.get("title", "收录漏洞"),
                    ev.get("detail", ""),
                    ev.get("source_url", refs[0] if refs else ""),
                    ts,
                )
        else:
            _insert_or_merge_timeline(
                conn,
                cve_id,
                item.get("published_date", today),
                "KEV_ADDED" if is_kev else "DISCOVERED",
                "新增收录" + (" (CISA KEV 在野利用)" if is_kev else ""),
                item.get("summary", ""),
                refs[0] if refs else "",
                ts,
            )
        changes.append("首次收录")
        return "new", changes

    # Diff existing record
    old_refs = json.loads(existing["references_json"] or "[]")
    merged_refs = list(dict.fromkeys(old_refs + refs))
    old_pocs = json.loads(existing["poc_urls_json"] or "[]") if "poc_urls_json" in existing.keys() else []
    merged_pocs = list(dict.fromkeys(old_pocs + poc_urls))
    old_subs = json.loads(existing["matched_subs"] or "[]")
    merged_subs = list(dict.fromkeys(old_subs + matched))

    # Explicit real-world timeline events passed in payload (ignore internal AI meta-logs)
    raw_events = [ev for ev in (item.get("timeline") or []) if not is_internal_timeline_noise(ev.get("title", ""))]
    payload_types = {str(ev.get("event_type") or "UPDATE").upper() for ev in raw_events}

    if is_kev and not existing["is_kev"] and "KEV_ADDED" not in payload_types:
        changes.append("新增列入 CISA KEV（确认在野利用）")
        _insert_or_merge_timeline(
            conn, cve_id, item.get("kev_date") or today, "KEV_ADDED",
            "列入 CISA KEV 目录", "确认存在在野利用活动。", refs[0] if refs else "", ts,
        )

    if poc_available and not existing["poc_available"] and "POC_PUBLIC" not in payload_types:
        changes.append("出现公开 PoC / Exploit")
        poc_src = (poc_urls[0] if poc_urls else (refs[0] if refs else ""))
        _insert_or_merge_timeline(
            conn, cve_id, today, "POC_PUBLIC",
            "公开 PoC / 利用代码曝光", "检测到公开可用的 PoC 或漏洞利用细节。", poc_src, ts,
        )

    # Never downgrade curated/progressed status back to NEW or overwrite IGNORED/EXPLOITED from automated feeds
    if existing["status"] == "IGNORED":
        status = "IGNORED"
    elif (existing["status"] == "EXPLOITED" or existing["is_kev"]) and not item.get("force_status"):
        status = "EXPLOITED"
    elif status == "NEW" and existing["status"] in ("PATCHED", "POC_PUBLIC", "EXPLOITED", "IGNORED"):
        status = existing["status"]

    if status != existing["status"] and existing["status"] not in ("IGNORED",) and status != "NEW":
        changes.append(f"状态变更: {existing['status']} → {status}")
        skip_redundant_status = (
            (status == "EXPLOITED" and (is_kev and not existing["is_kev"] or "KEV_ADDED" in payload_types or "EXPLOITED" in payload_types))
            or (status == "POC_PUBLIC" and (poc_available and not existing["poc_available"] or "POC_PUBLIC" in payload_types))
            or (status == "PATCHED" and "PATCH_RELEASED" in payload_types)
        )
        if not skip_redundant_status:
            _insert_or_merge_timeline(
                conn, cve_id, today, "STATUS_CHANGE",
                f"状态更新为 {status}", f"由 {existing['status']} 变更为 {status}", refs[0] if refs else "", ts,
            )

    if cvss is not None and existing["cvss"] is not None and abs(cvss - existing["cvss"]) >= 0.5:
        changes.append(f"CVSS 调整: {existing['cvss']} → {cvss}")
        _insert_or_merge_timeline(
            conn, cve_id, today, "SCORE_CHANGE",
            f"CVSS 评分调整 ({existing['cvss']} → {cvss})", "", refs[0] if refs else "", ts,
        )

    if epss is not None and existing["epss"] is not None and (epss - existing["epss"]) >= 0.15:
        changes.append(f"EPSS 利用概率上升: {existing['epss']:.2f} → {epss:.2f}")
        _insert_or_merge_timeline(
            conn, cve_id, today, "SCORE_CHANGE",
            f"EPSS 概率飙升 ({existing['epss']:.2%} → {epss:.2%})", "", refs[0] if refs else "", ts,
        )

    for ev in raw_events:
        if _insert_or_merge_timeline(
            conn,
            cve_id,
            ev.get("event_date", today),
            ev.get("event_type", "UPDATE"),
            ev.get("title", "进展更新"),
            ev.get("detail", ""),
            ev.get("source_url", refs[0] if refs else ""),
            ts,
        ):
            changes.append(ev.get("title", "进展更新"))

    def _keep_zh_or_new(new_val, old_val):
        new_s = (new_val or "").strip()
        old_s = (old_val or "").strip()
        if not new_s:
            return old_s
        if old_s and any("\u4e00" <= ch <= "\u9fff" for ch in old_s) and not any("\u4e00" <= ch <= "\u9fff" for ch in new_s):
            return old_s
        return new_s

    def _keep_curated_meta(new_val, old_val):
        new_s = (new_val or "").strip()
        old_s = (old_val or "").strip()
        generic_vals = ("n/a", "unknown", "unspecified", "none", "microsoft products", "fortinet products", "cisco products")
        if old_s and old_s.lower() not in generic_vals:
            if new_s.lower() in generic_vals:
                return old_s
            old_summary = (existing["summary"] or "").strip()
            new_summary = (item.get("summary") or "").strip()
            if any("\u4e00" <= ch <= "\u9fff" for ch in old_summary) and not any("\u4e00" <= ch <= "\u9fff" for ch in new_summary):
                return old_s
        return new_s or old_s

    new_title = _keep_zh_or_new(item.get("title", ""), existing["title"])
    new_vendor = _keep_curated_meta(item.get("vendor", ""), existing["vendor"])
    new_product = _keep_curated_meta(item.get("product", ""), existing["product"])
    new_subs_json = json.dumps(merged_subs, ensure_ascii=False)
    new_cvss = cvss if cvss is not None else existing["cvss"]
    _sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    in_sev = (item.get("severity") or "").upper()
    old_sev = (existing["severity"] or "").upper()
    if cvss is None and _sev_rank.get(in_sev, 0) < _sev_rank.get(old_sev, 0):
        new_severity = old_sev
    else:
        new_severity = in_sev or (severity_from_cvss(new_cvss) if new_cvss is not None else (old_sev or "MEDIUM"))
    new_epss = epss if epss is not None else existing["epss"]
    new_is_kev = max(int(existing["is_kev"] or 0), is_kev)
    new_kev_date = (item.get("kev_date") or "").strip() or (existing["kev_date"] or "")
    new_poc = max(int(existing["poc_available"] or 0), poc_available)
    new_versions = normalize_affected_versions(_keep_zh_or_new(item.get("affected_versions", ""), existing["affected_versions"]))
    new_av = (item.get("attack_vector") or "").strip() or (existing["attack_vector"] or "")
    new_cond = normalize_numbered_list(_keep_zh_or_new(item.get("exploit_conditions", ""), existing["exploit_conditions"]))
    new_hunt = normalize_numbered_list(_keep_zh_or_new(item.get("detection_and_hunting", ""), existing["detection_and_hunting"]))
    new_cpe = (item.get("cpe_purl") or "").strip() or (existing["cpe_purl"] or "")
    new_url = (item.get("official_url") or "").strip() or (existing["official_url"] or "")
    new_prompt = _keep_zh_or_new(item.get("agent_prompt", ""), existing["agent_prompt"])
    new_summary = _keep_zh_or_new(item.get("summary", ""), existing["summary"])
    new_rem = normalize_numbered_list(_keep_zh_or_new(item.get("remediation", ""), existing["remediation"]))
    new_mit = normalize_numbered_list(_keep_zh_or_new(item.get("mitigation", ""), existing["mitigation"]))
    new_refs_json = json.dumps(merged_refs, ensure_ascii=False)
    new_pocs_json = json.dumps(merged_pocs, ensure_ascii=False)

    fields_changed = any([
        new_title != (existing["title"] or ""),
        new_vendor != (existing["vendor"] or ""),
        new_product != (existing["product"] or ""),
        new_subs_json != (existing["matched_subs"] or "[]"),
        new_severity != (existing["severity"] or ""),
        new_cvss != existing["cvss"],
        new_epss != existing["epss"],
        status != (existing["status"] or ""),
        new_is_kev != int(existing["is_kev"] or 0),
        new_kev_date != (existing["kev_date"] or ""),
        new_poc != int(existing["poc_available"] or 0),
        new_versions != (existing["affected_versions"] or ""),
        new_av != (existing["attack_vector"] or ""),
        new_cond != (existing["exploit_conditions"] or ""),
        new_hunt != (existing["detection_and_hunting"] or ""),
        new_cpe != (existing["cpe_purl"] or ""),
        new_url != (existing["official_url"] or ""),
        new_prompt != (existing["agent_prompt"] or ""),
        new_summary != (existing["summary"] or ""),
        new_rem != (existing["remediation"] or ""),
        new_mit != (existing["mitigation"] or ""),
        new_refs_json != (existing["references_json"] or "[]"),
        new_pocs_json != ((existing["poc_urls_json"] if "poc_urls_json" in existing.keys() else "[]") or "[]"),
    ])

    if changes or fields_changed:
        conn.execute(
            """
            UPDATE vulnerabilities SET
                title = ?,
                vendor = ?,
                product = ?,
                matched_subs = ?,
                severity = ?,
                cvss = ?,
                epss = ?,
                status = ?,
                is_kev = ?,
                kev_date = ?,
                poc_available = ?,
                affected_versions = ?,
                attack_vector = ?,
                exploit_conditions = ?,
                detection_and_hunting = ?,
                cpe_purl = ?,
                official_url = ?,
                agent_prompt = ?,
                summary = ?,
                remediation = ?,
                mitigation = ?,
                references_json = ?,
                poc_urls_json = ?,
                last_updated_at = ?,
                has_recent_update = ?
            WHERE cve_id = ?
            """,
            (
                new_title,
                new_vendor,
                new_product,
                new_subs_json,
                new_severity,
                new_cvss,
                new_epss,
                status,
                new_is_kev,
                new_kev_date,
                new_poc,
                new_versions,
                new_av,
                new_cond,
                new_hunt,
                new_cpe,
                new_url,
                new_prompt,
                new_summary,
                new_rem,
                new_mit,
                new_refs_json,
                new_pocs_json,
                ts if changes else (existing["last_updated_at"] or ts),
                1 if changes else int(existing["has_recent_update"] or 0),
                cve_id,
            ),
        )
        _sync_derived_timeline_details(
            conn,
            cve_id,
            existing["summary"] or "",
            new_summary,
            existing["remediation"] or "",
            new_rem,
        )
        return ("updated", changes) if changes else ("enriched", [])

    return "unchanged", []


def apply_timeline_patches(items: list[dict]) -> dict:
    """Apply translated title/detail patches to timeline rows cleanly, removing uniqueness collisions."""
    if not items:
        return {"updated": 0, "dedup_deleted": 0, "skipped": 0}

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
    return {"updated": updated, "dedup_deleted": dedup_deleted, "skipped": skipped}


if __name__ == "__main__":
    conn = get_conn()
    conn.close()
    print(f"Database initialized at {DB_PATH}")
