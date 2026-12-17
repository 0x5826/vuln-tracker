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

    refs = item.get("references", [])
    poc_urls = item.get("poc_urls", [])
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
        provided_events = item.get("timeline", [])
        if provided_events:
            for ev in provided_events:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cve_id,
                        ev.get("event_date", today),
                        ev.get("event_type", "UPDATE"),
                        ev.get("title", "收录漏洞"),
                        ev.get("detail", ""),
                        ev.get("source_url", refs[0] if refs else ""),
                        ts,
                    ),
                )
        else:
            conn.execute(
                """
                INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    item.get("published_date", today),
                    "KEV_ADDED" if is_kev else "DISCOVERED",
                    "新增收录" + (" (CISA KEV 在野利用)" if is_kev else ""),
                    item.get("summary", ""),
                    refs[0] if refs else "",
                    ts,
                ),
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

    if is_kev and not existing["is_kev"]:
        changes.append("新增列入 CISA KEV（确认在野利用）")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cve_id, item.get("kev_date") or today, "KEV_ADDED", "列入 CISA KEV 目录", "确认存在在野利用活动。", refs[0] if refs else "", ts),
        )

    if poc_available and not existing["poc_available"]:
        changes.append("出现公开 PoC / Exploit")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cve_id, today, "POC_PUBLIC", "公开 PoC / 利用代码曝光", "检测到公开可用的 PoC 或漏洞利用细节。", refs[0] if refs else "", ts),
        )

    # Never downgrade curated/progressed status back to NEW or overwrite IGNORED/EXPLOITED from automated feeds
    if existing["status"] == "IGNORED":
        status = "IGNORED"
    elif (existing["status"] == "EXPLOITED" or existing["is_kev"]) and not item.get("force_status"):
        status = "EXPLOITED"
    elif status == "NEW" and existing["status"] in ("PATCHED", "POC_PUBLIC", "EXPLOITED", "IGNORED"):
        status = existing["status"]

    if status != existing["status"] and existing["status"] not in ("IGNORED",):
        changes.append(f"状态变更: {existing['status']} → {status}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cve_id, today, "STATUS_CHANGE", f"状态更新为 {status}", f"由 {existing['status']} 变更为 {status}", refs[0] if refs else "", ts),
        )

    if cvss is not None and existing["cvss"] is not None and abs(cvss - existing["cvss"]) >= 0.5:
        changes.append(f"CVSS 调整: {existing['cvss']} → {cvss}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cve_id, today, "SCORE_CHANGE", f"CVSS 评分调整 ({existing['cvss']} → {cvss})", "", refs[0] if refs else "", ts),
        )

    if epss is not None and existing["epss"] is not None and (epss - existing["epss"]) >= 0.15:
        changes.append(f"EPSS 利用概率上升: {existing['epss']:.2f} → {epss:.2f}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cve_id, today, "SCORE_CHANGE", f"EPSS 概率飙升 ({existing['epss']:.2%} → {epss:.2%})", "", refs[0] if refs else "", ts),
        )

    # Explicit timeline events passed in payload
    for ev in item.get("timeline", []):
        cur_ev = conn.execute(
            "INSERT OR IGNORE INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                cve_id,
                ev.get("event_date", today),
                ev.get("event_type", "UPDATE"),
                ev.get("title", "进展更新"),
                ev.get("detail", ""),
                ev.get("source_url", refs[0] if refs else ""),
                ts,
            ),
        )
        if cur_ev.rowcount > 0:
            changes.append(ev.get("title", "进展更新"))

    if changes:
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
                # Keep existing curated metadata when incoming update is un-translated automated feed
                old_summary = (existing["summary"] or "").strip()
                new_summary = (item.get("summary") or "").strip()
                if any("\u4e00" <= ch <= "\u9fff" for ch in old_summary) and not any("\u4e00" <= ch <= "\u9fff" for ch in new_summary):
                    return old_s
            return new_s or old_s

        conn.execute(
            """
            UPDATE vulnerabilities SET
                title = ?,
                vendor = ?,
                product = ?,
                matched_subs = ?,
                severity = ?,
                cvss = COALESCE(?, cvss),
                epss = COALESCE(?, epss),
                status = ?,
                is_kev = MAX(is_kev, ?),
                kev_date = COALESCE(NULLIF(?, ''), kev_date),
                poc_available = MAX(poc_available, ?),
                affected_versions = ?,
                attack_vector = COALESCE(NULLIF(?, ''), attack_vector),
                exploit_conditions = ?,
                detection_and_hunting = ?,
                cpe_purl = COALESCE(NULLIF(?, ''), cpe_purl),
                official_url = COALESCE(NULLIF(?, ''), official_url),
                agent_prompt = ?,
                summary = ?,
                remediation = ?,
                mitigation = ?,
                references_json = ?,
                poc_urls_json = ?,
                last_updated_at = ?,
                has_recent_update = 1
            WHERE cve_id = ?
            """,
            (
                _keep_zh_or_new(item.get("title", ""), existing["title"]),
                _keep_curated_meta(item.get("vendor", ""), existing["vendor"]),
                _keep_curated_meta(item.get("product", ""), existing["product"]),
                json.dumps(merged_subs, ensure_ascii=False),
                severity,
                cvss,
                epss,
                status,
                is_kev,
                item.get("kev_date", ""),
                poc_available,
                normalize_affected_versions(_keep_zh_or_new(item.get("affected_versions", ""), existing["affected_versions"])),
                item.get("attack_vector", ""),
                normalize_numbered_list(_keep_zh_or_new(item.get("exploit_conditions", ""), existing["exploit_conditions"])),
                normalize_numbered_list(_keep_zh_or_new(item.get("detection_and_hunting", ""), existing["detection_and_hunting"])),
                item.get("cpe_purl", ""),
                item.get("official_url", ""),
                _keep_zh_or_new(item.get("agent_prompt", ""), existing["agent_prompt"]),
                _keep_zh_or_new(item.get("summary", ""), existing["summary"]),
                normalize_numbered_list(_keep_zh_or_new(item.get("remediation", ""), existing["remediation"])),
                normalize_numbered_list(_keep_zh_or_new(item.get("mitigation", ""), existing["mitigation"])),
                json.dumps(merged_refs, ensure_ascii=False),
                json.dumps(merged_pocs, ensure_ascii=False),
                ts,
                cve_id,
            ),
        )
        return "updated", changes

    return "unchanged", []


if __name__ == "__main__":
    conn = get_conn()
    conn.close()
    print(f"Database initialized at {DB_PATH}")
