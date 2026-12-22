#!/usr/bin/env python3
"""Offline ingestion script: merges intel JSON into SQLite, writes daily report & Telegram outbox, rebuilds dashboard."""

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from db import BASE_DIR, get_conn, load_watchlist, now_iso, upsert_vulnerability
from build_dashboard import STANDALONE_HTML_PATH, build_dashboard
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard
from publish_daily_data import publish_daily_data

REPORTS_DIR = BASE_DIR / "reports"
OUTBOX_DIR = BASE_DIR / "outbox"


def ingest_file(
    json_path: Path,
    source_label: str = "intel-ingest",
    publish: bool = False,
    push_github: bool = False,
    reset_recent: bool = False,
) -> dict:
    with open(json_path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    items = payload if isinstance(payload, list) else payload.get("vulnerabilities", [])
    watchlist = load_watchlist()
    conn = get_conn()

    # Clear stale recent flags from prior days while preserving same-day batch updates
    today_prefix = datetime.now().strftime("%Y-%m-%d")
    if reset_recent:
        conn.execute("UPDATE vulnerabilities SET has_recent_update = 0")
    else:
        conn.execute(
            "UPDATE vulnerabilities SET has_recent_update = 0 WHERE has_recent_update = 1 AND substr(last_updated_at, 1, 10) < ?",
            (today_prefix,),
        )

    new_items = []
    updated_items = []
    enriched = 0
    skipped = 0

    for item in items:
        action, changes = upsert_vulnerability(conn, item, watchlist)
        if action == "new":
            new_items.append((item, changes))
        elif action == "updated":
            updated_items.append((item, changes))
        elif action == "enriched":
            enriched += 1
        elif action == "skipped":
            skipped += 1

    run_at = now_iso()
    conn.execute(
        "INSERT INTO daily_runs (run_at, source, total_processed, new_count, updated_count, notes) VALUES (?, ?, ?, ?, ?, ?)",
        (run_at, source_label, len(items), len(new_items), len(updated_items), f"enriched={enriched}, skipped={skipped}"),
    )
    conn.commit()
    conn.close()

    today = datetime.now().strftime("%Y-%m-%d")
    write_outputs(today, new_items, updated_items)
    build_dashboard()
    if publish:
        deploy_standalone_dashboard(html_path=STANDALONE_HTML_PATH)
        print(f"Published standalone dashboard to https://{DEFAULT_DOMAIN}/", file=sys.stderr)
    push_result = None
    if push_github:
        push_result = publish_daily_data()
        print(json.dumps(push_result, ensure_ascii=False), file=sys.stderr)

    summary = {
        "run_at": run_at,
        "total": len(items),
        "new": len(new_items),
        "updated": len(updated_items),
        "enriched": enriched,
        "skipped": skipped,
    }
    if push_result is not None:
        summary["github_push"] = push_result
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


_VULN_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d+|GHSA-[A-Za-z0-9-]+|VULN-[A-Za-z0-9-]+|CNVD-\d+-\d+|CNNVD-\d+-\d+|ZDI-\d+-\d+|ITW-[A-Za-z0-9-]+|MISA-[A-Za-z0-9-]+)\b")


def _extract_bullet_id(line: str) -> str:
    m = _VULN_ID_RE.search(line)
    if m:
        return m.group(0).upper()
    m_bold = re.search(r"\*\*([^*]+)\*\*|`([^`]+)`", line)
    if m_bold:
        return (m_bold.group(1) or m_bold.group(2) or line).strip().upper()
    return line.strip()


def _extract_section_bullets(
    text: str,
    new_prefix: str,
    upd_prefix: str,
    line_prefix: str,
) -> tuple[list[str], list[str], list[str]]:
    new_lines: list[str] = []
    upd_lines: list[str] = []
    extra_lines: list[str] = []
    mode = None
    for ln in text.splitlines():
        stripped = ln.strip()
        if stripped.startswith(new_prefix):
            mode = "new"
            continue
        if stripped.startswith(upd_prefix):
            mode = "upd"
            continue
        if stripped.startswith("## ") or (line_prefix == "• " and stripped.startswith("*") and stripped.endswith("*")):
            mode = "extra"
            extra_lines.append(ln)
            continue
        if mode == "new" and ln.startswith(line_prefix):
            new_lines.append(ln)
        elif mode == "upd" and ln.startswith(line_prefix):
            upd_lines.append(ln)
        elif mode == "extra":
            extra_lines.append(ln)
    return new_lines, upd_lines, extra_lines


def _merge_bullets(
    existing_new: list[str],
    existing_upd: list[str],
    incoming_new: list[str],
    incoming_upd: list[str],
) -> tuple[list[str], list[str]]:
    merged_new = list(existing_new)
    seen_new = {_extract_bullet_id(ln) for ln in merged_new}
    for ln in incoming_new:
        key = _extract_bullet_id(ln)
        if key not in seen_new:
            seen_new.add(key)
            merged_new.append(ln)

    merged_upd = list(existing_upd)
    seen_upd = set(merged_upd)
    for ln in incoming_upd:
        if ln not in seen_upd:
            seen_upd.add(ln)
            merged_upd.append(ln)
    return merged_new, merged_upd


def write_outputs(today: str, new_items: list, updated_items: list) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

    md_new_hdr = "## 🆕 新增收录漏洞"
    md_upd_hdr = "## 🔄 已有漏洞最新进展"
    tg_new_hdr = "*🆕 新增收录*"
    tg_upd_hdr = "*🔄 已有漏洞新进展*"

    incoming_md_new: list[str] = []
    incoming_tg_new: list[str] = []
    for item, _ in new_items:
        cve = (item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
        title = item.get("title", "")
        cvss = f"CVSS {item['cvss']}" if item.get("cvss") is not None else "CVSS N/A"
        flags = []
        if item.get("is_kev"):
            flags.append("KEV在野利用")
        if item.get("poc_available"):
            flags.append("公开PoC")
        flag_str = f" [{' / '.join(flags)}]" if flags else ""
        incoming_md_new.append(f"- **{cve}** ({cvss}{flag_str}): {title}")
        incoming_tg_new.append(f"• `{cve}` ({cvss}{flag_str}) {title}")

    incoming_md_upd: list[str] = []
    incoming_tg_upd: list[str] = []
    for item, changes in updated_items:
        cve = (item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
        change_text = "；".join(changes)
        incoming_md_upd.append(f"- **{cve}**: {change_text}")
        incoming_tg_upd.append(f"• `{cve}`: {change_text}")

    report_path = REPORTS_DIR / f"{today}.md"
    old_md_new: list[str] = []
    old_md_upd: list[str] = []
    old_md_extra: list[str] = []
    if report_path.is_file():
        old_md_new, old_md_upd, old_md_extra = _extract_section_bullets(
            report_path.read_text(encoding="utf-8"), md_new_hdr, md_upd_hdr, "- "
        )
    merged_md_new, merged_md_upd = _merge_bullets(old_md_new, old_md_upd, incoming_md_new, incoming_md_upd)

    md_lines = [f"# 漏洞情报日报 ({today})", ""]
    if merged_md_new:
        md_lines.extend([md_new_hdr, *merged_md_new, ""])
    if merged_md_upd:
        md_lines.extend([md_upd_hdr, *merged_md_upd, ""])
    if old_md_extra:
        md_lines.extend(old_md_extra)
        if old_md_extra[-1].strip():
            md_lines.append("")
    if not merged_md_new and not merged_md_upd and not old_md_extra:
        md_lines.append("今日订阅范围内无新增高危漏洞或状态变更。")
    report_path.write_text("\n".join(md_lines).rstrip() + "\n", encoding="utf-8")

    tg_path = OUTBOX_DIR / "telegram_msg.txt"
    old_tg_new: list[str] = []
    old_tg_upd: list[str] = []
    old_tg_extra: list[str] = []
    if tg_path.is_file():
        prev_tg = tg_path.read_text(encoding="utf-8")
        if prev_tg.splitlines() and f"({today})" in prev_tg.splitlines()[0]:
            old_tg_new, old_tg_upd, old_tg_extra = _extract_section_bullets(
                prev_tg, tg_new_hdr.rstrip("*"), tg_upd_hdr.rstrip("*"), "• "
            )
    merged_tg_new, merged_tg_upd = _merge_bullets(old_tg_new, old_tg_upd, incoming_tg_new, incoming_tg_upd)

    tg_lines = [
        f"🛡️ *漏洞情报日报 ({today})*",
        f"新增: {len(merged_tg_new)} | 进展更新: {len(merged_tg_upd)}",
        "",
    ]
    if merged_tg_new:
        tg_lines.extend([tg_new_hdr, *merged_tg_new, ""])
    if merged_tg_upd:
        tg_lines.extend([tg_upd_hdr, *merged_tg_upd, ""])
    if old_tg_extra:
        tg_lines.extend(old_tg_extra)
        if old_tg_extra[-1].strip():
            tg_lines.append("")
    if not merged_tg_new and not merged_tg_upd and not old_tg_extra:
        tg_lines.append("今日订阅范围内无新增高危漏洞或状态变更。")
    tg_path.write_text("\n".join(tg_lines).rstrip() + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Merge intel JSON into SQLite, write daily report & Telegram outbox, and rebuild dashboard."
    )
    parser.add_argument("json_path", type=Path, help="Path to structured intel JSON")
    parser.add_argument("source_label", nargs="?", default="manual-ingest", help="Source label recorded in daily_runs")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after rebuild")
    parser.add_argument("--push-github", action="store_true", help="Validate QA gate and commit/push whitelisted data artifacts to GitHub")
    parser.add_argument("--reset-recent", action="store_true", help="Force-clear all prior has_recent_update flags before ingesting")
    args = parser.parse_args()
    ingest_file(
        args.json_path,
        args.source_label,
        publish=args.publish,
        push_github=args.push_github,
        reset_recent=args.reset_recent,
    )
