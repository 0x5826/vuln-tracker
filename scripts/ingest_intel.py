#!/usr/bin/env python3
"""Offline ingestion script: merges intel JSON into SQLite, writes daily report & Telegram outbox, rebuilds dashboard."""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from db import BASE_DIR, get_conn, load_watchlist, now_iso, upsert_vulnerability
from build_dashboard import STANDALONE_HTML_PATH, build_dashboard
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard

REPORTS_DIR = BASE_DIR / "reports"
OUTBOX_DIR = BASE_DIR / "outbox"


def ingest_file(json_path: Path, source_label: str = "intel-ingest", publish: bool = False) -> dict:
    with open(json_path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    items = payload if isinstance(payload, list) else payload.get("vulnerabilities", [])
    watchlist = load_watchlist()
    conn = get_conn()

    # Reset previous recent flag before applying today's batch
    conn.execute("UPDATE vulnerabilities SET has_recent_update = 0")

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

    summary = {
        "run_at": run_at,
        "total": len(items),
        "new": len(new_items),
        "updated": len(updated_items),
        "enriched": enriched,
        "skipped": skipped,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def write_outputs(today: str, new_items: list, updated_items: list) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

    md_lines = [f"# 漏洞情报日报 ({today})", ""]
    tg_lines = [f"🛡️ *漏洞情报日报 ({today})*", f"新增: {len(new_items)} | 进展更新: {len(updated_items)}", ""]

    if new_items:
        md_lines.append("## 🆕 新增收录漏洞")
        tg_lines.append("*🆕 新增收录*")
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
            md_lines.append(f"- **{cve}** ({cvss}{flag_str}): {title}")
            tg_lines.append(f"• `{cve}` ({cvss}{flag_str}) {title}")
        md_lines.append("")
        tg_lines.append("")

    if updated_items:
        md_lines.append("## 🔄 已有漏洞最新进展")
        tg_lines.append("*🔄 已有漏洞新进展*")
        for item, changes in updated_items:
            cve = (item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
            change_text = "；".join(changes)
            md_lines.append(f"- **{cve}**: {change_text}")
            tg_lines.append(f"• `{cve}`: {change_text}")
        md_lines.append("")
        tg_lines.append("")

    if not new_items and not updated_items:
        md_lines.append("今日订阅范围内无新增高危漏洞或状态变更。")
        tg_lines.append("今日订阅范围内无新增高危漏洞或状态变更。")

    report_path = REPORTS_DIR / f"{today}.md"
    report_path.write_text("\n".join(md_lines), encoding="utf-8")

    tg_path = OUTBOX_DIR / "telegram_msg.txt"
    tg_path.write_text("\n".join(tg_lines), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Merge intel JSON into SQLite, write daily report & Telegram outbox, and rebuild dashboard."
    )
    parser.add_argument("json_path", type=Path, help="Path to structured intel JSON")
    parser.add_argument("source_label", nargs="?", default="manual-ingest", help="Source label recorded in daily_runs")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after rebuild")
    args = parser.parse_args()
    ingest_file(args.json_path, args.source_label, publish=args.publish)
