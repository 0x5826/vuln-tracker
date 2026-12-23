#!/usr/bin/env python3
"""Offline ingestion script: merges JSON/JSONL/staging-dir intel into SQLite, writes daily outputs, and rebuilds dashboard."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path

from build_dashboard import STANDALONE_HTML_PATH, build_dashboard
from db import BASE_DIR, apply_timeline_patches, get_conn, load_watchlist, now_iso, upsert_vulnerability
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard
from publish_daily_data import publish_daily_data

REPORTS_DIR = BASE_DIR / "reports"
OUTBOX_DIR = BASE_DIR / "outbox"
STAGING_ROOT = BASE_DIR / "data" / "staging"
DEFAULT_KEEP_STAGING_DAYS = 14


def _parse_json_file(path: Path) -> tuple[list[dict], list[dict]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        vulns = [x for x in payload if isinstance(x, dict) and ("cve_id" in x or "vuln_id" in x)]
        tl = [x for x in payload if isinstance(x, dict) and "id" in x and "cve_id" not in x and "vuln_id" not in x]
        return vulns, tl
    if isinstance(payload, dict):
        vulns = list(payload.get("vulnerabilities") or [])
        tl = list(payload.get("timeline_patches") or [])
        if not vulns and not tl and ("cve_id" in payload or "vuln_id" in payload):
            vulns = [payload]
        elif not vulns and not tl and "id" in payload:
            tl = [payload]
        return vulns, tl
    raise ValueError(f"Unsupported JSON payload structure in {path}")


def _parse_jsonl_file(path: Path) -> tuple[list[dict], list[dict]]:
    vulns: list[dict] = []
    tl: list[dict] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at {path}:{idx}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object at {path}:{idx}")
        if isinstance(obj.get("vulnerabilities"), list):
            vulns.extend(obj["vulnerabilities"])
        if isinstance(obj.get("timeline_patches"), list):
            tl.extend(obj["timeline_patches"])
        if "cve_id" in obj or "vuln_id" in obj:
            vulns.append(obj)
        elif "id" in obj and ("title" in obj or "detail" in obj):
            tl.append(obj)
    return vulns, tl


def load_intel_sources(target_path: Path) -> tuple[list[dict], list[dict], list[str]]:
    """Load vulnerability entries and optional timeline patches from .json, .jsonl, or directory."""
    if not target_path.exists():
        raise FileNotFoundError(f"Intel source path not found: {target_path}")

    files: list[Path]
    if target_path.is_dir():
        files = sorted(
            p for p in target_path.iterdir()
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in (".json", ".jsonl")
        )
    else:
        files = [target_path]

    all_vulns: list[dict] = []
    all_tl: list[dict] = []
    loaded_files: list[str] = []
    for fp in files:
        if fp.suffix.lower() == ".jsonl":
            vulns, tl = _parse_jsonl_file(fp)
        else:
            vulns, tl = _parse_json_file(fp)
        all_vulns.extend(vulns)
        all_tl.extend(tl)
        loaded_files.append(fp.name)
    return all_vulns, all_tl, loaded_files


def merge_intel_records(records: list[dict]) -> list[dict]:
    """Field-level lossless merge of partial vulnerability patches by cve_id."""
    merged_map: dict[str, dict] = {}
    order: list[str] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        cid = str(rec.get("cve_id") or rec.get("vuln_id") or "").strip().upper()
        if not cid:
            continue
        if cid not in merged_map:
            merged_map[cid] = {"cve_id": cid}
            order.append(cid)

        cur = merged_map[cid]
        for k, v in rec.items():
            if k in ("cve_id", "vuln_id"):
                continue
            if k in ("is_kev", "poc_available", "force_include", "is_in_the_wild", "force_status"):
                cur[k] = bool(cur.get(k)) or bool(v)
                continue
            if k in ("references", "poc_urls", "matched_subs"):
                old_list = list(cur.get(k) or [])
                add_list = [x for x in (v or []) if x]
                cur[k] = list(dict.fromkeys(old_list + add_list))
                continue
            if k == "timeline":
                old_tl = list(cur.get("timeline") or [])
                seen_tl = {
                    (ev.get("event_date", ""), str(ev.get("event_type", "UPDATE")).upper(), ev.get("title", ""), ev.get("detail", ""))
                    for ev in old_tl if isinstance(ev, dict)
                }
                for ev in (v or []):
                    if not isinstance(ev, dict):
                        continue
                    key = (ev.get("event_date", ""), str(ev.get("event_type", "UPDATE")).upper(), ev.get("title", ""), ev.get("detail", ""))
                    if key not in seen_tl:
                        seen_tl.add(key)
                        old_tl.append(ev)
                cur["timeline"] = old_tl
                continue
            if v is not None and (not isinstance(v, str) or v.strip() != ""):
                cur[k] = v

    return [merged_map[cid] for cid in order]


def export_merged_daily(records: list[dict], export_path: Path) -> Path:
    """Merge records with any existing daily export file and write atomically."""
    existing_records: list[dict] = []
    if export_path.is_file():
        try:
            old_vulns, _ = _parse_json_file(export_path)
            existing_records.extend(old_vulns)
        except Exception:
            pass
    merged = merge_intel_records([*existing_records, *records])
    export_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = export_path.with_name(f".{export_path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"vulnerabilities": merged}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, export_path)
    return export_path


def _prune_old_staging(staging_root: Path, keep_days: int) -> None:
    if keep_days <= 0 or not staging_root.is_dir():
        return
    cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%d")
    for child in staging_root.iterdir():
        if child.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}$", child.name) and child.name < cutoff:
            shutil.rmtree(child, ignore_errors=True)


def ingest_file(
    json_path: Path,
    source_label: str = "intel-ingest",
    publish: bool = False,
    push_github: bool = False,
    reset_recent: bool = False,
    no_build: bool = False,
    export_daily: str | None = None,
    pretty: bool = False,
    keep_staging_days: int = DEFAULT_KEEP_STAGING_DAYS,
) -> dict:
    if no_build and (publish or push_github):
        raise ValueError("--no-build cannot be combined with --publish or --push-github.")

    _prune_old_staging(STAGING_ROOT, keep_staging_days)
    items, tl_patches, loaded_files = load_intel_sources(json_path)

    watchlist = load_watchlist()
    conn = get_conn()
    try:
        # Clear stale recent flags from prior days while preserving same-day batch updates
        today_prefix = datetime.now().strftime("%Y-%m-%d")
        if reset_recent:
            conn.execute("UPDATE vulnerabilities SET has_recent_update = 0")
        else:
            conn.execute(
                "UPDATE vulnerabilities SET has_recent_update = 0 WHERE has_recent_update = 1 AND substr(last_updated_at, 1, 10) < ?",
                (today_prefix,),
            )

        new_by_id: dict[str, tuple[dict, list[str]]] = {}
        upd_by_id: dict[str, tuple[dict, list[str]]] = {}
        enriched = 0
        skipped = 0

        for item in items:
            cid = str(item.get("cve_id") or item.get("vuln_id") or "").strip().upper()
            action, changes = upsert_vulnerability(conn, item, watchlist)
            if action == "new":
                if cid in new_by_id:
                    prev_item, prev_changes = new_by_id[cid]
                    new_by_id[cid] = (merge_intel_records([prev_item, item])[0], list(dict.fromkeys([*prev_changes, *changes])))
                else:
                    new_by_id[cid] = (item, list(changes))
            elif action == "updated":
                if cid in new_by_id:
                    prev_item, prev_changes = new_by_id[cid]
                    new_by_id[cid] = (merge_intel_records([prev_item, item])[0], list(dict.fromkeys([*prev_changes, *changes])))
                elif cid in upd_by_id:
                    prev_item, prev_changes = upd_by_id[cid]
                    upd_by_id[cid] = (merge_intel_records([prev_item, item])[0], list(dict.fromkeys([*prev_changes, *changes])))
                else:
                    upd_by_id[cid] = (item, list(changes))
            elif action == "enriched":
                if cid in new_by_id:
                    prev_item, prev_changes = new_by_id[cid]
                    new_by_id[cid] = (merge_intel_records([prev_item, item])[0], prev_changes)
                elif cid in upd_by_id:
                    prev_item, prev_changes = upd_by_id[cid]
                    upd_by_id[cid] = (merge_intel_records([prev_item, item])[0], prev_changes)
                enriched += 1
            elif action == "skipped":
                skipped += 1

        new_items = list(new_by_id.values())
        updated_items = list(upd_by_id.values())

        run_at = now_iso()
        conn.execute(
            "INSERT INTO daily_runs (run_at, source, total_processed, new_count, updated_count, notes) VALUES (?, ?, ?, ?, ?, ?)",
            (run_at, source_label, len(items), len(new_items), len(updated_items), f"enriched={enriched}, skipped={skipped}"),
        )
        conn.commit()
    finally:
        conn.close()

    tl_result = apply_timeline_patches(tl_patches) if tl_patches else None

    today = datetime.now().strftime("%Y-%m-%d")
    write_outputs(today, new_items, updated_items)

    exported_path: str | None = None
    if export_daily is not None:
        target_export = (BASE_DIR / "data" / f"daily_{today}.json") if export_daily == "AUTO" else Path(export_daily)
        if items:
            out_file = export_merged_daily(items, target_export)
            try:
                exported_path = str(out_file.relative_to(BASE_DIR))
            except ValueError:
                exported_path = str(out_file)

    if not no_build:
        build_dashboard()
    if publish:
        deploy_standalone_dashboard(html_path=STANDALONE_HTML_PATH)
        print(f"Published standalone dashboard to https://{DEFAULT_DOMAIN}/", file=sys.stderr)
    push_result = None
    if push_github:
        push_result = publish_daily_data()
        print(json.dumps(push_result, ensure_ascii=False), file=sys.stderr)

    summary: dict = {
        "run_at": run_at,
        "files_loaded": loaded_files,
        "total": len(items),
        "new": len(new_items),
        "updated": len(updated_items),
        "enriched": enriched,
        "skipped": skipped,
        "dashboard_built": not no_build,
    }
    if tl_result is not None:
        summary["timeline_patches"] = tl_result
    if exported_path is not None:
        summary["exported_daily"] = exported_path
    if push_result is not None:
        summary["github_push"] = push_result
    if pretty:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(summary, ensure_ascii=False, separators=(",", ":")))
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
        description="Merge JSON, JSONL, or staging directory into SQLite, write daily outputs, and rebuild dashboard."
    )
    parser.add_argument("json_path", type=Path, help="Path to structured .json, .jsonl, or staging directory")
    parser.add_argument("source_label", nargs="?", default="manual-ingest", help="Source label recorded in daily_runs")
    parser.add_argument("--no-build", action="store_true", help="Skip rebuilding static dashboard assets (for multi-batch staging)")
    parser.add_argument("--export-daily", nargs="?", const="AUTO", default=None, help="Export merged daily JSON archive (default: data/daily_YYYY-MM-DD.json)")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after rebuild")
    parser.add_argument("--push-github", action="store_true", help="Validate QA gate and commit/push whitelisted data artifacts to GitHub")
    parser.add_argument("--reset-recent", action="store_true", help="Force-clear all prior has_recent_update flags before ingesting")
    parser.add_argument("--keep-staging-days", type=int, default=DEFAULT_KEEP_STAGING_DAYS, help="Auto-prune staging dirs older than N days")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print summary JSON")
    args = parser.parse_args()
    ingest_file(
        args.json_path,
        args.source_label,
        publish=args.publish,
        push_github=args.push_github,
        reset_recent=args.reset_recent,
        no_build=args.no_build,
        export_daily=args.export_daily,
        pretty=args.pretty,
        keep_staging_days=args.keep_staging_days,
    )
