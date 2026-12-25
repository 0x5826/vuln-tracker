#!/usr/bin/env python3
"""Exports SQLite vulnerability data + watchlist to dashboard/data.js for zero-server file:// viewing."""

import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from db import BASE_DIR, get_conn, load_watchlist, now_iso
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard
from publish_daily_data import publish_daily_data

DASHBOARD_DIR = BASE_DIR / "dashboard"
DATA_JS_PATH = DASHBOARD_DIR / "data.js"
VULNS_JSON_PATH = DASHBOARD_DIR / "vulns.json"
RECENT_JSON_PATH = DASHBOARD_DIR / "recent.json"
SEARCH_INDEX_JSON_PATH = DASHBOARD_DIR / "search_index.json"
INDEX_HTML_PATH = DASHBOARD_DIR / "index.html"
STANDALONE_HTML_PATH = DASHBOARD_DIR / "index_standalone.html"
ARCHIVE_DIR = DASHBOARD_DIR / "archive"
DATA_SCRIPT_PLACEHOLDER = "<!-- INLINE_DATA_SCRIPT -->"
DATA_SCRIPT_TAG = '<script src="./data.js"></script>'
ACTIVE_WINDOW_DAYS = 30
TIMELINE_WINDOW_DAYS = 7
TIMELINE_MAX_EVENTS = 1000
SEARCH_INDEX_FIELDS = (
    "cve_id",
    "title",
    "vendor",
    "product",
    "asset_key",
    "asset_label",
    "severity",
    "cvss",
    "epss",
    "status",
    "is_kev",
    "poc_available",
    "published_date",
    "last_updated_at",
    "attack_vector",
    "cpe_purl",
    "affected_versions",
    "matched_subs",
)


def _dump_compact_json(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9@._-]+", "-", (text or "").strip().lower()).strip("-") or "unknown"


def _strip_vendor_prefix(vendor: str, product: str) -> str:
    v_clean = (vendor or "").strip()
    p_clean = (product or "").strip()
    if not v_clean or not p_clean:
        return p_clean
    if p_clean.lower() == v_clean.lower():
        return p_clean
    prefix = v_clean + " "
    if p_clean.lower().startswith(prefix.lower()):
        stripped = p_clean[len(prefix) :].strip()
        if stripped:
            return stripped
    return p_clean


def resolve_asset_identity(row: dict, aliases: dict | None = None) -> dict[str, str]:
    """Derive deterministic asset_key and human-readable asset labels without altering SQLite primary keys."""
    cve_id = (row.get("cve_id") or "").strip().upper()
    vendor = (row.get("vendor") or "").strip()
    product = (row.get("product") or "").strip()
    cpe_purl = (row.get("cpe_purl") or "").strip()
    alias_map = aliases or {}

    norm_product = _strip_vendor_prefix(vendor, product)
    raw_pair = f"{vendor.lower()}::{product.lower()}"
    override = alias_map.get(cve_id) or alias_map.get(raw_pair)

    if isinstance(override, dict):
        vendor = override.get("vendor", vendor)
        norm_product = override.get("product", norm_product)
        asset_key = override.get("key") or f"{_slugify(vendor)}--{_slugify(norm_product)}"
    elif (
        vendor.lower() == "linux"
        and product.lower() in {"linux", "linux kernel", "linux kernel (bpf)"}
    ) or "cpe:2.3:o:linux:linux_kernel:" in cpe_purl.lower():
        vendor = "Linux"
        norm_product = "Linux Kernel"
        asset_key = "linux--linux-kernel"
    else:
        asset_key = f"{_slugify(vendor)}--{_slugify(norm_product)}"

    if vendor and norm_product and vendor.lower() != norm_product.lower():
        asset_label = f"{vendor} · {norm_product}"
    else:
        asset_label = norm_product or vendor or cve_id

    return {
        "asset_key": asset_key,
        "asset_vendor": vendor,
        "asset_product": norm_product,
        "asset_label": asset_label,
    }


def is_active_vulnerability(vuln: dict, cutoff_date: str) -> bool:
    """Keep recent (<=30d) disclosures/updates and any unpatched CISA KEV in the active hot dataset."""
    status = str(vuln.get("status") or "").upper()
    if vuln.get("is_kev") and status not in ("PATCHED", "IGNORED"):
        return True
    pub_date = str(vuln.get("published_date") or "")[:10]
    if pub_date >= cutoff_date:
        return True
    latest_tl = max(
        (str(ev.get("event_date") or "")[:10] for ev in vuln.get("timeline", [])),
        default="",
    )
    return latest_tl >= cutoff_date


def build_search_index_record(v: dict, shard: str) -> dict:
    """Build a compact metadata record for cross-shard search alerts without full narrative fields."""
    rec: dict = {"shard": shard}
    for key in SEARCH_INDEX_FIELDS:
        val = v.get(key)
        if val not in (None, "", False, []):
            rec[key] = val
    return rec


def write_monthly_archives(archived_vulns: list[dict], cutoff_date: str, generated_at: str) -> tuple[dict, list[dict]]:
    """Write 30d+ archived records into compact monthly JSON shards under dashboard/archive/."""
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    for old_file in ARCHIVE_DIR.glob("*.json"):
        old_file.unlink()

    buckets: dict[str, list[dict]] = defaultdict(list)
    for v in archived_vulns:
        pub = str(v.get("published_date") or "")
        month = pub[:7] if re.match(r"^\d{4}-\d{2}$", pub[:7]) else "unknown"
        buckets[month].append(v)

    months_meta = []
    search_index_items: list[dict] = []
    for month in sorted(buckets.keys(), reverse=True):
        items = buckets[month]
        filename = f"{month}.json"
        shard_payload = {
            "month": month,
            "generated_at": generated_at,
            "count": len(items),
            "vulnerabilities": items,
        }
        (ARCHIVE_DIR / filename).write_text(
            _dump_compact_json(shard_payload),
            encoding="utf-8",
        )
        for item in items:
            search_index_items.append(build_search_index_record(item, shard=month))
        months_meta.append({
            "month": month,
            "file": filename,
            "count": len(items),
            "kev_count": sum(1 for x in items if x.get("is_kev")),
            "poc_count": sum(1 for x in items if x.get("poc_available")),
            "critical_count": sum(1 for x in items if str(x.get("severity") or "").upper() == "CRITICAL"),
        })

    archive_meta = {
        "generated_at": generated_at,
        "cutoff_date": cutoff_date,
        "window_days": ACTIVE_WINDOW_DAYS,
        "total_archived": len(archived_vulns),
        "months": months_meta,
    }
    (ARCHIVE_DIR / "index.json").write_text(
        _dump_compact_json(archive_meta),
        encoding="utf-8",
    )
    return archive_meta, search_index_items


def build_dashboard() -> Path:
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_conn()
    watchlist = load_watchlist()
    aliases = watchlist.get("asset_aliases", {})
    generated_at = now_iso()
    cutoff_date = (datetime.now() - timedelta(days=ACTIVE_WINDOW_DAYS)).strftime("%Y-%m-%d")
    timeline_cutoff_date = (datetime.now() - timedelta(days=TIMELINE_WINDOW_DAYS)).strftime("%Y-%m-%d")

    active_vulns = []
    archived_vulns = []
    asset_meta_by_cve = {}
    for row in conn.execute("SELECT * FROM vulnerabilities ORDER BY is_kev DESC, has_recent_update DESC, COALESCE(cvss, 0) DESC, last_updated_at DESC"):
        v = dict(row)
        v["matched_subs"] = json.loads(v.pop("matched_subs") or "[]")
        v["references"] = json.loads(v.pop("references_json") or "[]")
        v["poc_urls"] = json.loads(v.pop("poc_urls_json", "[]") or "[]")
        v["is_kev"] = bool(v["is_kev"])
        v["poc_available"] = bool(v["poc_available"])
        v["has_recent_update"] = bool(v["has_recent_update"])
        v.update(resolve_asset_identity(v, aliases=aliases))
        asset_meta_by_cve[v["cve_id"]] = {
            "asset_key": v["asset_key"],
            "asset_label": v["asset_label"],
        }

        events = [
            dict(ev)
            for ev in conn.execute(
                "SELECT event_date, event_type, title, detail, source_url FROM timeline WHERE cve_id = ? ORDER BY event_date DESC, id DESC",
                (v["cve_id"],),
            )
        ]
        v["timeline"] = events
        if is_active_vulnerability(v, cutoff_date):
            active_vulns.append(v)
        else:
            archived_vulns.append(v)

    recent_events = []
    for r in conn.execute(
        """
        SELECT t.cve_id, t.event_date, t.event_type, t.title, t.detail, t.source_url,
               v.vendor, v.product, v.cpe_purl, v.severity, v.is_kev
        FROM timeline t
        JOIN vulnerabilities v ON v.cve_id = t.cve_id
        WHERE t.event_date >= ?
        ORDER BY t.event_date DESC, t.id DESC
        LIMIT ?
        """,
        (timeline_cutoff_date, TIMELINE_MAX_EVENTS),
    ):
        ev = dict(r)
        meta = asset_meta_by_cve.get(ev["cve_id"]) or resolve_asset_identity(ev, aliases=aliases)
        ev["asset_key"] = meta.get("asset_key", "")
        ev["asset_label"] = meta.get("asset_label", "") or ev.get("product", "")
        ev.pop("vendor", None)
        ev.pop("cpe_purl", None)
        recent_events.append(ev)

    runs = [
        dict(r)
        for r in conn.execute("SELECT run_at, source, total_processed, new_count, updated_count FROM daily_runs ORDER BY id DESC LIMIT 10")
    ]
    conn.close()

    archive_meta, search_index_items = write_monthly_archives(
        archived_vulns,
        cutoff_date=cutoff_date,
        generated_at=generated_at,
    )

    search_index_payload = {
        "generated_at": generated_at,
        "cutoff_date": cutoff_date,
        "window_days": ACTIVE_WINDOW_DAYS,
        "count": len(search_index_items),
        "months": archive_meta.get("months", []),
        "items": search_index_items,
    }
    SEARCH_INDEX_JSON_PATH.write_text(_dump_compact_json(search_index_payload), encoding="utf-8")

    payload = {
        "generated_at": generated_at,
        "count": len(active_vulns),
        "timeline_window_days": TIMELINE_WINDOW_DAYS,
        "timeline_cutoff_date": timeline_cutoff_date,
        "watchlist": watchlist,
        "vulnerabilities": active_vulns,
        "archive_meta": archive_meta,
        "recent_events": recent_events,
        "runs": runs,
    }

    json_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    VULNS_JSON_PATH.write_text(json_text + "\n", encoding="utf-8")

    gen_dt = datetime.fromisoformat(generated_at)
    cutoff_24h_dt = gen_dt - timedelta(hours=24)
    cutoff_24h_date = cutoff_24h_dt.strftime("%Y-%m-%d")

    def _parse_dt(val: str) -> datetime | None:
        raw = str(val or "").strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw)
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=gen_dt.tzinfo)
        except ValueError:
            return None

    def _is_new_24h(v: dict) -> bool:
        dt = _parse_dt(v.get("first_seen_at", ""))
        return dt is not None and dt >= cutoff_24h_dt

    def _is_updated_24h(v: dict) -> bool:
        last_dt = _parse_dt(v.get("last_updated_at", ""))
        if last_dt is None or last_dt < cutoff_24h_dt:
            return False
        if v.get("has_recent_update"):
            return True
        first_dt = _parse_dt(v.get("first_seen_at", ""))
        return first_dt is not None and last_dt > first_dt

    recent_items = [v for v in active_vulns if _is_new_24h(v) or _is_updated_24h(v) or v.get("is_kev")]
    recent_payload = {
        "generated_at": generated_at,
        "window_hours": 24,
        "cutoff_24h": cutoff_24h_dt.isoformat(timespec="seconds"),
        "count": len(recent_items),
        "new_24h_count": sum(1 for x in recent_items if _is_new_24h(x)),
        "updated_24h_count": sum(1 for x in recent_items if _is_updated_24h(x)),
        "kev_count": sum(1 for x in recent_items if x.get("is_kev")),
        "vulnerabilities": recent_items,
        "recent_events": [ev for ev in recent_events if str(ev.get("event_date") or "")[:10] >= cutoff_24h_date],
        "runs": runs[:3],
    }
    RECENT_JSON_PATH.write_text(_dump_compact_json(recent_payload), encoding="utf-8")

    js_content = f"window.VULN_TRACKER_DATA = {json_text};\n"
    DATA_JS_PATH.write_text(js_content, encoding="utf-8")

    if INDEX_HTML_PATH.exists():
        html_template = INDEX_HTML_PATH.read_text(encoding="utf-8")
        # Escape </ to <\/ so embedded strings like </script> never break the HTML script block
        inline_js = js_content.replace("</", "<\\/")
        inline_index_js = (
            f"window.VULN_TRACKER_SEARCH_INDEX = "
            f"{json.dumps(search_index_payload, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')};\n"
        )
        inline_block = f"<script>\n{inline_js}{inline_index_js}</script>"
        if DATA_SCRIPT_PLACEHOLDER in html_template:
            standalone_html = html_template.replace(DATA_SCRIPT_PLACEHOLDER, inline_block, 1)
            STANDALONE_HTML_PATH.write_text(standalone_html, encoding="utf-8")
        elif DATA_SCRIPT_TAG in html_template:
            standalone_html = html_template.replace(DATA_SCRIPT_TAG, inline_block, 1)
            STANDALONE_HTML_PATH.write_text(standalone_html, encoding="utf-8")

    return DATA_JS_PATH


def main() -> None:
    parser = argparse.ArgumentParser(description="Rebuild dashboard/data.js and dashboard/index_standalone.html.")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after build")
    parser.add_argument("--push-github", action="store_true", help="Validate QA gate and commit/push whitelisted data artifacts to GitHub")
    parser.add_argument("--dry-run", action="store_true", help="Validate Cloudflare publish / GitHub push without uploading")
    args = parser.parse_args()

    out = build_dashboard()
    print(f"Dashboard data exported to {out}")
    if VULNS_JSON_PATH.exists():
        print(f"Active vulnerabilities JSON exported to {VULNS_JSON_PATH}")
    if RECENT_JSON_PATH.exists():
        print(f"Recent vulnerabilities JSON exported to {RECENT_JSON_PATH}")
    if SEARCH_INDEX_JSON_PATH.exists():
        print(f"Cross-shard search index exported to {SEARCH_INDEX_JSON_PATH}")
    if STANDALONE_HTML_PATH.exists():
        print(f"Standalone dashboard exported to {STANDALONE_HTML_PATH}")
    if args.publish or (args.dry_run and not args.push_github):
        deploy_standalone_dashboard(html_path=INDEX_HTML_PATH, dry_run=args.dry_run)
        if not args.dry_run:
            print(f"Published sharded dashboard to https://{DEFAULT_DOMAIN}/")
    if args.push_github:
        res = publish_daily_data(dry_run=args.dry_run)
        print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
