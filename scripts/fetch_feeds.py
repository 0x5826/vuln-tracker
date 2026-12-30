#!/usr/bin/env python3
"""
Standalone multi-source live feed fetcher (stock Python 3 only, no pip dependencies).
Pulls:
  1. CISA KEV catalog (in-the-wild exploited vulnerabilities)
  2. CVE.org CVEListV5 rolling 24-48h delta ZIPs (zero-lag CNA disclosures + Exploit tags)
  3. NVD API v2.0 (recently published + recently modified high/critical CVEs + Exploit tags)
  4. GitHub Advisory Database / GHSA (reviewed critical/high package advisories)
  5. Public PoC / Template monitors (ProjectDiscovery nuclei-templates, nomi-sec PoC-in-GitHub, Exploit-DB RSS)
  6. Vendor PSIRT direct feeds (Microsoft MSRC SUG v2.0, Palo Alto JSON, Fortinet CSAF RSS, Cisco PSIRT RSS)
  7. FIRST EPSS API (pre-filter promotion via epss_alert_threshold + score enrichment)
  8. Security news RSS clues (The Hacker News -> data/raw/news_clues_YYYY-MM-DD.json for AI triage only; not auto-ingested)

Filters by config/watchlist.json:
  - Always includes KEV and vendor-confirmed in-the-wild (ITW) entries
  - Always includes newly disclosed/updated CVEs with CVSS >= always_include_critical_cvss (default 9.0)
  - Auto-promotes CVEs with verified public PoC / Exploit tags when CVSS >= default_min_cvss (default 7.0)
  - Auto-promotes CVEs with EPSS >= epss_alert_threshold (default 0.5)
  - Includes any CVE matching custom subscriptions in watchlist.json (respecting per-sub min_cvss)

Merges records by CVE ID, writes data/raw/feeds_YYYY-MM-DD.json, and calls ingest_intel.py.
"""

from __future__ import annotations

import email.utils
import html
import io
import json
import os
import re
import sqlite3
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from db import BASE_DIR, DB_PATH, load_watchlist, match_subscriptions
from ingest_intel import ingest_file

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_API_URL = "https://api.github.com/advisories"
CVELIST_RELEASES_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=30"
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve="

NUCLEI_COMMITS_URL = "https://api.github.com/repos/projectdiscovery/nuclei-templates/commits?path=http/cves&per_page=40"
NUCLEI_RAW_BASE = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/"
POC_GITHUB_COMMITS_URL = "https://api.github.com/repos/nomi-sec/PoC-in-GitHub/commits?per_page=15"
POC_GITHUB_RAW_BASE = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/"
EXPLOITDB_RSS_URL = "https://www.exploit-db.com/rss.xml"

MSRC_SUG_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
PALOALTO_JSON_URL = "https://security.paloaltonetworks.com/json"
FORTINET_RSS_URL = "https://www.fortiguard.com/rss/ir.xml"
CISCO_RSS_URL = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
THEHACKERNEWS_RSS_URL = "https://feeds.feedburner.com/TheHackersNews"

NEWS_CLUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kw, re.compile(rf"\b{re.escape(kw)}\b", re.I))
    for kw in (
        "zero-day",
        "0-day",
        "actively exploited",
        "in the wild",
        "exploit",
        "exploited",
        "poc",
        "rce",
        "remote code execution",
        "cvss",
        "cisa",
        "kev",
        "vulnerability",
        "flaw",
        "authentication bypass",
        "privilege escalation",
        "supply chain",
    )
)

RAW_DIR = BASE_DIR / "data" / "raw"

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
STATUS_RANK = {"EXPLOITED": 4, "POC_PUBLIC": 3, "PATCHED": 2, "NEW": 1}
CVE_RE = re.compile(r"\bCVE-(20\d{2})-(\d{4,7})\b", re.I)
GHSA_RE = re.compile(r"\bGHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}\b", re.I)

CONSUMER_NOISE_KEYWORDS = (
    "wordpress plugin",
    "plugin for wordpress",
    "wordpress theme",
    "theme for wordpress",
    "wp-",
    "woocommerce",
    "elementor",
    "dashcam",
    "blackvue",
    "wavlink",
    "tenda ",
    "totolink",
    "d-link dir-",
    "d-link aquila",
    "d-link dcs-",
    "belkin ",
    "linksys ",
    "netis ",
    "trendnet ",
    "adslr ",
    "fanvil ",
    "imou ",
    "smart home",
    "discord bot",
    "unzip-bot",
    "phpgurukul",
    "managamenet",
    "wacc reference compiler",
    "events manager",
)


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "vuln-tracker/2.1"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_text(url: str, headers: dict | None = None, timeout: int = 30) -> str:
    req_headers = {"User-Agent": "vuln-tracker/2.1"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def fetch_json(url: str, headers: dict | None = None, timeout: int = 30):
    return json.loads(fetch_text(url, headers=headers, timeout=timeout))


def _strip_html(raw: str) -> str:
    text = html.unescape(str(raw or ""))
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I)
    text = re.sub(r"</p\s*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{2,}", "\n", text)
    return text.strip()


def _load_existing_cves() -> set[str]:
    if not DB_PATH.exists():
        return set()
    conn = None
    try:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("SELECT cve_id FROM vulnerabilities").fetchall()
        return {str(r[0]).upper() for r in rows if r and r[0]}
    except Exception as exc:
        print(f"[WARN] Failed loading existing CVEs from DB: {exc}")
        return set()
    finally:
        if conn is not None:
            conn.close()


def _parse_rss_date(pub_raw: str) -> tuple[datetime | None, str]:
    """Parse RFC 2822 or ISO RSS pubDate into (aware UTC datetime, YYYY-MM-DD)."""
    raw = str(pub_raw or "").strip()
    if not raw:
        return None, ""
    if re.match(r"^\d{4}-\d{2}-\d{2}", raw):
        try:
            dt = datetime.strptime(raw[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return dt, raw[:10]
        except Exception:
            pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc), dt.strftime("%Y-%m-%d")
    except Exception:
        return None, ""


def fetch_high_epss_map(threshold: float = 0.5, max_pages: int = 8) -> dict[str, float]:
    """Fetch all CVEs currently above epss_alert_threshold in a handful of paged API requests."""
    result: dict[str, float] = {}
    offset = 0
    limit = 1000
    for _ in range(max_pages):
        url = f"https://api.first.org/data/v1/epss?epss-gt={threshold}&limit={limit}&offset={offset}"
        try:
            data = fetch_json(url, timeout=20)
        except Exception as exc:
            print(f"[WARN] High-EPSS pre-fetch failed (offset={offset}): {exc}")
            break
        rows = data.get("data") or []
        for row in rows:
            result[row["cve"].upper()] = float(row["epss"])
        total = int(data.get("total", len(rows)))
        offset += len(rows)
        if not rows or offset >= total:
            break
    print(f"[INFO] EPSS alert pool loaded {len(result)} CVEs (epss >= {threshold})")
    return result


def fetch_epss_map(cve_ids: list[str]) -> dict[str, float]:
    cves = list(dict.fromkeys(c.upper() for c in cve_ids if str(c).upper().startswith("CVE-")))
    if not cves:
        return {}
    result: dict[str, float] = {}
    for i in range(0, len(cves), 50):
        batch = ",".join(cves[i : i + 50])
        try:
            data = fetch_json(EPSS_API_URL + batch, timeout=20)
            for row in data.get("data", []):
                result[row["cve"].upper()] = float(row["epss"])
        except Exception as exc:
            print(f"[WARN] EPSS batch fetch failed: {exc}")
    return result


def score_to_severity(score: float | None, fallback: str = "MEDIUM") -> str:
    if score is None:
        return fallback.upper()
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def is_consumer_noise(item: dict) -> bool:
    blob = " ".join([
        str(item.get("title", "")),
        str(item.get("vendor", "")),
        str(item.get("product", "")),
        str(item.get("summary", "")),
    ]).lower()
    if "wordpress" in blob and ("plugin" in blob or "theme" in blob):
        return True
    return any(k in blob for k in CONSUMER_NOISE_KEYWORDS)


def should_keep(item: dict, watchlist: dict, existing_cves: set[str] | None = None) -> bool:
    settings = watchlist.get("settings", {})
    cve_id = str(item.get("cve_id", "")).upper()
    is_itw = bool(item.get("is_kev") or item.get("is_in_the_wild") or item.get("status") == "EXPLOITED")

    if item.get("is_kev") and settings.get("always_include_kev", True):
        return True
    if is_itw and settings.get("always_include_itw", True):
        return True
    if match_subscriptions(item, watchlist):
        return True
    if is_consumer_noise(item):
        return False

    # Existing tracked CVEs retain update eligibility (e.g., new PoC, revision, score bump)
    if existing_cves and cve_id in existing_cves:
        return True

    crit_floor = float(settings.get("always_include_critical_cvss", 9.0))
    poc_min_cvss = float(settings.get("default_min_cvss", 7.0))
    epss_floor = float(settings.get("epss_alert_threshold", 0.5))

    cvss = item.get("cvss")
    epss = item.get("epss")

    if epss is not None and float(epss) >= epss_floor and (cvss is None or float(cvss) >= poc_min_cvss):
        return True
    if item.get("force_include") and (cvss is None or float(cvss) >= poc_min_cvss):
        # Drop empty/reserved PoC-in-GitHub placeholders lacking both NVD score and high EPSS
        if cvss is None and str(item.get("summary") or "").startswith("PoC-in-GitHub"):
            return False
        return True
    if item.get("poc_available"):
        # Require >= 8.5 for generic CNA/NVD Exploit ref tags unless promoted via Nuclei/PoC-in-GitHub/MSRC (force_include)
        tag_min = max(poc_min_cvss, 8.5)
        if cvss is not None and float(cvss) >= tag_min:
            return True
    if cvss is not None and float(cvss) >= crit_floor:
        return True
    if cvss is None and str(item.get("severity", "")).upper() == "CRITICAL":
        return True
    return False


def fetch_cisa_kev(days_back: int = 14) -> list[dict]:
    items: list[dict] = []
    try:
        kev_data = fetch_json(CISA_KEV_URL, timeout=30)
    except Exception as exc:
        print(f"[WARN] CISA KEV fetch failed: {exc}")
        return items

    cutoff = (datetime.now() - timedelta(days=days_back)).strftime("%Y-%m-%d")
    for v in kev_data.get("vulnerabilities", []):
        if v.get("dateAdded", "") < cutoff:
            continue
        cve_id = v["cveID"]
        items.append({
            "cve_id": cve_id,
            "title": v.get("vulnerabilityName", cve_id),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "severity": "CRITICAL",
            "cvss": None,
            "status": "EXPLOITED",
            "is_kev": True,
            "is_in_the_wild": True,
            "kev_date": v.get("dateAdded", ""),
            "poc_available": False,
            "official_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "summary": v.get("shortDescription", ""),
            "remediation": v.get("requiredAction", ""),
            "references": [CISA_KEV_URL],
            "published_date": v.get("dateAdded", ""),
            "timeline": [
                {
                    "event_date": v.get("dateAdded", ""),
                    "event_type": "KEV_ADDED",
                    "title": "列入 CISA KEV 在野利用目录",
                    "detail": "确认存在在野利用活动，请按厂商安全指南及 CISA 要求限期完成修复或缓解。",
                    "source_url": CISA_KEV_URL,
                }
            ],
        })
    print(f"[INFO] CISA KEV fetched {len(items)} recent records (last {days_back}d)")
    return items


def _parse_attack_vector(raw_av: str = "", vector_str: str = "") -> str:
    av = str(raw_av or "").strip().upper()
    if av in ("NETWORK", "ADJACENT", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"):
        return "ADJACENT" if av == "ADJACENT_NETWORK" else av
    vs = str(vector_str or "").upper()
    if "AV:N" in vs:
        return "NETWORK"
    if "AV:A" in vs:
        return "ADJACENT"
    if "AV:L" in vs:
        return "LOCAL"
    if "AV:P" in vs:
        return "PHYSICAL"
    return ""


def _extract_nvd_cvss(metrics: dict) -> tuple[float | None, str, str]:
    best_score: float | None = None
    best_sev = "MEDIUM"
    best_av = ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or entry.get("baseSeverity") or ""
            av = _parse_attack_vector(data.get("attackVector", ""), data.get("vectorString", ""))
            if av and not best_av:
                best_av = av
            if score is not None:
                fscore = float(score)
                if best_score is None or fscore > best_score:
                    best_score = fscore
                    best_sev = str(sev).upper() or score_to_severity(fscore)
                    if av:
                        best_av = av
    return (best_score, best_sev, best_av)


def _extract_nvd_cpes(configs: list) -> list[str]:
    cpes: list[str] = []
    for cfg in configs or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable") and m.get("criteria"):
                    cpes.append(m["criteria"])
                    if len(cpes) >= 6:
                        return cpes
    return cpes


def _parse_nvd_cve(cve: dict, event_label: str = "NVD 公开披露") -> dict | None:
    cve_id = cve.get("id", "")
    if not cve_id:
        return None
    score, sev, attack_vec = _extract_nvd_cvss(cve.get("metrics", {}))
    sev = score_to_severity(score, sev or "MEDIUM")
    descs = cve.get("descriptions", [])
    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    cpes = _extract_nvd_cpes(cve.get("configurations", []))
    vendor, product = "", ""
    if cpes:
        parts = cpes[0].split(":")
        if len(parts) >= 5:
            vendor, product = parts[3], parts[4]

    raw_refs = cve.get("references", []) or []
    refs = [r.get("url") for r in raw_refs if r.get("url")][:8]
    ref_tags = {str(t).strip().lower() for r in raw_refs for t in (r.get("tags") or [])}
    poc_urls = list(
        dict.fromkeys(
            r.get("url")
            for r in raw_refs
            if r.get("url") and any("exploit" in str(t).strip().lower() for t in (r.get("tags") or []))
        )
    )[:8]
    has_exploit = "exploit" in ref_tags
    has_patch = "patch" in ref_tags
    pub_date = (cve.get("published") or "")[:10]
    mod_date = (cve.get("lastModified") or "")[:10]

    status = "POC_PUBLIC" if has_exploit else ("PATCHED" if has_patch else "NEW")
    ev_date = mod_date if (event_label != "NVD 公开披露" and mod_date) else (pub_date or datetime.now().strftime("%Y-%m-%d"))
    timeline = [
        {
            "event_date": ev_date,
            "event_type": "POC_PUBLIC" if has_exploit else "PUBLISHED",
            "title": f"{event_label}（CVSS {score if score is not None else 'N/A'}" + (" · 含 Exploit 标记）" if has_exploit else "）"),
            "detail": summary[:220],
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    ]
    return {
        "cve_id": cve_id,
        "title": f"{cve_id} ({product or 'NVD Disclosure'})",
        "vendor": vendor,
        "product": product,
        "severity": sev,
        "cvss": score,
        "attack_vector": attack_vec,
        "status": status,
        "is_kev": False,
        "poc_available": has_exploit,
        "poc_urls": poc_urls,
        "official_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "summary": summary,
        "cpe_purl": "; ".join(cpes),
        "references": refs or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
        "published_date": pub_date,
        "timeline": timeline,
    }


def _query_nvd_window(
    start_param: str,
    end_param: str,
    start_utc: datetime,
    end_utc: datetime,
    headers: dict,
    max_records: int,
    extra_params: dict | None = None,
) -> tuple[list[dict], int]:
    vulns_out: list[dict] = []
    start_index = 0
    per_page = 200
    total_fetched = 0
    while start_index < max_records:
        query_dict = {
            start_param: start_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
            end_param: end_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": per_page,
            "startIndex": start_index,
        }
        if extra_params:
            query_dict.update(extra_params)
        params = urllib.parse.urlencode(query_dict)
        try:
            data = fetch_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=40)
        except Exception as exc:
            print(f"[WARN] NVD API v2.0 ({start_param} startIndex={start_index}) failed: {exc}")
            break
        batch = data.get("vulnerabilities", [])
        total_results = int(data.get("totalResults", len(batch)))
        total_fetched += len(batch)
        vulns_out.extend(batch)
        start_index += len(batch)
        if not batch or start_index >= total_results:
            break
        if "apiKey" not in headers:
            time.sleep(0.8)
    return vulns_out, total_fetched


def fetch_nvd_recent(
    hours_back: int = 48,
    watchlist: dict | None = None,
    existing_cves: set[str] | None = None,
    high_epss_map: dict[str, float] | None = None,
    max_records: int = 1000,
) -> list[dict]:
    items_by_id: dict[str, dict] = {}
    now_utc = datetime.now(timezone.utc)
    start_utc = now_utc - timedelta(hours=hours_back)
    headers = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    existing_cves = existing_cves or set()
    high_epss_map = high_epss_map or {}
    recent_pub_cutoff = (now_utc - timedelta(days=14)).strftime("%Y-%m-%d")

    # 1. Recently published CVEs
    pub_raw, pub_scanned = _query_nvd_window(
        "pubStartDate", "pubEndDate", start_utc, now_utc, headers, max_records
    )
    for wrapper in pub_raw:
        rec = _parse_nvd_cve(wrapper.get("cve", {}), event_label="NVD 公开披露")
        if not rec:
            continue
        if rec["cve_id"] in high_epss_map:
            rec["epss"] = high_epss_map[rec["cve_id"]]
        if watchlist is None or should_keep(rec, watchlist, existing_cves):
            items_by_id[rec["cve_id"]] = rec

    # 2. Recently modified CRITICAL/HIGH CVEs (catches score upgrades, new Exploit tags, DB updates)
    mod_scanned = 0
    for sev_filter in ("CRITICAL", "HIGH"):
        mod_raw, cnt = _query_nvd_window(
            "lastModStartDate",
            "lastModEndDate",
            start_utc,
            now_utc,
            headers,
            min(max_records, 600),
            extra_params={"cvssV3Severity": sev_filter},
        )
        mod_scanned += cnt
        for wrapper in mod_raw:
            rec = _parse_nvd_cve(wrapper.get("cve", {}), event_label="NVD 修订更新")
            if not rec or rec["cve_id"] in items_by_id:
                continue
            if rec["cve_id"] in high_epss_map:
                rec["epss"] = high_epss_map[rec["cve_id"]]
            is_recent_pub = (rec.get("published_date") or "") >= recent_pub_cutoff
            is_tracked = rec["cve_id"] in existing_cves
            if not (is_recent_pub or is_tracked):
                continue
            if watchlist is None or should_keep(rec, watchlist, existing_cves):
                items_by_id[rec["cve_id"]] = rec

    print(
        f"[INFO] NVD API v2.0 pub={pub_scanned}, mod(HIGH/CRIT)={mod_scanned}, "
        f"kept {len(items_by_id)} candidates (last {hours_back}h)"
    )
    return list(items_by_id.values())


def _ver_sort_key(ver: str) -> tuple:
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok.lower()) for tok in re.split(r"[^a-zA-Z0-9]+", str(ver or "")) if tok)


def _summarize_cvelist_affected(affected: list[dict]) -> str:
    """Extract full affected products and branches from CVEListV5 without [:4] truncation."""
    parts: list[str] = []
    for aff in (affected or [])[:24]:
        raw_p = (aff.get("product") or "").strip()
        prod = "" if raw_p.lower() in ("n/a", "unknown", "unspecified", "none") else raw_p
        prefix = f"{prod} " if prod else ""
        ranges: list[str] = []
        singles: list[str] = []
        saw_wildcard_all = False

        for v in aff.get("versions") or []:
            if v.get("status", "") != "affected":
                continue
            ver = str(v.get("version") or "").strip()
            lt = str(v.get("lessThan") or "").strip()
            lte = str(v.get("lessThanOrEqual") or "").strip()
            no_lower = ver.lower() in ("", "0", "0.0", "0.0.0", "*", "unspecified", "n/a", "none", "unknown")
            if lt and lt != "*":
                ranges.append(f"{prefix}< {lt}" if no_lower else f"{prefix}>= {ver}, < {lt}")
            elif lte and lte != "*":
                ranges.append(f"{prefix}<= {lte}" if no_lower else f"{prefix}>= {ver}, <= {lte}")
            elif not no_lower:
                singles.append(ver)
            elif prod:
                saw_wildcard_all = True

        parts.extend(dict.fromkeys(ranges))
        uniq_singles = list(dict.fromkeys(singles))
        if len(uniq_singles) > 6:
            by_branch: dict[str, list[str]] = {}
            for s in uniq_singles:
                m = re.match(r"^([vV]?\d+\.\d+)", s)
                br = m.group(1) if m else s.split(".")[0]
                by_branch.setdefault(br, []).append(s)
            branch_labels: list[str] = []
            for br in sorted(by_branch, key=_ver_sort_key):
                vers = sorted(by_branch[br], key=_ver_sort_key)
                if len(vers) == 1:
                    branch_labels.append(f"{vers[0]}（仅 1 个受影响版本）")
                else:
                    branch_labels.append(f"{br}.x（{vers[0]}–{vers[-1]} 共 {len(vers)} 个版本）")
            if len(branch_labels) > 3:
                for lbl in branch_labels:
                    parts.append(f"{prefix}{lbl}")
            else:
                parts.append(f"{prefix}" + "、".join(branch_labels))
        else:
            for s in uniq_singles:
                parts.append(f"{prefix}{s}")
        if not ranges and not uniq_singles and saw_wildcard_all and prod:
            parts.append(f"{prod}（全部版本）")

    return "；".join(dict.fromkeys(parts))


def _extract_cvelist_cvss(containers: dict) -> tuple[float | None, str, str]:
    best_score: float | None = None
    best_sev = "MEDIUM"
    best_av = ""
    metric_lists = []
    cna = containers.get("cna") or {}
    if cna.get("metrics"):
        metric_lists.extend(cna["metrics"])
    for adp in containers.get("adp") or []:
        if adp.get("metrics"):
            metric_lists.extend(adp["metrics"])
    for m in metric_lists:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            obj = m.get(key)
            if isinstance(obj, dict):
                av = _parse_attack_vector(obj.get("attackVector", ""), obj.get("vectorString", ""))
                if av and not best_av:
                    best_av = av
                if obj.get("baseScore") is not None:
                    fscore = float(obj["baseScore"])
                    if best_score is None or fscore > best_score:
                        best_score = fscore
                        best_sev = str(obj.get("baseSeverity") or score_to_severity(fscore)).upper()
                        if av:
                            best_av = av
    return (best_score, best_sev, best_av)


def fetch_cvelist_v5_delta(
    watchlist: dict | None = None,
    existing_cves: set[str] | None = None,
    high_epss_map: dict[str, float] | None = None,
) -> list[dict]:
    """Pull CVEProject/cvelistV5 rolling 24-48h delta ZIPs (latest + previous end-of-day) for zero-lag CNA disclosures."""
    items: list[dict] = []
    headers = _github_headers()
    existing_cves = existing_cves or set()
    high_epss_map = high_epss_map or {}

    try:
        releases = fetch_json(CVELIST_RELEASES_URL, headers=headers, timeout=30)
    except Exception as exc:
        print(f"[WARN] CVEListV5 releases list fetch failed: {exc}")
        return items

    if not isinstance(releases, list) or not releases:
        return items

    selected_assets = []
    seen_tags = set()
    for rel in releases:
        tag = str(rel.get("tag_name") or "")
        delta_asset = next(
            (a for a in rel.get("assets", []) if "delta" in a.get("name", "").lower() and a.get("name", "").endswith(".zip")),
            None,
        )
        if not delta_asset:
            continue
        if not selected_assets:
            selected_assets.append((tag, delta_asset))
            seen_tags.add(tag)
        elif "end_of_day" in tag.lower() and tag not in seen_tags:
            selected_assets.append((tag, delta_asset))
            seen_tags.add(tag)
            break

    if not selected_assets:
        print("[WARN] CVEListV5 releases have no delta ZIP assets")
        return items

    scanned = 0
    seen_cves: set[str] = set()
    recent_pub_cutoff = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
    for tag, delta_asset in selected_assets:
        try:
            req = urllib.request.Request(delta_asset["browser_download_url"], headers=headers)
            with urllib.request.urlopen(req, timeout=45) as resp:
                zip_bytes = resp.read()
        except Exception as exc:
            print(f"[WARN] CVEListV5 delta ZIP download failed ({tag}): {exc}")
            continue

        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for name in zf.namelist():
                if not name.endswith(".json") or "CVE-" not in name:
                    continue
                try:
                    raw = json.loads(zf.read(name).decode("utf-8"))
                except Exception:
                    continue
                meta = raw.get("cveMetadata") or {}
                if meta.get("state") != "PUBLISHED":
                    continue
                cve_id = meta.get("cveId") or ""
                if not cve_id or cve_id in seen_cves:
                    continue
                seen_cves.add(cve_id)
                scanned += 1
                containers = raw.get("containers") or {}
                cna = containers.get("cna") or {}
                score, sev, attack_vec = _extract_cvelist_cvss(containers)
                sev = score_to_severity(score, sev or "MEDIUM")
                descs = cna.get("descriptions") or []
                summary = next((d.get("value", "") for d in descs if str(d.get("lang", "")).startswith("en")), "")
                if not summary and descs:
                    summary = descs[0].get("value", "")

                affected = cna.get("affected") or []
                raw_vendor = (affected[0].get("vendor") or "").strip() if affected else ""
                raw_product = (affected[0].get("product") or "").strip() if affected else ""
                vendor = "" if raw_vendor.lower() in ("n/a", "unknown", "unspecified", "none") else raw_vendor
                product = "" if raw_product.lower() in ("n/a", "unknown", "unspecified", "none") else raw_product
                affected_versions_str = _summarize_cvelist_affected(affected)

                all_refs = list(cna.get("references") or [])
                for adp in containers.get("adp") or []:
                    all_refs.extend(adp.get("references") or [])
                refs = [r.get("url") for r in all_refs if r.get("url")][:8]
                ref_tags = {str(t).strip().lower() for r in all_refs for t in (r.get("tags") or [])}
                poc_urls = list(
                    dict.fromkeys(
                        r.get("url")
                        for r in all_refs
                        if r.get("url") and any("exploit" in str(t).strip().lower() for t in (r.get("tags") or []))
                    )
                )[:8]
                has_exploit = any("exploit" in t for t in ref_tags)
                has_patch = any("patch" in t for t in ref_tags)

                pub_date = (meta.get("datePublished") or "")[:10]
                title = cna.get("title") or f"{cve_id} ({product or vendor or 'CNA Disclosure'})"
                rec = {
                    "cve_id": cve_id,
                    "title": title,
                    "vendor": vendor,
                    "product": product,
                    "severity": sev,
                    "cvss": score,
                    "attack_vector": attack_vec,
                    "status": "POC_PUBLIC" if has_exploit else ("PATCHED" if has_patch else "NEW"),
                    "is_kev": False,
                    "poc_available": has_exploit,
                    "poc_urls": poc_urls,
                    "official_url": f"https://www.cve.org/CVERecord?id={cve_id}",
                    "summary": summary[:900],
                    "affected_versions": affected_versions_str,
                    "references": refs or [f"https://www.cve.org/CVERecord?id={cve_id}"],
                    "published_date": pub_date,
                    "timeline": [
                        {
                            "event_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
                            "event_type": "POC_PUBLIC" if has_exploit else "PUBLISHED",
                            "title": f"CVE.org (CNA) 公开披露（CVSS {score if score is not None else 'N/A'}" + (" · 含 Exploit 标记）" if has_exploit else "）"),
                            "detail": summary[:220],
                            "source_url": f"https://www.cve.org/CVERecord?id={cve_id}",
                        }
                    ],
                }
                if cve_id.upper() in high_epss_map:
                    rec["epss"] = high_epss_map[cve_id.upper()]
                if watchlist is None:
                    items.append(rec)
                else:
                    if pub_date and pub_date < "2025-01-01" and cve_id not in existing_cves and not match_subscriptions(rec, watchlist):
                        continue
                    is_recent_pub = (not pub_date) or (pub_date >= recent_pub_cutoff)
                    has_high_epss = cve_id.upper() in high_epss_map
                    if (is_recent_pub or cve_id in existing_cves or has_exploit or has_high_epss or match_subscriptions(rec, watchlist)) and should_keep(rec, watchlist, existing_cves):
                        items.append(rec)

    print(f"[INFO] CVEListV5 rolling 24-48h delta ({len(selected_assets)} zips) scanned {scanned}, kept {len(items)} candidates")
    return items


def fetch_ghsa_recent(
    days_back: int = 3,
    watchlist: dict | None = None,
    existing_cves: set[str] | None = None,
    high_epss_map: dict[str, float] | None = None,
) -> list[dict]:
    items: list[dict] = []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    existing_cves = existing_cves or set()

    for sev_param in ("critical", "high"):
        params = urllib.parse.urlencode({
            "type": "reviewed",
            "severity": sev_param,
            "per_page": 100,
        })
        try:
            advisories = fetch_json(f"{GHSA_API_URL}?{params}", headers=headers, timeout=30)
        except Exception as exc:
            print(f"[WARN] GHSA ({sev_param}) fetch failed: {exc}")
            continue

        for adv in advisories or []:
            pub = adv.get("published_at") or ""
            if pub and pub < cutoff:
                continue
            cve_id = adv.get("cve_id") or adv.get("ghsa_id")
            if not cve_id:
                continue
            cvss_obj = adv.get("cvss") or {}
            score = cvss_obj.get("score")
            score = float(score) if score is not None else None
            attack_vec = _parse_attack_vector("", cvss_obj.get("vector_string", ""))
            sev = score_to_severity(score, str(adv.get("severity") or sev_param).upper())

            vulns = adv.get("vulnerabilities") or []
            purls: list[str] = []
            ver_ranges: list[str] = []
            patched_list: list[str] = []
            products: list[str] = []
            for pv in vulns:
                pkg = pv.get("package") or {}
                eco = (pkg.get("ecosystem") or "").lower()
                name = pkg.get("name") or ""
                if name:
                    products.append(name)
                    if eco:
                        purls.append(f"pkg:{eco}/{name}")
                rng = pv.get("vulnerable_version_range") or ""
                pat = pv.get("first_patched_version") or ""
                if name and rng:
                    ver_ranges.append(f"{name}: {rng}" + (f"（修复于 {pat}）" if pat else ""))
                if pat:
                    patched_list.append(f"{name} >= {pat}" if name else pat)

            html_url = adv.get("html_url") or ""
            refs = [r for r in (adv.get("references") or []) if isinstance(r, str)][:8]
            if html_url and html_url not in refs:
                refs.insert(0, html_url)
            pub_date = pub[:10] if pub else datetime.now().strftime("%Y-%m-%d")

            rec = {
                "cve_id": cve_id,
                "title": adv.get("summary") or cve_id,
                "vendor": (vulns[0].get("package", {}).get("ecosystem") or "Open Source") if vulns else "Open Source",
                "product": ", ".join(dict.fromkeys(products))[:120],
                "severity": sev,
                "cvss": score,
                "attack_vector": attack_vec,
                "status": "PATCHED" if patched_list else "NEW",
                "is_kev": False,
                "poc_available": False,
                "official_url": html_url or f"https://www.cve.org/CVERecord?id={cve_id}",
                "summary": (adv.get("description") or adv.get("summary") or "")[:900],
                "affected_versions": "；".join(ver_ranges) if ver_ranges else "官方尚未公布具体版本范围（待追踪）",
                "cpe_purl": ", ".join(dict.fromkeys(purls)),
                "remediation": ("升级至安全版本：" + "；".join(dict.fromkeys(patched_list))) if patched_list else "",
                "references": refs,
                "published_date": pub_date,
                "timeline": [
                    {
                        "event_date": pub_date,
                        "event_type": "PATCH_RELEASED" if patched_list else "PUBLISHED",
                        "title": f"GHSA 审核通告发布（{sev}）",
                        "detail": adv.get("summary") or "",
                        "source_url": html_url,
                    }
                ],
            }
            if cve_id.upper() in (high_epss_map or {}):
                rec["epss"] = high_epss_map[cve_id.upper()]
            if watchlist is None or should_keep(rec, watchlist, existing_cves):
                items.append(rec)

    print(f"[INFO] GHSA kept {len(items)} candidates (last {days_back}d)")
    return items


def fetch_nuclei_templates(days_back: int = 3) -> list[dict]:
    """Monitor recent http/cves additions in projectdiscovery/nuclei-templates (1 GitHub API call + raw YAML fetch)."""
    items: list[dict] = []
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        commits = fetch_json(NUCLEI_COMMITS_URL, headers=_github_headers(), timeout=25)
    except Exception as exc:
        print(f"[WARN] Nuclei commits fetch failed: {exc}")
        return items

    seen_cves: set[str] = set()
    for c in commits or []:
        c_date = ((c.get("commit") or {}).get("author") or {}).get("date") or ""
        if c_date and c_date < cutoff_iso:
            continue
        msg = ((c.get("commit") or {}).get("message") or "").splitlines()[0]
        if msg.lower().startswith("chore:"):
            continue
        for m in CVE_RE.finditer(msg):
            year, num = m.group(1), m.group(2)
            cve_id = f"CVE-{year}-{num}"
            if cve_id in seen_cves:
                continue
            seen_cves.add(cve_id)
            raw_url = f"{NUCLEI_RAW_BASE}http/cves/{year}/{cve_id}.yaml"
            title, sev, score, desc = f"{cve_id} (Nuclei Template)", "HIGH", None, ""
            try:
                yml = fetch_text(raw_url, timeout=15)
                if m_name := re.search(r"(?m)^\s*name:\s*(.+)$", yml):
                    title = m_name.group(1).strip().strip("\"'")
                if m_sev := re.search(r"(?m)^\s*severity:\s*(\w+)\s*$", yml):
                    s = m_sev.group(1).strip().upper()
                    if s in SEV_RANK:
                        sev = s
                if m_cvss := re.search(r"(?m)^\s*cvss-score:\s*([0-9.]+)\s*$", yml):
                    score = float(m_cvss.group(1))
                    sev = score_to_severity(score, sev)
                if m_desc := re.search(r"(?m)^\s*description:\s*[|>]*\n((?:\s{4,}.+\n)+)", yml):
                    desc = " ".join(line.strip() for line in m_desc.group(1).splitlines())[:700]
            except Exception:
                pass

            ev_date = c_date[:10] if c_date else datetime.now().strftime("%Y-%m-%d")
            items.append({
                "cve_id": cve_id,
                "title": title,
                "severity": sev,
                "cvss": score,
                "attack_vector": "NETWORK",
                "status": "POC_PUBLIC",
                "is_kev": False,
                "poc_available": True,
                "poc_urls": [raw_url],
                "force_include": score is None or float(score) >= 7.0,
                "official_url": raw_url,
                "summary": desc or f"ProjectDiscovery Nuclei Templates 已收录针对 {cve_id} 的 HTTP 公开检测模板。",
                "references": [raw_url, f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                "published_date": "",
                "timeline": [
                    {
                        "event_date": ev_date,
                        "event_type": "POC_PUBLIC",
                        "title": "Nuclei Templates 新增公开 PoC/检测模板",
                        "detail": f"projectdiscovery/nuclei-templates 收录 {cve_id} HTTP 检测模板（{title}）。",
                        "source_url": raw_url,
                    }
                ],
            })
    print(f"[INFO] Nuclei Templates found {len(items)} recent CVEs (last {days_back}d)")
    return items


def fetch_poc_in_github(days_back: int = 2, existing_cves: set[str] | None = None, max_cves: int = 25) -> list[dict]:
    """Check recent nomi-sec/PoC-in-GitHub Auto Update commits for 2025+ or existing DB CVEs (low API budget)."""
    items: list[dict] = []
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    existing_cves = existing_cves or set()
    try:
        commits = fetch_json(POC_GITHUB_COMMITS_URL, headers=_github_headers(), timeout=25)
    except Exception as exc:
        print(f"[WARN] PoC-in-GitHub commits fetch failed: {exc}")
        return items

    current_year = datetime.now().year
    candidate_map: dict[str, tuple[str, str]] = {}
    inspected = 0
    for c in commits or []:
        if inspected >= 3:
            break
        c_date = ((c.get("commit") or {}).get("author") or {}).get("date") or ""
        if c_date and c_date < cutoff_iso:
            continue
        msg = ((c.get("commit") or {}).get("message") or "").splitlines()[0]
        if not msg.startswith("Auto Update 20") or "README" in msg:
            continue
        inspected += 1
        try:
            det = fetch_json(c["url"], headers=_github_headers(), timeout=25)
        except Exception:
            continue
        for f in det.get("files", []):
            fn = str(f.get("filename") or "")
            m = re.match(r"^(\d{4})/(CVE-\d{4}-\d+)\.json$", fn, re.I)
            if not m:
                continue
            yr, cve_id = int(m.group(1)), m.group(2).upper()
            if yr >= current_year - 1 or cve_id in existing_cves:
                if cve_id not in candidate_map:
                    candidate_map[cve_id] = (fn, c_date[:10] if c_date else datetime.now().strftime("%Y-%m-%d"))

    fresh_cutoff = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
    for cve_id, (rel_path, ev_date) in list(candidate_map.items())[:max_cves]:
        raw_url = POC_GITHUB_RAW_BASE + rel_path
        poc_urls: list[str] = []
        has_fresh_repo = cve_id in existing_cves
        try:
            entries = fetch_json(raw_url, timeout=15)
            if isinstance(entries, list):
                poc_urls = [e.get("html_url") for e in entries[:3] if isinstance(e, dict) and e.get("html_url")]
                for e in entries:
                    if isinstance(e, dict) and str(e.get("created_at") or "")[:10] >= fresh_cutoff:
                        has_fresh_repo = True
                        break
        except Exception:
            pass
        if not has_fresh_repo:
            continue
        if not poc_urls:
            poc_urls = [f"https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{rel_path}"]
        items.append({
            "cve_id": cve_id,
            "title": f"{cve_id} (GitHub 公开 PoC)",
            "severity": "HIGH",
            "cvss": None,
            "status": "POC_PUBLIC",
            "is_kev": False,
            "poc_available": True,
            "poc_urls": poc_urls,
            "force_include": True,
            "official_url": poc_urls[0],
            "summary": f"PoC-in-GitHub 捕获针对 {cve_id} 的 GitHub 公开 PoC 仓库更新。",
            "references": poc_urls + [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            "published_date": "",
            "timeline": [
                {
                    "event_date": ev_date,
                    "event_type": "POC_PUBLIC",
                    "title": "GitHub 出现公开 PoC 利用代码",
                    "detail": f"PoC-in-GitHub 收录相关仓库：{', '.join(poc_urls[:2])}",
                    "source_url": poc_urls[0],
                }
            ],
        })
    print(f"[INFO] PoC-in-GitHub found {len(items)} recent/tracked CVEs (inspected {inspected} commits)")
    return items


def fetch_exploitdb_rss(days_back: int = 14) -> list[dict]:
    items: list[dict] = []
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days_back)
    try:
        xml_text = fetch_text(EXPLOITDB_RSS_URL, timeout=25)
        root = ET.fromstring(xml_text)
    except Exception as exc:
        print(f"[WARN] Exploit-DB RSS fetch failed: {exc}")
        return items

    for el in root.findall("./channel/item"):
        pub_dt, ev_date = _parse_rss_date(el.findtext("pubDate") or "")
        if pub_dt is not None and pub_dt < cutoff_dt:
            continue
        if not ev_date:
            ev_date = datetime.now().strftime("%Y-%m-%d")

        title = (el.findtext("title") or "").strip()
        link = (el.findtext("link") or "").strip()
        desc = (el.findtext("description") or "").strip()
        for m in CVE_RE.finditer(f"{title} {desc}"):
            cve_id = f"CVE-{m.group(1)}-{m.group(2)}"
            items.append({
                "cve_id": cve_id,
                "title": f"{cve_id} ({title})",
                "severity": "HIGH",
                "cvss": None,
                "status": "POC_PUBLIC",
                "is_kev": False,
                "poc_available": True,
                "poc_urls": [link] if link else [],
                "force_include": True,
                "official_url": link or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "summary": desc or title,
                "references": [u for u in (link, f"https://nvd.nist.gov/vuln/detail/{cve_id}") if u],
                "published_date": "",
                "timeline": [
                    {
                        "event_date": ev_date,
                        "event_type": "POC_PUBLIC",
                        "title": "Exploit-DB 收录公开利用代码",
                        "detail": f"Exploit-DB 收录公开利用代码（{title}）。",
                        "source_url": link,
                    }
                ],
            })
    print(f"[INFO] Exploit-DB RSS found {len(items)} CVE-linked exploits (last {days_back}d)")
    return items


def fetch_msrc_recent(days_back: int = 7) -> list[dict]:
    items: list[dict] = []
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT00:00:00Z")
    params = urllib.parse.urlencode({
        "$filter": f"latestRevisionDate ge {cutoff_iso}",
        "$orderby": "latestRevisionDate desc",
        "$top": 80,
    })
    try:
        data = fetch_json(f"{MSRC_SUG_URL}?{params}", timeout=30)
    except Exception as exc:
        print(f"[WARN] MSRC SUG fetch failed: {exc}")
        return items

    recent_pub_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    for v in data.get("value") or []:
        cve_id = str(v.get("cveNumber") or "").upper()
        if not cve_id.startswith("CVE-"):
            continue
        vec = str(v.get("vectorString") or "")
        revs = v.get("revisions") or []
        rev_text = " ".join(str(r.get("unformattedDescription") or r.get("description") or "") for r in revs).lower()
        is_itw = bool(
            "/E:H" in vec.upper()
            or "observed attacks" in rev_text
            or "actively exploited" in rev_text
            or "detected exploitation" in rev_text
            or "evidence of exploitation" in rev_text
        )
        has_poc = "/E:F" in vec.upper() or "/E:P" in vec.upper()

        raw_score = v.get("baseScore")
        score = float(raw_score) if raw_score not in (None, "") else None
        sev = score_to_severity(score, "HIGH")
        av = _parse_attack_vector("", vec)
        rel_date = str(v.get("latestRevisionDate") or v.get("releaseDate") or "")[:10]
        pub_date = str(v.get("releaseDate") or "")[:10] or rel_date
        if pub_date and pub_date < recent_pub_cutoff and not is_itw:
            continue
        title = str(v.get("cveTitle") or cve_id).strip()
        tag = str(v.get("tag") or "").strip()
        desc = _strip_html(v.get("unformattedDescription") or v.get("description") or "")
        if not desc and v.get("articles"):
            desc = _strip_html((v["articles"][0] or {}).get("description") or "")
        msrc_url = f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"

        status = "EXPLOITED" if is_itw else ("POC_PUBLIC" if has_poc else "NEW")
        ev_type = "EXPLOITED" if is_itw else ("POC_PUBLIC" if has_poc else "PUBLISHED")
        ev_title = "MSRC 确认在野利用" if is_itw else ("MSRC 标记存在公开利用代码" if has_poc else f"Microsoft MSRC 发布/修订通告（CVSS {score if score is not None else 'N/A'}）")
        items.append({
            "cve_id": cve_id,
            "title": title,
            "vendor": "Microsoft",
            "product": tag or "Microsoft Products",
            "severity": sev,
            "cvss": score,
            "attack_vector": av,
            "status": status,
            "is_kev": False,
            "is_in_the_wild": is_itw,
            "poc_available": has_poc,
            "force_include": bool(has_poc and (score is None or float(score) >= 7.0)),
            "official_url": msrc_url,
            "summary": desc[:900] or title,
            "references": [msrc_url, f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            "published_date": pub_date,
            "timeline": [
                {
                    "event_date": rel_date or datetime.now().strftime("%Y-%m-%d"),
                    "event_type": ev_type,
                    "title": ev_title,
                    "detail": (desc or title)[:220],
                    "source_url": msrc_url,
                }
            ],
        })
    print(f"[INFO] MSRC SUG fetched {len(items)} recent records (last {days_back}d)")
    return items


def fetch_paloalto_recent(days_back: int = 7) -> list[dict]:
    items: list[dict] = []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%d")
    try:
        rows = fetch_json(PALOALTO_JSON_URL, timeout=30)
    except Exception as exc:
        print(f"[WARN] Palo Alto JSON fetch failed: {exc}")
        return items

    for x in (rows or [])[:80]:
        cve_id = str(x.get("ID") or "").upper()
        if not cve_id.startswith("CVE-"):
            continue
        pub_date = str(x.get("date") or "")[:10]
        upd_date = str(x.get("updated") or pub_date)[:10]
        if max(pub_date, upd_date) < cutoff:
            continue
        score = x.get("baseScore")
        score = float(score) if score is not None else None
        sev = score_to_severity(score, str(x.get("baseSeverity") or "MEDIUM").upper())
        av = _parse_attack_vector(x.get("AV", ""))
        products = ", ".join(x.get("product") or []) or "PAN-OS"
        affected_list = [f"{products} {a}" for a in (x.get("affected") or [])[:24]]
        fixed_list = [f"{products} {f}" for f in (x.get("fixed") or [])[:24]]
        prob = " ".join(p.get("value", "") for p in (x.get("problem") or []) if isinstance(p, dict)).strip()
        sol = " ".join(s.get("value", "") for s in (x.get("solution") or []) if isinstance(s, dict)).strip()
        wa = " ".join(w.get("value", "") for w in (x.get("work_around") or []) if isinstance(w, dict)).strip()
        adv_url = f"https://security.paloaltonetworks.com/{cve_id}"
        items.append({
            "cve_id": cve_id,
            "title": str(x.get("title") or cve_id).strip(),
            "vendor": "Palo Alto Networks",
            "product": products[:120],
            "severity": sev,
            "cvss": score,
            "attack_vector": av,
            "status": "PATCHED" if fixed_list else "NEW",
            "is_kev": False,
            "poc_available": False,
            "affected_versions": "；".join(affected_list),
            "remediation": sol[:600] if sol else ("升级至修复版本：" + "；".join(fixed_list) if fixed_list else ""),
            "mitigation": wa[:600],
            "official_url": adv_url,
            "summary": prob[:900] or str(x.get("title") or ""),
            "references": [adv_url],
            "published_date": pub_date,
            "timeline": [
                {
                    "event_date": upd_date or pub_date,
                    "event_type": "PATCH_RELEASED" if fixed_list else "PUBLISHED",
                    "title": f"Palo Alto Networks 发布/更新安全通告（CVSS {score if score is not None else 'N/A'}）",
                    "detail": (prob or str(x.get("title") or ""))[:220],
                    "source_url": adv_url,
                }
            ],
        })
    print(f"[INFO] Palo Alto JSON fetched {len(items)} recent records (last {days_back}d)")
    return items


def fetch_fortinet_recent(days_back: int = 7) -> list[dict]:
    items: list[dict] = []
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days_back)
    try:
        xml_text = fetch_text(FORTINET_RSS_URL, timeout=25)
        root = ET.fromstring(xml_text)
    except Exception as exc:
        print(f"[WARN] Fortinet RSS fetch failed: {exc}")
        return items

    csaf_ns = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
    for el in root.findall("./channel/item")[:25]:
        pub_dt, pub_date = _parse_rss_date(el.findtext("pubDate") or "")
        if pub_dt is not None and pub_dt < cutoff_dt:
            continue
        if not pub_date:
            pub_date = datetime.now().strftime("%Y-%m-%d")

        title = (el.findtext("title") or "").strip()
        link = (el.findtext("link") or "").strip()
        desc = _strip_html(el.findtext("description") or "")
        csaf_url = (el.findtext(csaf_ns) or "").strip()

        cves: list[str] = []
        score: float | None = None
        if csaf_url:
            try:
                csaf = fetch_json(csaf_url, timeout=15)
                skip_not_affected = False
                for v in csaf.get("vulnerabilities") or []:
                    ps = v.get("product_status") or {}
                    if ps and ps.get("known_not_affected") and not ps.get("known_affected"):
                        skip_not_affected = True
                        continue
                    if v.get("cve"):
                        cves.append(str(v["cve"]).upper())
                    for sc in v.get("scores") or []:
                        c3 = sc.get("cvss_v3") or sc.get("cvss_v4") or {}
                        if c3.get("baseScore") is not None:
                            s_val = float(c3["baseScore"])
                            if score is None or s_val > score:
                                score = s_val
                if skip_not_affected and not cves:
                    continue
            except Exception:
                pass
        if not cves:
            cves = [f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_RE.finditer(f"{title} {desc}")]
        if score is None and (m_cvss := re.search(r"CVSSv[34]\s*Score:\s*([0-9.]+)", desc, re.I)):
            score = float(m_cvss.group(1))

        for cve_id in dict.fromkeys(cves):
            sev = score_to_severity(score, "HIGH")
            items.append({
                "cve_id": cve_id,
                "title": f"Fortinet {title}",
                "vendor": "Fortinet",
                "product": "Fortinet Products",
                "severity": sev,
                "cvss": score,
                "status": "NEW",
                "is_kev": False,
                "poc_available": False,
                "official_url": link,
                "summary": desc[:900],
                "references": [u for u in (link, csaf_url) if u],
                "published_date": pub_date,
                "timeline": [
                    {
                        "event_date": pub_date,
                        "event_type": "PUBLISHED",
                        "title": f"Fortinet PSIRT 发布安全通告（CVSS {score if score is not None else 'N/A'}）",
                        "detail": title,
                        "source_url": link,
                    }
                ],
            })
    print(f"[INFO] Fortinet RSS fetched {len(items)} recent records (last {days_back}d)")
    return items


def fetch_cisco_recent(days_back: int = 7) -> list[dict]:
    items: list[dict] = []
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days_back)
    try:
        xml_text = fetch_text(CISCO_RSS_URL, timeout=25)
        root = ET.fromstring(xml_text)
    except Exception as exc:
        print(f"[WARN] Cisco PSIRT RSS fetch failed: {exc}")
        return items

    for el in root.findall("./channel/item")[:25]:
        pub_dt, pub_date = _parse_rss_date(el.findtext("pubDate") or "")
        if pub_dt is not None and pub_dt < cutoff_dt:
            continue
        title = (el.findtext("title") or "").strip()
        link = ((el.findtext("link") or "").split("?")[0]).strip()
        desc = _strip_html(el.findtext("description") or "")
        for m in CVE_RE.finditer(f"{title} {desc}"):
            cve_id = f"CVE-{m.group(1)}-{m.group(2)}"
            items.append({
                "cve_id": cve_id,
                "title": title,
                "vendor": "Cisco",
                "product": "Cisco Products",
                "severity": "HIGH",
                "cvss": None,
                "status": "NEW",
                "is_kev": False,
                "poc_available": False,
                "official_url": link,
                "summary": desc[:900],
                "references": [link] if link else [],
                "published_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
                "timeline": [
                    {
                        "event_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
                        "event_type": "PUBLISHED",
                        "title": "Cisco PSIRT 发布/更新安全通告",
                        "detail": title,
                        "source_url": link,
                    }
                ],
            })
    print(f"[INFO] Cisco RSS fetched {len(items)} recent records (last {days_back}d)")
    return items


def fetch_thehackernews_clues(days_back: int = 3, known_cves: set[str] | None = None) -> list[dict]:
    """Fetch recent The Hacker News RSS articles as AI triage clues (never auto-ingested)."""
    clues: list[dict] = []
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days_back)
    known = known_cves or set()
    try:
        xml_text = fetch_text(THEHACKERNEWS_RSS_URL, timeout=25)
        root = ET.fromstring(xml_text)
    except Exception as exc:
        print(f"[WARN] The Hacker News RSS fetch failed: {exc}")
        return clues

    for el in root.findall("./channel/item")[:40]:
        pub_raw = (el.findtext("pubDate") or "").strip()
        pub_dt, pub_date = _parse_rss_date(pub_raw)
        if pub_dt is not None and pub_dt < cutoff_dt:
            continue
        title = (el.findtext("title") or "").strip()
        link = ((el.findtext("link") or "").split("?")[0]).strip()
        desc = _strip_html(el.findtext("description") or "")
        blob = f"{title} {desc}".lower()

        cve_ids: list[str] = []
        seen_cve: set[str] = set()
        raw_text_blob = f"{title} {desc} {link}"
        for m in CVE_RE.finditer(raw_text_blob):
            cid = f"CVE-{m.group(1)}-{m.group(2)}".upper()
            if cid not in seen_cve:
                seen_cve.add(cid)
                cve_ids.append(cid)
        for m in GHSA_RE.finditer(raw_text_blob):
            gid = m.group(0).upper()
            if gid not in seen_cve:
                seen_cve.add(gid)
                cve_ids.append(gid)

        signals = [kw for kw, pat in NEWS_CLUE_PATTERNS if pat.search(blob)]
        tracked = [c for c in cve_ids if c in known]
        untracked = [c for c in cve_ids if c not in known]

        clues.append({
            "source": "The Hacker News",
            "title": title,
            "url": link,
            "published_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
            "published_at": pub_raw,
            "cve_ids": cve_ids,
            "already_tracked_cves": tracked,
            "untracked_cves": untracked,
            "signal_keywords": signals,
            "summary_excerpt": desc[:600],
        })
    print(f"[INFO] The Hacker News RSS fetched {len(clues)} AI triage clues (last {days_back}d)")
    return clues


def enrich_unscored_from_nvd(records: list[dict], max_lookups: int = 20) -> None:
    """For PoC/PSIRT CVEs missing CVSS after cross-source merge, fetch NVD metadata so thresholding is accurate."""
    need = [
        r for r in records
        if r.get("cvss") is None
        and str(r.get("cve_id", "")).upper().startswith("CVE-")
        and not r.get("is_kev")
    ][:max_lookups]
    if not need:
        return
    headers = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    enriched = 0
    for rec in need:
        try:
            data = fetch_json(f"{NVD_API_URL}?cveId={rec['cve_id']}", headers=headers, timeout=15)
            vulns = data.get("vulnerabilities") or []
            if not vulns:
                continue
            parsed = _parse_nvd_cve(vulns[0].get("cve", {}))
            if not parsed:
                continue
            if parsed.get("cvss") is not None:
                rec["cvss"] = parsed["cvss"]
                rec["severity"] = parsed["severity"]
            for field in ("vendor", "product", "attack_vector", "cpe_purl", "published_date"):
                if parsed.get(field) and not rec.get(field):
                    rec[field] = parsed[field]
            if parsed.get("summary") and len(parsed["summary"]) > len(str(rec.get("summary") or "")):
                rec["summary"] = parsed["summary"]
            if parsed.get("poc_available"):
                rec["poc_available"] = True
            if parsed.get("poc_urls"):
                rec["poc_urls"] = list(dict.fromkeys((rec.get("poc_urls") or []) + parsed["poc_urls"]))
            enriched += 1
            if "apiKey" not in headers:
                time.sleep(0.8)
        except Exception:
            continue
    if enriched:
        print(f"[INFO] NVD single-lookup enriched {enriched}/{len(need)} unscored PoC/PSIRT records")


def merge_records(records: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for rec in records:
        cid = str(rec["cve_id"]).upper()
        rec["cve_id"] = cid
        if cid not in merged:
            first = dict(rec)
            first["poc_urls"] = list(dict.fromkeys(rec.get("poc_urls") or []))
            merged[cid] = first
            continue
        cur = merged[cid]
        if SEV_RANK.get(rec.get("severity", ""), 0) > SEV_RANK.get(cur.get("severity", ""), 0):
            cur["severity"] = rec["severity"]
        if rec.get("cvss") is not None and (cur.get("cvss") is None or rec["cvss"] > cur["cvss"]):
            cur["cvss"] = rec["cvss"]
        if rec.get("is_kev"):
            cur["is_kev"] = True
            cur["is_in_the_wild"] = True
            cur["kev_date"] = rec.get("kev_date") or cur.get("kev_date", "")
            cur["status"] = "EXPLOITED"
        if rec.get("is_in_the_wild"):
            cur["is_in_the_wild"] = True
            cur["status"] = "EXPLOITED"
        if rec.get("poc_available"):
            cur["poc_available"] = True
        if rec.get("force_include"):
            cur["force_include"] = True
        if STATUS_RANK.get(rec.get("status", ""), 0) > STATUS_RANK.get(cur.get("status", ""), 0):
            cur["status"] = rec["status"]

        for field in (
            "title", "vendor", "product", "summary", "affected_versions",
            "attack_vector", "cpe_purl", "remediation", "mitigation", "official_url", "published_date",
        ):
            if rec.get(field) and (not cur.get(field) or len(str(rec[field])) > len(str(cur[field]))):
                cur[field] = rec[field]

        cur["references"] = list(dict.fromkeys((cur.get("references") or []) + (rec.get("references") or [])))
        cur["poc_urls"] = list(dict.fromkeys((cur.get("poc_urls") or []) + (rec.get("poc_urls") or [])))
        seen_tl = {(t.get("event_date"), t.get("event_type"), t.get("title")) for t in (cur.get("timeline") or [])}
        for t in rec.get("timeline") or []:
            key = (t.get("event_date"), t.get("event_type"), t.get("title"))
            if key not in seen_tl:
                cur.setdefault("timeline", []).append(t)
                seen_tl.add(key)
    return list(merged.values())


def main(kev_days: int = 14, nvd_hours: int = 48, ghsa_days: int = 3) -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    watchlist = load_watchlist()
    existing_cves = _load_existing_cves()
    epss_floor = float(watchlist.get("settings", {}).get("epss_alert_threshold", 0.5))
    high_epss_map = fetch_high_epss_map(threshold=epss_floor)

    all_records: list[dict] = []
    all_records.extend(fetch_cisa_kev(days_back=kev_days))
    all_records.extend(fetch_cvelist_v5_delta(watchlist=watchlist, existing_cves=existing_cves, high_epss_map=high_epss_map))
    all_records.extend(fetch_nvd_recent(hours_back=nvd_hours, watchlist=watchlist, existing_cves=existing_cves, high_epss_map=high_epss_map))
    all_records.extend(fetch_ghsa_recent(days_back=ghsa_days, watchlist=watchlist, existing_cves=existing_cves, high_epss_map=high_epss_map))
    all_records.extend(fetch_nuclei_templates(days_back=3))
    all_records.extend(fetch_poc_in_github(days_back=2, existing_cves=existing_cves))
    all_records.extend(fetch_exploitdb_rss(days_back=14))
    all_records.extend(fetch_msrc_recent(days_back=7))
    all_records.extend(fetch_paloalto_recent(days_back=7))
    all_records.extend(fetch_fortinet_recent(days_back=7))
    all_records.extend(fetch_cisco_recent(days_back=7))

    merged = merge_records(all_records)
    for r in merged:
        if r["cve_id"] in high_epss_map:
            r["epss"] = high_epss_map[r["cve_id"]]
    enrich_unscored_from_nvd(merged)

    final_records = [r for r in merged if should_keep(r, watchlist, existing_cves)]
    need_epss = [r["cve_id"] for r in final_records if r.get("epss") is None]
    epss_map = fetch_epss_map(need_epss)
    for r in final_records:
        if r["cve_id"] in epss_map:
            r["epss"] = epss_map[r["cve_id"]]

    print(f"[INFO] Final kept {len(final_records)} records out of {len(merged)} merged candidates (EPSS+PoC+PSIRT applied)")

    out_path = RAW_DIR / f"feeds_{datetime.now().strftime('%Y-%m-%d')}.json"
    out_path.write_text(json.dumps({"vulnerabilities": final_records}, ensure_ascii=False, indent=2), encoding="utf-8")
    ingest_file(out_path, source_label="kev-cvelistv5-nvd-ghsa-poc-psirt")

    known_cves = set(existing_cves) | {str(r.get("cve_id", "")).upper() for r in final_records if r.get("cve_id")}
    news_clues = fetch_thehackernews_clues(days_back=3, known_cves=known_cves)
    clues_path = RAW_DIR / f"news_clues_{datetime.now().strftime('%Y-%m-%d')}.json"
    clues_payload = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "window_days": 3,
        "sources": ["The Hacker News"],
        "count": len(news_clues),
        "items": news_clues,
    }
    clues_path.write_text(json.dumps(clues_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[INFO] Saved {len(news_clues)} AI triage news clues to {clues_path}")


if __name__ == "__main__":
    main()
