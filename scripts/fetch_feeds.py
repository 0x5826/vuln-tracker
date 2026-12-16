#!/usr/bin/env python3
"""
Standalone multi-source live feed fetcher (stock Python 3 only, no pip dependencies).
Pulls:
  1. CISA KEV catalog (in-the-wild exploited vulnerabilities)
  2. CVE.org CVEListV5 rolling 24-48h delta ZIPs (zero-lag CNA disclosures)
  3. NVD API v2.0 (recently published CVEs with full pagination, optional NVD_API_KEY env var)
  4. GitHub Advisory Database / GHSA (reviewed critical/high package advisories, optional GITHUB_TOKEN env var)
  5. FIRST EPSS API (exploit probability enrichment)

Filters by config/watchlist.json:
  - Always includes KEV entries (if always_include_kev=true)
  - Always includes newly disclosed critical CVEs with CVSS >= always_include_critical_cvss (default 9.0)
  - Includes any CVE matching custom subscriptions in watchlist.json (respecting per-sub min_cvss)

Merges records by CVE ID, writes data/raw/feeds_YYYY-MM-DD.json, and calls ingest_intel.py.
"""

from __future__ import annotations

import io
import json
import os
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from db import BASE_DIR, load_watchlist, match_subscriptions
from ingest_intel import ingest_file

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_API_URL = "https://api.github.com/advisories"
CVELIST_LATEST_RELEASE_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve="
RAW_DIR = BASE_DIR / "data" / "raw"

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def fetch_json(url: str, headers: dict | None = None, timeout: int = 30):
    req_headers = {"User-Agent": "vuln-tracker/2.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_epss_map(cve_ids: list[str]) -> dict[str, float]:
    cves = [c for c in cve_ids if c.upper().startswith("CVE-")]
    if not cves:
        return {}
    result: dict[str, float] = {}
    for i in range(0, len(cves), 50):
        batch = ",".join(cves[i : i + 50])
        try:
            data = fetch_json(EPSS_API_URL + batch, timeout=20)
            for row in data.get("data", []):
                result[row["cve"]] = float(row["epss"])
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
    "discord bot",
)


def is_consumer_noise(item: dict) -> bool:
    blob = " ".join([
        str(item.get("title", "")),
        str(item.get("vendor", "")),
        str(item.get("product", "")),
        str(item.get("summary", "")),
    ]).lower()
    return any(k in blob for k in CONSUMER_NOISE_KEYWORDS)


def should_keep(item: dict, watchlist: dict) -> bool:
    settings = watchlist.get("settings", {})
    if item.get("is_kev") and settings.get("always_include_kev", True):
        return True
    if match_subscriptions(item, watchlist):
        return True
    if is_consumer_noise(item):
        return False
    crit_floor = float(settings.get("always_include_critical_cvss", 9.0))
    cvss = item.get("cvss")
    if cvss is not None and float(cvss) >= crit_floor:
        return True
    if not item.get("cvss") and str(item.get("severity", "")).upper() == "CRITICAL":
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
            "kev_date": v.get("dateAdded", ""),
            "poc_available": True,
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
                    "detail": v.get("requiredAction", ""),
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


def fetch_nvd_recent(hours_back: int = 48, watchlist: dict | None = None, max_records: int = 1000) -> list[dict]:
    items: list[dict] = []
    now_utc = datetime.now(timezone.utc)
    start_utc = now_utc - timedelta(hours=hours_back)
    headers = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    start_index = 0
    per_page = 200
    total_fetched = 0

    while start_index < max_records:
        params = urllib.parse.urlencode({
            "pubStartDate": start_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": per_page,
            "startIndex": start_index,
        })
        try:
            data = fetch_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=40)
        except Exception as exc:
            print(f"[WARN] NVD API v2.0 fetch failed (startIndex={start_index}): {exc}")
            break

        vulns = data.get("vulnerabilities", [])
        total_results = int(data.get("totalResults", len(vulns)))
        total_fetched += len(vulns)

        for wrapper in vulns:
            cve = wrapper.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue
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
            refs = [r.get("url") for r in cve.get("references", []) if r.get("url")][:8]
            pub_date = (cve.get("published") or "")[:10]
            rec = {
                "cve_id": cve_id,
                "title": f"{cve_id} ({product or 'NVD Disclosure'})",
                "vendor": vendor,
                "product": product,
                "severity": sev,
                "cvss": score,
                "attack_vector": attack_vec,
                "status": "NEW",
                "is_kev": False,
                "poc_available": False,
                "official_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "summary": summary,
                "cpe_purl": "; ".join(cpes),
                "references": refs or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                "published_date": pub_date,
                "timeline": [
                    {
                        "event_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
                        "event_type": "PUBLISHED",
                        "title": f"NVD 公开披露（CVSS {score if score is not None else 'N/A'}）",
                        "detail": summary[:220],
                        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    }
                ],
            }
            if watchlist is None or should_keep(rec, watchlist):
                items.append(rec)

        start_index += len(vulns)
        if not vulns or start_index >= total_results:
            break

    print(f"[INFO] NVD API v2.0 scanned {total_fetched}, kept {len(items)} records (last {hours_back}h)")
    return items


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


CVELIST_RELEASES_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=30"


def fetch_cvelist_v5_delta(watchlist: dict | None = None) -> list[dict]:
    """Pull CVEProject/cvelistV5 rolling 24-48h delta ZIPs (latest + previous end-of-day) for zero-lag CNA disclosures."""
    items: list[dict] = []
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "vuln-tracker/2.0"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        releases = fetch_json(CVELIST_RELEASES_URL, headers=headers, timeout=30)
    except Exception as exc:
        print(f"[WARN] CVEListV5 releases list fetch failed: {exc}")
        return items

    if not isinstance(releases, list) or not releases:
        return items

    # Each hourly delta ZIP is cumulative since 00:00Z of that UTC day.
    # Taking the latest delta ZIP (today so far) + the most recent end-of-day delta ZIP (full previous UTC day)
    # covers a rolling 24-48 hour window with only 2 small ZIP downloads.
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
                ver_parts = []
                for aff in affected[:4]:
                    raw_p = (aff.get("product") or "").strip()
                    prod = "" if raw_p.lower() in ("n/a", "unknown", "unspecified", "none") else raw_p
                    for v in (aff.get("versions") or [])[:4]:
                        st = v.get("status", "")
                        if st != "affected":
                            continue
                        ver = str(v.get("version") or "").strip()
                        lt = str(v.get("lessThan") or "").strip()
                        lte = str(v.get("lessThanOrEqual") or "").strip()
                        no_lower = ver.lower() in ("", "0", "0.0", "0.0.0", "*", "unspecified", "n/a", "none", "unknown")
                        prefix = f"{prod} " if prod else ""
                        if lt and lt != "*":
                            ver_parts.append(f"{prefix}< {lt}" if no_lower else f"{prefix}>= {ver}, < {lt}")
                        elif lte and lte != "*":
                            ver_parts.append(f"{prefix}<= {lte}" if no_lower else f"{prefix}>= {ver}, <= {lte}")
                        elif not no_lower:
                            ver_parts.append(f"{prefix}{ver}")
                        elif prod:
                            ver_parts.append(f"{prod}（全部版本）")
                refs = [r.get("url") for r in (cna.get("references") or []) if r.get("url")][:8]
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
                    "status": "NEW",
                    "is_kev": False,
                    "poc_available": False,
                    "official_url": f"https://www.cve.org/CVERecord?id={cve_id}",
                    "summary": summary[:900],
                    "affected_versions": "；".join(dict.fromkeys(ver_parts)),
                    "references": refs or [f"https://www.cve.org/CVERecord?id={cve_id}"],
                    "published_date": pub_date,
                    "timeline": [
                        {
                            "event_date": pub_date or datetime.now().strftime("%Y-%m-%d"),
                            "event_type": "PUBLISHED",
                            "title": f"CVE.org (CNA) 公开披露（CVSS {score if score is not None else 'N/A'}）",
                            "detail": summary[:220],
                            "source_url": f"https://www.cve.org/CVERecord?id={cve_id}",
                        }
                    ],
                }
                if watchlist is None or should_keep(rec, watchlist):
                    items.append(rec)

    print(f"[INFO] CVEListV5 rolling 24-48h delta ({len(selected_assets)} zips) scanned {scanned}, kept {len(items)} records")
    return items


def fetch_ghsa_recent(days_back: int = 3, watchlist: dict | None = None) -> list[dict]:
    items: list[dict] = []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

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
            if watchlist is None or should_keep(rec, watchlist):
                items.append(rec)

    print(f"[INFO] GHSA kept {len(items)} records (last {days_back}d)")
    return items


def merge_records(records: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for rec in records:
        cid = rec["cve_id"]
        if cid not in merged:
            merged[cid] = dict(rec)
            continue
        cur = merged[cid]
        # Prefer higher severity & non-null CVSS
        if SEV_RANK.get(rec.get("severity", ""), 0) > SEV_RANK.get(cur.get("severity", ""), 0):
            cur["severity"] = rec["severity"]
        if rec.get("cvss") is not None and (cur.get("cvss") is None or rec["cvss"] > cur["cvss"]):
            cur["cvss"] = rec["cvss"]
        if rec.get("is_kev"):
            cur["is_kev"] = True
            cur["kev_date"] = rec.get("kev_date") or cur.get("kev_date", "")
            cur["status"] = "EXPLOITED"
        if rec.get("poc_available"):
            cur["poc_available"] = True
        for field in ("title", "vendor", "product", "summary", "affected_versions", "attack_vector", "cpe_purl", "remediation", "mitigation", "official_url"):
            if rec.get(field) and (not cur.get(field) or len(str(rec[field])) > len(str(cur[field]))):
                cur[field] = rec[field]
        cur["references"] = list(dict.fromkeys((cur.get("references") or []) + (rec.get("references") or [])))
        cur["timeline"] = (cur.get("timeline") or []) + (rec.get("timeline") or [])
    return list(merged.values())


def main(kev_days: int = 14, nvd_hours: int = 48, ghsa_days: int = 3) -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    watchlist = load_watchlist()

    all_records: list[dict] = []
    all_records.extend(fetch_cisa_kev(days_back=kev_days))
    all_records.extend(fetch_cvelist_v5_delta(watchlist=watchlist))
    all_records.extend(fetch_nvd_recent(hours_back=nvd_hours, watchlist=watchlist))
    all_records.extend(fetch_ghsa_recent(days_back=ghsa_days, watchlist=watchlist))

    merged = merge_records(all_records)
    epss_map = fetch_epss_map([r["cve_id"] for r in merged])
    for r in merged:
        if r["cve_id"] in epss_map:
            r["epss"] = epss_map[r["cve_id"]]

    out_path = RAW_DIR / f"feeds_{datetime.now().strftime('%Y-%m-%d')}.json"
    out_path.write_text(json.dumps({"vulnerabilities": merged}, ensure_ascii=False, indent=2), encoding="utf-8")
    ingest_file(out_path, source_label="kev-cvelistv5-nvd-ghsa-api")


if __name__ == "__main__":
    main()
