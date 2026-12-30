#!/usr/bin/env python3
"""Lossless web evidence fetcher and local cache using Python stdlib only."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_ROOT = BASE_DIR / "data" / "evidence"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_TIMEOUT = 20
DEFAULT_KEEP_DAYS = 14

_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_IGNORE_URL_HOSTS = frozenset({
    "www.w3.org",
    "w3.org",
    "schema.org",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "googletagmanager.com",
    "www.googletagmanager.com",
    "www.google-analytics.com",
    "twitter.com",
    "x.com",
    "www.facebook.com",
    "facebook.com",
    "www.linkedin.com",
    "linkedin.com",
    "www.youtube.com",
    "youtube.com",
    "instagram.com",
    "creativecommons.org",
    "purl.org",
    "xmlns.com",
    "ogp.me",
    "thehackernews.uk",
    "news.google.com",
})

_NON_DOMAIN_EXTS = frozenset({
    "html", "htm", "php", "jsp", "jspx", "asp", "aspx", "js", "mjs", "css", "scss",
    "json", "jsonl", "xml", "yaml", "yml", "txt", "md", "rst", "py", "go", "rb",
    "sh", "bash", "ps1", "bat", "java", "class", "jar", "war", "ear", "zip", "tar",
    "gz", "tgz", "bz2", "xz", "7z", "rar", "pdf", "png", "jpg", "jpeg", "gif",
    "webp", "svg", "ico", "woff", "woff2", "ttf", "eot", "otf", "map", "exe",
    "dll", "so", "dylib", "bin", "log", "conf", "cfg", "ini", "env", "sql",
})

_STATIC_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|map)(?:\?.*)?$",
    re.I,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_GHSA_RE = re.compile(r"\bGHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}\b", re.I)
_CVSS_VECTOR_RE = re.compile(r"\bCVSS:\d\.\d/[A-Z0-9:/_-]{10,}\b")
_CVSS_SCORE_RE = re.compile(
    r"(?:\bCVSS(?:\s*v?\d(?:\.\d)?)?\s*(?:(?:Base\s+)?Scor(?:e|ing)\s*[:：]?\s*|[:：]\s*|\s+(?!3\.[01]\b|4\.0\b|2\.0\b))|\bBase\s+Score\s*[:：]?\s*)(\d{1,2}\.\d)\b",
    re.I,
)
_SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b"
)
_DEFANGED_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]{1,63}(?:\[\.\]|\.)){1,4}[a-z]{2,16}\b",
    re.I,
)
_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.I)
_VERSION_LINE_RE = re.compile(
    r"(?:affect|fixed|patch|upgrade|prior\s+to|before|through|version|versions|release|fixed\s+in|<=|>=|<)"
    r"[^\n]{0,120}\b\d+\.\d+(?:\.\d+)*(?:[.-][A-Za-z0-9]+)?\b",
    re.I,
)

_POC_HOST_HINTS = ("github.com", "gist.github.com", "exploit-db.com", "packetstorm", "nuclei-templates", "raw.githubusercontent.com")
_ADVISORY_HOST_HINTS = (
    "nvd.nist.gov",
    "cisa.gov",
    "cve.org",
    "cveawg.mitre.org",
    "github.com/advisories/ghsa-",
    "/security/advisories/ghsa-",
    "msrc.microsoft.com",
    "sec.cloudapps.cisco.com",
    "fortiguard.com",
    "security.paloaltonetworks.com",
)
_CVEORG_RECORD_RE = re.compile(r"^https?://(?:www\.)?cve\.org/CVERecord(?:/|\?id=)(CVE-\d{4}-\d{4,7})(?:[&#/]|$)", re.I)
_GITHUB_NOISE_PREFIXES = ("/login", "/signup", "/features", "/pricing", "/explore", "/topics", "/collections", "/sponsors", "/settings", "/about", "/contact", "/security", "/enterprise", "/marketplace", "/search", "/orgs/", "/site/", "/solutions")
_SHELL_CLASS_RE = re.compile(
    r"\b(?:js-header-wrapper|header-wrapper|AppHeader|GlobalNav|float-share|sharebelow|share-show-modal|mobile-share|social-box|pop-sidebar|popular-list|PopularPosts\d*|sidebar-list|related-posts|cookie-banner|consent-banner)\b",
    re.I,
)
_SHELL_ROLES = frozenset({"navigation", "banner", "contentinfo", "search"})

_BLOCKED_PAGE_HINTS = (
    "enable javascript",
    "javascript is required",
    "please turn javascript on",
    "just a moment...",
    "checking your browser before accessing",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "access denied",
    "you have been blocked",
)


def _today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def normalize_url(url: str) -> str:
    raw = str(url or "").strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid URL: {url}")
    clean = parsed._replace(scheme=parsed.scheme.lower(), fragment="")
    return urllib.parse.urlunsplit(clean)


def evidence_id_for_url(url: str) -> str:
    norm = normalize_url(url)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]


class SSRFBlockedError(ValueError):
    """Raised when a URL or redirect target resolves to a non-public network address."""


def _check_safe_host(url: str, allow_local: bool = False) -> None:
    if allow_local:
        return
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError(f"URL missing host: {url}")
    if host in ("localhost", "localhost.localdomain"):
        raise SSRFBlockedError(f"Blocked local host URL: {url}")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror:
        return
    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        ip_obj = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if not ip_obj.is_global:
            raise SSRFBlockedError(f"Blocked non-public target address {ip_str} for {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_local: bool = False) -> None:
        self.allow_local = allow_local

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        norm_next = normalize_url(newurl)
        _check_safe_host(norm_next, allow_local=self.allow_local)
        return super().redirect_request(req, fp, code, msg, headers, norm_next)


def _decode_body(raw_bytes: bytes, content_type: str, content_encoding: str, truncated: bool = False) -> str:
    enc = (content_encoding or "").lower()
    data = raw_bytes
    if "gzip" in enc:
        try:
            data = gzip.decompress(raw_bytes)
        except (EOFError, zlib.error):
            if not truncated:
                raise
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw_bytes)
    elif "deflate" in enc:
        try:
            data = zlib.decompress(raw_bytes)
        except zlib.error:
            data = zlib.decompress(raw_bytes, -zlib.MAX_WBITS)

    charset = None
    m_ct = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", re.I)
    if m_ct:
        charset = m_ct.group(1).strip("\"'")
    if not charset:
        head_snippet = data[:4096].decode("ascii", errors="ignore")
        m_meta = re.search(r"<meta[^>]+charset=[\"\']?([A-Za-z0-9._-]+)", head_snippet, re.I)
        if m_meta:
            charset = m_meta.group(1)

    for candidate in (charset, "utf-8", "latin-1"):
        if not candidate:
            continue
        try:
            return data.decode(candidate, errors="replace")
        except LookupError:
            continue
    return data.decode("utf-8", errors="replace")


class LosslessTextHTMLParser(HTMLParser):
    """Strip shell boilerplate while preserving headings, paragraphs, code blocks, tables, and inline links."""

    SKIP_TAGS = frozenset({"script", "style", "nav", "footer", "aside", "noscript", "svg", "template", "iframe", "button"})
    BLOCK_TAGS = frozenset({"p", "div", "section", "article", "header", "main", "blockquote", "pre", "tr", "hr", "ul", "ol", "dl", "dt", "dd"})
    HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
    VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"})

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_root_tag: str | None = None
        self._skip_root_depth = 0
        self.in_title = False
        self.in_pre = False
        self.heading_tag: str | None = None
        self.heading_buf: list[str] = []
        self.title_parts: list[str] = []
        self.headings: list[str] = []
        self.chunks: list[str] = []
        self.links: list[str] = []
        self.noscript_text: list[str] = []
        self._in_noscript = False
        self._a_href: str | None = None
        self._a_buf: list[str] = []
        self._row_has_cell = False
        self._table_depth = 0
        self._in_cell = False

    def _emit_newline(self) -> None:
        if not self.chunks:
            return
        if not self.chunks[-1].endswith("\n"):
            self.chunks.append("\n")

    @classmethod
    def _is_shell_container(cls, tag: str, attr_map: dict[str, str]) -> bool:
        if tag in cls.VOID_TAGS:
            return False
        role = attr_map.get("role", "").strip().lower()
        if role in _SHELL_ROLES:
            return True
        cls_id = f"{attr_map.get('class', '')} {attr_map.get('id', '')}".strip()
        if tag == "header" and cls_id and re.search(r"\b(?:header|site-header|GlobalNav|AppHeader)\b", cls_id, re.I):
            return True
        if tag in ("div", "section", "header") and cls_id and _SHELL_CLASS_RE.search(cls_id):
            return True
        return False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "noscript":
            self._in_noscript = True
        if self._skip_root_depth > 0:
            if t == self._skip_root_tag:
                self._skip_root_depth += 1
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in self.SKIP_TAGS or self._is_shell_container(t, attr_map):
            self._skip_root_tag = t
            self._skip_root_depth = 1
            return

        if t == "table":
            self._emit_newline()
            self._table_depth += 1
            return
        if t == "title":
            self.in_title = True
            return
        if t == "pre":
            self._emit_newline()
            self.in_pre = True
            return
        if t == "br":
            self.chunks.append("\n")
            return
        if t in self.HEADING_TAGS:
            self._emit_newline()
            self.heading_tag = t
            self.heading_buf = []
            level = int(t[1])
            self.chunks.append(f"{'#' * level} ")
            return
        if t == "li":
            self._emit_newline()
            self.chunks.append("- ")
            return
        if t == "tr":
            self._emit_newline()
            self._row_has_cell = False
            return
        if t in ("td", "th"):
            if self._row_has_cell:
                self.chunks.append(" | ")
            self._row_has_cell = True
            self._in_cell = True
            return
        if t in self.BLOCK_TAGS:
            self._emit_newline()
        if t == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                abs_url = urllib.parse.urljoin(self.base_url, href)
                if abs_url.startswith(("http://", "https://")) and not _STATIC_EXT_RE.search(abs_url):
                    self._a_href = abs_url
                    self._a_buf = []
                    self.links.append(abs_url)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "noscript":
            self._in_noscript = False
        if self._skip_root_depth > 0:
            if t == self._skip_root_tag:
                self._skip_root_depth -= 1
                if self._skip_root_depth == 0:
                    self._skip_root_tag = None
            return

        if t == "table":
            if self._table_depth > 0:
                self._table_depth -= 1
            self._emit_newline()
            return
        if t in ("td", "th"):
            self._in_cell = False
            return
        if t == "title":
            self.in_title = False
            return
        if t == "pre":
            self.in_pre = False
            self._emit_newline()
            return
        if t == "a" and self._a_href is not None:
            label = re.sub(r"\s+", " ", "".join(self._a_buf)).strip()
            href = self._a_href
            self._a_href = None
            self._a_buf = []
            if label and href not in label and not label.startswith(("http://", "https://")):
                rendered = f"[{label}]({href})"
            elif label:
                rendered = label
            else:
                rendered = href
            self.chunks.append(rendered)
            if self.heading_tag:
                self.heading_buf.append(rendered)
            return
        if t == self.heading_tag:
            heading_txt = re.sub(r"\s+", " ", "".join(self.heading_buf)).strip()
            if heading_txt:
                self.headings.append(heading_txt)
            self.heading_tag = None
            self.heading_buf = []
            self._emit_newline()
            return
        if t in self.BLOCK_TAGS or t in ("li", "tr"):
            self._emit_newline()

    def handle_data(self, data: str) -> None:
        if self._in_noscript:
            self.noscript_text.append(data)
        if self._skip_root_depth > 0:
            return
        if self.in_title:
            self.title_parts.append(data)
            return
        if self._table_depth > 0 and not self._in_cell and not data.strip():
            return
        if self._a_href is not None:
            self._a_buf.append(data)
            return
        txt = data if self.in_pre else re.sub(r"[ \t\r\f\v]+", " ", data)
        if txt:
            self.chunks.append(txt)
            if self.heading_tag:
                self.heading_buf.append(txt)

    def get_result(self) -> tuple[str, str, list[str], list[str], str]:
        title = re.sub(r"\s+", " ", "".join(self.title_parts)).strip()
        raw_text = "".join(self.chunks)
        lines = [ln.rstrip() for ln in raw_text.splitlines()]
        cleaned_lines: list[str] = []
        blank_run = 0
        for ln in lines:
            if not ln.strip():
                blank_run += 1
                if blank_run <= 1:
                    cleaned_lines.append("")
            else:
                blank_run = 0
                cleaned_lines.append(ln.lstrip() if not ln.startswith("  ") else ln)
        body = "\n".join(cleaned_lines).strip()
        noscript_blob = re.sub(r"\s+", " ", "".join(self.noscript_text)).strip()
        return title, body, list(dict.fromkeys(self.headings)), list(dict.fromkeys(self.links)), noscript_blob


def _is_filtered_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return True
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    path_low = path.lower()
    if not host or host in _IGNORE_URL_HOSTS:
        return True
    if _STATIC_EXT_RE.search(url):
        return True
    if host == "github.com":
        if path_low in ("", "/") or any(path_low == p or path_low.startswith(p + "/") or path_low.startswith(p + "?") for p in _GITHUB_NOISE_PREFIXES):
            return True
        if path_low.startswith("/advisories") and not path_low.startswith("/advisories/ghsa-"):
            return True
        segs = [s for s in path.split("/") if s]
        # Bare user/org profile URL without repo/subpath is UI noise
        if len(segs) < 2:
            return True
    if host == "thehackernews.com" and (path_low in ("", "/") or path_low.startswith("/search/")):
        return True
    return False


def _is_valid_ioc_domain(dom: str, had_defang: bool) -> bool:
    if dom in _IGNORE_URL_HOSTS or re.match(r"^\d", dom):
        return False
    parts = dom.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1].lower()
    if tld in _NON_DOMAIN_EXTS:
        return False
    if not had_defang and len(tld) > 6:
        return False
    return True


def extract_hard_facts(text: str, page_links: list[str] | None = None) -> dict:
    """Deterministically extract structured vulnerability facts without discarding source detail."""
    cves = list(dict.fromkeys(m.upper() for m in _CVE_RE.findall(text)))
    ghsas = list(dict.fromkeys(m.upper() for m in _GHSA_RE.findall(text)))

    cvss_scores: list[str] = []
    for m in _CVSS_SCORE_RE.finditer(text):
        try:
            val = float(m.group(1))
        except ValueError:
            continue
        if 0.0 <= val <= 10.0:
            s = f"{val:.1f}"
            if s not in cvss_scores:
                cvss_scores.append(s)
    cvss_vectors = list(dict.fromkeys(_CVSS_VECTOR_RE.findall(text)))[:10]

    versions: list[str] = []
    for ln in text.splitlines():
        m = _VERSION_LINE_RE.search(ln)
        if m:
            snippet = re.sub(r"\s+", " ", m.group(0)).strip()
            if snippet not in versions:
                versions.append(snippet)
            if len(versions) >= 20:
                break

    all_links = list(dict.fromkeys([*(page_links or []), *[u.rstrip(".,;:") for u in _URL_RE.findall(text)]]))
    filtered_links = [u for u in all_links if not _is_filtered_url(u)]
    advisory_links = [u for u in filtered_links if any(h in u.lower() for h in _ADVISORY_HOST_HINTS)][:12]
    poc_links = [u for u in filtered_links if u not in advisory_links and any(h in u.lower() for h in _POC_HOST_HINTS)][:12]
    other_links = [u for u in filtered_links if u not in advisory_links and u not in poc_links][:12]

    sha256s = list(dict.fromkeys(m.lower() for m in _SHA256_RE.findall(text)))[:20]

    ips: list[str] = []
    for ip_str in _IPV4_RE.findall(text):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            continue
        if ip_str not in ips:
            ips.append(ip_str)
        if len(ips) >= 20:
            break

    ioc_domains: list[str] = []
    for ln in text.splitlines():
        ln_low = ln.lower()
        has_ioc_ctx = "[.]" in ln or any(k in ln_low for k in ("ioc", "indicator", "c2", "callback", "payload", "malicious", "domain"))
        if not has_ioc_ctx:
            continue
        for m in _DEFANGED_DOMAIN_RE.findall(ln):
            had_defang = "[.]" in m
            dom = m.replace("[.]", ".").lower()
            if not _is_valid_ioc_domain(dom, had_defang):
                continue
            if dom not in ioc_domains:
                ioc_domains.append(dom)
            if len(ioc_domains) >= 20:
                break

    return {
        "cves": cves[:40],
        "ghsas": ghsas[:20],
        "cvss_scores": cvss_scores[:10],
        "cvss_vectors": cvss_vectors,
        "version_snippets": versions,
        "poc_links": poc_links,
        "advisory_links": advisory_links,
        "other_links": other_links,
        "sha256": sha256s,
        "ips": ips,
        "ioc_domains": ioc_domains,
    }


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def _prune_old_evidence(evidence_root: Path, keep_days: int) -> None:
    if keep_days <= 0 or not evidence_root.is_dir():
        return
    cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%d")
    for child in evidence_root.iterdir():
        if child.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}$", child.name) and child.name < cutoff:
            shutil.rmtree(child, ignore_errors=True)


def _detect_blocked_page(status_code: int, body_text: str, noscript_blob: str) -> bool:
    combined = f"{body_text}\n{noscript_blob}".lower()
    if status_code in (401, 403, 429):
        return True
    if any(hint in combined for hint in _BLOCKED_PAGE_HINTS) and len(body_text.strip()) < 1500:
        return True
    if len(body_text.strip()) < 80 and len(noscript_blob) > 20:
        return True
    return False


def _resolve_fetch_target(norm_url: str) -> tuple[str, str]:
    """Rewrite known JS-only CVE SPA pages to their official JSON API endpoints while keeping original cache key."""
    m = _CVEORG_RECORD_RE.match(norm_url)
    if m:
        cve_id = m.group(1).upper()
        return f"https://cveawg.mitre.org/api/cve/{cve_id}", "cveawg_api"
    return norm_url, "direct"


def fetch_url_evidence(
    url: str,
    date_str: str | None = None,
    force: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    evidence_root: Path = EVIDENCE_ROOT,
    keep_days: int = DEFAULT_KEEP_DAYS,
    allow_local: bool = False,
) -> dict:
    """Fetch URL, clean shell noise losslessly, cache to disk, and return compact metadata."""
    _prune_old_evidence(evidence_root, keep_days)
    target_date = date_str or _today_str()
    norm_url = normalize_url(url)
    ev_id = evidence_id_for_url(norm_url)
    day_dir = evidence_root / target_date
    txt_path = day_dir / f"{ev_id}.txt"
    meta_path = day_dir / f"{ev_id}.meta.json"

    if not force and txt_path.is_file() and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["cache_hit"] = True
        return meta

    fetch_url, fetched_via = _resolve_fetch_target(norm_url)
    _check_safe_host(fetch_url, allow_local=allow_local)

    req = urllib.request.Request(
        fetch_url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8",
        },
    )
    status_code = 200
    content_type = ""
    content_encoding = ""
    final_url = norm_url
    was_truncated = False
    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_local=allow_local))
    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200) or 200
            final_url = resp.geturl() or norm_url
            content_type = resp.headers.get("Content-Type", "")
            content_encoding = resp.headers.get("Content-Encoding", "")
            raw_bytes = resp.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                raw_bytes = raw_bytes[:max_bytes]
                was_truncated = True
    except SSRFBlockedError:
        raise
    except urllib.error.HTTPError as exc:
        err_bytes = b""
        try:
            err_bytes = exc.read(65536)
        except Exception:
            pass
        try:
            err_txt = _decode_body(err_bytes, exc.headers.get("Content-Type", "") if exc.headers else "", "")
        except Exception:
            err_txt = ""
        blocked = _detect_blocked_page(exc.code, err_txt, "")
        return {
            "evidence_id": ev_id,
            "url": norm_url,
            "fetch_status": "blocked_or_js_required" if blocked else "http_error",
            "http_status": exc.code,
            "cache_hit": False,
            "error": f"HTTP {exc.code}: {exc.reason}",
            "fallback_hint": "Use search_web or browser subagent to retrieve full content.",
        }
    except Exception as exc:
        return {
            "evidence_id": ev_id,
            "url": norm_url,
            "fetch_status": "network_error",
            "cache_hit": False,
            "error": str(exc),
            "fallback_hint": "Use search_web or check network reachability.",
        }

    try:
        decoded = _decode_body(raw_bytes, content_type, content_encoding, truncated=was_truncated)
    except (EOFError, OSError, zlib.error, UnicodeDecodeError) as exc:
        return {
            "evidence_id": ev_id,
            "url": norm_url,
            "final_url": final_url,
            "fetch_status": "decode_error",
            "http_status": status_code,
            "cache_hit": False,
            "error": str(exc),
            "fallback_hint": "Compressed response could not be decoded cleanly; use search_web or browser subagent.",
        }
    ct_low = content_type.lower()
    headings: list[str] = []
    page_links: list[str] = []
    noscript_blob = ""
    title = ""

    if "json" in ct_low:
        try:
            parsed_json = json.loads(decoded)
            body_text = json.dumps(parsed_json, ensure_ascii=False, indent=2)
        except json.JSONDecodeError:
            body_text = decoded.strip()
        title = urllib.parse.urlsplit(final_url).path.rsplit("/", 1)[-1] or final_url
    elif "html" in ct_low or "<html" in decoded[:1024].lower() or "<body" in decoded[:2048].lower():
        parser = LosslessTextHTMLParser(final_url)
        parser.feed(decoded)
        parser.close()
        title, body_text, headings, page_links, noscript_blob = parser.get_result()
    else:
        body_text = "\n".join(ln.rstrip() for ln in decoded.splitlines()).strip()
        title = urllib.parse.urlsplit(final_url).path.rsplit("/", 1)[-1] or final_url

    if _detect_blocked_page(status_code, body_text, noscript_blob):
        return {
            "evidence_id": ev_id,
            "url": norm_url,
            "final_url": final_url,
            "fetch_status": "blocked_or_js_required",
            "http_status": status_code,
            "cache_hit": False,
            "char_len": len(body_text),
            "fallback_hint": "Target returned JS challenge / empty shell; do not cache. Use search_web or browser subagent.",
        }

    facts = extract_hard_facts(body_text, page_links=page_links)
    _atomic_write_text(txt_path, body_text + "\n")

    try:
        rel_file = str(txt_path.relative_to(BASE_DIR))
    except ValueError:
        rel_file = str(txt_path)

    line_count = len(body_text.splitlines()) if body_text else 0
    meta = {
        "evidence_id": ev_id,
        "url": norm_url,
        "final_url": final_url,
        "fetched_via": fetched_via,
        "fetch_status": "ok",
        "cache_hit": False,
        "fetched_at": datetime.now().isoformat(timespec="seconds"),
        "date": target_date,
        "file": rel_file,
        "title": title,
        "char_len": len(body_text),
        "lines": line_count,
        "headings": headings[:25],
        "extracted_facts": facts,
    }
    _atomic_write_text(meta_path, json.dumps(meta, ensure_ascii=False, separators=(",", ":")))
    return meta


def _resolve_evidence_txt(evidence_ref: str, date_str: str | None = None, evidence_root: Path = EVIDENCE_ROOT) -> tuple[Path, dict | None]:
    candidate = Path(evidence_ref)
    if candidate.is_file():
        meta_cand = candidate.with_suffix(".meta.json")
        meta = json.loads(meta_cand.read_text(encoding="utf-8")) if meta_cand.is_file() else None
        return candidate, meta

    ev_id = evidence_ref.strip()
    if ev_id.endswith(".txt"):
        ev_id = ev_id[:-4]

    if date_str:
        p = evidence_root / date_str / f"{ev_id}.txt"
        if p.is_file():
            mp = p.with_suffix(".meta.json")
            return p, (json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else None)
    else:
        today_p = evidence_root / _today_str() / f"{ev_id}.txt"
        if today_p.is_file():
            mp = today_p.with_suffix(".meta.json")
            return today_p, (json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else None)
        if evidence_root.is_dir():
            for day_dir in sorted(evidence_root.iterdir(), reverse=True):
                if day_dir.is_dir():
                    p = day_dir / f"{ev_id}.txt"
                    if p.is_file():
                        mp = p.with_suffix(".meta.json")
                        return p, (json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else None)
    raise FileNotFoundError(f"Evidence not found for '{evidence_ref}'")


def read_evidence(
    evidence_ref: str,
    date_str: str | None = None,
    lines_spec: str | None = None,
    grep_pattern: str | None = None,
    context_lines: int = 2,
    section_query: str | None = None,
    evidence_root: Path = EVIDENCE_ROOT,
) -> dict:
    """Losslessly read cached evidence text by line range, regex grep (+context), or heading section."""
    txt_path, meta = _resolve_evidence_txt(evidence_ref, date_str=date_str, evidence_root=evidence_root)
    all_lines = txt_path.read_text(encoding="utf-8").splitlines()
    total_lines = len(all_lines)

    try:
        rel_file = str(txt_path.relative_to(BASE_DIR))
    except ValueError:
        rel_file = str(txt_path)

    base = {
        "evidence_id": (meta or {}).get("evidence_id") or txt_path.stem,
        "url": (meta or {}).get("url", ""),
        "title": (meta or {}).get("title", ""),
        "file": rel_file,
        "total_lines": total_lines,
    }

    if grep_pattern:
        pat = re.compile(grep_pattern, re.I)
        hit_indices = [idx for idx, ln in enumerate(all_lines) if pat.search(ln)]
        ranges: list[tuple[int, int]] = []
        ctx = max(0, context_lines)
        for idx in hit_indices:
            s = max(0, idx - ctx)
            e = min(total_lines - 1, idx + ctx)
            if ranges and s <= ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], max(ranges[-1][1], e))
            else:
                ranges.append((s, e))
        hunks = [
            {
                "start_line": s + 1,
                "end_line": e + 1,
                "lines": [f"{i + 1}: {all_lines[i]}" for i in range(s, e + 1)],
            }
            for s, e in ranges
        ]
        return {**base, "mode": "grep", "pattern": grep_pattern, "match_count": len(hit_indices), "hunks": hunks}

    if section_query:
        q_low = section_query.strip().lower()
        start_idx = None
        start_level = 7
        for idx, ln in enumerate(all_lines):
            m = re.match(r"^(#{1,6})\s+(.*)$", ln)
            if m and q_low in m.group(2).lower():
                start_idx = idx
                start_level = len(m.group(1))
                break
        if start_idx is None:
            return {**base, "mode": "section", "section": section_query, "found": False, "content": ""}
        end_idx = total_lines
        for idx in range(start_idx + 1, total_lines):
            m = re.match(r"^(#{1,6})\s+", all_lines[idx])
            if m and len(m.group(1)) <= start_level:
                end_idx = idx
                break
        slice_lines = [f"{i + 1}: {all_lines[i]}" for i in range(start_idx, end_idx)]
        return {
            **base,
            "mode": "section",
            "section": section_query,
            "found": True,
            "start_line": start_idx + 1,
            "end_line": end_idx,
            "content": "\n".join(slice_lines),
        }

    start = 1
    end = min(total_lines, 120) if total_lines else 0
    if lines_spec:
        m = re.match(r"^\s*(\d+)\s*[-:]\s*(\d+)\s*$", lines_spec)
        if m:
            start = max(1, int(m.group(1)))
            end = min(total_lines, int(m.group(2)))
        elif re.match(r"^\s*\d+\s*$", lines_spec):
            start = max(1, int(lines_spec.strip()))
            end = min(total_lines, start + 119)
        else:
            raise ValueError(f"Invalid --lines spec '{lines_spec}', expected START-END (e.g. 1-120)")

    if total_lines == 0 or start > end:
        return {**base, "mode": "lines", "start_line": start, "end_line": end, "has_more": False, "content": ""}

    content = "\n".join(f"{i + 1}: {all_lines[i]}" for i in range(start - 1, end))
    return {
        **base,
        "mode": "lines",
        "start_line": start,
        "end_line": end,
        "has_more": end < total_lines,
        "content": content,
    }


def list_evidence(date_str: str | None = None, evidence_root: Path = EVIDENCE_ROOT) -> dict:
    target_date = date_str or _today_str()
    day_dir = evidence_root / target_date
    items: list[dict] = []
    if day_dir.is_dir():
        for mp in sorted(day_dir.glob("*.meta.json")):
            meta = json.loads(mp.read_text(encoding="utf-8"))
            items.append({
                "evidence_id": meta.get("evidence_id", mp.stem.split(".")[0]),
                "url": meta.get("url", ""),
                "title": meta.get("title", ""),
                "lines": meta.get("lines", 0),
                "char_len": meta.get("char_len", 0),
                "cves": (meta.get("extracted_facts") or {}).get("cves", []),
            })
    return {"date": target_date, "total": len(items), "items": items}


def _compact_fetch_meta(meta: dict, verbose: bool = False) -> dict:
    """Return a slim CLI index for fetch stdout while keeping the full .meta.json on disk."""
    if verbose:
        return meta
    if meta.get("fetch_status") != "ok":
        return meta

    out: dict = {
        "evidence_id": meta.get("evidence_id", ""),
        "url": meta.get("url", ""),
        "title": meta.get("title", ""),
        "lines": meta.get("lines", 0),
        "char_len": meta.get("char_len", 0),
    }
    if meta.get("final_url") and meta.get("final_url") != meta.get("url"):
        out["final_url"] = meta["final_url"]
    if meta.get("fetched_via") and meta.get("fetched_via") != "direct":
        out["fetched_via"] = meta["fetched_via"]
    if meta.get("cache_hit"):
        out["cache_hit"] = True

    raw_facts = meta.get("extracted_facts") or {}
    caps = {
        "cves": 20,
        "ghsas": 10,
        "cvss_scores": 5,
        "cvss_vectors": 2,
        "version_snippets": 8,
        "advisory_links": 5,
        "poc_links": 5,
        "sha256": 5,
        "ips": 5,
        "ioc_domains": 5,
    }
    slim_facts: dict = {}
    for key, cap in caps.items():
        vals = raw_facts.get(key)
        if vals:
            slim_facts[key] = vals[:cap]
    if slim_facts:
        out["facts"] = slim_facts
    return out


def _emit(payload: dict, pretty: bool = False) -> None:
    if pretty:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lossless web evidence cache & progressive reader (stdlib only).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fetch = sub.add_parser("fetch", help="Fetch 1-3 URLs cleanly to disk and print compact metadata index")
    p_fetch.add_argument("urls", nargs="+", help="One or more http(s) URLs to cache")
    p_fetch.add_argument("--date", default=None, help="Cache date bucket YYYY-MM-DD (default: today)")
    p_fetch.add_argument("--force", action="store_true", help="Re-fetch even if cached today")
    p_fetch.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_fetch.add_argument("--keep-days", type=int, default=DEFAULT_KEEP_DAYS)
    p_fetch.add_argument("--verbose", action="store_true", help="Include headings, other_links, file path, and timestamps")
    p_fetch.add_argument("--pretty", action="store_true")

    p_read = sub.add_parser("read", help="Read cached evidence by --lines, --grep, --section, or --meta")
    p_read.add_argument("evidence_id", help="12-char evidence_id or path to cached .txt")
    p_read.add_argument("--date", default=None, help="Date bucket YYYY-MM-DD (default: today with fallback)")
    p_read.add_argument("--lines", default=None, help="1-indexed line range e.g. 1-120")
    p_read.add_argument("--grep", default=None, help="Case-insensitive regex pattern to search lines")
    p_read.add_argument("-C", "--context", type=int, default=2, help="Context lines around --grep hits (default: 2)")
    p_read.add_argument("--section", default=None, help="Match heading substring and return section")
    p_read.add_argument("--meta", action="store_true", help="Return full cached .meta.json (headings, other_links, facts)")
    p_read.add_argument("--pretty", action="store_true")

    p_list = sub.add_parser("list", help="List cached evidence entries for a date")
    p_list.add_argument("--date", default=None, help="Target date YYYY-MM-DD (default: today)")
    p_list.add_argument("--pretty", action="store_true")

    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.cmd == "fetch":
            results = [
                _compact_fetch_meta(
                    fetch_url_evidence(
                        u,
                        date_str=args.date,
                        force=args.force,
                        timeout=args.timeout,
                        keep_days=args.keep_days,
                    ),
                    verbose=args.verbose,
                )
                for u in args.urls
            ]
            _emit({"date": args.date or _today_str(), "count": len(results), "results": results}, pretty=args.pretty)
            return 0
        if args.cmd == "read":
            if args.meta:
                _, meta = _resolve_evidence_txt(args.evidence_id, date_str=args.date)
                _emit(meta or {"evidence_id": args.evidence_id, "error": "meta.json not found"}, pretty=args.pretty)
                return 0
            out = read_evidence(
                args.evidence_id,
                date_str=args.date,
                lines_spec=args.lines,
                grep_pattern=args.grep,
                context_lines=args.context,
                section_query=args.section,
            )
            _emit(out, pretty=args.pretty)
            return 0
        if args.cmd == "list":
            _emit(list_evidence(date_str=args.date), pretty=args.pretty)
            return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
