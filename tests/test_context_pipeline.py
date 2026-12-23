#!/usr/bin/env python3
"""Unit and integration tests for lossless evidence caching, intel_cli, and ingest_intel streaming."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import db as db_mod  # noqa: E402
import fetch_evidence as fe_mod  # noqa: E402
import ingest_intel as ingest_mod  # noqa: E402
import intel_cli as cli_mod  # noqa: E402


class _MockHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, str, str]] = {}

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redir-local":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9999/secret")
            self.end_headers()
            return
        if self.path == "/bad-gzip":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(b"not-valid-gzip-stream")
            return
        status, ct, body = self.routes.get(self.path, (404, "text/plain", "not found"))
        self.send_response(status)
        self.send_header("Content-Type", ct)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestContextPipeline(unittest.TestCase):
    def test_fetch_evidence_lossless_and_blocked(self) -> None:
        html_ok = """<!doctype html>
<html>
<head><title>Vendor Security Advisory 2026</title><style>.x{color:red}</style></head>
<body>
  <nav>Home | Docs | Login</nav>
  <main>
    <h1>CVE-2026-99001 Remote Code Execution</h1>
    <p>CVSS v3.1 Base Score: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)</p>
    <h2>Affected Versions</h2>
    <table>
      <tr><th>Product</th><th>Affected</th><th>Fixed</th></tr>
      <tr><td>WidgetGW</td><td>&lt; 2.4.1</td><td>2.4.1</td></tr>
    </table>
    <p>See <a href="https://github.com/example/poc-repo">PoC Repository</a>, advisory
    <a href="https://github.com/advisories/GHSA-1234-5678-abcd">GHSA Advisory</a> and ignore CDN
    <script src="https://cdn.jsdelivr.net/npm/app.js"></script>
    <a href="https://twitter.com/share">Tweet</a>.</p>
    <pre>curl -s http://target/api/v1/diag</pre>
    <p>IOC SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>
    <p>Callback domain: evil-c2[.]example[.]net</p>
  </main>
  <footer>Copyright 2026</footer>
</body>
</html>"""
        html_js = "<html><body><noscript>Please enable JavaScript to continue.</noscript><div>Just a moment...</div></body></html>"
        _MockHandler.routes = {
            "/advisory": (200, "text/html; charset=utf-8", html_ok),
            "/blocked": (200, "text/html; charset=utf-8", html_js),
        }
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        port = server.server_port
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ev_root = Path(tmp) / "evidence"
                url_ok = f"http://127.0.0.1:{port}/advisory"

                # SSRF guard blocks local, unspecified, and IPv4-mapped IPv6 addresses
                with self.assertRaises(ValueError):
                    fe_mod.fetch_url_evidence(url_ok, evidence_root=ev_root, allow_local=False)
                for bad_url in (
                    "http://0.0.0.0/x",
                    "http://[::ffff:127.0.0.1]/x",
                    "http://169.254.169.254/latest/meta-data/",
                ):
                    with self.assertRaises(fe_mod.SSRFBlockedError):
                        fe_mod._check_safe_host(bad_url, allow_local=False)

                # Redirect handler blocks redirect toward non-public targets when allow_local=False
                handler = fe_mod._SafeRedirectHandler(allow_local=False)
                dummy_req = fe_mod.urllib.request.Request("http://example.com/start")
                with self.assertRaises(fe_mod.SSRFBlockedError):
                    handler.redirect_request(dummy_req, None, 302, "Found", {}, "http://127.0.0.1/secret")

                res = fe_mod.fetch_url_evidence(url_ok, date_str="2026-12-23", evidence_root=ev_root, allow_local=True)
                self.assertEqual(res["fetch_status"], "ok")
                self.assertFalse(res["cache_hit"])
                facts = res["extracted_facts"]
                self.assertIn("CVE-2026-99001", facts["cves"])
                self.assertIn("9.8", facts["cvss_scores"])
                self.assertIn("https://github.com/example/poc-repo", facts["poc_links"])
                self.assertIn("https://github.com/advisories/GHSA-1234-5678-abcd", facts["advisory_links"])
                self.assertNotIn("https://github.com/advisories/GHSA-1234-5678-abcd", facts["poc_links"])
                self.assertFalse(any("twitter.com" in u or "jsdelivr" in u for u in facts["other_links"]))
                self.assertIn("evil-c2.example.net", facts["ioc_domains"])
                self.assertIn("a" * 64, facts["sha256"])

                # Corrupt gzip returns structured decode_error instead of crashing batch
                bad_gz = f"http://127.0.0.1:{port}/bad-gzip"
                gz_res = fe_mod.fetch_url_evidence(bad_gz, date_str="2026-12-23", evidence_root=ev_root, allow_local=True)
                self.assertEqual(gz_res["fetch_status"], "decode_error")

                # Same-day cache hit
                res2 = fe_mod.fetch_url_evidence(url_ok, date_str="2026-12-23", evidence_root=ev_root, allow_local=True)
                self.assertTrue(res2["cache_hit"])

                # Read by grep (+context) & section without truncation
                grep_out = fe_mod.read_evidence(res["evidence_id"], date_str="2026-12-23", grep_pattern="WidgetGW", context_lines=1, evidence_root=ev_root)
                self.assertEqual(grep_out["match_count"], 1)
                joined = "\n".join(grep_out["hunks"][0]["lines"])
                self.assertIn("Product | Affected | Fixed", joined)
                self.assertIn("WidgetGW | < 2.4.1 | 2.4.1", joined)

                sec_out = fe_mod.read_evidence(res["evidence_id"], date_str="2026-12-23", section_query="Affected Versions", evidence_root=ev_root)
                self.assertTrue(sec_out["found"])
                self.assertIn("[PoC Repository](https://github.com/example/poc-repo)", sec_out["content"])
                self.assertNotIn("Copyright 2026", sec_out["content"])
                self.assertNotIn("Login", sec_out["content"])

                # JS shell is flagged as blocked and not cached as ok
                url_js = f"http://127.0.0.1:{port}/blocked"
                blocked = fe_mod.fetch_url_evidence(url_js, date_str="2026-12-23", evidence_root=ev_root, allow_local=True)
                self.assertEqual(blocked["fetch_status"], "blocked_or_js_required")
                self.assertFalse((ev_root / "2026-12-23" / f"{blocked['evidence_id']}.txt").exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_intel_cli_and_streaming_ingest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            test_db = tmp_dir / "vulns.db"
            raw_dir = tmp_dir / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)

            old_db_path = db_mod.DB_PATH
            old_cli_db = cli_mod.DB_PATH
            old_cli_raw = cli_mod.RAW_DIR
            try:
                db_mod.DB_PATH = test_db
                cli_mod.DB_PATH = test_db
                cli_mod.RAW_DIR = raw_dir

                conn = db_mod.get_conn()
                long_summary = "Detailed English technical summary " + ("word " * 120) + "END_OF_SUMMARY"
                today = cli_mod._today_str()
                yesterday = "2026-12-22" if today != "2026-12-22" else "2026-12-21"

                # 1. Existing record updated today (overlap with updated queue + missing fields)
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        cve_id, title, vendor, product, severity, cvss, status, is_kev, poc_available,
                        affected_versions, summary, remediation, references_json, published_date,
                        first_seen_at, last_updated_at, has_recent_update
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        "CVE-2026-10001", "VendorA ProdA 漏洞", "VendorA", "ProdA", "CRITICAL", 9.8,
                        "EXPLOITED", 1, 0, "ProdA < 1.2\tline2", "中文概要", "升级到 1.2",
                        "[\"https://example.com/a\"]", yesterday, f"{yesterday}T08:00:00", f"{today}T07:00:00",
                    ),
                )
                # 2. Brand new record today missing fields & untranslated long summary
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        cve_id, title, vendor, product, severity, cvss, status, is_kev, poc_available,
                        affected_versions, summary, remediation, references_json, published_date,
                        first_seen_at, last_updated_at, has_recent_update
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        "CVE-2026-10002", "VendorB ProdB 漏洞", "VendorB", "ProdB", "CRITICAL", 9.5,
                        "NEW", 0, 1, "ProdB < 3.0\nProdB 3.1.x (only 1)", long_summary, "升级到 3.2",
                        "[\"https://example.com/b\"]", today, f"{today}T07:00:00", f"{today}T07:00:00",
                    ),
                )
                conn.execute(
                    "INSERT INTO timeline (cve_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("CVE-2026-10001", today, "UPDATE", "English TL Title", "English TL detail", "https://example.com/a", f"{today}T07:00:00"),
                )
                conn.commit()
                conn.close()

                # Write raw feeds file for --raw-field check
                (raw_dir / f"feeds_{today}.json").write_text(
                    json.dumps({
                        "vulnerabilities": [{
                            "cve_id": "CVE-2026-10002",
                            "description": "RAW_FULL_DESCRIPTION",
                            "affected_versions": "RAW_VERSIONS",
                            "huge_blob": "X" * 5000,
                        }]
                    }),
                    encoding="utf-8",
                )

                # Verify translate queue does NOT truncate long summary
                ro = cli_mod._connect_ro()
                qa = cli_mod._collect_qa_issues(ro)
                tr = cli_mod._queue_translate(qa, "vuln", 0, 10)
                self.assertEqual(tr["vuln_total"], 1)
                self.assertTrue(tr["vuln_items"][0]["summary"].endswith("END_OF_SUMMARY"))

                # Verify enrich queue marks in_updated_queue & excludes updated
                rows = ro.execute("SELECT * FROM vulnerabilities").fetchall()
                upd_set = {r["cve_id"] for r in cli_mod._updated_rows_for_date(ro, today, scope="today")}
                en_all = cli_mod._queue_enrich(rows, today, "today", "kev,poc,crit95,crit90", 0, 10, upd_set, exclude_updated=False)
                self.assertEqual(en_all["total"], 2)
                by_id = {it["cve_id"]: it for it in en_all["items"]}
                self.assertTrue(by_id["CVE-2026-10001"]["in_updated_queue"])
                self.assertFalse(by_id["CVE-2026-10002"]["in_updated_queue"])

                en_excl = cli_mod._queue_enrich(rows, today, "today", "kev,poc,crit95,crit90", 0, 10, upd_set, exclude_updated=True)
                self.assertEqual(en_excl["total"], 1)
                self.assertEqual(en_excl["excluded_updated_count"], 1)
                self.assertEqual(en_excl["items"][0]["cve_id"], "CVE-2026-10002")
                ro.close()

                # Verify show --raw-field returns only requested field without huge_blob
                buf = io.StringIO()
                args_show = cli_mod.build_parser().parse_args(["show", "CVE-2026-10002", "--raw-field", "description"])
                with contextlib.redirect_stdout(buf):
                    cli_mod.cmd_show(args_show)
                show_payload = json.loads(buf.getvalue())
                self.assertEqual(show_payload["items"][0]["raw_fields"], {"description": "RAW_FULL_DESCRIPTION"})
                self.assertNotIn("huge_blob", buf.getvalue())

                # Verify staging dir JSONL loading + field-level lossless merge + timeline patch
                staging_dir = tmp_dir / "staging" / today
                staging_dir.mkdir(parents=True, exist_ok=True)
                (staging_dir / "01_enrich.jsonl").write_text(
                    json.dumps({"cve_id": "CVE-2026-10002", "affected_versions": "ProdB < 3.2", "references": ["https://ref1"]}) + "\n",
                    encoding="utf-8",
                )
                (staging_dir / "02_translate.jsonl").write_text(
                    json.dumps({"cve_id": "CVE-2026-10002", "summary": "中文技术摘要", "references": ["https://ref2"]}) + "\n"
                    + json.dumps({"id": 1, "title": "中文进展标题", "detail": "中文进展详情"}) + "\n",
                    encoding="utf-8",
                )
                vulns, tl_patches, files = ingest_mod.load_intel_sources(staging_dir)
                self.assertEqual(files, ["01_enrich.jsonl", "02_translate.jsonl"])
                self.assertEqual(len(vulns), 2)
                self.assertEqual(len(tl_patches), 1)

                merged = ingest_mod.merge_intel_records(vulns)
                self.assertEqual(len(merged), 1)
                self.assertEqual(merged[0]["affected_versions"], "ProdB < 3.2")
                self.assertEqual(merged[0]["summary"], "中文技术摘要")
                self.assertEqual(merged[0]["references"], ["https://ref1", "https://ref2"])

                # Apply timeline patches cleanly
                pt_res = cli_mod.apply_timeline_patches(tl_patches)
                self.assertEqual(pt_res["updated"], 1)

                # Verify export_merged_daily preserves prior entries on second run
                export_file = tmp_dir / f"daily_{today}.json"
                ingest_mod.export_merged_daily([merged[0]], export_file)
                ingest_mod.export_merged_daily([{"cve_id": "CVE-2026-10002", "mitigation": "临时隔离"}], export_file)
                final_daily = json.loads(export_file.read_text(encoding="utf-8"))
                self.assertEqual(final_daily["vulnerabilities"][0]["summary"], "中文技术摘要")
                self.assertEqual(final_daily["vulnerabilities"][0]["mitigation"], "临时隔离")

                # Verify --no-build + --publish guard
                with self.assertRaises(ValueError):
                    ingest_mod.ingest_file(staging_dir, "test", publish=True, no_build=True)

                # Verify multi-file new + enriched merges Chinese title into daily report cleanly
                old_rep = ingest_mod.REPORTS_DIR
                old_out = ingest_mod.OUTBOX_DIR
                old_stg = ingest_mod.STAGING_ROOT
                try:
                    ingest_mod.REPORTS_DIR = tmp_dir / "reports"
                    ingest_mod.OUTBOX_DIR = tmp_dir / "outbox"
                    ingest_mod.STAGING_ROOT = tmp_dir / "staging"
                    multi_dir = tmp_dir / "staging_multi"
                    multi_dir.mkdir(parents=True, exist_ok=True)
                    (multi_dir / "01_new.jsonl").write_text(
                        json.dumps({
                            "cve_id": "CVE-2026-10003",
                            "title": "English Unpatched Title",
                            "vendor": "VendorC",
                            "product": "ProdC",
                            "cvss": 9.8,
                            "summary": "English summary",
                            "remediation": "Upgrade",
                        }) + "\n",
                        encoding="utf-8",
                    )
                    (multi_dir / "02_zh.jsonl").write_text(
                        json.dumps({
                            "cve_id": "CVE-2026-10003",
                            "title": "VendorC ProdC 远程代码执行漏洞",
                            "summary": "中文摘要",
                            "remediation": "升级修复",
                        }) + "\n",
                        encoding="utf-8",
                    )
                    with contextlib.redirect_stdout(io.StringIO()):
                        ingest_mod.ingest_file(multi_dir, "test-multi", no_build=True)
                    report_text = (ingest_mod.REPORTS_DIR / f"{today}.md").read_text(encoding="utf-8")
                    self.assertIn("VendorC ProdC 远程代码执行漏洞", report_text)
                    self.assertNotIn("English Unpatched Title", report_text)
                finally:
                    ingest_mod.REPORTS_DIR = old_rep
                    ingest_mod.OUTBOX_DIR = old_out
                    ingest_mod.STAGING_ROOT = old_stg
            finally:
                db_mod.DB_PATH = old_db_path
                cli_mod.DB_PATH = old_cli_db
                cli_mod.RAW_DIR = old_cli_raw

    def test_refinements_shell_noise_ghsa_and_cveorg(self) -> None:
        # 1. Verify shell container stripping preserves real advisory metadata while dropping header/share/sidebar
        html_shell = """<html><body>
          <div class="position-relative header-wrapper js-header-wrapper"><a href="https://github.com/login">Sign in</a></div>
          <input type="search" role="search" placeholder="Search...">
          <main>
            <div class="markdown-body">
              <h1>Advisory Title</h1>
              <p>CVSS 3.1 Flaws Scoring 9.8 and CVSS v3.1 Base Score: 9.8</p>
              <p>Patch commit <a href="https://github.com/org/repo/commit/abc123">fix</a> and <a href="https://github.com/org/repo/security/advisories/GHSA-aaaa-bbbb-cccc">GHSA</a></p>
              <p>Artifact: malicious-script.html and code job.workflowpayload and IOC evil-c2[.]bad[.]net</p>
            </div>
            <div class="discussion-sidebar-item">CVE-2026-88888</div>
          </main>
          <div class="float-share cf"><a href="https://twitter.com/share">Tweet</a></div>
          <div class="pop-sidebar"><a href="https://thehackernews.com/2026/12/unrelated.html">Top Story</a></div>
        </body></html>"""
        parser = fe_mod.LosslessTextHTMLParser("https://github.com/org/repo")
        parser.feed(html_shell)
        parser.close()
        _, body, _, links, _ = parser.get_result()
        self.assertIn("CVE-2026-88888", body)
        self.assertNotIn("Sign in", body)
        self.assertNotIn("Top Story", body)
        facts = fe_mod.extract_hard_facts(body, page_links=links)
        self.assertEqual(facts["cvss_scores"], ["9.8"])
        self.assertIn("https://github.com/org/repo/security/advisories/GHSA-aaaa-bbbb-cccc", facts["advisory_links"])
        self.assertIn("https://github.com/org/repo/commit/abc123", facts["poc_links"])
        self.assertFalse(any("login" in u or "unrelated.html" in u for u in facts["advisory_links"] + facts["poc_links"] + facts["other_links"]))
        self.assertEqual(facts["ioc_domains"], ["evil-c2.bad.net"])

        # 2. Verify www.cve.org rewrite target
        api_url, via = fe_mod._resolve_fetch_target("https://www.cve.org/CVERecord?id=CVE-2026-140452")
        self.assertEqual(api_url, "https://cveawg.mitre.org/api/cve/CVE-2026-140452")
        self.assertEqual(via, "cveawg_api")

        # 3. Verify clue GHSA extraction + weak generic-only signal filtering
        db_ids = {"GHSA-H42G-X9F9-RGVR"}
        act_tracked, untracked, tracked = cli_mod._eval_clue(
            {"title": "W3C advisory GHSA-H42G-X9F9-RGVR", "signal_keywords": ["flaw"]}, db_ids
        )
        self.assertFalse(act_tracked)
        self.assertEqual(untracked, [])
        self.assertEqual(tracked, ["GHSA-H42G-X9F9-RGVR"])

        act_noise, _, _ = cli_mod._eval_clue(
            {"title": "MopMonk Security LLM Lifts Score", "signal_keywords": ["vulnerability"]}, db_ids
        )
        self.assertFalse(act_noise)

        act_strong, _, _ = cli_mod._eval_clue(
            {"title": "Zero-day exploit observed", "signal_keywords": ["flaw"]}, db_ids
        )
        self.assertTrue(act_strong)


if __name__ == "__main__":
    unittest.main(verbosity=2)
