#!/usr/bin/env python3
"""Safely validates, commits, and pushes daily data/dashboard artifacts to GitHub using a strict path whitelist."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "vulns.db"
DASHBOARD_DIR = BASE_DIR / "dashboard"

DEFAULT_REMOTE = os.environ.get("VULN_TRACKER_GIT_REMOTE", "origin")
DEFAULT_BRANCH = os.environ.get("VULN_TRACKER_GIT_BRANCH", "main")

EXACT_ALLOWED_PATHS = frozenset({
    "data/vulns.db",
    "outbox/telegram_msg.txt",
    "dashboard/data.js",
    "dashboard/vulns.json",
    "dashboard/recent.json",
    "dashboard/search_index.json",
    "dashboard/index_standalone.html",
})

ALLOWED_PATH_PATTERNS = (
    re.compile(r"^data/daily_\d{4}-\d{2}-\d{2}(?:_[A-Za-z0-9_-]+)?\.json$"),
    re.compile(r"^data/raw/(?:feeds|news_clues)_\d{4}-\d{2}-\d{2}\.json$"),
    re.compile(r"^reports/\d{4}-\d{2}-\d{2}\.md$"),
    re.compile(r"^dashboard/archive/(?:index|\d{4}-\d{2}|unknown)\.json$"),
)

REQUIRED_JSON_FILES = (
    "dashboard/vulns.json",
    "dashboard/recent.json",
    "dashboard/search_index.json",
    "dashboard/archive/index.json",
)

REQUIRED_HTML_FILES = (
    "dashboard/index_standalone.html",
)

_BAD_VER_RE = re.compile(
    r"(?:^|\s)0[ \t]*<|(?<![>=,\s])[ \t]+\d+\.\d+[^\s；;,]*[ \t]*<[ \t]*\S+|n/a\s*n/a",
    re.I,
)


def is_allowed_data_path(rel_path: str) -> bool:
    """Return True only when rel_path matches the strict daily-data whitelist."""
    norm = str(rel_path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/") or ".." in norm.split("/"):
        return False
    if norm in EXACT_ALLOWED_PATHS:
        return True
    return any(pat.match(norm) for pat in ALLOWED_PATH_PATTERNS)


def _has_zh(text: str | None) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in (text or ""))


def validate_release_artifacts(base_dir: Path = BASE_DIR) -> dict:
    """Enforce zero-exception DB QA and JSON/HTML artifact integrity before auto-push."""
    db_file = base_dir / "data" / "vulns.db"
    if not db_file.is_file() or db_file.stat().st_size == 0:
        raise RuntimeError(f"Missing or empty database: {db_file}")

    conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
        tl_rows = conn.execute("SELECT id, cve_id, title, detail FROM timeline").fetchall()
    finally:
        conn.close()

    if not rows:
        raise RuntimeError("Database contains zero vulnerabilities; aborting push.")

    bad_ver = [
        r["cve_id"]
        for r in rows
        if _BAD_VER_RE.search(r["affected_versions"] or "")
    ]
    bad_meta = [
        r["cve_id"]
        for r in rows
        if not (r["vendor"] or "").strip()
        or not (r["product"] or "").strip()
        or (r["vendor"] or "").lower() == "n/a"
        or (r["product"] or "").lower() == "n/a"
    ]
    en_vuln = [
        (r["cve_id"], field)
        for r in rows
        for field in ("title", "summary", "remediation")
        if (r[field] or "").strip() and not _has_zh(r[field])
    ]
    en_tl = [
        r["id"]
        for r in tl_rows
        if ((r["title"] or "").strip() and not _has_zh(r["title"]))
        or ((r["detail"] or "").strip() and not _has_zh(r["detail"]))
    ]
    if bad_ver or bad_meta or en_vuln or en_tl:
        raise RuntimeError(
            f"QA gate failed: BAD_VER={len(bad_ver)} ({bad_ver[:5]}), "
            f"BAD_META={len(bad_meta)} ({bad_meta[:5]}), "
            f"EN_VULN={len(en_vuln)} ({en_vuln[:5]}), "
            f"EN_TL={len(en_tl)} ({en_tl[:5]})"
        )

    for rel in REQUIRED_JSON_FILES:
        path = base_dir / rel
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty JSON artifact: {rel}")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not payload.get("generated_at"):
            raise RuntimeError(f"Invalid JSON structure or missing generated_at in: {rel}")
        if rel == "dashboard/vulns.json" and not payload.get("vulnerabilities"):
            raise RuntimeError("dashboard/vulns.json contains zero active vulnerabilities; aborting push.")

    for rel in REQUIRED_HTML_FILES:
        path = base_dir / rel
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty HTML artifact: {rel}")

    return {
        "total_vulnerabilities": len(rows),
        "total_timeline": len(tl_rows),
        "bad_ver": 0,
        "bad_meta": 0,
        "en_vuln": 0,
        "en_tl": 0,
    }


def _run_git(args: list[str], cwd: Path = BASE_DIR, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"git {' '.join(args)} failed (exit {proc.returncode}): {detail}")
    return proc


def _parse_porcelain_z(raw: str) -> list[str]:
    """Extract affected repo-relative paths from `git status --porcelain=v1 -z -uall`."""
    tokens = raw.split("\0")
    paths: list[str] = []
    i = 0
    while i < len(tokens):
        entry = tokens[i]
        i += 1
        if len(entry) < 4:
            continue
        status = entry[:2]
        path = entry[3:]
        if path:
            paths.append(path)
        if "R" in status or "C" in status:
            if i < len(tokens) and tokens[i]:
                paths.append(tokens[i])
            i += 1
    return list(dict.fromkeys(paths))


def publish_daily_data(
    base_dir: Path = BASE_DIR,
    remote: str = DEFAULT_REMOTE,
    branch: str = DEFAULT_BRANCH,
    commit_message: str | None = None,
    dry_run: bool = False,
    push: bool = True,
) -> dict:
    """Validate artifacts, stage only whitelisted data files, commit, and push cleanly."""
    qa = validate_release_artifacts(base_dir=base_dir)

    cur_branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=base_dir).stdout.strip()
    if cur_branch != branch:
        raise RuntimeError(
            f"Refusing automated push on branch '{cur_branch}' (expected '{branch}')."
        )

    pre_staged_raw = _run_git(["diff", "--cached", "--name-only", "-z"], cwd=base_dir).stdout
    pre_staged = [p for p in pre_staged_raw.split("\0") if p]
    disallowed_staged = [p for p in pre_staged if not is_allowed_data_path(p)]
    if disallowed_staged:
        raise RuntimeError(
            "Refusing automated data commit because non-whitelisted files are already staged: "
            + ", ".join(disallowed_staged)
        )

    status_raw = _run_git(["status", "--porcelain=v1", "-z", "-uall"], cwd=base_dir).stdout
    changed_paths = _parse_porcelain_z(status_raw)
    allowed_changes = [p for p in changed_paths if is_allowed_data_path(p)]
    ignored_changes = [p for p in changed_paths if not is_allowed_data_path(p)]

    if not allowed_changes:
        return {
            "status": "skipped",
            "reason": "no whitelisted data changes",
            "qa": qa,
            "committed_files": [],
            "ignored_non_data_files": ignored_changes,
            "pushed": False,
        }

    today = datetime.now().strftime("%Y-%m-%d")
    msg = commit_message or f"[daily-intel] Update {today} vulnerability data and dashboard"

    if dry_run:
        return {
            "status": "dry_run",
            "qa": qa,
            "branch": branch,
            "remote": remote,
            "commit_message": msg,
            "committed_files": allowed_changes,
            "ignored_non_data_files": ignored_changes,
            "pushed": False,
        }

    _run_git(["add", "-A", "--", *allowed_changes], cwd=base_dir)

    staged_after_raw = _run_git(["diff", "--cached", "--name-only", "-z"], cwd=base_dir).stdout
    staged_after = [p for p in staged_after_raw.split("\0") if p]
    bad_after = [p for p in staged_after if not is_allowed_data_path(p)]
    if bad_after:
        raise RuntimeError(
            "Safety abort: non-whitelisted files detected in git index: " + ", ".join(bad_after)
        )

    if not staged_after:
        return {
            "status": "skipped",
            "reason": "no staged diff after whitelist add",
            "qa": qa,
            "committed_files": [],
            "ignored_non_data_files": ignored_changes,
            "pushed": False,
        }

    _run_git(["commit", "-m", msg], cwd=base_dir)
    commit_sha = _run_git(["rev-parse", "--short", "HEAD"], cwd=base_dir).stdout.strip()

    pushed = False
    if push:
        _run_git(["fetch", remote, branch], cwd=base_dir)
        remote_ref = f"{remote}/{branch}"
        anc = _run_git(["merge-base", "--is-ancestor", remote_ref, "HEAD"], cwd=base_dir, check=False)
        if anc.returncode != 0:
            raise RuntimeError(
                f"Local branch '{branch}' has diverged from '{remote_ref}'. "
                f"Commit {commit_sha} was created locally; resolve manually before pushing."
            )
        _run_git(["push", remote, branch], cwd=base_dir)
        pushed = True

    return {
        "status": "published" if pushed else "committed",
        "qa": qa,
        "branch": branch,
        "remote": remote,
        "commit_sha": commit_sha,
        "commit_message": msg,
        "committed_files": staged_after,
        "ignored_non_data_files": ignored_changes,
        "pushed": pushed,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate QA gate, stage only whitelisted daily data/dashboard files, commit, and push to GitHub."
    )
    parser.add_argument("--remote", default=DEFAULT_REMOTE, help="Git remote name (default: origin)")
    parser.add_argument("--branch", default=DEFAULT_BRANCH, help="Expected git branch (default: main)")
    parser.add_argument("--message", default=None, help="Custom commit message")
    parser.add_argument("--no-push", action="store_true", help="Commit only without pushing to remote")
    parser.add_argument("--dry-run", action="store_true", help="Run QA gate and list target files without committing")
    args = parser.parse_args()

    try:
        result = publish_daily_data(
            remote=args.remote,
            branch=args.branch,
            commit_message=args.message,
            dry_run=args.dry_run,
            push=not args.no_push,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
