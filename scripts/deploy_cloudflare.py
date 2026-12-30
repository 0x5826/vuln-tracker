#!/usr/bin/env python3
"""Deploys dashboard/index.html and static JSON shards to Cloudflare via `cf deploy --prebuilt`."""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HTML_PATH = BASE_DIR / "dashboard" / "index.html"
DEFAULT_PROJECT_NAME = "vuln-tracker"
DEFAULT_DOMAIN = "vuln-tracker.seckv.com"
DEFAULT_COMPATIBILITY_DATE = "2026-12-15"


def find_cf_binary() -> str:
    """Locate the `cf` CLI binary, including nvm installations outside minimal cron PATHs."""
    for name in ("cf", "cloudflare"):
        found = shutil.which(name)
        if found:
            return found

    home = Path.home()
    candidates = sorted(
        glob.glob(str(home / ".nvm" / "versions" / "node" / "*" / "bin" / "cf")),
        reverse=True,
    )
    candidates.extend(["/opt/homebrew/bin/cf", "/usr/local/bin/cf"])
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path

    raise FileNotFoundError(
        "Cloudflare CLI (`cf`) not found in PATH or standard locations. "
        "Install with `npm install --global cf` and sign in with `cf auth login`."
    )


def stage_prebuilt_output(
    staging_root: Path,
    html_path: Path,
    project_name: str,
    domain: str,
    compatibility_date: str,
) -> Path:
    """Build a v1 Build Output Specification tree containing index.html for static assets deployment."""
    v1_dir = staging_root / ".cloudflare" / "output" / "v1"
    worker_dir = v1_dir / "workers" / "default"
    assets_dir = worker_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    root_config: dict = {"buildContext": {"isPreview": False}}
    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    if account_id:
        root_config["settings"] = {"accountId": account_id}

    (v1_dir / "config.json").write_text(
        json.dumps(root_config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    worker_config = {
        "name": project_name,
        "compatibilityDate": compatibility_date,
        "domains": [domain] if domain else [],
        "assets": {
            "htmlHandling": "auto-trailing-slash",
            "notFoundHandling": "404-page",
        },
    }
    (worker_dir / "worker.config.json").write_text(
        json.dumps(worker_config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    shutil.copyfile(html_path, assets_dir / "index.html")
    for json_name in ("vulns.json", "recent.json", "search_index.json"):
        src = html_path.parent / json_name
        if src.is_file():
            shutil.copyfile(src, assets_dir / json_name)
    archive_dir = html_path.parent / "archive"
    if archive_dir.is_dir():
        shutil.copytree(archive_dir, assets_dir / "archive", dirs_exist_ok=True)
    return staging_root


def deploy_standalone_dashboard(
    html_path: Path = DEFAULT_HTML_PATH,
    project_name: str = DEFAULT_PROJECT_NAME,
    domain: str = DEFAULT_DOMAIN,
    compatibility_date: str = DEFAULT_COMPATIBILITY_DATE,
    dry_run: bool = False,
    quiet: bool = False,
) -> None:
    """Package dashboard/index_standalone.html as index.html and deploy via `cf deploy --prebuilt`."""
    if not html_path.is_file() or html_path.stat().st_size == 0:
        raise FileNotFoundError(
            f"Standalone dashboard not found or empty: {html_path}. "
            "Run `python3 scripts/build_dashboard.py` first."
        )

    cf_bin = find_cf_binary()
    env = os.environ.copy()
    env.setdefault("HOME", str(Path.home()))
    # Ensure Node binary directory alongside `cf` is on PATH when invoked from cron/non-login shells
    cf_dir = str(Path(cf_bin).parent)
    if cf_dir not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = cf_dir + os.pathsep + env.get("PATH", "")

    with tempfile.TemporaryDirectory(prefix="vuln-tracker-cf-") as tmpdir:
        staging_root = stage_prebuilt_output(
            Path(tmpdir),
            html_path=html_path,
            project_name=project_name,
            domain=domain,
            compatibility_date=compatibility_date,
        )
        cmd = [cf_bin, "deploy", "--prebuilt"]
        if dry_run:
            cmd.append("--dry-run")
        if quiet:
            cmd.append("--quiet")

        result = subprocess.run(cmd, cwd=staging_root, env=env, check=False)
        if result.returncode != 0:
            raise RuntimeError(
                f"Cloudflare deployment failed with exit code {result.returncode}. "
                "Verify `cf auth whoami` is authenticated or CLOUDFLARE_API_TOKEN is valid."
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Publish dashboard/index_standalone.html to Cloudflare via `cf deploy --prebuilt`."
    )
    parser.add_argument("--html", type=Path, default=DEFAULT_HTML_PATH, help="Path to standalone HTML file")
    parser.add_argument("--name", default=DEFAULT_PROJECT_NAME, help="Cloudflare Worker/Pages-on-Workers project name")
    parser.add_argument("--domain", default=DEFAULT_DOMAIN, help="Custom domain to bind")
    parser.add_argument("--dry-run", action="store_true", help="Validate build output without uploading")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress non-essential cf CLI output")
    args = parser.parse_args()

    deploy_standalone_dashboard(
        html_path=args.html,
        project_name=args.name,
        domain=args.domain,
        dry_run=args.dry_run,
        quiet=args.quiet,
    )
    if not args.dry_run:
        print(f"Published {args.html} to https://{args.domain}/ (project: {args.name})")


if __name__ == "__main__":
    main()
