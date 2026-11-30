#!/usr/bin/env python3
"""Programmatically build a 0600 rclone Google Drive config from an authorized OAuth JSON file.

Reads OAuth credentials from disk without printing any secrets to stdout or logs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

DEFAULT_OAUTH_JSON = "/srv/mcp/data/gworkspace/philippfrenzel2005@gmail.com.json"
DEFAULT_RCLONE_CONF = "/root/.config/rclone/rclone.conf"


def normalize_rfc3339(expiry: str) -> str:
    """Ensure expiry timestamp carries an RFC3339 timezone designator for Go/rclone."""
    expiry = expiry.strip()
    if expiry and not expiry.endswith("Z") and "+" not in expiry[10:]:
        return f"{expiry}Z"
    return expiry


def build_rclone_conf(
    oauth_json_path: Path, out_path: Path, remote_name: str = "gdrive"
) -> None:
    cred = json.loads(oauth_json_path.read_text(encoding="utf-8"))
    token_obj = {
        "access_token": cred["token"],
        "token_type": "Bearer",
        "refresh_token": cred["refresh_token"],
        "expiry": normalize_rfc3339(str(cred.get("expiry", ""))),
    }

    out_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(out_path.parent, 0o700)

    content = (
        f"[{remote_name}]\n"
        "type = drive\n"
        "scope = drive\n"
        f"client_id = {cred['client_id']}\n"
        f"client_secret = {cred['client_secret']}\n"
        f"token = {json.dumps(token_obj, separators=(',', ':'))}\n"
    )

    fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(out_path, 0o600)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate 0600 rclone.conf from Google OAuth JSON."
    )
    parser.add_argument("--oauth-json", type=Path, default=Path(DEFAULT_OAUTH_JSON))
    parser.add_argument("--out", type=Path, default=Path(DEFAULT_RCLONE_CONF))
    parser.add_argument("--remote", type=str, default="gdrive")
    args = parser.parse_args()

    build_rclone_conf(args.oauth_json, args.out, args.remote)
    mode = oct(args.out.stat().st_mode & 0o777)
    print(f"Configured [{args.remote}] at {args.out} (mode {mode})")


if __name__ == "__main__":
    main()
