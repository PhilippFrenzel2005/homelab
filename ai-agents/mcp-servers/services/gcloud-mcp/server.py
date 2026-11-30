#!/usr/bin/env python3
"""Streamable HTTP gateway for Google's official Google Cloud MCP servers."""

import json
import os
import subprocess
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.client.transports import StdioTransport

CLOUDSDK_CONFIG = os.environ.get("CLOUDSDK_CONFIG", "/data/gcloud")
CHILD_ENV = {
    **os.environ,
    "CLOUDSDK_CONFIG": CLOUDSDK_CONFIG,
    "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
    "NO_UPDATE_NOTIFIER": "1",
}

mcp = FastMCP(name="GoogleCloudMCP")


@mcp.tool
def gcloud_auth_status() -> str:
    """Inspect active gcloud CLI accounts, configured project/region, and Application Default Credentials (ADC) status."""
    Path(CLOUDSDK_CONFIG).mkdir(parents=True, exist_ok=True)
    accounts = []
    config = {}
    errors = []

    try:
        res = subprocess.run(
            ["gcloud", "auth", "list", "--format=json"],
            capture_output=True,
            text=True,
            timeout=15,
            env=CHILD_ENV,
        )
        if res.returncode == 0 and res.stdout.strip():
            accounts = json.loads(res.stdout)
        elif res.stderr.strip():
            errors.append(res.stderr.strip())
    except Exception as exc:
        errors.append(f"auth list error: {exc}")

    try:
        res = subprocess.run(
            ["gcloud", "config", "list", "--format=json"],
            capture_output=True,
            text=True,
            timeout=15,
            env=CHILD_ENV,
        )
        if res.returncode == 0 and res.stdout.strip():
            config = json.loads(res.stdout)
    except Exception as exc:
        errors.append(f"config list error: {exc}")

    adc_path = Path(CLOUDSDK_CONFIG) / "application_default_credentials.json"
    active_accounts = [a.get("account") for a in accounts if a.get("status") == "ACTIVE"]

    return json.dumps(
        {
            "authenticated": bool(active_accounts),
            "active_account": active_accounts[0] if active_accounts else None,
            "all_accounts": [a.get("account") for a in accounts],
            "adc_configured": adc_path.is_file(),
            "core_project": config.get("core", {}).get("project"),
            "compute_region": config.get("compute", {}).get("region"),
            "errors": errors,
        },
        indent=2,
    )


def _mount_stdio(binary: str, prefix: str | None = None) -> None:
    transport = StdioTransport(
        command=binary,
        args=[],
        env=CHILD_ENV,
        keep_alive=True,
    )
    proxy = FastMCP.as_proxy(transport, name=binary)
    if prefix:
        mcp.mount(proxy, prefix=prefix)
    else:
        mcp.mount(proxy)


_mount_stdio("gcloud-mcp")
_mount_stdio("observability-mcp", prefix="obs")
_mount_stdio("storage-mcp", prefix="gcs")
_mount_stdio("cloud-run-mcp", prefix="cloudrun")


if __name__ == "__main__":
    Path(CLOUDSDK_CONFIG).mkdir(parents=True, exist_ok=True)
    mcp.run(
        transport="streamable-http",
        host="0.0.0.0",
        port=8000,
        path="/mcp",
        show_banner=False,
    )
