#!/usr/bin/env python3
"""Streamable HTTP wrapper around googlecolab/colab-mcp with dual-stack port & shielded proxy fixes."""

import asyncio
import contextlib
import json
import logging
import urllib.request

from fastmcp import FastMCP
import websockets
from websockets.typing import Subprotocol
import colab_mcp.session as colab_session
from colab_mcp import init_logger
from colab_mcp.session import ColabProxyClient, ColabSessionProxy
from colab_mcp.websocket_server import ColabWebSocketServer

colab_session.UI_CONNECTION_TIMEOUT = 170.0


async def _fixed_ws_aenter(self: ColabWebSocketServer) -> ColabWebSocketServer:
    fixed_port = 38455
    self._server = await websockets.serve(
        self._connection_handler,
        host=self.host,
        port=fixed_port,
        subprotocols=[Subprotocol("mcp")],
        origins=self.allowed_origins,
        process_request=self._validate_authorization,
    )
    self.port = fixed_port
    logging.info(f"Starting WebSocket server on ws://{self.host}:{self.port}")
    return self


ColabWebSocketServer.__aenter__ = _fixed_ws_aenter


async def _shielded_await_proxy_connection(self: ColabProxyClient) -> None:
    if self._start_task is None or (self._start_task.done() and self.proxy_mcp_client is None):
        self._start_task = asyncio.create_task(self._start_proxy_client())
    with contextlib.suppress(asyncio.TimeoutError):
        await asyncio.wait_for(
            self.wss.connection_live.wait(),
            timeout=colab_session.UI_CONNECTION_TIMEOUT,
        )
        await asyncio.wait_for(
            asyncio.shield(self._start_task),
            timeout=30.0,
        )


ColabProxyClient.await_proxy_connection = _shielded_await_proxy_connection

mcp = FastMCP(name="ColabMCP")


@mcp.tool
def colab_browser_status() -> str:
    """Inspect active tabs in daybreak's headless Chromium browser (checks if Google sign-in or Colab approval is needed)."""
    try:
        with urllib.request.urlopen("http://127.0.0.1:9222/json/list", timeout=3) as resp:
            items = json.loads(resp.read().decode("utf-8"))
        pages = [
            {"title": it.get("title", ""), "url": it.get("url", "")}
            for it in items
            if it.get("type") == "page"
        ]
        needs_auth = any(
            "accounts.google.com" in p["url"] and "oauth/error" not in p["url"]
            for p in pages
        )
        return json.dumps(
            {
                "chromium_running": True,
                "needs_google_signin": needs_auth,
                "novnc_url": "http://192.168.178.129:8801/vnc.html?autoconnect=1",
                "open_tabs": pages,
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"chromium_running": False, "error": str(exc)}, indent=2)


async def main_async() -> None:
    init_logger("/data/logs")
    session_mcp = ColabSessionProxy()
    await session_mcp.start_proxy_server()
    mcp.mount(session_mcp.proxy_server)
    for middleware in session_mcp.middleware:
        mcp.add_middleware(middleware)
    try:
        await mcp.run_async(
            transport="streamable-http",
            host="0.0.0.0",
            port=8000,
            path="/mcp",
            show_banner=False,
        )
    finally:
        await session_mcp.cleanup()


if __name__ == "__main__":
    asyncio.run(main_async())
