# Browser MCP Plugin (`browser-mcp`)

Connects Antigravity (`agy`) on `daybreak` and `eclipse` to the persistent headful Chromium + `@playwright/mcp` service (`mcp-browser`) in `/srv/mcp` on `daybreak` behind `mcp-gateway` (`:8800/browser/mcp`), backed by `/srv/mcp/data/browser-profile` and a Tailscale-only live noVNC session (`http://100.81.76.81:8801/vnc.html?autoconnect=1`).
