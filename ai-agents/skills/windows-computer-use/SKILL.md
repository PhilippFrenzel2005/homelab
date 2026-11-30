---
name: windows-computer-use
description: >-
  Control Philipp's Windows machine (desktop-6o5dhbs, Tailscale 100.87.236.76) via GUI computer use
  and launch the dedicated Project Chrome profile through /srv/mcp gateway (/windows/mcp) on daybreak.
---

# Windows Computer Use (`desktop-6o5dhbs`)

Routes from `agy` on `daybreak` -> `mcp-gateway` (`http://127.0.0.1:8800/windows/mcp`) -> Windows Tailscale IP (`http://100.87.236.76:8765/mcp`) with Bearer auth and a Tailscale-only Windows Firewall rule allowing only `100.81.76.81`.

## Core Workflow

1. Always call `desktop_screenshot` or `desktop_list_windows` before clicking or typing so coordinates and active window focus are grounded in real state.
2. Remember `desktop_screenshot` returns both native `screen_width`/`screen_height` and scaled `image_width`/`image_height` — convert image coordinates back to native screen pixels before calling `desktop_click`.
3. Use `desktop_launch_project_chrome` to open the isolated Project Chrome profile (`%LOCALAPPDATA%\Google\Chrome\ProjectHub`) without touching personal Chrome.
4. Safety: PyAutoGUI fail-safe is enabled (user can slam the mouse to `(0, 0)` at any time to abort). Never solve CAPTCHAs or bypass authentication/2FA prompts; hand off to the user.
