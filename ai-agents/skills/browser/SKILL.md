---
name: browser
description: >-
  Interact with live web applications, Homelab SOC dashboards, and external portals (such as
  Porkbun DNS) using the persistent headful Chromium Playwright MCP (`browser-mcp`) on daybreak,
  shared with the user's Tailscale-only noVNC session. Activate this skill whenever the user wants
  browser-based UI verification, web debugging, authenticated web workflows, or human-in-the-loop
  login/2FA handoffs.
---

# Persistent Shared Browser MCP (`browser-mcp` on `daybreak`)

`mcp-browser` runs inside `/srv/mcp` on `daybreak` behind `mcp-gateway` (`http://127.0.0.1:8800/browser/mcp` on `daybreak`, `http://192.168.178.129:8800/browser/mcp` on `eclipse`). Inside the container, `@playwright/mcp` attaches over CDP (`127.0.0.1:9222`) with `--shared-browser-context` to a live headful Chromium instance on `Xvfb :99` (`1440x900x24`) backed by `/srv/mcp/data/browser-profile`.

Cookies, localStorage, and authenticated sessions persist across MCP calls and container restarts, and the user sees the **exact same live browser tabs** over Tailscale noVNC.

## Tooling Overview

1. **Eager Core Tools (OpenCode-equivalent workflow):**
   - `browser_navigate`: Open a URL in the active tab (self-signed internal certs like `https://100.81.76.81:8443` and external sites like `https://porkbun.com` both work cleanly).
   - `browser_snapshot`: Capture the structured accessibility tree with element `ref` IDs — **always prefer `browser_snapshot` before clicking or typing** so you target exact accessible `ref`s rather than guessing selectors.
   - `browser_click`, `browser_type`, `browser_fill_form`: Interact with buttons, links, inputs, and multi-field forms using `element` descriptions and `ref` values from the latest `browser_snapshot`.
   - `browser_wait_for`: Wait for text to appear/disappear or a short settle time on async SPAs.
   - `browser_tabs`: List, select, create, or close tabs in the shared Chromium window (`action: "list" | "new" | "select" | "close"`).
   - `browser_take_screenshot`: Capture visual viewport/full-page PNGs when layout or visual rendering matters.
   - `browser_console_messages` & `browser_network_requests`: Inspect frontend JS errors, CSP failures, and API status codes from the user's perspective.
2. **Additional Lazy Tools:** `browser_find`, `browser_evaluate`, `browser_press_key`, `browser_select_option`, `browser_hover`, `browser_drag`, `browser_drop`, `browser_handle_dialog`, `browser_file_upload`, `browser_emulate_media`, `browser_network_request`, `browser_resize`, `browser_navigate_back`, `browser_run_code_unsafe`, `browser_close`. Check `<appDataDir>/mcp/browser-mcp_browser-mcp/<toolName>.json` when needed.

## Workflow 1: User-Perspective Web & Homelab SOC Testing

1. Check open tabs first (`browser_tabs` with `action: "list"`) so you do not overwrite a tab the user is actively inspecting; open a new tab (`action: "new"`) when appropriate.
2. Navigate to the target UI (e.g., Tailscale SOC Portal `http://100.81.76.81:8440/`, Wazuh Dashboard `https://100.81.76.81:8443/`, Authelia `http://100.81.76.81:9091/`, Beszel `http://100.81.76.81:8090/`, or local apps).
3. Run `browser_snapshot` to verify rendered landmarks/headings/tables, `browser_console_messages` to catch uncaught JS errors, and `browser_network_requests` to catch 4xx/5xx XHR/fetch failures.

## Workflow 2: Porkbun Domain & DNS Management

1. Navigate to `https://porkbun.com/account/domainsSpeedy` (or `https://porkbun.com`) and call `browser_snapshot`.
2. Because `/srv/mcp/data/browser-profile` is persistent, an already-authenticated Porkbun session goes straight to the domain list.
3. If redirected to login, 2FA, or an anti-bot verification screen, **stop immediately** and perform a Live noVNC Handoff (below) so the user completes login once in the shared browser.
4. Once authenticated, use `browser_snapshot` -> `browser_click` / `browser_fill_form` to inspect or update DNS records, always confirming destructive DNS edits with the user before submitting.

## Workflow 3: Human-in-the-Loop Handoff via Tailscale noVNC (2FA / Login / Anti-Bot Gates)

- **Live Shared Browser URLs (Tailscale & Home LAN):**
  - Tailscale: `http://100.81.76.81:8801/vnc.html?autoconnect=1`
  - Home LAN: `http://192.168.178.129:8801/vnc.html?autoconnect=1`
  *(Bound strictly to `100.81.76.81:8801`, `192.168.178.129:8801`, and `127.0.0.1:8801` on `daybreak` — never exposed on `0.0.0.0` or reachable from the `10.66.66.0/24` cyber range).*
- **Mandatory Safety & Anti-Bot Rule:**
  **NEVER attempt to solve, click through, wait out, compute, or bypass any CAPTCHA, "verify you are human" prompt, Cloudflare Turnstile, reCAPTCHA, hCaptcha, proof-of-work challenge, or anti-bot gate using MCP tools, scripts, or any automation.**
- **Handoff Procedure:**
  1. Leave the browser tab on the login, 2FA/WebAuthn/TOTP, OAuth consent, or CAPTCHA/anti-bot page.
  2. Immediately stop calling browser action tools and ask the user to open:
     `http://100.81.76.81:8801/vnc.html?autoconnect=1`
  3. Wait for the user to confirm they have completed the login, 2FA, or verification step in noVNC.
  4. Resume with `browser_snapshot` — the authenticated session cookies are automatically persisted in `/srv/mcp/data/browser-profile`.
