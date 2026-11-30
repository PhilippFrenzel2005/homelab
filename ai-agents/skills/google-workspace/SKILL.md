---
name: google-workspace
description: >-
  Read, create, import, and manage Google Drive, Docs, Slides, Sheets, Gmail, Calendar, Tasks,
  Forms, and Contacts via the self-hosted gworkspace-mcp service in /srv/mcp on daybreak.
  Activate this skill whenever the user wants to work with Google Docs, Slides, Sheets, Drive,
  Gmail, Calendar, Tasks, Forms, or Contacts.
---

# Self-Hosted Google Workspace MCP (`gworkspace-mcp` on `daybreak`)

The `mcp-gworkspace` container (`ghcr.io/taylorwilsdon/google_workspace_mcp`) runs inside `/srv/mcp` on `daybreak` behind `mcp-gateway` (`http://192.168.178.129:8800/gworkspace/mcp`), storing persistent OAuth refresh tokens in `/srv/mcp/data/gworkspace`.

## Configuration & First-Time Authentication

1. **Credentials in `/srv/mcp/.env` on `daybreak`:**
   - `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, and `USER_GOOGLE_EMAIL` live in `/srv/mcp/.env`.
   - After editing `/srv/mcp/.env`, recreate the container with:
     `docker compose -f /srv/mcp/compose.yaml up -d mcp-gworkspace`
2. **One-Click OAuth via `daybreak` Headless Chromium (`:8801` VNC):**
   - If a tool reports that Google authentication is needed (or when setting up for the first time), call `start_google_auth` to obtain the `https://accounts.google.com/o/oauth2/...` authorization URL.
   - Run `/usr/local/bin/gworkspace-open-oauth '<auth_url>'` on `daybreak`. This opens the consent screen inside `daybreak`'s signed-in Chromium (`http://192.168.178.129:8801/vnc.html?autoconnect=1`) and relays `http://localhost:8802/oauth2callback` straight to `mcp-gworkspace:8000` so no manual port-forwarding is required.
   - Once the user clicks **Allow** once in VNC, the refresh token is persisted in `/srv/mcp/data/gworkspace`.

## Tool Discovery (Eager + Lazy Tools)

- High-frequency tools (`search_drive_files`, `create_doc`, `import_to_google_doc`, `get_doc_as_markdown`, `create_presentation`, `import_to_google_slides`, `create_spreadsheet`, `search_gmail_messages`, `get_events`, `start_google_auth`) are loaded eagerly.
- Nearly 60 additional tools (`batch_update_presentation`, `insert_doc_elements`, `modify_doc_text`, `update_paragraph_style`, `import_to_google_sheets`, `modify_sheet_values`, `draft_gmail_message`, `send_gmail_message`, `manage_event`, `list_tasks`, `create_form`, `search_contacts`, etc.) are registered lazily under `<appDataDir>/mcp/gworkspace-mcp_gworkspace-mcp/`. Read a lazy tool's `.json` schema before calling it with `call_mcp_tool`.

## Safety Rules

- Never delete Drive files, widen sharing to public (`anyone`), or send external emails (`send_gmail_message` — prefer `draft_gmail_message` unless asked to send) without explicit user instruction.
- Always include clickable Google Docs / Slides / Sheets / Drive web URLs in your response after creating or modifying files.
