# Windows Computer Use (`windows-computer-use`)

Connects Antigravity (`agy`) on `daybreak` over Streamable HTTP through `mcp-gateway` (`http://127.0.0.1:8800/windows/mcp`) to Philipp's Windows machine (`desktop-6o5dhbs`, Tailscale `100.87.236.76:8765`).

## Exposed Tools

- `desktop_screenshot`: Capture a scaled JPEG (`ImageContent` + monitor metadata).
- `desktop_click`, `desktop_move`, `desktop_drag`, `desktop_scroll`: Mouse control clamped to target monitor bounds.
- `desktop_type`, `desktop_press_key`, `desktop_hotkey`: Keyboard input.
- `desktop_list_windows`, `desktop_focus_window`: Window management.
- `desktop_clipboard_get`, `desktop_clipboard_set`: Clipboard read/write.
- `desktop_launch_project_chrome`: Launches the isolated Project Chrome profile (`%LOCALAPPDATA%\Google\Chrome\ProjectHub`).
