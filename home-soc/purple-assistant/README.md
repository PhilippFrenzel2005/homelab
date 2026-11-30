# Purple Assistant (`purple-01` OpenCode AI)

Dedicated OpenCode AI agent running inside the isolated cyber range host **`purple-01`** (`10.66.66.50` / `corp.soc.lab`) for MITRE ATT&CK adversary emulation and SOC detection validation.

## Files
- **`AGENTS.md`** — System instructions, range topology, rules of engagement, and tooling manifest (synced to `purple-01:/root/.config/opencode/AGENTS.md` and `/home/socadmin/.config/opencode/AGENTS.md`).
- **`opencode.json`** — OpenCode model & permission configuration (API keys live outside Git in host environment/auth files).
- **`purple-gdrive.service`** — Systemd unit mounting the jailed Google Drive `purple-lab` folder at `/mnt/gdrive` over SFTP (`10.66.66.1:2022`).
