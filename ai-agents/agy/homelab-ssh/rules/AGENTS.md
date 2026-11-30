# Homelab & Jumphost Root SSH Rules

- The SSH aliases `daybreak` (`192.168.178.129`), `eclipse` (`192.168.178.130`), and `jumphost-vps` / `jumphost` (`31.70.110.25`, Tailscale `100.75.214.44`) authenticate directly as `root` (`uid=0`), and central MCP services run in `/srv/mcp` on `daybreak`.
- Prefer the `homelab-ssh` MCP tools (`ssh_host_overview`, `ssh_exec`, `ssh_sync`) for inspecting hosts, running parallel commands (`host: "both"` or `"all"`), and syncing files; activate the `homelab-servers` skill for host topology and `/srv/mcp` layout.
- Because commands execute as `root` without sudo prompts, never stop `ssh.service` or lock out `/root/.ssh/authorized_keys`, and confirm before destructive disk, firewall, or container-pruning operations.
