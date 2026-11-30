# Homelab Root SSH (`homelab-ssh`)

Connects Antigravity over Streamable HTTP to the `mcp-ssh` container running in `/srv/mcp` on `daybreak` (`http://192.168.178.129:8800/ssh/mcp`).

## Exposed Tools

- `ssh_host_overview`: Parallel root health snapshot across `daybreak` and `eclipse`.
- `ssh_exec`: Execute commands as `root` on `daybreak`, `eclipse`, or `both` in parallel.
- `ssh_sync`: Sync files/directories between hosts over root SSH.
