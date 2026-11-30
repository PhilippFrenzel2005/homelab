---
name: github
description: >-
  Manage GitHub repositories, branches, commits, pull requests, issues, Actions workflows,
  ProjectsV2, Gists, and security alerts via the central github-mcp service in /srv/mcp on
  daybreak and the host gh CLI. Activate this skill whenever the user wants to inspect, create,
  push to, or manage GitHub repositories, PRs, issues, releases, or Actions.
---

# Central GitHub MCP (`github-mcp` on `daybreak`) & `gh` CLI

The official `mcp-github` container (`ghcr.io/github/github-mcp-server:latest`) runs inside `/srv/mcp` on `daybreak` behind `mcp-gateway` (`http://192.168.178.129:8800/github/mcp`). Both `daybreak` and `eclipse` also have the official GitHub CLI (`gh`) installed and wired as the global `git` credential helper (`gh auth setup-git`).

## Tooling Overview

1. **Eager MCP Tools:** `get_me`, `search_repositories`, `create_repository`, `get_file_contents`, `list_issues`, `list_pull_requests`.
2. **Lazy MCP Toolsets (~110 tools):** `actions`, `code_security`, `dependabot`, `gists`, `git`, `issues`, `labels`, `orgs`, `projects`, `pull_requests`, `repos`, `secret_protection`, `security_advisories`, `users`. Read schemas under `<appDataDir>/mcp/github-mcp_github-mcp/<toolName>.json` before calling via `call_mcp_tool`.
3. **Local Git & `gh` CLI:** For cloning, multi-file commits, git pushes, and release asset uploads, prefer local `git` + `gh` CLI commands directly in the workspace.

## Authentication & Token Refresh

- Verify auth via `get_me` (MCP) or `gh auth status` (CLI).
- `mcp-gateway` injects `GITHUB_PERSONAL_ACCESS_TOKEN` from `/srv/mcp/.env` on `daybreak` so remote nodes (`eclipse`) authenticate solely with `MCP_BEARER_TOKEN`.
- If the GitHub token is ever rotated via `gh auth login`, update `GITHUB_PERSONAL_ACCESS_TOKEN=$(gh auth token)` in `/srv/mcp/.env` and recreate `mcp-gateway` (`docker compose -f /srv/mcp/compose.yaml up -d mcp-gateway`).

## Safety Rules

- Always confirm with the user before deleting repositories (`delete_repository`), force-pushing shared branches, or making private repositories public.
