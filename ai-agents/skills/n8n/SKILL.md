---
name: n8n
description: Build, inspect, validate, execute, and debug n8n SOAR workflows, executions, AI agents, skills, and data tables via the official n8n Instance MCP Server routed through /srv/mcp on daybreak. Activate this skill whenever the user wants to manage or automate workflows in n8n (https://n8n.frenzel.lol).
---

# n8n SOAR MCP (`n8n-mcp`)

This plugin connects Antigravity (`agy`) directly to Philipp's self-hosted **n8n** instance (`https://n8n.frenzel.lol`) via the central `/srv/mcp` gateway (`/n8n/mcp`).

## Eager Core Tools
- **Workflows:** `search_workflows`, `get_workflow_details`, `create_workflow_from_code`, `update_workflow`, `validate_workflow`, `execute_workflow`
- **Executions:** `search_workflow_executions`, `get_workflow_execution`
- **AI Agents:** `search_agents`, `call_agent`

## Lazy-Loaded Extended Tools (51 additional tools)
Inspect schemas in `/root/.gemini/antigravity-cli/mcp/n8n-mcp_n8n-mcp/` and invoke via `call_mcp_tool` for:
- Publishing/versioning (`publish_workflow`, `unpublish_workflow`, `get_workflow_history`, `get_workflow_versions_diff`, `test_workflow`)
- Node discovery (`search_nodes`, `get_node_types`, `validate_node_config`, `get_workflow_best_practices`)
- Agent & Skill lifecycle (`create_agent`, `mutate_agent`, `publish_agent`, `verify_agent_mcp_server`, `search_n8n_skills`, `create_skill`)
- Data tables (`search_data_tables`, `create_data_table`, `add_data_table_rows`, `get_data_table_rows`)

## Homelab SOC Conventions
- Always validate workflows (`validate_workflow`) before publishing.
- Every SOC automation workflow should log `running` -> `success`/`error` execution records into NocoBase (`http://soc-nocobase:80/api/soc_automation_runs`) so live run visibility stays synchronized in https://ncb.frenzel.lol.
