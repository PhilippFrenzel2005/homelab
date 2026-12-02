# End-to-End Keep Alert-to-Finished-Incident Workflow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the complete 5-stage human-gated SOC lifecycle from Alert in Keep Feed to Finished Resolved Incident, featuring read-only OpenCTI enrichment, tool-generated clickable `ui_url` audit links across all investigation tools, debounced incremental AI follow-up on newly attached alerts, and automatic Keep + Kibana alert closure when Philipp resolves an Incident.

**Architecture:** Extend the existing MCP servers (`mcp_soc_tools.py`, `mcp_soc.py`, `mcp_keep.py`) so every investigation tool returns exact `ui_url` deep-links and handles real-world edge cases cleanly; add a 20s per-incident debounced follow-up webhook trigger to `keep_attach_alerts_to_incident`; wire `/opencti/mcp`, follow-up mode, "Checks Performed & Links" reporting, and `sync_incident_resolved` closure propagation in `wire_n8n_keep.py`; then deploy only affected MCP containers (`--no-deps`) and verify the full loop live in Keep + Chromium.

**Tech Stack:** Python 3.12 (`uv`, `mcp>=2.0`, `httpx`, `pytest`, `ruff`), n8n REST API + LangChain MCP Agent (`deepseek/deepseek-v4.1-flash`), Keep REST API & native YAML workflows, Docker Compose (`/srv/mcp` on `daybreak`).

**Spec:** [docs/superpowers/specs/2026-12-02-keep-alert-to-incident-workflow-design.md](file:///root/homelab/home-soc/docs/superpowers/specs/2026-12-02-keep-alert-to-incident-workflow-design.md)

## Global Constraints

- **No AI header fields in Keep:** `keep_add_incident_report` posts rich HTML strictly under Activity as **`AI Investigator`** (`Authorization: Bearer {"tenant_id": "keep", "user_id": "AI Investigator"}`) and never calls `/incidents/{id}/enrich` or overwrites `user_summary`.
- **Human-gated lifecycle:** Every Incident stays open until Philipp resolves it; AI never auto-resolves Incidents and never executes containment.
- **OpenCTI read-only in `08`:** `08 - AI Incident Investigator` queries OpenCTI strictly read-only; no `n8n-export-to-opencti` workflow.
- **GRR drilldown-only & Tier-0 protection:** GRR is strictly clickable URLs (zero GRR flow execution); `win-dc01`, `daybreak`, and `eclipse` remain hard-blocked from automated containment.
- **Keep & n8n safety:** `PUT /incidents/{id}` must never send `"severity"` (string causes Keep HTTP 500); all AI n8n webhooks respond `202 Accepted` before running LangChain agents; `/srv/mcp` rebuilds must always use `docker compose up -d --no-deps --force-recreate <service>`.
- **Public UI base URLs:** `https://elastic.frenzel.lol`, `https://pcap.frenzel.lol`, `https://ad.frenzel.lol`, `https://cti.frenzel.lol`, `https://grr.frenzel.lol`, `https://keep.frenzel.lol` (all configurable via env vars).

## Review Focus

1. **Kibana RISON URL truncation:** Parentheses `(` `)` and single quotes `'` inside KQL queries (e.g. `host.name:"win-ws01" AND (process.name:powershell.exe)`) break Markdown/HTML links if not RISON-escaped (`!'`) and percent-encoded (`%28`/`%29`). Covered by Task 1's `_kibana_discover_url` test.
2. **BloodHound CE HTTP 404 on zero-path Cypher queries:** BloodHound CE returns HTTP 404 (`Resource not found`) when `shortestPath` matches 0 paths; raising an exception causes n8n MCP client to report tool failure. Covered by Task 1's BloodHound 404 test.
3. **ClickHouse SQL trailing semicolons / user `FORMAT` clauses / bad columns:** LLMs routinely append `;` or `FORMAT JSON` to SQL, causing ClickHouse HTTP 400 and crashing `ocsf_query_sql`. Covered by Task 2's sanitizer and error-handling tests.
4. **Multi-alert burst deduplication & follow-up storm:** 3–5 alerts arriving within seconds must not spawn overlapping `08` follow-up runs or duplicate open Incidents for the same fingerprint. Covered by Task 3's 20s cooldown and duplicate-fingerprint attachment tests.
5. **Re-triggering / non-resolve updates on `n8n-sync-incident-resolved`:** Updating an Incident's summary, assignee, or firing status must NOT close linked alerts, and re-running `sync_incident_resolved` on an already-resolved Incident must be idempotent (zero duplicate closure comments). Covered by Task 4's Keep YAML `if` guard and `06` handler assertions.

---

## File Structure

| File | Responsibility |
| --- | --- |
| `packages/homelab_soc/mcp_soc_tools.py` | Add `_kibana_discover_url` + `ui_url` fields across Elastic, Arkime, BloodHound, and OpenCTI; fix `elastic_host_activity` host matching & BloodHound 404 Cypher handling; add `opencti_search_attack_patterns`. |
| `tests/test_mcp_soc_tools.py` | Pin all 37 tools, `ui_url` formatting (incl. RISON parens/quotes), `elastic_host_activity` short/FQDN query shape, BloodHound 404 empty-path handling, and `opencti_search_attack_patterns`. |
| `packages/homelab_soc/mcp_soc.py` | Harden `ocsf_query_sql` (strip trailing `;` & `FORMAT ...`, catch `HTTPStatusError` and return structured JSON error with `soc.ocsf_events` hint). |
| `tests/test_mcp_soc.py` | Pin `ocsf_query_sql` trailing semicolon stripping, `FORMAT` stripping, and graceful HTTP 400 JSON error response. |
| `packages/homelab_soc/mcp_keep.py` | Add 20s per-incident debounced follow-up webhook trigger to `keep_attach_alerts_to_incident` (`trigger_investigation=True`) and open-Incident duplicate-fingerprint dedup guard in `keep_create_incident`. |
| `tests/test_mcp_keep.py` | Pin follow-up webhook firing, 20s burst debounce suppression, `trigger_investigation=False` opt-out, and `keep_create_incident` dedup attachment. |
| `integrations/wire_n8n_keep.py` | Add `domain`/`url`/`file_hash` pass-through in `01` & `02`; add `/opencti/mcp`, `mode="initial"|"followup"`, and mandatory "Checks Performed & Links" table to `08`; add `sync_incident_resolved` to `06` and Keep YAML `n8n-sync-incident-resolved`. |
| `tests/test_n8n_keep.py` | Pin IOC pass-through in `01`/`02`, 6 MCPs + follow-up mode + OpenCTI read-only + audit-table instructions in `08`, `sync_incident_resolved` in `06`, and all 6 Keep YAML workflows (including `if` resolve guard). |

---

### Task 1: Verifiable `ui_url` Deep-Links, `opencti_search_attack_patterns`, and Elastic/BloodHound Fixes (`mcp_soc_tools.py`)

**Files:**
- Modify: `packages/homelab_soc/mcp_soc_tools.py`
- Test: `tests/test_mcp_soc_tools.py`

**Interfaces:**
- Consumes: Existing `ElasticKibanaClient`, `ArkimeClient`, `BloodHoundClient`, `OpenCTIClient` in `packages/homelab_soc/mcp_soc_tools.py`.
- Produces:
  - `_kibana_discover_url(kql_query: str, minutes: int = 60, kibana_public_url: str | None = None) -> str`
  - `ui_url` string field in JSON outputs of `elastic_search_logs`, `elastic_host_activity`, `kibana_list_alerts` (top-level + per-alert), `kibana_get_rule`, `arkime_search_sessions`, `arkime_host_connections`, `arkime_get_session`, `bh_search_nodes`, `bh_get_node`, `bh_shortest_path_to_tier0`, `bh_cypher_readonly`, `opencti_search_observables` (top-level + per-item), `opencti_search_indicators` (top-level + per-item), `opencti_search_reports` (top-level + per-item), `opencti_search_attack_patterns` (top-level + per-item), `opencti_create_observable`.
  - New MCP tool `opencti_search_attack_patterns(search: str, limit: int = 15) -> str` on `/opencti/mcp` (total 37 tools across 7 MCPs).

- [ ] **Step 1: Write the failing tests in `tests/test_mcp_soc_tools.py`**

Update `EXPECTED_TOOLS["opencti"]` to include `"opencti_search_attack_patterns"` (total 37 tools), and add focused tests asserting:
1. `_kibana_discover_url('host.name:"win-ws01" AND (process.name:powershell.exe)', 60)` returns a `https://elastic.frenzel.lol/app/discover#/...` URL containing no raw `(` or `)` characters.
2. `elastic_search_logs` and `elastic_host_activity` return `ui_url` starting with `https://elastic.frenzel.lol/app/discover`, and `elastic_host_activity("win-ws01.corp.soc.lab")` sends a `bool.should` host query (matching exact `host.name`, short-host prefix `win-ws01`, and wildcard `host.name:*win-ws01*`) rather than a single strict `term` clause.
3. `kibana_list_alerts` and `kibana_get_rule` return `ui_url` starting with `https://elastic.frenzel.lol/app/security/`.
4. `arkime_search_sessions`, `arkime_host_connections`, and `arkime_get_session` return `ui_url` starting with `https://pcap.frenzel.lol/sessions?expression=`.
5. `bh_shortest_path_to_tier0` returns `{"ok": True, "paths_found": 0, "node_count": 0, "edge_count": 0, "ui_url": "https://ad.frenzel.lol/ui/explore..."}` when `BloodHoundClient.request` raises a 404 `RuntimeError` (e.g. `"HTTP 404 ... Resource not found"`).
6. `opencti_search_observables`, `opencti_search_indicators`, `opencti_search_reports`, `opencti_search_attack_patterns`, and `opencti_create_observable` all return `ui_url` starting with `https://cti.frenzel.lol/dashboard/` (including `/dashboard/arsenal/attack_patterns/<id>` for attack patterns).

- [ ] **Step 2: Run targeted tests to verify they fail**

Run: `cd /root/homelab/home-soc && uv run pytest tests/test_mcp_soc_tools.py -v`
Expected: FAIL (missing `_kibana_discover_url`, missing `opencti_search_attack_patterns`, missing `ui_url` fields, unhandled 404 in BloodHound).

- [ ] **Step 3: Implement `ui_url` helpers, fixes, and `opencti_search_attack_patterns` in `packages/homelab_soc/mcp_soc_tools.py`**

Implement:
- Public base URL constants (`DEFAULT_KIBANA_PUBLIC_URL`, `DEFAULT_ARKIME_PUBLIC_URL`, `DEFAULT_BLOODHOUND_PUBLIC_URL`, `DEFAULT_OPENCTI_PUBLIC_URL`) read from `SOC_*_PUBLIC_URL` env vars with defaults `https://elastic.frenzel.lol`, `https://pcap.frenzel.lol`, `https://ad.frenzel.lol`, `https://cti.frenzel.lol`.
- `_kibana_discover_url(kql_query: str, minutes: int = 60, kibana_public_url: str | None = None) -> str` using RISON single-quote escaping (`'` → `!'`) and percent-encoding `(` → `%28`, `)` → `%29`.
- `elastic_host_activity(host, minutes)`: replace strict `{"term": {"host.name": host_clean}}` with `bool.should` (`term` exact, `prefix` short lowercase host, `query_string` `host.name:*<short>*` with `lenient: True`, `minimum_should_match: 1`); also apply the same resilient host filter when `host` is passed to `elastic_search_logs`.
- Add `ui_url` to Elastic/Kibana, Arkime, BloodHound, and OpenCTI tool responses.
- In `bh_shortest_path_to_tier0` and `bh_cypher_readonly`: catch `RuntimeError` containing `HTTP 404` on `/api/v2/graphs/cypher` and return `{"ok": True, "paths_found": 0, "node_count": 0, "edge_count": 0, "nodes": [], "edges": [], "ui_url": ...}` cleanly.
- Add `opencti_search_attack_patterns(search: str, limit: int = 15) -> str` querying GraphQL `attackPatterns(search: $search, first: $first)` returning `id`, `name`, `x_mitre_id`, `description` (truncated 300 chars), and `ui_url` = `https://cti.frenzel.lol/dashboard/arsenal/attack_patterns/<id>`.

- [ ] **Step 4: Run lint & unit tests to verify they pass**

Run: `cd /root/homelab/home-soc && uv run ruff check packages/homelab_soc/mcp_soc_tools.py tests/test_mcp_soc_tools.py && uv run pytest tests/test_mcp_soc_tools.py -v`
Expected: `All checks passed!` and all tests in `tests/test_mcp_soc_tools.py` PASS.

- [ ] **Step 5: Commit Task 1**

```bash
cd /root/homelab && git add home-soc/packages/homelab_soc/mcp_soc_tools.py home-soc/tests/test_mcp_soc_tools.py && git commit -m "feat(mcp-soc-tools): add verifiable ui_url deep-links, OpenCTI ATT&CK lookup, and Elastic/BH fixes"
```

---

### Task 2: Hardened `ocsf_query_sql` Error & Syntax Handling (`mcp_soc.py`)

**Files:**
- Modify: `packages/homelab_soc/mcp_soc.py`
- Test: `tests/test_mcp_soc.py`

**Interfaces:**
- Consumes: Existing `sanitize_readonly_clickhouse_sql` and `ocsf_query_sql` in `packages/homelab_soc/mcp_soc.py`.
- Produces:
  - `sanitize_readonly_clickhouse_sql(sql: str) -> str` strips trailing semicolons and trailing `FORMAT <fmt>` clauses cleanly before appending `FORMAT JSONEachRow`.
  - `ocsf_query_sql(sql: str) -> str` returns structured JSON `{"ok": False, "error": ..., "hint": "Query table soc.ocsf_events (read-only SELECT only)"}` on ClickHouse HTTP 4xx/5xx instead of raising an unhandled `httpx.HTTPStatusError`.

- [ ] **Step 1: Write the failing tests in `tests/test_mcp_soc.py`**

Add tests asserting:
1. `sanitize_readonly_clickhouse_sql("SELECT host_name FROM soc.ocsf_events LIMIT 5; ")` returns `"SELECT host_name FROM soc.ocsf_events LIMIT 5"` (no trailing semicolon).
2. `sanitize_readonly_clickhouse_sql("SELECT count() FROM soc.ocsf_events FORMAT JSON")` strips the trailing `FORMAT JSON` clause cleanly.
3. Calling `ocsf_query_sql` when ClickHouse returns HTTP 400 (mocked via `monkeypatch` on `httpx.AsyncClient.post`) returns JSON with `"ok": False`, the ClickHouse error text snippet, and `"soc.ocsf_events"` in `"hint"` without raising.

- [ ] **Step 2: Run targeted tests to verify they fail**

Run: `cd /root/homelab/home-soc && uv run pytest tests/test_mcp_soc.py -v`
Expected: FAIL on trailing `;` / `FORMAT` handling and unhandled `HTTPStatusError`.

- [ ] **Step 3: Implement `sanitize_readonly_clickhouse_sql` and `ocsf_query_sql` hardening in `packages/homelab_soc/mcp_soc.py`**

Strip trailing `;` / whitespace and strip any trailing `FORMAT <identifier>` clause in `sanitize_readonly_clickhouse_sql`; wrap `resp.raise_for_status()` in `ocsf_query_sql` to catch `httpx.HTTPStatusError` (and `httpx.HTTPError`) and return structured JSON with `ok: False`, `status_code`, `error`, and `hint`.

- [ ] **Step 4: Run lint & unit tests to verify they pass**

Run: `cd /root/homelab/home-soc && uv run ruff check packages/homelab_soc/mcp_soc.py tests/test_mcp_soc.py && uv run pytest tests/test_mcp_soc.py -v`
Expected: `All checks passed!` and all tests in `tests/test_mcp_soc.py` PASS.

- [ ] **Step 5: Commit Task 2**

```bash
cd /root/homelab && git add home-soc/packages/homelab_soc/mcp_soc.py home-soc/tests/test_mcp_soc.py && git commit -m "fix(mcp-soc): harden ocsf_query_sql against trailing semicolons, FORMAT clauses, and HTTP errors"
```

---

### Task 3: Follow-Up Trigger with 20s Burst Debounce & Incident Dedup Guard (`mcp_keep.py`)

**Files:**
- Modify: `packages/homelab_soc/mcp_keep.py`
- Test: `tests/test_mcp_keep.py`

**Interfaces:**
- Consumes: Existing `KeepClient`, `keep_create_incident`, and `keep_attach_alerts_to_incident` in `packages/homelab_soc/mcp_keep.py`.
- Produces:
  - `keep_attach_alerts_to_incident(incident_id: str, alert_fingerprints: list[str], trigger_investigation: bool = True) -> str`
    - Attaches `alert_fingerprints` via `POST /incidents/{id}/alerts`.
    - When `trigger_investigation=True`, uses a 20-second per-`incident_id` in-memory cooldown (`FOLLOWUP_COOLDOWN_SECONDS = 20.0`, injectable clock/webhook callback for deterministic tests) to fire a best-effort async `POST {N8N_INTERNAL_URL}/webhook/soc-ai-investigate` with `{"incident_id": iid, "mode": "followup", "new_fingerprints": fps}` and reports `"followup_triggered": True|False` and `"followup_debounced": True|False` in the JSON result.
  - `keep_create_incident(...)`: checks active open Incidents before creating — if any firing/acknowledged Incident already contains one of `alert_fingerprints` OR has the exact same case-insensitive name, attaches the fingerprints to that existing Incident instead of creating a duplicate (returning `"deduplicated": True`, `"incident_id": existing_id`).

- [ ] **Step 1: Write the failing tests in `tests/test_mcp_keep.py`**

Add tests asserting:
1. `keep_attach_alerts_to_incident("inc-1", ["fp-dc01"])` invokes the follow-up webhook callback with `{"incident_id": "inc-1", "mode": "followup", "new_fingerprints": ["fp-dc01"]}` and returns `"followup_triggered": True, "followup_debounced": False`.
2. A second `keep_attach_alerts_to_incident("inc-1", ["fp-ws01"])` call 5 seconds later attaches the alert to Keep but does NOT re-invoke the follow-up webhook (`"followup_triggered": False, "followup_debounced": True`).
3. Calling again after >20s fires the follow-up webhook again (`"followup_triggered": True`).
4. Passing `trigger_investigation=False` never calls the follow-up webhook.
5. `keep_create_incident(name="AD Kill Chain", description="...", alert_fingerprints=["fp-dc01"])` when `"AD Kill Chain"` already exists as an open Incident (`inc-1`) attaches `"fp-dc01"` to `"inc-1"` and returns `"deduplicated": True, "incident_id": "inc-1"` without calling `POST /incidents`.

- [ ] **Step 2: Run targeted tests to verify they fail**

Run: `cd /root/homelab/home-soc && uv run pytest tests/test_mcp_keep.py -v`
Expected: FAIL (missing `trigger_investigation` / `followup_triggered` / `deduplicated`).

- [ ] **Step 3: Implement follow-up trigger with 20s cooldown and dedup guard in `packages/homelab_soc/mcp_keep.py`**

Add optional `followup_callback: Callable[[dict[str, Any]], bool] | None = None` and `clock: Callable[[], float] = time.monotonic` parameters to `build_keep_mcp_server` (defaulting to a stdlib `urllib.request` POST to `DEFAULT_N8N_INTERNAL_URL + "/webhook/soc-ai-investigate"` with 5s timeout, swallowing network errors so attachment never fails). Implement the 20s per-incident cooldown dict in `keep_attach_alerts_to_incident` and the open-Incident title/fingerprint dedup check in `keep_create_incident`.

- [ ] **Step 4: Run lint & unit tests to verify they pass**

Run: `cd /root/homelab/home-soc && uv run ruff check packages/homelab_soc/mcp_keep.py tests/test_mcp_keep.py && uv run pytest tests/test_mcp_keep.py -v`
Expected: `All checks passed!` and all tests in `tests/test_mcp_keep.py` PASS.

- [ ] **Step 5: Commit Task 3**

```bash
cd /root/homelab && git add home-soc/packages/homelab_soc/mcp_keep.py home-soc/tests/test_mcp_keep.py && git commit -m "feat(keep-mcp): add 20s debounced follow-up trigger on alert attach and Incident dedup guard"
```

---

### Task 4: n8n Workflows (`01`, `02`, `06`, `08`) + Keep `n8n-sync-incident-resolved` (`wire_n8n_keep.py`)

**Files:**
- Modify: `integrations/wire_n8n_keep.py`
- Test: `tests/test_n8n_keep.py`

**Interfaces:**
- Consumes:
  - `/opencti/mcp` (`opencti_search_observables`, `opencti_search_indicators`, `opencti_search_reports`, `opencti_search_attack_patterns`) and `ui_url` outputs from Task 1.
  - `mode="followup"` + `new_fingerprints` payload sent by Task 3's `keep_attach_alerts_to_incident`.
  - Keep `POST /incidents/{id}/comment` Bearer user identity (`SOC Automation` for closure confirmation).
- Produces:
  - `01` & `02`: extract optional `domain`, `ioc_url`, `file_hash` onto Keep alerts (`keepPayload` and `build_keep_alert_payload`) without colliding with Keep's top-level `url` (`kibana_alert`).
  - `INVESTIGATOR_MCP_ENDPOINTS`: 6 MCP endpoints (`/keep/mcp`, `/elastic/mcp`, `/arkime/mcp`, `/bloodhound/mcp`, `/opencti/mcp`, `/soc/mcp`).
  - `08 - AI Incident Investigator -> Keep`:
    - `Prepare Investigation Prompt` handles both `mode="initial"` (default) and `mode="followup"` (`new_fingerprints` list), building a focused prompt for each mode.
    - System prompt enforces: read-only OpenCTI lookups, mandatory **"Checks Performed & Links"** table using verbatim `ui_url` values returned by MCP tools (zero invented URLs), HTML Activity comment only (zero AI header fields), and human-gated open status (never auto-resolve or auto-contain).
  - `06 - Keep Adaptive Response Router (n8n)`: adds `sync_incident_resolved` action that verifies `status === 'resolved'`, fetches `GET /incidents/{id}/alerts?limit=100`, marks all non-resolved linked Keep alerts `resolved`, batch-closes their `elastic_alert_id`s via `04` (`/webhook/soc-elastic-ack`), and posts a 1-line HTML closure audit comment under Activity as `SOC Automation` only if ≥1 alert transitioned.
  - `build_all_keep_workflows()`: now returns **6** Keep YAML workflows, adding `n8n-sync-incident-resolved` (`triggers: [{type: incident, events: [updated]}, {type: manual}]`, action `if: "'{{ incident.status }}' == 'resolved'"` calling `action: sync_incident_resolved`).

- [ ] **Step 1: Write the failing tests in `tests/test_n8n_keep.py`**

Update/add tests asserting:
1. `build_keep_alert_payload` and Workflow `01`/`02` pass through `domain`, `ioc_url`, and `file_hash` when present in input alerts (while keeping top-level `url` pointing to `kibana_alert`).
2. Workflow `08` wires all **6** MCPs including `"MCP: OpenCTI (/opencti/mcp)": "http://192.168.178.129:8800/opencti/mcp"`.
3. Workflow `08`'s `Prepare Investigation Prompt` handles `mode` (`"followup"`) and `new_fingerprints`, and its `systemMessage` requires the **"Checks Performed & Links"** table using verbatim `ui_url` values, read-only OpenCTI usage, and keeping every Incident open until manually resolved.
4. Workflow `06` supports `sync_incident_resolved` (`GET /incidents/.../alerts`, marking linked Keep alerts `resolved`, calling `/webhook/soc-elastic-ack` with `status: 'closed'`, and posting an HTML comment as `SOC Automation` only when alerts were closed).
5. `build_all_keep_workflows()` returns **6** workflows including `n8n-sync-incident-resolved` with `triggers: [incident(events=[updated]), manual]`, action `if: "'{{ incident.status }}' == 'resolved'"`, and `body.action == "sync_incident_resolved"`.
6. Dry-run CLI output reports `Dry-run OK: built 7 n8n workflows + 6 Keep YAML workflows`.

- [ ] **Step 2: Run targeted tests to verify they fail**

Run: `cd /root/homelab/home-soc && uv run pytest tests/test_n8n_keep.py -v`
Expected: FAIL (5 Keep workflows instead of 6, 5 MCPs in `08` instead of 6, missing `sync_incident_resolved`, missing IOC fields).

- [ ] **Step 3: Implement the `wire_n8n_keep.py` updates**

Edit `integrations/wire_n8n_keep.py`:
- Add `("MCP: OpenCTI (/opencti/mcp)", "/opencti/mcp")` to `INVESTIGATOR_MCP_ENDPOINTS`.
- Extract optional `domain`, `file_hash`, and `ioc_url` (`dns.question.name`, `file.hash.sha256`, `url.original`) in `build_keep_alert_payload`, `01`, and `02`.
- Add `sync_incident_resolved` branch to `06` (including Bearer `SOC Automation` Activity comment on non-zero closure).
- Update `08`'s `Prepare Investigation Prompt` (`mode` + `new_fingerprints`) and `systemMessage` (read-only OpenCTI, mandatory "Checks Performed & Links" table with verbatim `ui_url`s, initial vs follow-up formatting, zero auto-close).
- Add `n8n-sync-incident-resolved` YAML workflow to `build_all_keep_workflows()`.

- [ ] **Step 4: Run full lint & pytest suite to verify all tests pass**

Run: `cd /root/homelab/home-soc && uv run ruff check packages/homelab_soc/mcp_soc_tools.py packages/homelab_soc/mcp_soc.py packages/homelab_soc/mcp_keep.py integrations/wire_n8n_keep.py tests/test_mcp_soc_tools.py tests/test_mcp_soc.py tests/test_mcp_keep.py tests/test_n8n_keep.py && uv run pytest -v`
Expected: `All checks passed!` and 100% of pytest suite PASS.

- [ ] **Step 5: Commit Task 4**

```bash
cd /root/homelab && git add home-soc/integrations/wire_n8n_keep.py home-soc/tests/test_n8n_keep.py && git commit -m "feat(soc): wire OpenCTI, verifiable ui_url audit table, follow-up mode, and Resolve closure sync"
```

---

### Task 5: Deploy MCP Services + n8n/Keep Workflows & Verify Full Live 5-Stage Lifecycle

**Files:**
- Sync to runtime:
  - `/root/homelab/home-soc/packages/homelab_soc/mcp_soc_tools.py` → `/srv/mcp/services/soc-tools-mcp/server.py` (or mounted path — verify exact `compose.yaml` path first!)
  - `/root/homelab/home-soc/packages/homelab_soc/mcp_keep.py` → `/srv/mcp/services/keep-mcp/server.py`
  - `/root/homelab/home-soc/packages/homelab_soc/mcp_soc.py` → `/srv/mcp/services/soc-mcp/` (verify exact path in `/srv/mcp/compose.yaml` first!)

- [ ] **Step 1: Sync updated MCP modules and rebuild ONLY the affected MCP containers (`--no-deps`)**

Inspect `/srv/mcp/compose.yaml` for exact build paths of `mcp-soc-tools`, `mcp-soc`, and `mcp-keep`; copy updated files, run `docker compose build <svc> && docker compose up -d --no-deps --force-recreate <svc>` for each, and verify live JSON-RPC `tools/list` on `/keep/mcp` (17 tools), `/elastic/mcp` (8 tools), `/arkime/mcp` (4 tools), `/bloodhound/mcp` (5 tools), `/opencti/mcp` (6 tools including `opencti_search_attack_patterns`), and `/soc/mcp`.

- [ ] **Step 2: Deploy updated n8n & Keep workflows + Topology**

Run: `cd /root/homelab/home-soc && uv run python integrations/wire_n8n_keep.py`
Expected: `Wired & activated 7 n8n workflows + 6 Keep YAML workflows + 6 Topology hosts cleanly`.

- [ ] **Step 3: Run Live Full-Lifecycle E2E Verification**

Execute a realistic 2-stage live test and verify EVERY stage:
1. **Stage 1 → 2 → 3 (Initial):** POST realistic Stage-1 alert (WinRM PowerShell on `win-ws01` from `10.66.66.50`) to `/webhook/soc-elastic-alert` → confirm `07` creates a new Incident → Keep auto-fires `08` (`initial`) → confirm **`AI Investigator`** posts an HTML Activity comment containing the **"Checks Performed & Links"** table with real clickable `https://elastic.frenzel.lol/...`, `https://pcap.frenzel.lol/...`, `https://cti.frenzel.lol/...`, `https://ad.frenzel.lol/...`, and `https://grr.frenzel.lol/...` URLs, zero AI header fields (`enrichments == {}`), and Incident remains `firing`.
2. **Stage 2 → 3 (Follow-Up):** POST a related Stage-2 alert on `win-ws01` → confirm `07` attaches it to the *same* Incident (`alerts_count == 2`, no duplicate Incident) → confirm `08` (`followup`) posts a concise incremental update comment under Activity.
3. **Stage 4 → 5 (Resolve Closure Sync):** Mark the test Incident `resolved` via Keep API (`POST /incidents/{id}/status`) → confirm `n8n-sync-incident-resolved` fires automatically → confirm ALL linked alerts in Keep become `resolved` + Kibana close call runs + 1-line `SOC Automation` closure comment appears under Activity with zero recursive loops!
4. **Visual Browser Check:** Capture Playwright screenshot of the Activity tab and verify rendered HTML table + clickable links + zero console errors (other than harmless built-in CopilotKit probe).

- [ ] **Step 4: Commit `/srv/mcp` locally and push `/root/homelab` to `origin/main`**

```bash
cd /srv/mcp && git add -A && git commit -m "feat(mcp): deploy ui_url deep-links, OpenCTI ATT&CK, OCSF fix, and Keep follow-up trigger"
cd /root/homelab && git push origin main
```
