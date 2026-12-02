# End-to-End Keep Alert-to-Finished-Incident SOC Workflow Design

**Date:** 2026-12-02  
**Owner:** Philipp Frenzel (Homelab SOC on `daybreak` & `eclipse`)  
**Status:** Draft (Pending Review & Approval)

---

## 1. Intent & Why

Turn Keep (`https://keep.frenzel.lol`) + n8n SOAR + the central Homelab MCP Gateway into a transparent, end-to-end **Alert-to-Finished-Incident** workflow where:

- Every alert arriving in the Keep Feed is automatically correlated into a clean Keep Incident.
- An autonomous Tier-2 **`AI Investigator`** investigates across **Elastic SIEM, Arkime PCAP, BloodHound AD, OpenCTI, and Homelab SOC (ClickHouse OCSF / Detector Bus / Lineage)**, updates Keep's **Topology** map when new host-to-host lateral movement is discovered, and posts a single rich HTML investigation report directly under the Incident's **Activity** tab.
- **Every AI claim is verifiable in one click:** the Activity report explicitly lists every check/query the agent ran alongside exact, tool-generated clickable deep-links (`https://elastic.frenzel.lol/...`, `https://pcap.frenzel.lol/...`, `https://cti.frenzel.lol/...`, `https://ad.frenzel.lol/...`, `https://grr.frenzel.lol/...`).
- **Human-in-the-loop control is absolute:** every Incident stays **open** until Philipp manually clicks **Resolve** in Keep. AI never auto-closes Incidents and never auto-contains hosts.
- When Philipp clicks **Resolve** on an Incident, finishing the Incident cleanly propagates closure to all linked Keep alerts and their corresponding Elastic/Kibana Detection Engine alerts — leaving zero dangling alerts behind.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **End-to-end 5-stage lifecycle** from Alert in Keep Feed → Correlated Incident → Verifiable AI Investigation → Human Review / Adaptive Response → Clean Resolved Incident.
2. **Read-only OpenCTI threat intelligence in `08 - AI Incident Investigator`:** wire `/opencti/mcp` so IPs, domains, hashes, indicators, reports, and MITRE ATT&CK patterns are checked against OpenCTI on every investigation (strictly read-only — no CTI writes from Keep/n8n).
3. **Zero hallucinated links ("Show Your Work"):** every query/lookup MCP tool in `/elastic/mcp`, `/arkime/mcp`, `/bloodhound/mcp`, and `/opencti/mcp` computes and returns an exact `ui_url` field in its JSON output; `AI Investigator` renders a structured HTML **"Checks Performed & Links"** table in its Activity comment using those exact URLs.
4. **Incremental follow-up on multi-stage attacks:** when `07 - AI Incident Correlator` attaches a *new* alert to an *already-open* Incident, it triggers `08 - AI Incident Investigator` in follow-up mode (with a 20s per-incident burst debounce) so `AI Investigator` posts a concise incremental update comment under Activity covering the newly attached alert without duplicating the full initial report.
5. **Clean closure propagation on Resolve:** when Philipp marks an Incident **Resolved** in Keep, n8n automatically resolves all linked alerts in Keep and closes them in Kibana Elastic Security (`POST /api/detection_engine/signals/status`).
6. **Fix 3 live-observed MCP reliability gaps** uncovered during testing:
   - `elastic_host_activity`: match short/FQDN/case-insensitive `host.name` instead of strict `term` match.
   - `bh_shortest_path_to_tier0`: treat BloodHound CE HTTP `404` on `/api/v2/graphs/cypher` as `0 paths found` rather than an unhandled tool error.
   - `ocsf_query_sql`: strip trailing semicolons / user-provided `FORMAT` clauses and return structured JSON errors (including ClickHouse error snippet) instead of crashing the tool call.

### Non-Goals
- No automated host containment (containment stays strictly manual via 1-click `n8n-contain-host` with the Tier-0 guardrail).
- No automated Incident resolution or alert dismissal by AI.
- No OpenCTI writeback / export from Keep or n8n (OpenCTI stays strictly read-only enrichment).
- No GRR flow execution from Keep or n8n (GRR remains strictly a clickable drilldown link).
- No custom AI enrichment fields in the Keep Incident header (`enrichments` remains free of `ai_*` fields).

### Anti-Goals (Failure Conditions)
- **Infinite webhook loops:** updating an Incident (posting comments, changing fields, resolving alerts) must NEVER recursively re-trigger `08 - AI Incident Investigator` or `n8n-sync-incident-resolved`.
- **Broken or guessed URLs:** Kibana Discover RISON URLs must properly percent-encode parentheses/quotes so Keep's HTML renderer never truncates them; links must point to the exact query/timeframe the agent actually ran.
- **CTI pollution:** benign purple-team or false-positive alerts must never be auto-written to OpenCTI.
- **Tier-0 violation:** `win-dc01`, `daybreak`, and `eclipse` must remain hard-blocked from automated containment across all MCPs and n8n workflows.

---

## 3. Constraints

- **Keep UI & API reality (verified against running `soc-keep-backend` & `soc-keep-frontend`):**
  - Incident Activity comments render as rich HTML (`rehype-sanitize` GitHub schema: headings, tables, lists, links, code, `<details>`, hosted `<img>`) **only** when the comment contains `<p>`. `keep_add_incident_report` guarantees `<p>` and authenticates via Keep's `NoAuthVerifier` Bearer payload (`{"tenant_id": "keep", "user_id": "AI Investigator"}`) so comments appear under **`AI Investigator`** (`AI` avatar).
  - Keep's `PUT /incidents/{id}` crashes with HTTP 500 if `"severity"` is passed as a string; severity updates must use `POST /incidents/{id}/severity`.
  - Keep's `POST /incidents/{id}/comment` has no native file attachment upload; artifacts/evidence are linked via `<a href="https://...">` (and optional hosted `<img src="https://...">`).
  - Keep webhook executions have a short HTTP timeout (~10s): all AI n8n webhooks (`07`, `08`) MUST return `202 Accepted` immediately via `Respond to Webhook` **before** running LangChain Agent nodes.
- **Deployment safety:**
  - Rebuilding MCP containers in `/srv/mcp` must always use `docker compose up -d --no-deps --force-recreate <service>` so unrelated services (`mcp-browser`, `mcp-gcloud`) are never rebuilt.
  - All services run behind Authelia SSO (`https://keep.frenzel.lol`, `https://elastic.frenzel.lol`, `https://pcap.frenzel.lol`, `https://cti.frenzel.lol`, `https://ad.frenzel.lol`, `https://grr.frenzel.lol`).

---

## 4. Approaches Considered

1. **Approach 1 — Human-Gated Full Loop + Auto-Sync on Resolve (Selected)**
   - Incremental AI follow-up comment when a new alert attaches to an open Incident; verifiable `ui_url` deep-links from every MCP tool + read-only OpenCTI wired into `08`; automatic Keep-alert + Kibana closure sync when Philipp clicks Resolve.
   - *Why chosen:* Balances full multi-stage visibility and zero dangling Kibana alerts with strict human approval on every closure/containment and zero CTI write pollution.
2. **Approach 2 — Full Loop + Automatic OpenCTI Writeback on Resolve**
   - Same as Approach 1, plus automatic IOC export to OpenCTI on every Incident resolution.
   - *Why rejected:* Risks polluting OpenCTI with Cyber Range purple-team tests and false positives unless extra tagging friction is added at close time.
3. **Approach 3 — Minimal Loop (Investigate Once, Manual Closure)**
   - Add OpenCTI and `ui_url` links only; no follow-up investigation on newly attached alerts and no automatic Kibana/alert closure when resolving an Incident.
   - *Why rejected:* Multi-stage attacks (e.g., WinRM followed by credential dump) would leave the Activity report stale, and resolving an Incident would require manually closing every linked alert in Keep and Kibana.

---

## 5. End-to-End Architecture & Lifecycle

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ STAGE 1: ALERT INTAKE (n8n 01 Elastic / 02 YARA -> Keep Feed)               │
│  • Normalizes ECS/YARA fields, deterministic fingerprint, drilldown URLs    │
│  • POST /alerts/event -> Keep Feed                                          │
│  • Best-effort async POST -> /webhook/soc-ai-correlate (fast 202)           │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ STAGE 2: AI INCIDENT CORRELATOR (n8n 07 · Keep + Elastic MCP)               │
│  • Inspects active Incidents & firing alerts                                │
│  • Branch A (New Campaign): keep_create_incident(...) + attaches alert(s)   │
│      └─ Keep native trigger `incident:created` fires `n8n-ai-investigate`   │
│  • Branch B (Existing Open Incident): keep_attach_alerts_to_incident(...)   │
│      └─ Explicit follow-up call triggers 08 with `mode="followup"` +        │
│         `new_fingerprints=[...]` (zero `incident:updated` loop risk!)       │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ STAGE 3: AI INCIDENT INVESTIGATOR (n8n 08 · 6 MCPs)                         │
│  MCPs: /keep/mcp, /elastic/mcp, /arkime/mcp, /bloodhound/mcp,               │
│        /opencti/mcp, /soc/mcp                                               │
│  • Every tool returns exact clickable `ui_url` for the query executed       │
│  • Initial mode (`mode="initial"`): full multi-tool investigation           │
│  • Follow-up mode (`mode="followup"`): investigates newly attached alert(s) │
│    in context of prior Incident state; posts concise incremental update     │
│  • Updates Keep Topology (`keep_add_topology_link`) if new lateral edge     │
│  • Calls `keep_add_incident_report` -> HTML Activity comment as             │
│    "AI Investigator" with mandatory "Checks Performed & Links" table        │
│  • NEVER auto-closes, NEVER auto-contains, NEVER adds AI header fields      │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ STAGE 4: HUMAN REVIEW & ADAPTIVE RESPONSE (Philipp in Keep UI)              │
│  • Reviews Activity HTML report + clicks exact audit links + Topology tab   │
│  • Optional 1-click Run Workflow actions:                                   │
│      - `n8n-contain-host` (alert; non-Tier-0 only, Tier-0 hard-blocked)     │
│      - `n8n-elastic-host-context` (alert; 60m Elastic log pivot)            │
│      - `n8n-ai-investigate-incident` (incident; manual re-investigation)    │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ STAGE 5: FINISHED INCIDENT (Philipp clicks Resolve in Keep)                 │
│  • Keep workflow `n8n-sync-incident-resolved` (`incident:updated`,          │
│    guarded by `if: "'{{ incident.status }}' == 'resolved'"`)                │
│  • Calls n8n 06 (`action: sync_incident_resolved`):                         │
│      1. Fetches all alerts linked to the Incident (`GET /incidents/{id}/alerts`) │
│      2. Marks any still-open Keep alerts `resolved` (`POST /alerts/enrich`) │
│      3. Batch-closes their Elastic alert IDs in Kibana via `04`             │
│         (`POST /api/detection_engine/signals/status` -> `closed`)           │
│      4. Posts a concise 1-line audit comment under Activity confirming      │
│         how many Keep + Kibana alerts were closed                           │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Component-Level Design Details

### 6.1 Verifiable Deep-Link URLs (`ui_url`) & MCP Fixes

All public base URLs are configurable via environment variables with defaults matching Philipp's live stack:
- `SOC_KIBANA_PUBLIC_URL` = `https://elastic.frenzel.lol`
- `SOC_ARKIME_PUBLIC_URL` = `https://pcap.frenzel.lol`
- `SOC_BLOODHOUND_PUBLIC_URL` = `https://ad.frenzel.lol`
- `SOC_OPENCTI_PUBLIC_URL` = `https://cti.frenzel.lol`
- `SOC_GRR_PUBLIC_URL` = `https://grr.frenzel.lol`

1. **`/elastic/mcp` ([mcp_soc_tools.py](file:///root/homelab/home-soc/packages/homelab_soc/mcp_soc_tools.py)):**
   - Add a shared `_kibana_discover_url(kql_query, minutes)` helper (RISON-escaped & parenthesis-percent-encoded `%28` / `%29` so HTML/Markdown links never break).
   - `elastic_search_logs`: return `ui_url` pointing directly to Kibana Discover with the exact Lucene/KQL query + `now-{minutes}m` time window.
   - `elastic_host_activity`:
     - Fix host matching to use a `bool.should` clause covering exact `host.name`, lowercase short-host prefix, and `query_string` `host.name:*<short>*` (matching `06`'s proven logic).
     - Return `ui_url` pointing directly to Kibana Discover filtered by `host.name:"<host>"` over `now-{minutes}m`.
   - `kibana_list_alerts`: include per-alert `ui_url` (`https://elastic.frenzel.lol/app/security/alerts?...`) and top-level `ui_url` (`https://elastic.frenzel.lol/app/security/alerts`).
   - `kibana_get_rule`: include `ui_url` (`https://elastic.frenzel.lol/app/security/rules/id/<rule_id>`).

2. **`/arkime/mcp` ([mcp_soc_tools.py](file:///root/homelab/home-soc/packages/homelab_soc/mcp_soc_tools.py)):**
   - `arkime_search_sessions`: return `ui_url` = `https://pcap.frenzel.lol/sessions?expression=<urlencode(expression)>&date=<hours>`.
   - `arkime_host_connections`: return `ui_url` = `https://pcap.frenzel.lol/sessions?expression=ip==<ip>&date=<hours>`.
   - `arkime_get_session`: return `ui_url` = `https://pcap.frenzel.lol/sessions?expression=id==<session_id>`.

3. **`/bloodhound/mcp` ([mcp_soc_tools.py](file:///root/homelab/home-soc/packages/homelab_soc/mcp_soc_tools.py)):**
   - Fix `BloodHoundClient.request` (or Cypher callers) so HTTP `404` on `/api/v2/graphs/cypher` returns an empty graph (`{"data": {"nodes": {}, "edges": []}}`) with `"paths_found": 0` instead of throwing an error.
   - `bh_search_nodes`, `bh_get_node`, `bh_shortest_path_to_tier0`, `bh_cypher_readonly`: return `ui_url` pointing to BloodHound CE Explore (`https://ad.frenzel.lol/ui/explore` with `searchType=cypher` / `primarySearch` query parameters where supported).

4. **`/opencti/mcp` ([mcp_soc_tools.py](file:///root/homelab/home-soc/packages/homelab_soc/mcp_soc_tools.py)) — Read-Only CTI Lookups:**
   - `opencti_search_observables`: include per-item `ui_url` = `https://cti.frenzel.lol/dashboard/observations/observables/<id>` plus search-level `ui_url` = `https://cti.frenzel.lol/dashboard/search/knowledge/<urlencode(search)>`.
   - `opencti_search_indicators`: include per-item `ui_url` = `https://cti.frenzel.lol/dashboard/observations/indicators/<id>` plus search-level `ui_url`.
   - `opencti_search_reports`: include per-item `ui_url` = `https://cti.frenzel.lol/dashboard/analyses/reports/<id>` plus search-level `ui_url`.
   - **Builder Call — New `opencti_search_attack_patterns(search, limit=15)` tool:** queries OpenCTI `attackPatterns` (matching MITRE ID like `T1021.006` or technique name) and returns per-item `ui_url` = `https://cti.frenzel.lol/dashboard/techniques/attack_patterns/<id>` so `08` can link directly to MITRE ATT&CK pages in OpenCTI.
   - `opencti_create_observable`: remains available in `/opencti/mcp` for ad-hoc interactive chat (`05`), with `ui_url` added, but `08` is explicitly instructed to use OpenCTI strictly **read-only**.

5. **`/soc/mcp` ([mcp_soc.py](file:///root/homelab/home-soc/packages/homelab_soc/mcp_soc.py)):**
   - Fix `ocsf_query_sql` to strip trailing `;` and duplicate `FORMAT ...` clauses, and catch `httpx.HTTPStatusError` to return `{"ok": false, "error": ..., "hint": "Use table soc.ocsf_events"}` cleanly instead of failing the MCP tool execution.

6. **Builder Call — Alert IOC Fields in `01` & `02` Intake ([wire_n8n_keep.py](file:///root/homelab/home-soc/integrations/wire_n8n_keep.py)):**
   - Extend `01` (Elastic) and `02` (YARA) alert payload normalization to extract optional `domain` (`dns.question.name`), `url` (`url.original`), and `file_hash` (`file.hash.sha256` / YARA sha256) when present in incoming alerts so `08` can immediately query them in OpenCTI without an extra round-trip.

### 6.2 Follow-Up Trigger on Newly Attached Alerts & Burst Protection (`07` → `08`)

- **Why not Keep's `incident:updated` trigger for `08`?** Keep fires `incident:updated` on *any* edit (summary, status, severity, alerts), which risks noisy or looped re-investigations.
- **Explicit follow-up trigger with burst protection (Builder Call):**
  - Inside `mcp-keep`'s `keep_attach_alerts_to_incident(incident_id, alert_fingerprints, trigger_investigation=True)`:
    - Attaches the fingerprints to the Incident via `POST /incidents/{id}/alerts`.
    - When `trigger_investigation=True`, enforces a lightweight **20-second per-incident cooldown** (in-memory timestamp guard in `mcp-keep`) before firing a best-effort async `POST http://soc-n8n:5678/webhook/soc-ai-investigate` with `{"incident_id": ..., "mode": "followup", "new_fingerprints": [...]}`. This prevents burst attachments (3–5 alerts arriving within seconds) from spawning overlapping `08` runs while still guaranteeing follow-up updates when a new attack stage lands later.
  - Inside `07 - AI Incident Correlator`, keep a short 1-item concurrency / jitter note or `keep_create_incident` dedup check (before creating, inspect existing open Incidents with matching host/title so racing bursts attach instead of creating duplicates).
  - `08 - AI Incident Investigator` reads `mode` (`"initial"` default vs `"followup"`) and `new_fingerprints` in `Prepare Investigation Prompt`:
    - **`initial`**: Full investigation across all 6 MCPs (Keep, Elastic, Arkime, BloodHound, OpenCTI read-only, Homelab SOC) + HTML report with **"Checks Performed & Links"** table.
    - **`followup`**: Reads the newly attached alert(s) + prior Incident state, runs targeted checks for the new entities/TTPs (incl. OpenCTI + Elastic/Arkime/BloodHound as relevant), and posts a **short incremental HTML comment** (`## AI Follow-Up Update — New Alert Attached`) with its own mini **"Checks Performed & Links"** table and whether the verdict/risk changed.

### 6.3 Required "Checks Performed & Links" Audit Section in Activity Reports

Every `AI Investigator` Activity comment MUST include an HTML table (authored via Markdown table converted to HTML by `keep_add_incident_report`) with columns:

| Tool / Source | Query / Check Executed | Result Summary | Direct Link |
| --- | --- | --- | --- |
| Elastic SIEM | `host.name:"win-ws01" (60m)` | 142 events; `powershell.exe` spawned by `wsmprovhost.exe` | [Open in Kibana Discover](https://elastic.frenzel.lol/...) |
| Arkime PCAP | `ip==10.66.66.50` (24h) | 33 HTTP `POST /wsman` sessions to `10.66.66.11:5985` | [Open in Arkime](https://pcap.frenzel.lol/...) |
| OpenCTI | Observable search `10.66.66.50` | 0 threat intel matches | [Open in OpenCTI](https://cti.frenzel.lol/...) |
| BloodHound AD | Shortest path `CORP\jdoe` → Tier-0 | 0 paths found (unprivileged user) | [Open in BloodHound](https://ad.frenzel.lol/...) |
| GRR Endpoint | Client lookup `win-ws01.corp.soc.lab` | Read-only drilldown (no flow run) | [Open in GRR](https://grr.frenzel.lol/...) |

- Every `Direct Link` MUST come verbatim from a tool's `ui_url` field (or alert drilldown URL from `keep_get_incident`) — never invented from memory.

### 6.4 Incident Resolution Closure Sync (Stage 5)

- **Keep Native Workflow `n8n-sync-incident-resolved`:**
  - Triggers: `incident` (`events: [updated]`) + `manual`
  - Action `if` guard: `"'{{ incident.status }}' == 'resolved'"` (prevents firing on non-resolve updates)
  - Calls `n8n_soar` webhook (`06 - Keep Adaptive Response Router`) with `action: "sync_incident_resolved"`, `incident_id: "{{ incident.id }}"`, `status: "{{ incident.status }}"`, `incident_name: "{{ incident.user_generated_name }}"`.
- **n8n `06` Handler (`sync_incident_resolved`):**
  1. Verifies `status === 'resolved'` (otherwise returns `{ ok: true, skipped: true }`).
  2. Calls `GET /incidents/{incident_id}/alerts?limit=100` on Keep.
  3. For each linked alert whose status is not already `resolved`, marks it `resolved` in Keep (`POST /alerts/enrich` with `status: "resolved"`).
  4. Collects all non-empty `elastic_alert_id`s from linked alerts and calls `POST http://soc-n8n:5678/webhook/soc-elastic-ack` with `signal_ids` and `status: "closed"` (using Kibana 8.17 `POST /api/detection_engine/signals/status`).
  5. Posts a 1-line HTML closure confirmation comment under the Incident's **Activity** tab as `SOC Automation` (only if ≥1 alert was actually transitioned, guaranteeing strict idempotency if the workflow is triggered twice!).

### 6.5 OpenCTI Policy
- OpenCTI is strictly **read-only** in `08 - AI Incident Investigator` (no `n8n-export-to-opencti` workflow; zero automated or Keep-triggered CTI writes).

---

## 7. What's Left to the Builder

- Exact RISON encoding helper implementation details for Kibana Discover / BloodHound / OpenCTI URLs and unit test fixtures.
- Exact n8n Code node implementation for `sync_incident_resolved` in `06`.
- Live end-to-end verification sequence (alert intake → new incident → initial investigation with OpenCTI + `ui_url` audit table → 2nd alert attached → incremental follow-up comment → Resolve Incident → verify linked Keep alerts & Kibana alerts auto-closed + visual Chromium check of rendered links).
