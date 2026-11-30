# Sigma Detection-as-Code (`rules/sigma/`)

Write standard [Sigma](https://sigmahq.io/) YAML rules in this directory (with optional positive/benign-twin test fixtures in [`rules/fixtures/`](../fixtures/)).

## How the Automated Pipeline Works

On every **Pull Request** or **push to `main`** touching `rules/sigma/**`:

1. **Validate & Compile (`ubuntu-latest` in GitHub Actions):**
   - Validates Sigma YAML schema & runs all positive (`must_match`) and benign-twin (`must_ignore`) fixtures (`uv run soc-dac check`).
   - Translates every Sigma rule automatically into:
     - **Elastic Security EQL** (`detections/build/eql/<slug>.json`) using `pySigma` + `pySigma-backend-elasticsearch` (`EqlBackend` with chained Windows ECS + Linux ECS pipelines, full MITRE ATT&CK mapping, risk score, and Kibana Detection Engine API v8.17 payload).
     - **GRR Rapid Response** (`detections/build/vql/<slug>.yaml`) as ready-to-run `Custom.Sigma.*` `CLIENT` artifacts (`parse_evtx()` for Windows EVTX logsources, `pslist()` + Sysmon EVTX for Windows process creation, `pslist()` for Linux process creation, `parse_lines()` for Linux syslog/auth).
     - **ClickHouse OCSF SQL** (`detections/build/clickhouse_hunts.json`).
2. **Deploy to Homelab (`daybreak-soc-dac` self-hosted runner, `main` branch only):**
   - Pre-flight validates every compiled EQL query against Elasticsearch (`/_eql/search`).
   - Idempotently creates or updates every `sigma-<id>` EQL rule in **Kibana Detection Engine** (`https://elastic.frenzel.lol/app/security/rules`) and prunes deleted Sigma rules.

## Adding a New Sigma Rule

1. Create `rules/sigma/05_my_detection.yml` with a unique UUID `id`, `logsource`, `detection`, `level`, and MITRE `tags`.
2. (Recommended) Add a matching fixture `rules/fixtures/05_my_detection.json` with `rule_id`, `must_match`, and `must_ignore`.
3. Optionally test locally:
   ```bash
   uv run soc-dac build --out-dir /tmp/dac-build
   ```
4. Commit and push to `main` (or open a PR). GitHub Actions compiles, tests, and deploys both the Elastic EQL rule and GRR Rapid Response artifact automatically.
