# Purple Team (`home-soc/purple-team`)

Adversary emulation, automated detection validation, and purple-team tooling for the isolated KVM cyber range (`corp.soc.lab` / `10.66.66.0/24`).

## Layout
- **`purpleforge/`** — Automated PurpleForge validation engine (`catalog.py`, `contracts.py`, `runner.py`, `scorer.py`) measuring detection MTTD against Elastic Security and ClickHouse OCSF.
- **`clickhouse/init-purple.sql`** — ClickHouse schema for PurpleForge campaign runs and technique telemetry.
- **`addons/`** — Sanitized Docker Compose definitions for Caldera, VECTR, BloodHound CE, and OpenCTI (secrets live in local `.env` files on `daybreak`).
