CREATE TABLE IF NOT EXISTS soc.purple_runs (
    run_id String,
    recorded_dt DateTime64(3, 'UTC') DEFAULT now64(3),
    campaign_id LowCardinality(String),
    campaign_name String,
    triggered_by LowCardinality(String) DEFAULT 'cli',
    status LowCardinality(String),
    total_steps UInt16 DEFAULT 0,
    detected_count UInt16 DEFAULT 0,
    telemetry_only_count UInt16 DEFAULT 0,
    missed_count UInt16 DEFAULT 0,
    overall_score_pct Float32 DEFAULT 0.0,
    median_mttd_sec Float32 DEFAULT -1.0,
    summary_json String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(recorded_dt)
ORDER BY (campaign_id, recorded_dt, run_id)
TTL toDateTime(recorded_dt) + INTERVAL 365 DAY;

CREATE TABLE IF NOT EXISTS soc.purple_results (
    run_id String,
    recorded_dt DateTime64(3, 'UTC') DEFAULT now64(3),
    step_id LowCardinality(String),
    technique_id LowCardinality(String),
    tactic LowCardinality(String),
    name String,
    target_host LowCardinality(String),
    status LowCardinality(String),
    telemetry_hits UInt32 DEFAULT 0,
    suricata_hits UInt32 DEFAULT 0,
    bus_verdict_hits UInt32 DEFAULT 0,
    siem_alert_hits UInt32 DEFAULT 0,
    telemetry_mttd_sec Float32 DEFAULT -1.0,
    siem_mttd_sec Float32 DEFAULT -1.0,
    matched_rules Array(String),
    kibana_alert_url String DEFAULT '',
    grr_flow_id String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(recorded_dt)
ORDER BY (technique_id, recorded_dt, run_id, step_id)
TTL toDateTime(recorded_dt) + INTERVAL 365 DAY;
