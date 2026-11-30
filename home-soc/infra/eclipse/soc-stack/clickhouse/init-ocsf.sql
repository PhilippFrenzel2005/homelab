CREATE DATABASE IF NOT EXISTS soc;

CREATE TABLE IF NOT EXISTS soc.ocsf_events (
    event_uid String,
    time_dt DateTime64(3, 'UTC') DEFAULT now64(3),
    class_name LowCardinality(String),
    event_code String DEFAULT '',
    severity LowCardinality(String) DEFAULT 'informational',
    rule_id String DEFAULT '',
    rule_title String DEFAULT '',
    host_name LowCardinality(String),
    actor_user String DEFAULT '',
    target_user String DEFAULT '',
    process_uid String DEFAULT '',
    parent_process_uid String DEFAULT '',
    process_path String DEFAULT '',
    parent_process_path String DEFAULT '',
    cmd_line String DEFAULT '',
    file_path String DEFAULT '',
    src_ip String DEFAULT '',
    dst_ip String DEFAULT '',
    dst_port UInt16 DEFAULT 0,
    raw_json String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(time_dt)
ORDER BY (host_name, class_name, time_dt, event_uid)
TTL toDateTime(time_dt) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS soc.detector_verdicts (
    verdict_id String,
    created_dt DateTime64(3, 'UTC') DEFAULT now64(3),
    window_id String,
    host_name LowCardinality(String),
    detector_id LowCardinality(String),
    model_version String,
    severity LowCardinality(String),
    summary String,
    scores_json String,
    attributions_json String,
    mitre_ids Array(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(created_dt)
ORDER BY (host_name, severity, created_dt, verdict_id)
TTL toDateTime(created_dt) + INTERVAL 180 DAY;
