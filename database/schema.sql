-- ============================================================
-- Network Traffic Analysis Bot
-- Database Schema
-- ============================================================


-- 1. Captured Packet Metadata

CREATE TABLE IF NOT EXISTS packets (

    id INTEGER PRIMARY KEY,

    timestamp TEXT NOT NULL,

    source_ip TEXT,

    destination_ip TEXT,

    protocol TEXT NOT NULL,

    source_port INTEGER
        CHECK (source_port BETWEEN 0 AND 65535),

    destination_port INTEGER
        CHECK (destination_port BETWEEN 0 AND 65535),

    packet_size INTEGER NOT NULL
        CHECK (packet_size >= 0),

    tcp_flags TEXT,

    icmp_type INTEGER
        CHECK (icmp_type BETWEEN 0 AND 255),

    icmp_code INTEGER
        CHECK (icmp_code BETWEEN 0 AND 255)

);


-- 2. Packet Metadata Indexes

CREATE INDEX IF NOT EXISTS idx_packets_timestamp
ON packets(timestamp);

CREATE INDEX IF NOT EXISTS idx_packets_source_ip
ON packets(source_ip);

CREATE INDEX IF NOT EXISTS idx_packets_destination_ip
ON packets(destination_ip);

CREATE INDEX IF NOT EXISTS idx_packets_protocol
ON packets(protocol);

CREATE INDEX IF NOT EXISTS idx_packets_destination_port
ON packets(destination_port);


-- 3. Completed detection runs

CREATE TABLE IF NOT EXISTS detection_runs (

    run_id TEXT PRIMARY KEY NOT NULL,

    recorded_at TEXT NOT NULL,

    window_start TEXT NOT NULL,

    window_end TEXT NOT NULL,

    analyzed_packets INTEGER NOT NULL
        CHECK (analyzed_packets >= 0),

    total_alerts INTEGER NOT NULL
        CHECK (total_alerts >= 0),

    result_json TEXT NOT NULL

);

CREATE INDEX IF NOT EXISTS idx_detection_runs_recorded_at
ON detection_runs(recorded_at);


-- 4. Security alerts

CREATE TABLE IF NOT EXISTS alerts (

    alert_id TEXT PRIMARY KEY NOT NULL,

    rule_id TEXT NOT NULL,

    host TEXT NOT NULL,

    subject TEXT NOT NULL,

    host_scope TEXT NOT NULL,

    severity TEXT NOT NULL
        CHECK (severity IN ('High', 'Medium', 'Low')),

    title TEXT NOT NULL,

    description TEXT NOT NULL,

    evidence_json TEXT NOT NULL,

    window_start TEXT NOT NULL,

    window_end TEXT NOT NULL,

    first_recorded_at TEXT NOT NULL,

    last_recorded_at TEXT NOT NULL,

    first_run_id TEXT NOT NULL
        REFERENCES detection_runs(run_id),

    last_run_id TEXT NOT NULL
        REFERENCES detection_runs(run_id),

    observation_count INTEGER NOT NULL DEFAULT 1
        CHECK (observation_count >= 1),

    status TEXT NOT NULL DEFAULT 'New'
        CHECK (
            status IN (
                'New',
                'Acknowledged',
                'Resolved'
            )
        ),

    status_updated_at TEXT NOT NULL

);


-- 5. Security Alert Indexes

CREATE INDEX IF NOT EXISTS idx_alerts_last_recorded_at
ON alerts(last_recorded_at);

CREATE INDEX IF NOT EXISTS idx_alerts_status_severity
ON alerts(status, severity, last_recorded_at);

CREATE INDEX IF NOT EXISTS idx_alerts_host
ON alerts(host);

CREATE INDEX IF NOT EXISTS idx_alerts_rule
ON alerts(rule_id);