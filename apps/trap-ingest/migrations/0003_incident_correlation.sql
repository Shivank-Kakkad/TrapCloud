-- TrapCloud event correlation and incident tracking.
-- Fingerprints are keyed HMAC values; never store plaintext visitor IPs.

ALTER TABLE security_events
ADD COLUMN source_fingerprint TEXT;

CREATE INDEX IF NOT EXISTS idx_security_events_source_time
ON security_events (source_fingerprint, occurred_at);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY NOT NULL,
    incident_type TEXT NOT NULL
        CHECK (incident_type IN (
            'reconnaissance_pattern',
            'brute_force_pattern'
        )),
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    severity TEXT NOT NULL
        CHECK (severity IN ('medium', 'high', 'critical')),
    risk_score INTEGER NOT NULL
        CHECK (risk_score BETWEEN 0 AND 100),
    source_fingerprint TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    evidence_summary TEXT NOT NULL DEFAULT '{}',
    attack_techniques TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_incidents_source_type_status
ON incidents (source_fingerprint, incident_type, status, last_seen_at);

CREATE INDEX IF NOT EXISTS idx_incidents_status_created
ON incidents (status, created_at);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    linked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (incident_id, event_id),
    FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
        ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES security_events (event_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_events_event
ON incident_events (event_id);
