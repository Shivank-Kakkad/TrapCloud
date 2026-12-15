-- TrapCloud initial telemetry schema.
-- This migration stores sanitized metadata only. Never store raw request bodies,
-- submitted credentials, IP addresses, cookies, authorization headers, or secrets.

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    occurred_at TEXT NOT NULL,
    route TEXT NOT NULL,
    http_method TEXT NOT NULL,
    category TEXT NOT NULL,
    source_country TEXT NOT NULL DEFAULT 'unknown',
    source_asn INTEGER,
    client_category TEXT NOT NULL DEFAULT 'unknown',
    body_bytes INTEGER,
    username_field_present INTEGER NOT NULL DEFAULT 0
        CHECK (username_field_present IN (0, 1)),
    password_field_present INTEGER NOT NULL DEFAULT 0
        CHECK (password_field_present IN (0, 1)),
    request_body_too_large INTEGER NOT NULL DEFAULT 0
        CHECK (request_body_too_large IN (0, 1)),
    risk_score INTEGER NOT NULL DEFAULT 0
        CHECK (risk_score BETWEEN 0 AND 100),
    severity TEXT NOT NULL DEFAULT 'unclassified'
        CHECK (severity IN ('unclassified', 'low', 'medium', 'high', 'critical')),
    inserted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_security_events_occurred_at
    ON security_events (occurred_at);

CREATE INDEX IF NOT EXISTS idx_security_events_category_time
    ON security_events (category, occurred_at);

CREATE INDEX IF NOT EXISTS idx_security_events_route_time
    ON security_events (route, occurred_at);
