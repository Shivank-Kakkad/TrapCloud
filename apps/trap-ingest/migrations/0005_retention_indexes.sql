-- Retention query support. Existing timestamp values are ISO-8601 UTC strings.

CREATE INDEX IF NOT EXISTS idx_incidents_status_updated_at
ON incidents (status, updated_at);
