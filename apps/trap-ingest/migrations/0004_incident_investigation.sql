-- TrapCloud incident investigation notes and status audit history.

CREATE TABLE IF NOT EXISTS incident_notes (
    note_id TEXT PRIMARY KEY NOT NULL,
    incident_id TEXT NOT NULL,
    author_label TEXT NOT NULL DEFAULT 'admin',
    note_text TEXT NOT NULL
        CHECK (length(note_text) BETWEEN 1 AND 2000),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident_time
ON incident_notes (incident_id, created_at);

CREATE TABLE IF NOT EXISTS incident_status_history (
    history_id TEXT PRIMARY KEY NOT NULL,
    incident_id TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL
        CHECK (new_status IN ('open', 'investigating', 'resolved', 'false_positive')),
    actor_label TEXT NOT NULL DEFAULT 'admin',
    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_status_history_incident_time
ON incident_status_history (incident_id, changed_at);
