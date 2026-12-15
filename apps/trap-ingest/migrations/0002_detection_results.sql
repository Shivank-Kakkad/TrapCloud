-- Add explainable event-level detection output.
-- ATT&CK candidates remain empty until a correlation rule has enough evidence.

ALTER TABLE security_events
ADD COLUMN detection_signals TEXT NOT NULL DEFAULT '[]';

ALTER TABLE security_events
ADD COLUMN attack_techniques TEXT NOT NULL DEFAULT '[]';
