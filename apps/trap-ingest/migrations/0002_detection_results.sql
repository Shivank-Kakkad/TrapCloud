-- Add explainable event-level detection output.
-- ATT&CK associations remain empty until correlation supplies stronger evidence.

ALTER TABLE security_events
ADD COLUMN detection_signals TEXT NOT NULL DEFAULT '[]';

ALTER TABLE security_events
ADD COLUMN attack_techniques TEXT NOT NULL DEFAULT '[]';

-- Backfill already collected local/test events with the initial baseline rules.
-- These values are provisional and should be calibrated with controlled tests.
UPDATE security_events
SET risk_score = CASE category
    WHEN 'decoy_login_page_view' THEN 5
    WHEN 'decoy_login_submission' THEN 20
    WHEN 'configuration_file_discovery' THEN 25
    ELSE 0
END,
severity = CASE category
    WHEN 'decoy_login_page_view' THEN 'low'
    WHEN 'decoy_login_submission' THEN 'medium'
    WHEN 'configuration_file_discovery' THEN 'medium'
    ELSE 'unclassified'
END,
detection_signals = CASE category
    WHEN 'decoy_login_page_view' THEN '[{"ruleId":"TC-OBS-001","points":5}]'
    WHEN 'decoy_login_submission' THEN '[{"ruleId":"TC-AUTH-001","points":20}]'
    WHEN 'configuration_file_discovery' THEN '[{"ruleId":"TC-REC-001","points":25}]'
    ELSE '[]'
END
WHERE risk_score = 0 AND severity = 'unclassified';
