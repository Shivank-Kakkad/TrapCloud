/**
 * TrapCloud event correlation and incident persistence.
 *
 * Correlation is based on a keyed pseudonymous source fingerprint and
 * short time windows. It produces evidence-backed candidates, not attribution.
 */

export interface CorrelationEvent {
  event_id: string;
  occurred_at: string;
  route: string;
  category: string;
}

export interface CorrelationFinding {
  incidentType: "reconnaissance_pattern" | "brute_force_pattern";
  title: string;
  ruleId: string;
  riskScore: number;
  severity: "medium" | "high";
  attackTechniques: string[];
  eventIds: string[];
  endpoints: string[];
  summary: string;
}

interface D1PreparedStatement {
  bind(...values: Array<string | number | null>): D1PreparedStatement;
  run(): Promise<unknown>;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<{ results: T[] }>;
}

export interface CorrelationDatabase {
  prepare(query: string): D1PreparedStatement;
}

const RECON_WINDOW_MS = 15 * 60 * 1_000;
const BRUTE_FORCE_WINDOW_MS = 10 * 60 * 1_000;
const MAX_WINDOW_EVENTS = 100;

function withinWindow(
  event: CorrelationEvent,
  windowStart: number,
  now: number,
): boolean {
  const occurred = Date.parse(event.occurred_at);
  return Number.isFinite(occurred) && occurred >= windowStart && occurred <= now;
}

export function evaluateCorrelationWindow(
  events: CorrelationEvent[],
  now = Date.now(),
): CorrelationFinding[] {
  const findings: CorrelationFinding[] = [];

  const reconStart = now - RECON_WINDOW_MS;
  const reconEvents = events.filter((event) =>
    withinWindow(event, reconStart, now),
  );
  const endpoints = Array.from(
    new Set(reconEvents.map((event) => event.route)),
  ).sort();

  // Require at least three distinct decoy routes in fifteen minutes.
  if (endpoints.length >= 3 && reconEvents.length >= 3) {
    findings.push({
      incidentType: "reconnaissance_pattern",
      title: "Multi-endpoint reconnaissance pattern",
      ruleId: "TC-CORR-RECON-001",
      riskScore: 50,
      severity: "high",
      attackTechniques: ["T1595"],
      eventIds: reconEvents.map((event) => event.event_id),
      endpoints,
      summary:
        "The same pseudonymous source interacted with at least three distinct decoy endpoints within fifteen minutes. This is consistent with active scanning, but does not identify an individual or prove malicious intent.",
    });
  }

  const bruteStart = now - BRUTE_FORCE_WINDOW_MS;
  const loginSubmissions = events.filter(
    (event) =>
      event.category === "decoy_login_submission" &&
      withinWindow(event, bruteStart, now),
  );

  // Five or more submissions to decoy authentication forms in ten minutes.
  if (loginSubmissions.length >= 5) {
    const bruteEndpoints = Array.from(
      new Set(loginSubmissions.map((event) => event.route)),
    ).sort();

    findings.push({
      incidentType: "brute_force_pattern",
      title: "Repeated decoy authentication submissions",
      ruleId: "TC-CORR-BRUTE-001",
      riskScore: 60,
      severity: "high",
      attackTechniques: ["T1110"],
      eventIds: loginSubmissions.map((event) => event.event_id),
      endpoints: bruteEndpoints,
      summary:
        "At least five submissions reached non-functional decoy login forms from the same pseudonymous source within ten minutes. This is consistent with repeated authentication guessing; submitted credentials were not retained.",
    });
  }

  return findings;
}

export async function correlateAndPersist(
  db: CorrelationDatabase,
  sourceFingerprint: string,
  now = new Date(),
): Promise<string[]> {
  const nowMs = now.getTime();
  const oldest = new Date(nowMs - RECON_WINDOW_MS).toISOString();
  const currentTime = now.toISOString();

  const recent = await db
    .prepare(
      `SELECT event_id, occurred_at, route, category
       FROM security_events
       WHERE source_fingerprint = ?
         AND occurred_at >= ?
         AND occurred_at <= ?
       ORDER BY occurred_at DESC
       LIMIT ${MAX_WINDOW_EVENTS}`,
    )
    .bind(sourceFingerprint, oldest, currentTime)
    .all<CorrelationEvent>();

  const findings = evaluateCorrelationWindow(recent.results, nowMs);
  const incidentIds: string[] = [];

  for (const finding of findings) {
    const findingStart =
      finding.incidentType === "brute_force_pattern"
        ? new Date(nowMs - BRUTE_FORCE_WINDOW_MS).toISOString()
        : oldest;

    const existing = await db
      .prepare(
        `SELECT incident_id, first_seen_at
         FROM incidents
         WHERE source_fingerprint = ?
           AND incident_type = ?
           AND status IN ('open', 'investigating')
           AND last_seen_at >= ?
         ORDER BY last_seen_at DESC
         LIMIT 1`,
      )
      .bind(sourceFingerprint, finding.incidentType, findingStart)
      .first<{ incident_id: string; first_seen_at: string }>();

    const eventTimes = recent.results
      .filter((event) => finding.eventIds.includes(event.event_id))
      .map((event) => event.occurred_at)
      .sort();

    const firstSeen = eventTimes[0] ?? currentTime;
    const lastSeen = eventTimes[eventTimes.length - 1] ?? currentTime;
    const evidence = JSON.stringify({
      ruleId: finding.ruleId,
      eventCount: finding.eventIds.length,
      endpoints: finding.endpoints,
      windowMinutes:
        finding.incidentType === "brute_force_pattern" ? 10 : 15,
      note: finding.summary,
    });
    const techniques = JSON.stringify(finding.attackTechniques);

    let incidentId: string;

    if (existing) {
      incidentId = existing.incident_id;
      await db
        .prepare(
          `UPDATE incidents
           SET last_seen_at = ?,
               event_count = ?,
               risk_score = ?,
               severity = ?,
               evidence_summary = ?,
               attack_techniques = ?,
               updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           WHERE incident_id = ?`,
        )
        .bind(
          lastSeen,
          finding.eventIds.length,
          finding.riskScore,
          finding.severity,
          evidence,
          techniques,
          incidentId,
        )
        .run();
    } else {
      incidentId = crypto.randomUUID();
      await db
        .prepare(
          `INSERT INTO incidents (
             incident_id,
             incident_type,
             title,
             status,
             severity,
             risk_score,
             source_fingerprint,
             first_seen_at,
             last_seen_at,
             event_count,
             evidence_summary,
             attack_techniques
           ) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          incidentId,
          finding.incidentType,
          finding.title,
          finding.severity,
          finding.riskScore,
          sourceFingerprint,
          firstSeen,
          lastSeen,
          finding.eventIds.length,
          evidence,
          techniques,
        )
        .run();
    }

    // Link every event that supports this finding. The compound primary key
    // makes this operation safe when the correlation window is re-evaluated.
    for (const eventId of finding.eventIds) {
      await db
        .prepare(
          `INSERT OR IGNORE INTO incident_events
           (incident_id, event_id)
           VALUES (?, ?)`,
        )
        .bind(incidentId, eventId)
        .run();
    }

    incidentIds.push(incidentId);
  }

  return incidentIds;
}
