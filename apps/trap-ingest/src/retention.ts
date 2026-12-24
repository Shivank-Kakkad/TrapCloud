/**
 * Bounded D1 retention cleanup.
 *
 * Delete dependent rows in small batches before deleting closed incidents.
 * This avoids one parent DELETE cascading through an unbounded number of
 * evidence links, notes, or status-history rows.
 *
 * Open and investigating incidents, and their evidence, are never selected.
 */

export interface RetentionStatement {
  bind(...values: Array<string | number | null>): RetentionStatement;
  run(): Promise<unknown>;
}

export interface RetentionDatabase {
  prepare(query: string): RetentionStatement;
}

export interface RetentionOptions {
  now?: Date;
  eventRetentionDays?: number;
  closedIncidentRetentionDays?: number;
  batchSize?: number;
  maxBatchesPerTable?: number;
}

export interface RetentionResult {
  eventCutoff: string;
  closedIncidentCutoff: string;
  notesDeleted: number;
  statusHistoryDeleted: number;
  evidenceLinksDeleted: number;
  closedIncidentsDeleted: number;
  unlinkedEventsDeleted: number;
  batchSize: number;
  maxBatchesPerTable: number;
}

function readChanges(result: unknown): number {
  if (!result || typeof result !== "object" || !("meta" in result)) return 0;
  const meta = (result as { meta?: unknown }).meta;
  if (!meta || typeof meta !== "object" || !("changes" in meta)) return 0;
  const changes = Number((meta as { changes: unknown }).changes);
  return Number.isFinite(changes) && changes > 0 ? changes : 0;
}

function cutoffFrom(now: Date, days: number): string {
  return new Date(now.getTime() - days * 24 * 60 * 60 * 1000).toISOString();
}

async function deleteInBatches(
  db: RetentionDatabase,
  query: string,
  cutoff: string,
  batchSize: number,
  maxBatches: number,
): Promise<number> {
  let total = 0;

  for (let batch = 0; batch < maxBatches; batch += 1) {
    const result = await db.prepare(query).bind(cutoff, batchSize).run();
    const changes = readChanges(result);
    total += changes;

    if (changes < batchSize) break;
  }

  return total;
}

const ELIGIBLE_INCIDENT = `incident.status IN ('resolved', 'false_positive')
  AND incident.updated_at < ?`;

export async function runRetentionCleanup(
  db: RetentionDatabase,
  options: RetentionOptions = {},
): Promise<RetentionResult> {
  const now = options.now ?? new Date();
  const eventRetentionDays = options.eventRetentionDays ?? 30;
  const closedIncidentRetentionDays =
    options.closedIncidentRetentionDays ?? 180;
  const batchSize = options.batchSize ?? 100;
  const maxBatchesPerTable = options.maxBatchesPerTable ?? 5;

  if (
    !Number.isInteger(eventRetentionDays) ||
    eventRetentionDays < 1 ||
    eventRetentionDays > 3_650 ||
    !Number.isInteger(closedIncidentRetentionDays) ||
    closedIncidentRetentionDays < 1 ||
    closedIncidentRetentionDays > 3_650 ||
    !Number.isInteger(batchSize) ||
    batchSize < 1 ||
    batchSize > 500 ||
    !Number.isInteger(maxBatchesPerTable) ||
    maxBatchesPerTable < 1 ||
    maxBatchesPerTable > 20 ||
    !Number.isFinite(now.getTime())
  ) {
    throw new Error("Invalid retention cleanup configuration.");
  }

  const eventCutoff = cutoffFrom(now, eventRetentionDays);
  const closedIncidentCutoff = cutoffFrom(now, closedIncidentRetentionDays);

  // Remove note rows associated with incidents that have been closed for
  // longer than the retention window. Each DELETE touches at most batchSize.
  const notesDeleted = await deleteInBatches(
    db,
    `DELETE FROM incident_notes
     WHERE note_id IN (
       SELECT note.note_id
       FROM incident_notes AS note
       INNER JOIN incidents AS incident
         ON incident.incident_id = note.incident_id
       WHERE ${ELIGIBLE_INCIDENT}
       ORDER BY note.created_at ASC
       LIMIT ?
     )`,
    closedIncidentCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  const statusHistoryDeleted = await deleteInBatches(
    db,
    `DELETE FROM incident_status_history
     WHERE history_id IN (
       SELECT history.history_id
       FROM incident_status_history AS history
       INNER JOIN incidents AS incident
         ON incident.incident_id = history.incident_id
       WHERE ${ELIGIBLE_INCIDENT}
       ORDER BY history.changed_at ASC
       LIMIT ?
     )`,
    closedIncidentCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  const evidenceLinksDeleted = await deleteInBatches(
    db,
    `DELETE FROM incident_events
     WHERE rowid IN (
       SELECT evidence.rowid
       FROM incident_events AS evidence
       INNER JOIN incidents AS incident
         ON incident.incident_id = evidence.incident_id
       WHERE ${ELIGIBLE_INCIDENT}
       ORDER BY evidence.linked_at ASC
       LIMIT ?
     )`,
    closedIncidentCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  // A closed incident is deleted only after all dependent rows are gone.
  const closedIncidentsDeleted = await deleteInBatches(
    db,
    `DELETE FROM incidents
     WHERE incident_id IN (
       SELECT incident.incident_id
       FROM incidents AS incident
       WHERE ${ELIGIBLE_INCIDENT}
         AND NOT EXISTS (
           SELECT 1 FROM incident_notes AS note
           WHERE note.incident_id = incident.incident_id
         )
         AND NOT EXISTS (
           SELECT 1 FROM incident_status_history AS history
           WHERE history.incident_id = incident.incident_id
         )
         AND NOT EXISTS (
           SELECT 1 FROM incident_events AS evidence
           WHERE evidence.incident_id = incident.incident_id
         )
       ORDER BY incident.updated_at ASC
       LIMIT ?
     )`,
    closedIncidentCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  // Delete stale events only if they no longer support any retained incident.
  const unlinkedEventsDeleted = await deleteInBatches(
    db,
    `DELETE FROM security_events
     WHERE event_id IN (
       SELECT event.event_id
       FROM security_events AS event
       WHERE event.occurred_at < ?
         AND NOT EXISTS (
           SELECT 1
           FROM incident_events AS evidence
           WHERE evidence.event_id = event.event_id
         )
       ORDER BY event.occurred_at ASC
       LIMIT ?
     )`,
    eventCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  return {
    eventCutoff,
    closedIncidentCutoff,
    notesDeleted,
    statusHistoryDeleted,
    evidenceLinksDeleted,
    closedIncidentsDeleted,
    unlinkedEventsDeleted,
    batchSize,
    maxBatchesPerTable,
  };
}
