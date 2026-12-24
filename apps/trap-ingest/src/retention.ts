/**
 * Bounded D1 retention cleanup.
 *
 * Order matters:
 * 1. Purge only old resolved/false-positive incidents. Their notes, status
 *    history, and evidence links are removed through ON DELETE CASCADE.
 * 2. Purge old security events only when no incident still references them.
 *
 * Open and investigating incidents are never selected for deletion.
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
    const result = await db
      .prepare(query)
      .bind(cutoff, batchSize)
      .run();

    const changes = readChanges(result);
    total += changes;

    if (changes < batchSize) break;
  }

  return total;
}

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

  // Purge closed incidents first so their dependent notes/history/links are
  // removed by foreign-key cascades. Active incidents are never selected.
  const closedIncidentsDeleted = await deleteInBatches(
    db,
    `DELETE FROM incidents
     WHERE incident_id IN (
       SELECT incident_id
       FROM incidents
       WHERE status IN ('resolved', 'false_positive')
         AND updated_at < ?
       ORDER BY updated_at ASC
       LIMIT ?
     )`,
    closedIncidentCutoff,
    batchSize,
    maxBatchesPerTable,
  );

  // Then remove only old events that no longer support any retained incident.
  const unlinkedEventsDeleted = await deleteInBatches(
    db,
    `DELETE FROM security_events
     WHERE event_id IN (
       SELECT event_id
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
    closedIncidentsDeleted,
    unlinkedEventsDeleted,
    batchSize,
    maxBatchesPerTable,
  };
}
