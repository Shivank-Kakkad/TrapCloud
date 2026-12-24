import { describe, expect, it } from "vitest";
import {
  runRetentionCleanup,
  type RetentionDatabase,
  type RetentionStatement,
} from "./retention";

class FakeStatement implements RetentionStatement {
  values: Array<string | number | null> = [];

  constructor(
    private readonly query: string,
    private readonly calls: Array<{ query: string; values: Array<string | number | null> }>,
    private readonly changes: number[],
  ) {}

  bind(...values: Array<string | number | null>): RetentionStatement {
    this.values = values;
    return this;
  }

  async run(): Promise<unknown> {
    this.calls.push({ query: this.query, values: this.values });
    return { meta: { changes: this.changes.shift() ?? 0 } };
  }
}

class FakeDatabase implements RetentionDatabase {
  calls: Array<{ query: string; values: Array<string | number | null> }> = [];

  constructor(private readonly changes: number[]) {}

  prepare(query: string): RetentionStatement {
    return new FakeStatement(query, this.calls, this.changes);
  }
}

describe("runRetentionCleanup", () => {
  it("uses 30-day event and 180-day closed-incident cutoffs by default", async () => {
    const db = new FakeDatabase([0, 0, 0, 0, 0]);
    const now = new Date("2026-12-24T00:00:00.000Z");

    const result = await runRetentionCleanup(db, { now });

    expect(result.eventCutoff).toBe("2026-11-24T00:00:00.000Z");
    expect(result.closedIncidentCutoff).toBe("2026-06-27T00:00:00.000Z");
    expect(result.closedIncidentsDeleted).toBe(0);
    expect(result.unlinkedEventsDeleted).toBe(0);
    expect(db.calls).toHaveLength(5);
  });

  it("removes child records before deleting closed incidents", async () => {
    const db = new FakeDatabase([3, 2, 8, 1, 5]);

    const result = await runRetentionCleanup(db, {
      now: new Date("2026-12-24T00:00:00.000Z"),
      batchSize: 10,
    });

    expect(db.calls).toHaveLength(5);
    expect(db.calls[0].query).toContain("DELETE FROM incident_notes");
    expect(db.calls[1].query).toContain("DELETE FROM incident_status_history");
    expect(db.calls[2].query).toContain("DELETE FROM incident_events");
    expect(db.calls[3].query).toContain("DELETE FROM incidents");
    expect(db.calls[4].query).toContain("DELETE FROM security_events");
    expect(result.notesDeleted).toBe(3);
    expect(result.statusHistoryDeleted).toBe(2);
    expect(result.evidenceLinksDeleted).toBe(8);
    expect(result.closedIncidentsDeleted).toBe(1);
    expect(result.unlinkedEventsDeleted).toBe(5);
  });

  it("selects only old resolved or false-positive incidents for child cleanup", async () => {
    const db = new FakeDatabase([0, 0, 0, 0, 0]);

    await runRetentionCleanup(db);

    for (const call of db.calls.slice(0, 4)) {
      expect(call.query).toContain(
        "incident.status IN ('resolved', 'false_positive')",
      );
      expect(call.query).toContain("incident.updated_at < ?");
    }
  });

  it("never deletes evidence linked to any retained incident", async () => {
    const db = new FakeDatabase([0, 0, 0, 0, 0]);

    await runRetentionCleanup(db);

    expect(db.calls[3].query).toContain("NOT EXISTS");
    expect(db.calls[3].query).toContain("incident_events AS evidence");
    expect(db.calls[4].query).toContain("evidence.event_id = event.event_id");
  });

  it("deletes each child table in bounded batches", async () => {
    const db = new FakeDatabase([
      10, 4, // notes: two batches
      0, // status history
      0, // incident evidence
      0, // closed incidents
      100, 100, 100, // old unlinked events: maximum three batches
    ]);

    const result = await runRetentionCleanup(db, {
      batchSize: 10,
      maxBatchesPerTable: 3,
    });

    expect(result.notesDeleted).toBe(14);
    expect(result.unlinkedEventsDeleted).toBe(300);
    expect(db.calls).toHaveLength(8);
    for (const call of db.calls) {
      expect(call.query).toContain("LIMIT ?");
      expect(call.values[1]).toBe(10);
    }
  });

  it("rejects unsafe retention or batch settings", async () => {
    const db = new FakeDatabase([]);

    await expect(
      runRetentionCleanup(db, { eventRetentionDays: 0 }),
    ).rejects.toThrow("Invalid retention cleanup configuration.");

    await expect(
      runRetentionCleanup(db, { batchSize: 5_000 }),
    ).rejects.toThrow("Invalid retention cleanup configuration.");
  });
});
