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
    const db = new FakeDatabase([0, 0]);
    const now = new Date("2026-12-24T00:00:00.000Z");

    const result = await runRetentionCleanup(db, { now });

    expect(result.eventCutoff).toBe("2026-11-24T00:00:00.000Z");
    expect(result.closedIncidentCutoff).toBe("2026-06-27T00:00:00.000Z");
    expect(result.closedIncidentsDeleted).toBe(0);
    expect(result.unlinkedEventsDeleted).toBe(0);
  });

  it("deletes closed incidents before old unlinked events", async () => {
    const db = new FakeDatabase([3, 5]);

    await runRetentionCleanup(db, {
      now: new Date("2026-12-24T00:00:00.000Z"),
      batchSize: 10,
    });

    expect(db.calls).toHaveLength(2);
    expect(db.calls[0].query).toContain(
      "status IN ('resolved', 'false_positive')",
    );
    expect(db.calls[1].query).toContain("NOT EXISTS");
    expect(db.calls[0].values[1]).toBe(10);
    expect(db.calls[1].values[1]).toBe(10);
  });

  it("preserves evidence linked to any retained incident", async () => {
    const db = new FakeDatabase([0, 0]);

    await runRetentionCleanup(db);

    expect(db.calls[1].query).toContain("FROM incident_events AS evidence");
    expect(db.calls[1].query).toContain("evidence.event_id = event.event_id");
  });

  it("does not select open or investigating incidents for deletion", async () => {
    const db = new FakeDatabase([0, 0]);

    await runRetentionCleanup(db);

    const incidentDelete = db.calls[0].query;
    expect(incidentDelete).toContain("status IN ('resolved', 'false_positive')");
    expect(incidentDelete).not.toContain("'open'");
    expect(incidentDelete).not.toContain("'investigating'");
  });

  it("bounds each cleanup batch and stops when fewer than batchSize rows change", async () => {
    const db = new FakeDatabase([10, 4, 100, 100, 100]);

    const result = await runRetentionCleanup(db, {
      batchSize: 10,
      maxBatchesPerTable: 3,
    });

    expect(result.closedIncidentsDeleted).toBe(14);
    expect(result.unlinkedEventsDeleted).toBe(300);
    expect(db.calls).toHaveLength(5);
    for (const call of db.calls) {
      expect(call.query).toContain("LIMIT ?");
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
