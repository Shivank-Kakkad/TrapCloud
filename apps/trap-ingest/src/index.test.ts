import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "./index";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("trap-ingest service safeguards", () => {
  it("reports the rate-limit binding and retention opt-in state", async () => {
    const response = await worker.fetch(
      new Request("http://localhost:8787/health"),
      {
        OBSERVATION_LIMITER: {
          limit: vi.fn().mockResolvedValue({ success: true }),
        },
      } as never,
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      component: "trap-ingest",
      version: "0.6.0",
      observationRateLimiter: true,
      retentionEnabled: false,
    });
  });

  it("does not run retention when the explicit opt-in is absent", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const prepare = vi.fn();

    await worker.scheduled(
      { scheduledTime: Date.parse("2026-12-24T03:15:00.000Z") },
      { DB: { prepare } } as never,
    );

    expect(log).toHaveBeenCalledWith("TRAPCLOUD_RETENTION_SKIPPED_DISABLED");
    expect(prepare).not.toHaveBeenCalled();
  });

  it("fails safely when retention is enabled but D1 is unavailable", async () => {
    const warning = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    await worker.scheduled(
      { scheduledTime: Date.parse("2026-12-24T03:15:00.000Z") },
      { RETENTION_ENABLED: "true" } as never,
    );

    expect(warning).toHaveBeenCalledWith("TRAPCLOUD_RETENTION_DB_UNAVAILABLE");
  });
});
