import { describe, expect, it, vi } from "vitest";
import {
  checkObservationRateLimit,
  type RateLimitBinding,
} from "./rate-limit";

describe("checkObservationRateLimit", () => {
  it("uses a fingerprint and route as the rate-limit key", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await expect(
      checkObservationRateLimit(binding, "a".repeat(64), "/admin/login"),
    ).resolves.toBe("allowed");

    expect(limit).toHaveBeenCalledWith({
      key: `${"a".repeat(64)}:/admin/login`,
    });
  });

  it("does not pass a plaintext address into the limiter", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await checkObservationRateLimit(binding, "b".repeat(64), "/wp-admin");

    const key = limit.mock.calls[0][0].key;
    expect(key).not.toContain("203.0.113.42");
    expect(key).toContain("b".repeat(64));
  });

  it("returns limited when the binding rejects a request", async () => {
    const binding = {
      limit: vi.fn().mockResolvedValue({ success: false }),
    } as RateLimitBinding;

    await expect(
      checkObservationRateLimit(binding, "c".repeat(64), "/.env"),
    ).resolves.toBe("limited");
  });

  it("returns unavailable when the binding is missing", async () => {
    await expect(
      checkObservationRateLimit(undefined, "d".repeat(64), "/admin/login"),
    ).resolves.toBe("unavailable");
  });

  it("returns unavailable when the rate-limit service throws", async () => {
    const binding = {
      limit: vi.fn().mockRejectedValue(new Error("unavailable")),
    } as RateLimitBinding;

    await expect(
      checkObservationRateLimit(binding, "e".repeat(64), "/admin/login"),
    ).resolves.toBe("unavailable");
  });

  it("uses a route-scoped fallback when no source fingerprint is available", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await checkObservationRateLimit(binding, null, "/phpmyadmin");

    expect(limit).toHaveBeenCalledWith({
      key: "unfingerprinted:/phpmyadmin",
    });
  });
});
