import { describe, expect, it, vi } from "vitest";
import { allowObservation, type RateLimitBinding } from "./rate-limit";

describe("allowObservation", () => {
  it("uses a fingerprint and route as the rate-limit key", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await expect(
      allowObservation(binding, "a".repeat(64), "/admin/login"),
    ).resolves.toBe(true);

    expect(limit).toHaveBeenCalledWith({
      key: `${"a".repeat(64)}:/admin/login`,
    });
  });

  it("does not pass a plaintext address into the limiter", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await allowObservation(binding, "b".repeat(64), "/wp-admin");

    const key = limit.mock.calls[0][0].key;
    expect(key).not.toContain("203.0.113.42");
    expect(key).toContain("b".repeat(64));
  });

  it("returns false when the binding reports a rate limit", async () => {
    const binding = {
      limit: vi.fn().mockResolvedValue({ success: false }),
    } as RateLimitBinding;

    await expect(
      allowObservation(binding, "c".repeat(64), "/.env"),
    ).resolves.toBe(false);
  });

  it("fails closed when the binding is missing", async () => {
    await expect(
      allowObservation(undefined, "d".repeat(64), "/admin/login"),
    ).resolves.toBe(false);
  });

  it("fails closed when the rate-limit service throws", async () => {
    const binding = {
      limit: vi.fn().mockRejectedValue(new Error("unavailable")),
    } as RateLimitBinding;

    await expect(
      allowObservation(binding, "e".repeat(64), "/admin/login"),
    ).resolves.toBe(false);
  });

  it("uses a route-scoped fallback when no source fingerprint is available", async () => {
    const limit = vi.fn().mockResolvedValue({ success: true });
    const binding = { limit } as RateLimitBinding;

    await allowObservation(binding, null, "/phpmyadmin");

    expect(limit).toHaveBeenCalledWith({
      key: "unfingerprinted:/phpmyadmin",
    });
  });
});
