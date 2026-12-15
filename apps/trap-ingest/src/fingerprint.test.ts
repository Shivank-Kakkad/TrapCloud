import { describe, expect, it } from "vitest";
import { fingerprintSource } from "./fingerprint";

const KEY_A = "trapcloud-local-test-key-0123456789-abcdef";
const KEY_B = "another-local-test-key-0123456789-abcdef";

function request(headers: Record<string, string> = {}): Request {
  return new Request("http://localhost:8787/admin/login", { headers });
}

describe("fingerprintSource", () => {
  it("returns a 64-character HMAC fingerprint when configured", async () => {
    const result = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_A,
    );

    expect(result).toMatch(/^[a-f0-9]{64}$/);
  });

  it("returns the same fingerprint for the same address and key", async () => {
    const first = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_A,
    );
    const second = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_A,
    );

    expect(first).toBe(second);
  });

  it("changes the fingerprint when the address changes", async () => {
    const first = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_A,
    );
    const second = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.43" }),
      KEY_A,
    );

    expect(first).not.toBe(second);
  });

  it("changes the fingerprint when the secret changes", async () => {
    const first = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_A,
    );
    const second = await fingerprintSource(
      request({ "CF-Connecting-IP": "203.0.113.42" }),
      KEY_B,
    );

    expect(first).not.toBe(second);
  });

  it("does not fingerprint when the secret is missing or too short", async () => {
    await expect(
      fingerprintSource(
        request({ "CF-Connecting-IP": "203.0.113.42" }),
        undefined,
      ),
    ).resolves.toBeNull();

    await expect(
      fingerprintSource(
        request({ "CF-Connecting-IP": "203.0.113.42" }),
        "short-key",
      ),
    ).resolves.toBeNull();
  });

  it("does not fall back to user-controlled X-Forwarded-For", async () => {
    const result = await fingerprintSource(
      request({ "X-Forwarded-For": "203.0.113.42" }),
      KEY_A,
    );

    expect(result).toBeNull();
  });

  it("returns null when Cloudflare source metadata is absent", async () => {
    const result = await fingerprintSource(request(), KEY_A);
    expect(result).toBeNull();
  });
});
