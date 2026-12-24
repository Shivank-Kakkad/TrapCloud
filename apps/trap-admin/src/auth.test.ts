import { describe, expect, it } from "vitest";
import {
  verifyAdminRequest,
  verifyBearerToken,
  verifyCloudflareAccess,
} from "./auth";

const TOKEN = "trapcloud-local-admin-token-0123456789-abcdef";

function bearerRequest(value = TOKEN): Request {
  return new Request("http://localhost:8788/api/incidents", {
    headers: { Authorization: `Bearer ${value}` },
  });
}

describe("verifyBearerToken", () => {
  it("accepts the configured bearer token", () => {
    expect(verifyBearerToken(bearerRequest(), TOKEN)).toBe(true);
  });

  it("rejects a missing authorization header", () => {
    expect(
      verifyBearerToken(
        new Request("http://localhost:8788/api/incidents"),
        TOKEN,
      ),
    ).toBe(false);
  });

  it("rejects an incorrect token", () => {
    expect(verifyBearerToken(bearerRequest("incorrect-token-value"), TOKEN)).toBe(false);
  });

  it("rejects a missing configured secret", () => {
    expect(verifyBearerToken(bearerRequest(), undefined)).toBe(false);
  });

  it("rejects a configured secret shorter than 32 bytes", () => {
    expect(verifyBearerToken(bearerRequest("short-secret"), "short-secret")).toBe(false);
  });

  it("rejects a token without the Bearer scheme", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: TOKEN },
    });
    expect(verifyBearerToken(request, TOKEN)).toBe(false);
  });

  it("rejects forwarded credentials with extra content", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: `Bearer ${TOKEN} extra` },
    });
    expect(verifyBearerToken(request, TOKEN)).toBe(false);
  });
});

describe("verifyCloudflareAccess", () => {
  it("fails closed when the Access assertion is missing", async () => {
    const request = new Request("https://console.example.com/api/incidents");
    await expect(
      verifyCloudflareAccess(
        request,
        "https://example-team.cloudflareaccess.com",
        "expected-audience",
      ),
    ).resolves.toBe(false);
  });

  it("rejects a non-Cloudflare team domain", async () => {
    const request = new Request("https://console.example.com/api/incidents", {
      headers: { "Cf-Access-Jwt-Assertion": "not-a-jwt" },
    });
    await expect(
      verifyCloudflareAccess(
        request,
        "https://attacker.example.com",
        "expected-audience",
      ),
    ).resolves.toBe(false);
  });

  it("rejects a team-domain URL containing an unexpected path", async () => {
    const request = new Request("https://console.example.com/api/incidents", {
      headers: { "Cf-Access-Jwt-Assertion": "not-a-jwt" },
    });
    await expect(
      verifyCloudflareAccess(
        request,
        "https://example-team.cloudflareaccess.com/unexpected",
        "expected-audience",
      ),
    ).resolves.toBe(false);
  });

  it("rejects missing Access audience configuration", async () => {
    const request = new Request("https://console.example.com/api/incidents");
    await expect(
      verifyCloudflareAccess(
        request,
        "https://example-team.cloudflareaccess.com",
        undefined,
      ),
    ).resolves.toBe(false);
  });
});

describe("verifyAdminRequest", () => {
  it("preserves local token authentication when AUTH_MODE is unset", async () => {
    await expect(
      verifyAdminRequest(bearerRequest(), { ADMIN_API_TOKEN: TOKEN }),
    ).resolves.toBe(true);
  });

  it("uses the local token only in local-token mode", async () => {
    await expect(
      verifyAdminRequest(bearerRequest(), {
        AUTH_MODE: "local-token",
        ADMIN_API_TOKEN: TOKEN,
      }),
    ).resolves.toBe(true);
  });

  it("does not fall back to bearer tokens in Cloudflare Access mode", async () => {
    await expect(
      verifyAdminRequest(bearerRequest(), {
        AUTH_MODE: "cloudflare-access",
        ADMIN_API_TOKEN: TOKEN,
      }),
    ).resolves.toBe(false);
  });

  it("fails closed for an unknown authentication mode", async () => {
    await expect(
      verifyAdminRequest(bearerRequest(), {
        AUTH_MODE: "unknown",
        ADMIN_API_TOKEN: TOKEN,
      }),
    ).resolves.toBe(false);
  });
});
