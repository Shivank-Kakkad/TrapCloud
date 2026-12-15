import { describe, expect, it } from "vitest";
import { verifyBearerToken } from "./auth";

const TOKEN = "trapcloud-local-admin-token-0123456789-abcdef";

describe("verifyBearerToken", () => {
  it("accepts the configured bearer token", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });

    expect(verifyBearerToken(request, TOKEN)).toBe(true);
  });

  it("rejects a missing authorization header", () => {
    const request = new Request("http://localhost:8788/api/incidents");
    expect(verifyBearerToken(request, TOKEN)).toBe(false);
  });

  it("rejects an incorrect token", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: "Bearer incorrect-token-value" },
    });

    expect(verifyBearerToken(request, TOKEN)).toBe(false);
  });

  it("rejects a missing configured secret", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });

    expect(verifyBearerToken(request, undefined)).toBe(false);
  });

  it("rejects a configured secret shorter than 32 bytes", () => {
    const request = new Request("http://localhost:8788/api/incidents", {
      headers: { Authorization: "Bearer short-secret" },
    });

    expect(verifyBearerToken(request, "short-secret")).toBe(false);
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
