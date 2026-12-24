import { describe, expect, it } from "vitest";
import adminWorker from "./index";

describe("TrapCloud admin API boundary", () => {
  it("returns a minimal health response without exposing database data", async () => {
    const response = await adminWorker.fetch(
      new Request("http://localhost:8788/health"),
      {} as never,
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      service: "TrapCloud",
      component: "trap-admin",
      status: "operational",
      version: "0.8.0",
    });
  });

  it("reports local token authentication mode by default", async () => {
    const response = await adminWorker.fetch(
      new Request("http://localhost:8788/"),
      {} as never,
    );
    await expect(response.json()).resolves.toMatchObject({
      authenticationMode: "local-token",
      authentication: "Bearer token required for /api/* routes",
    });
  });

  it("reports Cloudflare Access mode when configured", async () => {
    const response = await adminWorker.fetch(
      new Request("http://localhost:8788/"),
      { AUTH_MODE: "cloudflare-access" } as never,
    );
    await expect(response.json()).resolves.toMatchObject({
      authenticationMode: "cloudflare-access",
      authentication: "Cloudflare Access JWT required for /api/* routes",
    });
  });

  it("rejects incident listing without a bearer token", async () => {
    const response = await adminWorker.fetch(
      new Request("http://localhost:8788/api/incidents"),
      { ADMIN_API_TOKEN: "a-valid-local-admin-token-that-is-long-enough" } as never,
    );

    expect(response.status).toBe(401);
  });

  it("fails closed when the admin secret is not configured", async () => {
    const response = await adminWorker.fetch(
      new Request("http://localhost:8788/api/incidents"),
      {} as never,
    );

    expect(response.status).toBe(401);
  });
  it.each([
    "/api/events",
    "/api/analytics/overview",
    "/api/analytics/geography",
    "/api/analytics/techniques",
  ])("requires authentication for %s", async (path) => {
    const response = await adminWorker.fetch(
      new Request(`http://localhost:8788${path}`),
      { ADMIN_API_TOKEN: "a-valid-local-admin-token-that-is-long-enough" } as never,
    );

    expect(response.status).toBe(401);
  });

});
