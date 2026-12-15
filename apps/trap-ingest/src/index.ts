
/**
 * TrapCloud
 * Cloud-Native Honeypot & Cyber Threat Intelligence Platform
 *
 * Service: trap-ingest
 * Purpose: HTTP entry point for the honeypot telemetry collector.
 *
 * Initial version: 0.1.0
 */

export default {
  async fetch(request: Request): Promise<Response> {

    const url = new URL(request.url);

    // Health-check endpoint
    if (url.pathname === "/health") {

      if (request.method !== "GET") {
        return new Response(
          JSON.stringify({
            error: "Method not allowed"
          }),
          {
            status: 405,
            headers: {
              "Content-Type": "application/json",
              "Allow": "GET"
            }
          }
        );
      }

      return new Response(
        JSON.stringify({
          service: "TrapCloud",
          component: "trap-ingest",
          status: "healthy",
          version: "0.1.0",
          timestamp: new Date().toISOString()
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store"
          }
        }
      );
    }

    // Default response
    return new Response(
      JSON.stringify({
        application: "TrapCloud",
        message: "Honeypot telemetry service is running.",
        status: "operational"
      }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store"
        }
      }
    );
  }
};
