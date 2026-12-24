import { evaluateObservation } from "./detection";
import { fingerprintSource } from "./fingerprint";
import { correlateAndPersist } from "./correlation";
import { checkObservationRateLimit, type RateLimitBinding } from "./rate-limit";
import { runRetentionCleanup } from "./retention";

/**
 * TrapCloud
 * Cloud-Native Honeypot & Cyber Threat Intelligence Platform
 *
 * Service: trap-ingest
 * Purpose: Serve safe HTTP decoys and persist privacy-minimized observations.
 *
 * Security notes:
 * - Never authenticate users or store submitted credentials.
 * - Never persist raw IP addresses, request bodies, query strings, or full user agents.
 * - Never execute or forward submitted payloads.
 */

const MAX_LOGIN_BODY_BYTES = 4_096;

interface D1PreparedStatement {
  bind(...values: Array<string | number | null>): D1PreparedStatement;
  run(): Promise<unknown>;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<{ results: T[] }>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

interface Env {
  DB?: D1Database;
  SOURCE_FINGERPRINT_KEY?: string;
  OBSERVATION_LIMITER?: RateLimitBinding;
  RETENTION_ENABLED?: string;
}

interface ScheduledControllerLike {
  scheduledTime: number;
}

type CloudflareRequest = Request & {
  cf?: {
    country?: unknown;
    asn?: unknown;
  };
};

type LoginBodyMetadata = {
  bodyBytes: number;
  usernameFieldPresent: boolean;
  passwordFieldPresent: boolean;
  tooLarge: boolean;
};

function responseHeaders(contentType: string): Headers {
  const headers = new Headers({
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
  });

  if (contentType.startsWith("text/html")) {
    headers.set(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
  }

  return headers;
}

function jsonResponse(
  payload: Record<string, unknown>,
  status = 200,
): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: responseHeaders("application/json; charset=utf-8"),
  });
}

function htmlResponse(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: responseHeaders("text/html; charset=utf-8"),
  });
}

function loginPage(title: string, action: string): string {
  // This is a non-functional decoy. Submitted field values are never retained.
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
</head>
<body>
  <main>
    <h1>${title}</h1>
    <p>Sign in to continue.</p>
    <form method="post" action="${action}" enctype="application/x-www-form-urlencoded">
      <label for="username">Username</label>
      <input id="username" name="username" autocomplete="off" required>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="off" required>
      <button type="submit">Sign in</button>
    </form>
  </main>
</body>
</html>`;
}

function sourceMetadata(request: Request): {
  country: string;
  asn: number | null;
  clientCategory: string;
} {
  const cf = (request as CloudflareRequest).cf;
  const countryValue = cf?.country;
  const asnValue = cf?.asn;
  const userAgent = request.headers.get("user-agent") ?? "";

  const country =
    typeof countryValue === "string" && /^[A-Z]{2}$/.test(countryValue)
      ? countryValue
      : "unknown";

  const asn =
    typeof asnValue === "number" &&
    Number.isInteger(asnValue) &&
    asnValue > 0
      ? asnValue
      : null;

  const clientCategory = !userAgent
    ? "unknown"
    : /bot|crawler|spider|scan|curl|wget|python|go-http-client|httpclient/i.test(
          userAgent,
        )
      ? "automation_or_tool"
      : "browser_or_other_client";

  return { country, asn, clientCategory };
}

async function emitObservation(
  env: Env,
  request: Request,
  route: string,
  category: string,
  extra: Partial<LoginBodyMetadata> = {},
): Promise<void> {
  const source = sourceMetadata(request);
  const sourceFingerprint = await fingerprintSource(
    request,
    env.SOURCE_FINGERPRINT_KEY,
  );

  // Check the Cloudflare rate-limit binding before any D1 write/correlation.
  // If the guard is missing, unavailable, or rejects the request, keep the
  // decoy response plausible but skip telemetry persistence.
  const rateLimitDecision = await checkObservationRateLimit(
    env.OBSERVATION_LIMITER,
    sourceFingerprint,
    route,
  );
  if (rateLimitDecision === "limited") {
    console.warn("TRAPCLOUD_OBSERVATION_RATE_LIMITED");
    return;
  }
  if (rateLimitDecision === "unavailable") {
    console.warn("TRAPCLOUD_OBSERVATION_RATE_LIMITER_UNAVAILABLE");
    return;
  }

  // Deliberately exclude IP address, query string, full user-agent,
  // cookies, authorization headers, and request-body contents.
  const detection = evaluateObservation({
    category,
    clientCategory: source.clientCategory,
    tooLarge: extra.tooLarge ?? false,
  });

  const event = {
    eventId: crypto.randomUUID(),
    occurredAt: new Date().toISOString(),
    route,
    method: request.method,
    category,
    sourceCountry: source.country,
    sourceAsn: source.asn,
    clientCategory: source.clientCategory,
    sourceFingerprint,
    bodyBytes: extra.bodyBytes ?? null,
    usernameFieldPresent: extra.usernameFieldPresent ?? false,
    passwordFieldPresent: extra.passwordFieldPresent ?? false,
    tooLarge: extra.tooLarge ?? false,
    riskScore: detection.riskScore,
    severity: detection.severity,
    detectionSignals: detection.signals,
    attackTechniqueCandidates: detection.attackTechniqueCandidates,
  };

  // Retain a minimized event in D1 when the binding is available.
  let persisted = false;
  if (env.DB) {
    try {
      await env.DB.prepare(
        `INSERT INTO security_events (
          event_id,
          occurred_at,
          route,
          http_method,
          category,
          source_country,
          source_asn,
          client_category,
          source_fingerprint,
          body_bytes,
          username_field_present,
          password_field_present,
          request_body_too_large,
          risk_score,
          severity,
          detection_signals,
          attack_techniques
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          event.eventId,
          event.occurredAt,
          event.route,
          event.method,
          event.category,
          event.sourceCountry,
          event.sourceAsn,
          event.clientCategory,
          event.sourceFingerprint,
          event.bodyBytes,
          event.usernameFieldPresent ? 1 : 0,
          event.passwordFieldPresent ? 1 : 0,
          event.tooLarge ? 1 : 0,
          event.riskScore,
          event.severity,
          JSON.stringify(event.detectionSignals),
          JSON.stringify(event.attackTechniqueCandidates),
        )
        .run();
      persisted = true;
    } catch {
      // Do not break a decoy response if persistence is temporarily unavailable.
      // Avoid logging database error details or request information.
      console.warn("TRAPCLOUD_D1_WRITE_FAILED");
    }
  }

  let correlatedIncidentCount = 0;
  if (persisted && sourceFingerprint && env.DB) {
    try {
      const incidentIds = await correlateAndPersist(
        env.DB,
        sourceFingerprint,
      );
      correlatedIncidentCount = incidentIds.length;
    } catch {
      // Keep the public decoy response available if correlation is unavailable.
      console.warn("TRAPCLOUD_CORRELATION_FAILED");
    }
  }

  // Never place the pseudonymous source fingerprint in application logs.
  console.log(
    "TRAPCLOUD_OBSERVATION",
    JSON.stringify({
      ...event,
      sourceFingerprint: undefined,
      persisted,
      correlatedIncidentCount,
      sourceFingerprintAvailable: Boolean(sourceFingerprint),
    }),
  );
}

async function inspectLoginBody(request: Request): Promise<LoginBodyMetadata> {
  const empty: LoginBodyMetadata = {
    bodyBytes: 0,
    usernameFieldPresent: false,
    passwordFieldPresent: false,
    tooLarge: false,
  };

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > MAX_LOGIN_BODY_BYTES
    ) {
      try {
        await request.body?.cancel();
      } catch {
        // The request is rejected regardless of cancellation support.
      }
      return { ...empty, bodyBytes: declaredLength, tooLarge: true };
    }
  }

  if (!request.body) return empty;

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const result = await reader.read();
      if (result.done) break;

      totalBytes += result.value.byteLength;
      if (totalBytes > MAX_LOGIN_BODY_BYTES) {
        await reader.cancel();
        return {
          ...empty,
          bodyBytes: totalBytes,
          tooLarge: true,
        };
      }

      chunks.push(result.value);
    }
  } catch {
    return { ...empty, bodyBytes: totalBytes, tooLarge: false };
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const contentType = request.headers.get("content-type") ?? "";
  const text = new TextDecoder().decode(bytes);

  try {
    if (contentType.includes("application/x-www-form-urlencoded")) {
      const fields = new URLSearchParams(text);
      return {
        bodyBytes: totalBytes,
        usernameFieldPresent: fields.has("username"),
        passwordFieldPresent: fields.has("password"),
        tooLarge: false,
      };
    }

    if (contentType.includes("application/json")) {
      const parsed: unknown = JSON.parse(text);
      if (parsed !== null && typeof parsed === "object") {
        const record = parsed as Record<string, unknown>;
        return {
          bodyBytes: totalBytes,
          usernameFieldPresent: Object.hasOwn(record, "username"),
          passwordFieldPresent: Object.hasOwn(record, "password"),
          tooLarge: false,
        };
      }
    }
  } catch {
    // Invalid bodies are not retained; only their bounded byte count is used.
  }

  return { ...empty, bodyBytes: totalBytes };
}

function methodNotAllowed(allowed: string): Response {
  return new Response("Method not allowed", {
    status: 405,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Allow": allowed,
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/health") {
      if (request.method !== "GET") return methodNotAllowed("GET");

      return jsonResponse({
        service: "TrapCloud",
        component: "trap-ingest",
        status: "healthy",
        version: "0.6.0",
        databaseBinding: Boolean(env.DB),
        detectionEngine: "enabled",
        correlationEngine: "enabled",
        sourceFingerprinting: Boolean(
          env.SOURCE_FINGERPRINT_KEY &&
          new TextEncoder().encode(env.SOURCE_FINGERPRINT_KEY).byteLength >= 32,
        ),
        observationRateLimiter: Boolean(env.OBSERVATION_LIMITER),
        retentionEnabled: env.RETENTION_ENABLED === "true",
        timestamp: new Date().toISOString(),
      });
    }

    if (path === "/" && request.method === "GET") {
      return jsonResponse({
        application: "TrapCloud",
        component: "trap-ingest",
        status: "operational",
        version: "0.6.0",
        message: "HTTP decoy service is ready.",
      });
    }

    const loginDecoys: Record<string, string> = {
      "/admin/login": "Enterprise Administration Portal",
      "/wp-admin": "Content Management Administration",
      "/phpmyadmin": "Database Administration Portal",
    };

    if (Object.hasOwn(loginDecoys, path)) {
      const title = loginDecoys[path];

      if (request.method === "GET") {
        await emitObservation(env, request, path, "decoy_login_page_view");
        return htmlResponse(loginPage(title, path));
      }

      if (request.method === "POST") {
        const metadata = await inspectLoginBody(request);

        await emitObservation(
          env,
          request,
          path,
          "decoy_login_submission",
          metadata,
        );

        if (metadata.tooLarge) {
          return jsonResponse(
            { error: "Request body exceeds the allowed size." },
            413,
          );
        }

        return htmlResponse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign-in failed</title></head>
<body>
  <main>
    <h1>Unable to sign in</h1>
    <p>The supplied sign-in details could not be verified.</p>
    <a href="${path}">Return to sign in</a>
  </main>
</body>
</html>`);
      }

      return methodNotAllowed("GET, POST");
    }

    if (path === "/.env") {
      if (request.method !== "GET") return methodNotAllowed("GET");

      await emitObservation(env, request, path, "configuration_file_discovery");

      // Synthetic decoy values only. Never include real environment secrets.
      return new Response(
        "# Synthetic TrapCloud decoy file\nAPP_ENV=production\nDB_HOST=database.invalid\nDEMO_VALUE=NOT_A_REAL_SECRET\n",
        { headers: responseHeaders("text/plain; charset=utf-8") },
      );
    }

    return jsonResponse(
      {
        error: "Not found",
        status: 404,
      },
      404,
    );
  },

  async scheduled(controller: ScheduledControllerLike, env: Env): Promise<void> {
    // Retention is deliberately opt-in. A configured Cron Trigger must not
    // delete data until the owner has approved the retention policy.
    if (env.RETENTION_ENABLED !== "true") {
      console.log("TRAPCLOUD_RETENTION_SKIPPED_DISABLED");
      return;
    }

    if (!env.DB) {
      console.warn("TRAPCLOUD_RETENTION_DB_UNAVAILABLE");
      return;
    }

    try {
      const result = await runRetentionCleanup(env.DB, {
        now: new Date(controller.scheduledTime),
      });

      // Emit only aggregate deletion counts and cutoffs; never row IDs or
      // source identifiers. Cron runs daily at 03:15 UTC in deployed config.
      console.log(
        "TRAPCLOUD_RETENTION_COMPLETED",
        JSON.stringify(result),
      );
    } catch {
      console.warn("TRAPCLOUD_RETENTION_FAILED");
    }
  },
};
