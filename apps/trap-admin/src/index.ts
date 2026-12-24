import { verifyAdminRequest } from "./auth";

interface D1PreparedStatement {
  bind(...values: Array<string | number | null>): D1PreparedStatement;
  run(): Promise<unknown>;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<{ results: T[] }>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch(statements: D1PreparedStatement[]): Promise<unknown[]>;
}

interface Env {
  DB: D1Database;
  ADMIN_API_TOKEN?: string;
  AUTH_MODE?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
}

type IncidentStatus =
  | "open"
  | "investigating"
  | "resolved"
  | "false_positive";

const VALID_STATUSES: IncidentStatus[] = [
  "open",
  "investigating",
  "resolved",
  "false_positive",
];

const MAX_JSON_BODY_BYTES = 4_096;

function json(
  data: Record<string, unknown>,
  status = 200,
): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
    },
  });
}

function unauthorized(): Response {
  return json({ error: "Authentication required." }, 401);
}

async function readJsonBody(
  request: Request,
): Promise<Record<string, unknown> | null> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) return null;

  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_JSON_BODY_BYTES) {
    return null;
  }

  if (!request.body) return null;

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;

      total += part.value.byteLength;
      if (total > MAX_JSON_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function validIncidentId(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

async function listIncidents(
  request: Request,
  env: Env,
): Promise<Response> {
  const url = new URL(request.url);
  const status = url.searchParams.get("status");
  const severity = url.searchParams.get("severity");
  const limitValue = Number(url.searchParams.get("limit") ?? "50");
  const offsetValue = Number(url.searchParams.get("offset") ?? "0");

  if (status && !VALID_STATUSES.includes(status as IncidentStatus)) {
    return json({ error: "Invalid status filter." }, 400);
  }

  if (severity && !["medium", "high", "critical"].includes(severity)) {
    return json({ error: "Invalid severity filter." }, 400);
  }

  const limit = Number.isInteger(limitValue)
    ? Math.max(1, Math.min(100, limitValue))
    : 50;
  const offset = Number.isInteger(offsetValue)
    ? Math.max(0, Math.min(10_000, offsetValue))
    : 0;

  const conditions: string[] = [];
  const values: string[] = [];

  if (status) {
    conditions.push("status = ?");
    values.push(status);
  }
  if (severity) {
    conditions.push("severity = ?");
    values.push(severity);
  }

  const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";

  const rows = await env.DB.prepare(
    `SELECT incident_id, incident_type, title, status, severity,
            risk_score, first_seen_at, last_seen_at, event_count,
            attack_techniques, created_at, updated_at
     FROM incidents
     ${where}
     ORDER BY last_seen_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(...values, limit, offset)
    .all<Record<string, unknown>>();

  return json({
    incidents: rows.results,
    pagination: { limit, offset, returned: rows.results.length },
  });
}

async function incidentDetails(
  incidentId: string,
  env: Env,
): Promise<Response> {
  const incident = await env.DB.prepare(
    `SELECT incident_id, incident_type, title, status, severity,
            risk_score, first_seen_at, last_seen_at, event_count,
            evidence_summary, attack_techniques, created_at, updated_at
     FROM incidents
     WHERE incident_id = ?
     LIMIT 1`,
  )
    .bind(incidentId)
    .first<Record<string, unknown>>();

  if (!incident) return json({ error: "Incident not found." }, 404);

  const [events, notes, history] = await Promise.all([
    env.DB.prepare(
      `SELECT e.event_id, e.occurred_at, e.route, e.http_method,
              e.category, e.source_country, e.source_asn,
              e.client_category, e.body_bytes, e.risk_score,
              e.severity, e.detection_signals, e.attack_techniques
       FROM incident_events ie
       INNER JOIN security_events e ON e.event_id = ie.event_id
       WHERE ie.incident_id = ?
       ORDER BY e.occurred_at ASC`,
    )
      .bind(incidentId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT note_id, author_label, note_text, created_at
       FROM incident_notes
       WHERE incident_id = ?
       ORDER BY created_at ASC`,
    )
      .bind(incidentId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT history_id, previous_status, new_status,
              actor_label, changed_at
       FROM incident_status_history
       WHERE incident_id = ?
       ORDER BY changed_at ASC`,
    )
      .bind(incidentId)
      .all<Record<string, unknown>>(),
  ]);

  return json({
    incident,
    events: events.results,
    notes: notes.results,
    statusHistory: history.results,
  });
}


async function listSecurityEvents(
  request: Request,
  env: Env,
): Promise<Response> {
  const url = new URL(request.url);
  const limitValue = Number(url.searchParams.get("limit") ?? "50");
  const offsetValue = Number(url.searchParams.get("offset") ?? "0");
  const category = url.searchParams.get("category");
  const limit = Number.isInteger(limitValue)
    ? Math.max(1, Math.min(100, limitValue))
    : 50;
  const offset = Number.isInteger(offsetValue)
    ? Math.max(0, Math.min(10_000, offsetValue))
    : 0;

  const conditions: string[] = [];
  const values: string[] = [];

  if (category) {
    if (!/^[a-z_]{1,64}$/.test(category)) {
      return json({ error: "Invalid category filter." }, 400);
    }
    conditions.push("category = ?");
    values.push(category);
  }

  const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
  const rows = await env.DB.prepare(
    `SELECT event_id, occurred_at, route, http_method, category,
            source_country, source_asn, client_category, body_bytes,
            username_field_present, password_field_present,
            risk_score, severity, detection_signals, attack_techniques
     FROM security_events
     ${where}
     ORDER BY occurred_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(...values, limit, offset)
    .all<Record<string, unknown>>();

  return json({
    events: rows.results,
    pagination: { limit, offset, returned: rows.results.length },
    generatedAt: new Date().toISOString(),
  });
}

async function overviewAnalytics(env: Env): Promise<Response> {
  const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  const [
    eventTotal,
    incidentsTotal,
    openIncidents,
    investigatingIncidents,
    highRiskIncidents,
    eventsLastHour,
    eventsLastDay,
    recentEvents,
  ] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS count FROM security_events").first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM incidents").first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM incidents WHERE status = 'open'").first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM incidents WHERE status = 'investigating'").first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM incidents WHERE severity IN ('high', 'critical')").first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM security_events WHERE occurred_at >= ?").bind(oneHourAgo).first<{ count: number }>(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM security_events WHERE occurred_at >= ?").bind(oneDayAgo).first<{ count: number }>(),
    env.DB.prepare(
      `SELECT event_id, occurred_at, route, category, risk_score, severity
       FROM security_events
       ORDER BY occurred_at DESC
       LIMIT 8`,
    ).all<Record<string, unknown>>(),
  ]);

  return json({
    totals: {
      events: eventTotal?.count ?? 0,
      incidents: incidentsTotal?.count ?? 0,
      openIncidents: openIncidents?.count ?? 0,
      investigatingIncidents: investigatingIncidents?.count ?? 0,
      highRiskIncidents: highRiskIncidents?.count ?? 0,
      eventsLastHour: eventsLastHour?.count ?? 0,
      eventsLast24Hours: eventsLastDay?.count ?? 0,
    },
    recentEvents: recentEvents.results,
    generatedAt: new Date().toISOString(),
  });
}

async function geographicAnalytics(env: Env): Promise<Response> {
  const rows = await env.DB.prepare(
    `SELECT source_country AS country,
            COUNT(*) AS event_count,
            COUNT(DISTINCT source_asn) AS network_count,
            MAX(occurred_at) AS last_seen_at
     FROM security_events
     GROUP BY source_country
     ORDER BY event_count DESC
     LIMIT 30`,
  ).all<Record<string, unknown>>();

  const countries = rows.results.filter(
    (row) => typeof row.country === "string" && row.country !== "unknown",
  );
  const unknown = rows.results.find((row) => row.country === "unknown");

  return json({
    countries,
    unknownLocationEvents: unknown?.event_count ?? 0,
    totalEvents: rows.results.reduce(
      (sum, row) => sum + Number(row.event_count ?? 0),
      0,
    ),
    generatedAt: new Date().toISOString(),
    interpretation:
      "Country is coarse request metadata, not a visitor's precise physical location or identity.",
  });
}

async function techniqueAnalytics(env: Env): Promise<Response> {
  const rows = await env.DB.prepare(
    `SELECT incident_id, incident_type, title, severity,
            risk_score, attack_techniques
     FROM incidents
     ORDER BY last_seen_at DESC
     LIMIT 500`,
  ).all<Record<string, unknown>>();

  const definitions: Record<string, { name: string; tactic: string; description: string }> = {
    T1595: {
      name: "Active Scanning",
      tactic: "Reconnaissance",
      description: "Observed multi-endpoint decoy access pattern consistent with active scanning.",
    },
    T1110: {
      name: "Brute Force",
      tactic: "Credential Access",
      description: "Repeated submissions to non-functional decoy authentication forms.",
    },
  };

  const aggregated = new Map<string, {
    techniqueId: string;
    name: string;
    tactic: string;
    description: string;
    incidentCount: number;
    highestRisk: number;
    incidentIds: string[];
  }>();

  for (const row of rows.results) {
    let techniques: string[] = [];
    try {
      const parsed = typeof row.attack_techniques === "string"
        ? JSON.parse(row.attack_techniques) as unknown
        : row.attack_techniques;
      if (Array.isArray(parsed)) techniques = parsed.filter((item): item is string => typeof item === "string");
    } catch {
      techniques = [];
    }

    for (const techniqueId of techniques) {
      const definition = definitions[techniqueId];
      if (!definition) continue;

      const current = aggregated.get(techniqueId) ?? {
        techniqueId,
        ...definition,
        incidentCount: 0,
        highestRisk: 0,
        incidentIds: [],
      };
      current.incidentCount += 1;
      current.highestRisk = Math.max(current.highestRisk, Number(row.risk_score ?? 0));
      current.incidentIds.push(String(row.incident_id));
      aggregated.set(techniqueId, current);
    }
  }

  return json({
    techniques: Array.from(aggregated.values()).sort(
      (left, right) => right.incidentCount - left.incidentCount,
    ),
    generatedAt: new Date().toISOString(),
    note: "Technique associations are evidence-based candidates from correlation rules, not proof of actor identity or successful execution.",
  });
}

async function updateIncidentStatus(
  request: Request,
  incidentId: string,
  env: Env,
): Promise<Response> {
  const body = await readJsonBody(request);
  const status = body?.status;

  if (
    typeof status !== "string" ||
    !VALID_STATUSES.includes(status as IncidentStatus)
  ) {
    return json(
      {
        error: "Invalid status.",
        allowed: VALID_STATUSES,
      },
      400,
    );
  }

  const incident = await env.DB.prepare(
    "SELECT status FROM incidents WHERE incident_id = ? LIMIT 1",
  )
    .bind(incidentId)
    .first<{ status: string }>();

  if (!incident) return json({ error: "Incident not found." }, 404);

  if (incident.status === status) {
    return json({ message: "Incident already has this status.", status });
  }

  const timestamp = new Date().toISOString();

  // Apply the status change and its audit entry atomically.
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE incidents
       SET status = ?, updated_at = ?
       WHERE incident_id = ?`,
    ).bind(status, timestamp, incidentId),
    env.DB.prepare(
      `INSERT INTO incident_status_history (
         history_id, incident_id, previous_status, new_status, actor_label, changed_at
       ) VALUES (?, ?, ?, ?, 'admin', ?)`,
    ).bind(crypto.randomUUID(), incidentId, incident.status, status, timestamp),
  ]);

  return json({
    incidentId,
    previousStatus: incident.status,
    status,
    updatedAt: timestamp,
  });
}

async function addIncidentNote(
  request: Request,
  incidentId: string,
  env: Env,
): Promise<Response> {
  const body = await readJsonBody(request);
  const note = body?.note;

  if (typeof note !== "string" || note.trim().length < 1 || note.length > 2_000) {
    return json(
      { error: "Note must contain between 1 and 2000 characters." },
      400,
    );
  }

  const exists = await env.DB.prepare(
    "SELECT incident_id FROM incidents WHERE incident_id = ? LIMIT 1",
  )
    .bind(incidentId)
    .first<{ incident_id: string }>();

  if (!exists) return json({ error: "Incident not found." }, 404);

  const noteId = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO incident_notes (
       note_id, incident_id, author_label, note_text, created_at
     ) VALUES (?, ?, 'admin', ?, ?)`,
  )
    .bind(noteId, incidentId, note.trim(), createdAt)
    .run();

  return json(
    {
      noteId,
      incidentId,
      author: "admin",
      note: note.trim(),
      createdAt,
    },
    201,
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/" && request.method === "GET") {
      return json({
        service: "TrapCloud",
        component: "trap-admin",
        status: "operational",
        version: "0.8.0",
        message: "Private incident investigation and analytics API.",
        health: "/health",
        endpoints: [
          "GET /api/incidents",
          "GET /api/events",
          "GET /api/analytics/overview",
          "GET /api/analytics/geography",
          "GET /api/analytics/techniques",
          "GET /api/incidents/:id",
          "PATCH /api/incidents/:id/status",
          "POST /api/incidents/:id/notes"
        ],
        authenticationMode:
          env.AUTH_MODE === "cloudflare-access"
            ? "cloudflare-access"
            : "local-token",
        authentication:
          env.AUTH_MODE === "cloudflare-access"
            ? "Cloudflare Access JWT required for /api/* routes"
            : "Bearer token required for /api/* routes"
      });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return json({
        service: "TrapCloud",
        component: "trap-admin",
        status: "operational",
        version: "0.8.0",
      });
    }

    if (!url.pathname.startsWith("/api/")) {
      return json({ error: "Not found." }, 404);
    }

    if (!(await verifyAdminRequest(request, env))) {
      return unauthorized();
    }

    try {
      if (url.pathname === "/api/incidents" && request.method === "GET") {
        return await listIncidents(request, env);
      }

      if (url.pathname === "/api/events" && request.method === "GET") {
        return await listSecurityEvents(request, env);
      }

      if (url.pathname === "/api/analytics/overview" && request.method === "GET") {
        return await overviewAnalytics(env);
      }

      if (url.pathname === "/api/analytics/geography" && request.method === "GET") {
        return await geographicAnalytics(env);
      }

      if (url.pathname === "/api/analytics/techniques" && request.method === "GET") {
        return await techniqueAnalytics(env);
      }

      const match = /^\/api\/incidents\/([^/]+)(?:\/(status|notes))?$/.exec(
        url.pathname,
      );

      if (!match) return json({ error: "Not found." }, 404);

      let incidentId: string;
      try {
        incidentId = decodeURIComponent(match[1]);
      } catch {
        return json({ error: "Invalid incident ID." }, 400);
      }

      if (!validIncidentId(incidentId)) {
        return json({ error: "Invalid incident ID." }, 400);
      }

      const action = match[2];

      if (!action && request.method === "GET") {
        return await incidentDetails(incidentId, env);
      }

      if (action === "status" && request.method === "PATCH") {
        return await updateIncidentStatus(request, incidentId, env);
      }

      if (action === "notes" && request.method === "POST") {
        return await addIncidentNote(request, incidentId, env);
      }

      return json({ error: "Method not allowed." }, 405);
    } catch {
      console.error("TRAPCLOUD_ADMIN_API_FAILURE");
      return json({ error: "The request could not be completed." }, 500);
    }
  },
};
