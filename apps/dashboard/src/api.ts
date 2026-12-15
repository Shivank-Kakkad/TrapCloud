export type IncidentStatus =
  | "open"
  | "investigating"
  | "resolved"
  | "false_positive";

export interface Incident {
  incident_id: string;
  incident_type: string;
  title: string;
  status: IncidentStatus;
  severity: "medium" | "high" | "critical" | string;
  risk_score: number;
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  attack_techniques: string | string[];
  evidence_summary?: string | Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface IncidentEvent {
  event_id: string;
  occurred_at: string;
  route: string;
  http_method: string;
  category: string;
  source_country?: string;
  source_asn?: number | null;
  client_category?: string;
  body_bytes?: number | null;
  risk_score: number;
  severity: string;
  detection_signals?: string | unknown[];
  attack_techniques?: string | string[];
}

export interface IncidentNote {
  note_id: string;
  author_label: string;
  note_text: string;
  created_at: string;
}

export interface IncidentStatusChange {
  history_id: string;
  previous_status: string;
  new_status: string;
  actor_label: string;
  changed_at: string;
}

export interface IncidentDetail {
  incident: Incident;
  events: IncidentEvent[];
  notes: IncidentNote[];
  statusHistory: IncidentStatusChange[];
}

interface IncidentListResponse {
  incidents: Incident[];
  pagination: {
    limit: number;
    offset: number;
    returned: number;
  };
}

async function apiRequest<T>(
  token: string,
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(path, {
    ...options,
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
    cache: "no-store",
  });

  const payload: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    const message =
      payload && typeof payload === "object" && "error" in payload
        ? String((payload as { error: unknown }).error)
        : `Request failed with HTTP ${response.status}`;
    throw new Error(message);
  }

  return payload as T;
}

export async function listIncidents(token: string): Promise<IncidentListResponse> {
  return apiRequest<IncidentListResponse>(
    token,
    "/api/incidents?limit=100&offset=0",
  );
}

export async function getIncidentDetail(
  token: string,
  incidentId: string,
): Promise<IncidentDetail> {
  return apiRequest<IncidentDetail>(
    token,
    `/api/incidents/${encodeURIComponent(incidentId)}`,
  );
}

export async function addIncidentNote(
  token: string,
  incidentId: string,
  note: string,
): Promise<{ noteId: string; createdAt: string }> {
  return apiRequest(
    token,
    `/api/incidents/${encodeURIComponent(incidentId)}/notes`,
    {
      method: "POST",
      body: JSON.stringify({ note }),
    },
  );
}

export async function updateIncidentStatus(
  token: string,
  incidentId: string,
  status: IncidentStatus,
): Promise<void> {
  await apiRequest(
    token,
    `/api/incidents/${encodeURIComponent(incidentId)}/status`,
    {
      method: "PATCH",
      body: JSON.stringify({ status }),
    },
  );
}

export async function checkAdminHealth(): Promise<void> {
  const response = await fetch("/health", { cache: "no-store" });
  if (!response.ok) {
    throw new Error("The Admin API health check failed.");
  }
}


export interface SecurityEvent {
  event_id: string;
  occurred_at: string;
  route: string;
  http_method: string;
  category: string;
  source_country: string;
  source_asn: number | null;
  client_category: string;
  body_bytes: number | null;
  risk_score: number;
  severity: string;
  detection_signals: string | unknown[];
  attack_techniques: string | string[];
}

export interface OverviewAnalytics {
  totals: {
    events: number;
    incidents: number;
    openIncidents: number;
    investigatingIncidents: number;
    highRiskIncidents: number;
    eventsLastHour: number;
    eventsLast24Hours: number;
  };
  recentEvents: Array<{
    event_id: string;
    occurred_at: string;
    route: string;
    category: string;
    risk_score: number;
    severity: string;
  }>;
  generatedAt: string;
}

export interface GeographyAnalytics {
  countries: Array<{
    country: string;
    event_count: number;
    network_count: number;
    last_seen_at: string;
  }>;
  unknownLocationEvents: number;
  totalEvents: number;
  generatedAt: string;
  interpretation: string;
}

export interface TechniqueAnalytics {
  techniques: Array<{
    techniqueId: string;
    name: string;
    tactic: string;
    description: string;
    incidentCount: number;
    highestRisk: number;
    incidentIds: string[];
  }>;
  generatedAt: string;
  note: string;
}

export async function listSecurityEvents(
  token: string,
  limit = 100,
): Promise<{ events: SecurityEvent[]; generatedAt: string }> {
  return apiRequest<{ events: SecurityEvent[]; generatedAt: string }>(
    token,
    `/api/events?limit=${Math.max(1, Math.min(100, limit))}&offset=0`,
  );
}

export async function getOverviewAnalytics(
  token: string,
): Promise<OverviewAnalytics> {
  return apiRequest<OverviewAnalytics>(token, "/api/analytics/overview");
}

export async function getGeographyAnalytics(
  token: string,
): Promise<GeographyAnalytics> {
  return apiRequest<GeographyAnalytics>(token, "/api/analytics/geography");
}

export async function getTechniqueAnalytics(
  token: string,
): Promise<TechniqueAnalytics> {
  return apiRequest<TechniqueAnalytics>(token, "/api/analytics/techniques");
}
