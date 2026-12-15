import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  addIncidentNote,
  checkAdminHealth,
  getIncidentDetail,
  listIncidents,
  listSecurityEvents,
  getOverviewAnalytics,
  getGeographyAnalytics,
  getTechniqueAnalytics,
  updateIncidentStatus,
  type Incident,
  type IncidentDetail,
  type IncidentStatus,
  type SecurityEvent,
  type OverviewAnalytics,
  type GeographyAnalytics,
  type TechniqueAnalytics,
} from "./api";

type View = "overview" | "incidents" | "events" | "geography" | "attack";


const VIEW_TITLES: Record<View, string> = {
  overview: "Security overview",
  incidents: "Incident management",
  events: "Live event monitoring",
  geography: "Geographic intelligence",
  attack: "MITRE ATT&CK explorer",
};

const VIEW_DESCRIPTIONS: Record<View, string> = {
  overview: "Monitor suspicious activity and review the security posture of your honeypot environment.",
  incidents: "Investigate correlated activity, review evidence and manage incident workflows.",
  events: "Review sanitized honeypot observations as they arrive. This view refreshes every 15 seconds.",
  geography: "Explore coarse country and network metadata associated with observed requests.",
  attack: "Review ATT&CK technique candidates supported by correlated incident evidence.",
};

const STATUS_LABELS: Record<IncidentStatus, string> = {
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
  false_positive: "False positive",
};

function formatDate(value?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function titleCase(value: string): string {
  return value
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function techniqueList(value: string | string[] | undefined): string[] {
  if (Array.isArray(value)) return value;
  if (!value) return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return value.split(",").map((item) => item.trim()).filter(Boolean);
  }
}

function riskTone(score: number): string {
  if (score >= 70) return "critical";
  if (score >= 40) return "high";
  if (score >= 20) return "medium";
  return "low";
}

function StatusPill({ status }: { status: string }) {
  return <span className={`status-pill status-${status}`}>{STATUS_LABELS[status as IncidentStatus] ?? titleCase(status)}</span>;
}

function SeverityPill({ severity }: { severity: string }) {
  return <span className={`severity-pill severity-${severity}`}>{severity}</span>;
}

function MetricCard({
  label,
  value,
  detail,
  icon,
  tone,
}: {
  label: string;
  value: number | string;
  detail: string;
  icon: string;
  tone: string;
}) {
  return (
    <article className="metric-card">
      <div className="metric-top">
        <span className={`metric-icon ${tone}`}>{icon}</span>
        <span className="metric-detail">{detail}</span>
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-label">{label}</div>
    </article>
  );
}

function IncidentRow({
  incident,
  onOpen,
}: {
  incident: Incident;
  onOpen: (incident: Incident) => void;
}) {
  return (
    <button className="incident-row" onClick={() => onOpen(incident)} type="button">
      <span className="incident-main">
        <span className="incident-title">{incident.title}</span>
        <span className="incident-subtitle">
          {incident.incident_id.slice(0, 8)} · {titleCase(incident.incident_type)}
        </span>
      </span>
      <span className="incident-time">{formatDate(incident.last_seen_at)}</span>
      <SeverityPill severity={incident.severity} />
      <span className="risk-cell">
        <span className="risk-number">{incident.risk_score}</span>
        <span className="risk-track"><span className={`risk-fill ${riskTone(incident.risk_score)}`} style={{ width: `${Math.min(100, incident.risk_score)}%` }} /></span>
      </span>
      <StatusPill status={incident.status} />
      <span className="row-chevron">›</span>
    </button>
  );
}

function IncidentPanel({
  detail,
  loading,
  token,
  onClose,
  onChanged,
}: {
  detail: IncidentDetail | null;
  loading: boolean;
  token: string;
  onClose: () => void;
  onChanged: () => Promise<void>;
}) {
  const [note, setNote] = useState("");
  const [statusDraft, setStatusDraft] = useState<IncidentStatus>("open");
  const [saving, setSaving] = useState(false);
  const [panelError, setPanelError] = useState("");
  const [panelSuccess, setPanelSuccess] = useState("");

  useEffect(() => {
    if (detail) setStatusDraft(detail.incident.status);
  }, [detail?.incident.incident_id, detail?.incident.status]);

  async function saveNote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!detail || !note.trim()) return;
    setSaving(true);
    setPanelError("");
    setPanelSuccess("");
    try {
      await addIncidentNote(token, detail.incident.incident_id, note.trim());
      setNote("");
      setPanelSuccess("Investigation note saved.");
      await onChanged();
    } catch (error) {
      setPanelError(error instanceof Error ? error.message : "Could not save note.");
    } finally {
      setSaving(false);
    }
  }

  async function saveStatus() {
    if (!detail || statusDraft === detail.incident.status) return;
    setSaving(true);
    setPanelError("");
    setPanelSuccess("");
    try {
      await updateIncidentStatus(token, detail.incident.incident_id, statusDraft);
      setPanelSuccess("Incident status updated.");
      await onChanged();
    } catch (error) {
      setPanelError(error instanceof Error ? error.message : "Could not update status.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="panel-backdrop" role="presentation" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <aside className="incident-panel" aria-label="Incident investigation panel">
        <div className="panel-header">
          <div>
            <div className="eyebrow">INCIDENT INVESTIGATION</div>
            <h2>Incident details</h2>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label="Close details">×</button>
        </div>

        {loading && <div className="panel-loading"><span className="spinner" /> Loading incident evidence…</div>}
        {!loading && detail && (
          <>
            <div className="panel-incident-heading">
              <div className="panel-id">{detail.incident.incident_id}</div>
              <h3>{detail.incident.title}</h3>
              <div className="panel-tags">
                <SeverityPill severity={detail.incident.severity} />
                <StatusPill status={detail.incident.status} />
                <span className="technique-count">{detail.events.length} linked events</span>
              </div>
            </div>

            <div className="panel-score-grid">
              <div><span>Risk score</span><strong>{detail.incident.risk_score}<small>/100</small></strong></div>
              <div><span>First seen</span><strong className="small-strong">{formatDate(detail.incident.first_seen_at)}</strong></div>
              <div><span>Last seen</span><strong className="small-strong">{formatDate(detail.incident.last_seen_at)}</strong></div>
            </div>

            <section className="panel-section">
              <div className="section-title-row"><h4>Classification</h4><span className="section-caption">ATT&CK candidates</span></div>
              <div className="technique-tags">
                {techniqueList(detail.incident.attack_techniques).length ? techniqueList(detail.incident.attack_techniques).map((technique) => (
                  <span className="technique-tag" key={technique}>{technique}</span>
                )) : <span className="muted-copy">No technique mapping recorded.</span>}
              </div>
              {detail.incident.evidence_summary && (
                <p className="evidence-copy">
                  {(() => {
                    try {
                      const value = typeof detail.incident.evidence_summary === "string"
                        ? JSON.parse(detail.incident.evidence_summary) as { note?: string }
                        : detail.incident.evidence_summary as { note?: string };
                      return value.note ?? "Evidence summary available.";
                    } catch {
                      return "Evidence summary available.";
                    }
                  })()}
                </p>
              )}
            </section>

            <section className="panel-section">
              <div className="section-title-row"><h4>Evidence timeline</h4><span className="section-caption">{detail.events.length} events</span></div>
              <div className="event-timeline">
                {detail.events.map((event) => (
                  <div className="timeline-event" key={event.event_id}>
                    <span className="timeline-dot" />
                    <div className="timeline-content">
                      <div className="timeline-top"><strong>{event.route}</strong><time>{formatDate(event.occurred_at)}</time></div>
                      <div className="timeline-meta">{event.http_method} · {titleCase(event.category)}</div>
                      <div className="timeline-bottom"><span>Event risk: {event.risk_score}</span><span>{event.source_country ?? "Location unavailable"}</span></div>
                    </div>
                  </div>
                ))}
                {!detail.events.length && <p className="muted-copy">No linked event evidence.</p>}
              </div>
            </section>

            <section className="panel-section">
              <div className="section-title-row"><h4>Investigation notes</h4><span className="section-caption">{detail.notes.length} notes</span></div>
              <div className="notes-list">
                {detail.notes.map((item) => (
                  <article className="note-card" key={item.note_id}>
                    <div><strong>{item.author_label}</strong><time>{formatDate(item.created_at)}</time></div>
                    <p>{item.note_text}</p>
                  </article>
                ))}
                {!detail.notes.length && <p className="muted-copy">No investigation notes yet.</p>}
              </div>
              <form className="note-form" onSubmit={saveNote}>
                <label htmlFor="incident-note">Add an investigation note</label>
                <textarea
                  id="incident-note"
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  maxLength={2000}
                  rows={3}
                  placeholder="Record your findings…"
                />
                <div className="form-footer"><span>{note.length}/2000</span><button className="button button-primary button-small" disabled={saving || !note.trim()} type="submit">{saving ? "Saving…" : "Add note"}</button></div>
              </form>
            </section>

            <section className="panel-section status-editor">
              <div className="section-title-row"><h4>Incident workflow</h4><span className="section-caption">Status management</span></div>
              <div className="status-control">
                <select value={statusDraft} onChange={(event) => setStatusDraft(event.target.value as IncidentStatus)} aria-label="Incident status">
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False positive</option>
                </select>
                <button className="button button-secondary button-small" type="button" onClick={saveStatus} disabled={saving || statusDraft === detail.incident.status}>{saving ? "Saving…" : "Update status"}</button>
              </div>
              <div className="history-list">
                {detail.statusHistory.map((item) => (
                  <div className="history-row" key={item.history_id}>
                    <span>{titleCase(item.previous_status)} <b>→</b> {titleCase(item.new_status)}</span>
                    <time>{formatDate(item.changed_at)}</time>
                  </div>
                ))}
                {!detail.statusHistory.length && <p className="muted-copy">No status changes recorded.</p>}
              </div>
            </section>
            {panelError && <div className="inline-alert alert-error">{panelError}</div>}
            {panelSuccess && <div className="inline-alert alert-success">{panelSuccess}</div>}
          </>
        )}
      </aside>
    </div>
  );
}


function countryName(code: string): string {
  if (!code || code === "unknown") return "Unknown";
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}

function EventTable({ events, onRefresh, loading }: {
  events: SecurityEvent[];
  onRefresh: () => void;
  loading: boolean;
}) {
  return (
    <section className="surface-card events-card">
      <div className="card-heading events-heading">
        <div><h2>Recent security events</h2><p>Sanitized observations collected by the honeypot Worker</p></div>
        <button className="button button-secondary button-small" type="button" onClick={onRefresh} disabled={loading}>
          <span className={loading ? "refresh-spin" : ""}>↻</span> Refresh
        </button>
      </div>
      <div className="event-table-head"><span>OBSERVED</span><span>ENDPOINT</span><span>CATEGORY</span><span>COUNTRY / ASN</span><span>RISK</span></div>
      {events.map((event) => (
        <div className="event-table-row" key={event.event_id}>
          <time>{formatDate(event.occurred_at)}</time>
          <code>{event.route}</code>
          <span className="event-category">{titleCase(event.category)}</span>
          <span className="event-network">{countryName(event.source_country)}{event.source_asn ? ` · AS${event.source_asn}` : ""}</span>
          <span className={`event-risk risk-${riskTone(event.risk_score)}`}>{event.risk_score}</span>
        </div>
      ))}
      {!events.length && <div className="empty-state"><span>◷</span><strong>No events found</strong><p>Visit a local decoy endpoint to generate a controlled test observation.</p></div>}
      <div className="card-footnote"><span className="footnote-dot" /> Refreshes automatically every 15 seconds while this view is open.</div>
    </section>
  );
}

export default function App() {
  const [tokenInput, setTokenInput] = useState("");
  const [token, setToken] = useState("");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [overviewAnalytics, setOverviewAnalytics] = useState<OverviewAnalytics | null>(null);
  const [geographyAnalytics, setGeographyAnalytics] = useState<GeographyAnalytics | null>(null);
  const [techniqueAnalytics, setTechniqueAnalytics] = useState<TechniqueAnalytics | null>(null);
  const [lastEventsUpdated, setLastEventsUpdated] = useState("");
  const [eventCategory, setEventCategory] = useState("all");
  const [eventsLoading, setEventsLoading] = useState(false);
  const [view, setView] = useState<View>("overview");
  const [connecting, setConnecting] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [selectedDetail, setSelectedDetail] = useState<IncidentDetail | null>(null);
  const [selectedLoading, setSelectedLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [search, setSearch] = useState("");

  async function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const candidate = tokenInput.trim();
    if (!candidate) {
      setError("Enter your local Admin API token.");
      return;
    }
    setConnecting(true);
    setError("");
    try {
      await checkAdminHealth();
      const [incidentResult, overviewResult, eventResult, geographyResult, techniqueResult] = await Promise.all([
        listIncidents(candidate),
        getOverviewAnalytics(candidate),
        listSecurityEvents(candidate),
        getGeographyAnalytics(candidate),
        getTechniqueAnalytics(candidate),
      ]);
      setToken(candidate);
      setIncidents(incidentResult.incidents);
      setOverviewAnalytics(overviewResult);
      setEvents(eventResult.events);
      setLastEventsUpdated(eventResult.generatedAt);
      setGeographyAnalytics(geographyResult);
      setTechniqueAnalytics(techniqueResult);
      setNotice("Connected to the TrapCloud Admin API.");
      setTokenInput("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not connect to the Admin API.");
    } finally {
      setConnecting(false);
    }
  }

  async function refreshWorkspace(showMessage = false) {
    if (!token) return;
    setLoading(true);
    setError("");
    try {
      const [incidentResult, overviewResult, eventResult, geographyResult, techniqueResult] = await Promise.all([
        listIncidents(token),
        getOverviewAnalytics(token),
        listSecurityEvents(token),
        getGeographyAnalytics(token),
        getTechniqueAnalytics(token),
      ]);
      setIncidents(incidentResult.incidents);
      setOverviewAnalytics(overviewResult);
      setEvents(eventResult.events);
      setLastEventsUpdated(eventResult.generatedAt);
      setGeographyAnalytics(geographyResult);
      setTechniqueAnalytics(techniqueResult);
      if (showMessage) setNotice("Security data refreshed.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not refresh security data.");
    } finally {
      setLoading(false);
    }
  }

  async function refreshEvents() {
    if (!token) return;
    setEventsLoading(true);
    try {
      const result = await listSecurityEvents(token);
      setEvents(result.events);
      setLastEventsUpdated(result.generatedAt);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not refresh events.");
    } finally {
      setEventsLoading(false);
    }
  }

  useEffect(() => {
    if (!token || view !== "events") return;
    void refreshEvents();
    const timer = window.setInterval(() => void refreshEvents(), 15_000);
    return () => window.clearInterval(timer);
  }, [token, view]);

  async function openIncident(incident: Incident) {
    setSelectedLoading(true);
    setSelectedDetail(null);
    setError("");
    try {
      const detail = await getIncidentDetail(token, incident.incident_id);
      setSelectedDetail(detail);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not load incident details.");
    } finally {
      setSelectedLoading(false);
    }
  }

  async function refreshSelected() {
    await refreshWorkspace();
    if (selectedDetail) {
      const updated = await getIncidentDetail(token, selectedDetail.incident.incident_id);
      setSelectedDetail(updated);
    }
  }

  function disconnect() {
    setToken("");
    setIncidents([]);
    setEvents([]);
    setOverviewAnalytics(null);
    setGeographyAnalytics(null);
    setTechniqueAnalytics(null);
    setSelectedDetail(null);
    setNotice("");
    setError("");
    setView("overview");
  }

  const openCount = incidents.filter((incident) => incident.status === "open").length;
  const investigatingCount = incidents.filter((incident) => incident.status === "investigating").length;
  const highRiskCount = incidents.filter((incident) => incident.severity === "high" || incident.severity === "critical").length;
  const averageRisk = incidents.length
    ? Math.round(incidents.reduce((sum, incident) => sum + incident.risk_score, 0) / incidents.length)
    : 0;

  const filteredEvents = useMemo(() => {
    return events.filter((event) =>
      eventCategory === "all" || event.category === eventCategory,
    );
  }, [events, eventCategory]);

  const filteredIncidents = useMemo(() => {
    const query = search.trim().toLowerCase();
    return incidents.filter((incident) => {
      const matchesStatus = statusFilter === "all" || incident.status === statusFilter;
      const matchesSeverity = severityFilter === "all" || incident.severity === severityFilter;
      const matchesSearch = !query || [
        incident.title,
        incident.incident_type,
        incident.incident_id,
        ...techniqueList(incident.attack_techniques),
      ].join(" ").toLowerCase().includes(query);
      return matchesStatus && matchesSeverity && matchesSearch;
    });
  }, [incidents, search, statusFilter, severityFilter]);

  const severityBreakdown = [
    { label: "Critical", count: incidents.filter((item) => item.severity === "critical").length, tone: "critical" },
    { label: "High", count: incidents.filter((item) => item.severity === "high").length, tone: "high" },
    { label: "Medium", count: incidents.filter((item) => item.severity === "medium").length, tone: "medium" },
  ];
  const maxSeverity = Math.max(1, ...severityBreakdown.map((item) => item.count));

  if (!token) {
    return (
      <main className="login-shell">
        <div className="login-orbit orbit-one" />
        <div className="login-orbit orbit-two" />
        <section className="login-card">
          <div className="brand-lockup login-brand">
            <div className="brand-mark"><span>TC</span><i /></div>
            <div><strong>TRAPCLOUD</strong><small>SECURITY OPERATIONS</small></div>
          </div>
          <div className="login-kicker"><span className="live-dot" /> PRIVATE ADMIN CONSOLE</div>
          <h1>Threats don't<br /><span>wait. Neither should you.</span></h1>
          <p className="login-description">Connect to your local TrapCloud Admin API to review incidents, inspect evidence and manage investigations.</p>
          <form onSubmit={connect} className="login-form">
            <label htmlFor="admin-token">Admin API token</label>
            <input
              id="admin-token"
              type="password"
              autoComplete="off"
              value={tokenInput}
              onChange={(event) => setTokenInput(event.target.value)}
              placeholder="Paste your local admin token"
            />
            <button className="button button-primary login-submit" type="submit" disabled={connecting}>
              {connecting ? "Connecting…" : "Connect to TrapCloud"} <span>→</span>
            </button>
          </form>
          {error && <div className="inline-alert alert-error">{error}</div>}
          <div className="login-security"><span>⌑</span> Token stays in memory only and is cleared when you refresh or disconnect.</div>
          <div className="login-footer"><span>TRAPCLOUD LOCAL BUILD · v0.1.0</span><span>DEVELOPMENT MODE</span></div>
        </section>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-mark"><span>TC</span><i /></div>
          <div><strong>TRAPCLOUD</strong><small>SECURITY OPERATIONS</small></div>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace-card"><span className="workspace-avatar">S</span><span><strong>Security workspace</strong><small>Local environment</small></span><span className="workspace-chevron">⌄</span></div>
        <div className="nav-label">MONITOR</div>
        <nav className="main-nav" aria-label="Main navigation">
          <button className={view === "overview" ? "nav-item active" : "nav-item"} onClick={() => setView("overview")} type="button"><span className="nav-icon">◫</span> Overview</button>
          <button className={view === "events" ? "nav-item active" : "nav-item"} onClick={() => setView("events")} type="button"><span className="nav-icon">⌁</span> Live events <span className="nav-count">{events.length}</span></button>
          <button className={view === "incidents" ? "nav-item active" : "nav-item"} onClick={() => setView("incidents")} type="button"><span className="nav-icon">◎</span> Incidents <span className="nav-count">{incidents.length}</span></button>
          <button className={view === "geography" ? "nav-item active" : "nav-item"} onClick={() => setView("geography")} type="button"><span className="nav-icon">⌖</span> Geo intelligence</button>
          <button className={view === "attack" ? "nav-item active" : "nav-item"} onClick={() => setView("attack")} type="button"><span className="nav-icon">▦</span> MITRE ATT&CK</button>
        </nav>
        <div className="nav-label management-label">MANAGE</div>
        <div className="nav-item nav-disabled"><span className="nav-icon">⌘</span> Detection rules <span className="soon-tag">SOON</span></div>
        <div className="nav-item nav-disabled"><span className="nav-icon">▤</span> Reports <span className="soon-tag">SOON</span></div>
        <div className="sidebar-bottom">
          <div className="connection-card"><span className="live-dot" /><div><strong>API connected</strong><small>Local Admin Worker</small></div></div>
          <button className="profile-button" onClick={disconnect} type="button"><span className="profile-avatar">SA</span><span><strong>Security analyst</strong><small>Disconnect session</small></span><span className="logout-icon">↗</span></button>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><b>/</b><strong>{VIEW_TITLES[view]}</strong></div>
          <div className="topbar-actions"><span className="environment-chip"><i /> LOCAL ENVIRONMENT</span><button className="button button-secondary refresh-button" onClick={() => refreshWorkspace(true)} type="button" disabled={loading}><span className={loading ? "refresh-spin" : ""}>↻</span> Refresh data</button><span className="top-avatar">SA</span></div>
        </header>

        <div className="content-wrap">
          <section className="page-heading">
            <div>
              <div className="eyebrow">SECURITY OPERATIONS CENTER <span>•</span> LIVE WORKSPACE</div>
              <h1>{VIEW_TITLES[view]}</h1>
              <p>{VIEW_DESCRIPTIONS[view]}</p>
            </div>
            <div className="heading-meta"><span className="live-dot" /> CONNECTED <small>Local API · Port 8788</small></div>
          </section>

          {error && <div className="inline-alert alert-error page-alert">{error}</div>}
          {notice && <div className="inline-alert alert-success page-alert">{notice}<button onClick={() => setNotice("")} type="button">×</button></div>}

          <section className="metrics-grid">
            <MetricCard label="Events last 24 hours" value={overviewAnalytics?.totals.eventsLast24Hours ?? events.length} detail="Sanitized observations" icon="⌁" tone="teal" />
            <MetricCard label="Total incidents" value={overviewAnalytics?.totals.incidents ?? incidents.length} detail="Correlated findings" icon="◎" tone="blue" />
            <MetricCard label="Open incidents" value={overviewAnalytics?.totals.openIncidents ?? openCount} detail={`${investigatingCount} investigating`} icon="◷" tone="amber" />
            <MetricCard label="High-risk incidents" value={overviewAnalytics?.totals.highRiskIncidents ?? highRiskCount} detail={`Average risk ${averageRisk}/100`} icon="⚑" tone="red" />
          </section>

          {view === "overview" ? (
            <>
              <section className="overview-grid">
                <article className="surface-card severity-card">
                  <div className="card-heading"><div><h2>Incident severity</h2><p>Distribution across retrieved incidents</p></div><span className="card-menu">•••</span></div>
                  <div className="severity-chart">
                    <div className="severity-total"><strong>{incidents.length}</strong><span>Incidents</span></div>
                    <div className="severity-bars">
                      {severityBreakdown.map((item) => (
                        <div className="severity-bar-row" key={item.label}>
                          <span>{item.label}</span><div className="bar-track"><div className={`bar-fill ${item.tone}`} style={{ width: `${(item.count / maxSeverity) * 100}%` }} /></div><strong>{item.count}</strong>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="card-footnote"><span className="footnote-dot" /> Based on current incident records</div>
                </article>

                <article className="surface-card activity-card">
                  <div className="card-heading"><div><h2>Incident types</h2><p>Correlated behavior categories</p></div><span className="card-menu">•••</span></div>
                  <div className="type-list">
                    {[
                      { key: "reconnaissance_pattern", label: "Reconnaissance", description: "Multi-endpoint discovery", color: "type-teal" },
                      { key: "brute_force_pattern", label: "Brute force pattern", description: "Repeated decoy login submissions", color: "type-orange" },
                    ].map((type) => {
                      const count = incidents.filter((item) => item.incident_type === type.key).length;
                      return <div className="type-row" key={type.key}><span className={`type-symbol ${type.color}`}>{type.key === "reconnaissance_pattern" ? "⌖" : "⌑"}</span><span className="type-copy"><strong>{type.label}</strong><small>{type.description}</small></span><strong className="type-count">{count}</strong></div>;
                    })}
                  </div>
                  <div className="card-footnote"><span className="footnote-dot orange" /> Classifications are based on correlation rules</div>
                </article>
              </section>

              <section className="surface-card recent-card">
                <div className="card-heading"><div><h2>Recent incidents</h2><p>Latest correlated security activity</p></div><button className="text-button" onClick={() => setView("incidents")} type="button">View all incidents <span>→</span></button></div>
                <div className="table-header"><span>INCIDENT</span><span>LAST SEEN</span><span>SEVERITY</span><span>RISK SCORE</span><span>STATUS</span><span /></div>
                {incidents.slice(0, 5).map((incident) => <IncidentRow incident={incident} onOpen={openIncident} key={incident.incident_id} />)}
                {!incidents.length && <div className="empty-state"><span>◎</span><strong>No incidents yet</strong><p>Generate controlled activity against your local honeypot to populate this dashboard.</p></div>}
              </section>
            </>
          ) : view === "incidents" ? (
            <section className="surface-card incidents-card">
              <div className="card-heading"><div><h2>All incidents</h2><p>{filteredIncidents.length} matching records</p></div><span className="record-count">{incidents.length} total</span></div>
              <div className="filter-row">
                <div className="search-box"><span>⌕</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search incidents, IDs or techniques…" /></div>
                <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} aria-label="Filter by status"><option value="all">All statuses</option><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select>
                <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)} aria-label="Filter by severity"><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option></select>
              </div>
              <div className="table-header"><span>INCIDENT</span><span>LAST SEEN</span><span>SEVERITY</span><span>RISK SCORE</span><span>STATUS</span><span /></div>
              {filteredIncidents.map((incident) => <IncidentRow incident={incident} onOpen={openIncident} key={incident.incident_id} />)}
              {!filteredIncidents.length && <div className="empty-state"><span>⌕</span><strong>No matching incidents</strong><p>Try changing the search or filters.</p></div>}
            </section>
          ) : view === "events" ? (
            <div className="page-stack">
              <div className="events-toolbar">
                <div><span className="live-dot" /> POLLING EVERY 15 SECONDS <small>Last updated: {formatDate(lastEventsUpdated)}</small></div>
                <select value={eventCategory} onChange={(event) => setEventCategory(event.target.value)} aria-label="Filter events by category">
                  <option value="all">All event categories</option>
                  <option value="decoy_login_page_view">Decoy page views</option>
                  <option value="decoy_login_submission">Login submissions</option>
                  <option value="configuration_file_discovery">Configuration discovery</option>
                </select>
              </div>
              <EventTable events={filteredEvents} onRefresh={() => void refreshEvents()} loading={eventsLoading} />
              <div className="privacy-note">Only minimized event metadata is displayed. Source IP addresses and source fingerprints are never returned. The feed may contain controlled synthetic test traffic as well as other observations.</div>
            </div>
          ) : view === "geography" ? (
            <div className="page-stack">
              <section className="geo-summary-grid">
                <article className="surface-card geo-summary"><span className="metric-icon teal">◎</span><strong>{geographyAnalytics?.countries.length ?? 0}</strong><span>Countries with metadata</span></article>
                <article className="surface-card geo-summary"><span className="metric-icon blue">⌁</span><strong>{geographyAnalytics?.countries.reduce((sum, item) => sum + Number(item.network_count), 0) ?? 0}</strong><span>Country-level network counts</span></article>
                <article className="surface-card geo-summary"><span className="metric-icon amber">?</span><strong>{geographyAnalytics?.unknownLocationEvents ?? 0}</strong><span>Events with unknown country</span></article>
              </section>
              <section className="surface-card geo-card">
                <div className="card-heading"><div><h2>Observed request geography</h2><p>Aggregated country metadata from the request edge</p></div><span className="record-count">{geographyAnalytics?.totalEvents ?? 0} events</span></div>
                {(geographyAnalytics?.countries ?? []).length ? (
                  <div className="geo-list">
                    {(() => {
                      const maximum = Math.max(1, ...(geographyAnalytics?.countries ?? []).map((item) => Number(item.event_count)));
                      return (geographyAnalytics?.countries ?? []).map((item) => (
                        <div className="geo-row" key={item.country}>
                          <span className="geo-code">{item.country}</span>
                          <span className="geo-name">{countryName(item.country)}</span>
                          <span className="geo-bar-track"><span style={{ width: `${(Number(item.event_count) / maximum) * 100}%` }} /></span>
                          <strong>{item.event_count}</strong>
                          <small>{item.network_count} ASNs</small>
                        </div>
                      ));
                    })()}
                  </div>
                ) : <div className="empty-state"><span>⌖</span><strong>No country metadata available</strong><p>Country aggregates will appear when events arrive through Cloudflare's edge metadata.</p></div>}
                <div className="privacy-note">{geographyAnalytics?.interpretation ?? "Country-level request metadata is approximate."} This is not a visitor's precise physical location.</div>
              </section>
            </div>
          ) : (
            <section className="surface-card attack-card">
              <div className="card-heading"><div><h2>Technique candidates</h2><p>ATT&CK associations created by TrapCloud correlation rules</p></div><span className="record-count">{techniqueAnalytics?.techniques.length ?? 0} mapped</span></div>
              <div className="attack-disclaimer">These are evidence-based behavior candidates, not proof of successful technique execution or attribution to an actor.</div>
              {(techniqueAnalytics?.techniques ?? []).map((technique) => (
                <article className="technique-card" key={technique.techniqueId}>
                  <div className="technique-card-top">
                    <span className="technique-id">{technique.techniqueId}</span>
                    <span className="technique-tactic">{technique.tactic}</span>
                    <span className="record-count">{technique.incidentCount} incidents</span>
                  </div>
                  <h3>{technique.name}</h3>
                  <p>{technique.description}</p>
                  <div className="technique-card-bottom">
                    <span>Highest associated risk <strong>{technique.highestRisk}/100</strong></span>
                    <div className="technique-incident-links">
                      {technique.incidentIds.map((id) => {
                        const incident = incidents.find((item) => item.incident_id === id);
                        return incident ? <button type="button" key={id} onClick={() => void openIncident(incident)}>{id.slice(0, 8)} ↗</button> : null;
                      })}
                    </div>
                  </div>
                </article>
              ))}
              {!(techniqueAnalytics?.techniques ?? []).length && <div className="empty-state"><span>▦</span><strong>No ATT&CK candidates yet</strong><p>Technique candidates appear after correlation rules generate incidents with mapped evidence.</p></div>}
              <div className="privacy-note">{techniqueAnalytics?.note ?? "Mappings are derived from correlation evidence."}</div>
            </section>
          )}

          <footer className="page-footer"><span>TRAPCLOUD SECURITY PLATFORM</span><span>LOCAL DEVELOPMENT BUILD · NOT FOR PUBLIC EXPOSURE</span></footer>
        </div>
      </main>

      {(selectedDetail || selectedLoading) && (
        <IncidentPanel
          detail={selectedDetail}
          loading={selectedLoading}
          token={token}
          onClose={() => { setSelectedDetail(null); setSelectedLoading(false); }}
          onChanged={refreshSelected}
        />
      )}
    </div>
  );
}
