# TrapCloud

**Cloud-Native Honeypot and Intelligent Cyber Threat Intelligence Platform**

TrapCloud is a defensive, serverless honeypot and incident-intelligence project. It uses non-functional HTTP decoys to observe suspicious interactions, stores minimized security telemetry, applies explainable detection rules, correlates related events, and provides an authenticated incident investigation workflow.

> **Development status:** Local development and testing project. Do not expose the current development setup to the public internet. Cloud deployment is intentionally deferred until production authentication, Cloudflare Access, privacy, rate limiting, retention, and billing controls are reviewed.

## Current capabilities

- Synthetic HTTP decoys for administrative login, WordPress administration, phpMyAdmin, and configuration-file discovery.
- Request-body size limits and privacy-minimized event collection.
- No retention of submitted passwords, usernames, raw request bodies, cookies, authorization headers, full user-agent strings, or plaintext source IP addresses.
- Explainable event-level risk scores and detection-rule evidence.
- Keyed HMAC-SHA-256 source fingerprints for short-window correlation.
- Correlation candidates for multi-endpoint reconnaissance and repeated decoy-login submissions.
- D1 persistence for security events, incidents, linked evidence, investigation notes, and status history.
- HMAC-keyed, route-scoped Workers Rate Limiting before telemetry writes; the approximate guard skips persistence if unavailable.
- Daily bounded D1 retention that preserves active incidents and evidence referenced by retained incidents.
- HMAC-keyed, route-scoped Cloudflare Rate Limiting binding before telemetry writes; the approximate guard skips persistence if unavailable.
- Daily, bounded D1 retention cleanup that preserves active incidents and evidence referenced by retained incidents.
- Separate authenticated Admin API for incident listing, evidence review, notes, status management, event feeds, and analytics.
- Local React SOC dashboard with live event polling, incident filters, evidence timelines, investigation notes, and status controls.
- Country-level request metadata analytics and an ATT&CK technique-candidate explorer.

## Architecture

```text
Internet / local synthetic traffic
             |
             v
      trap-ingest Worker
      - HTTP decoys
      - telemetry sanitization
      - event detection
      - HMAC source fingerprint
             |
             v
         Cloudflare D1
      - security_events
      - incidents
      - incident_events
      - incident_notes
      - incident_status_history
             ^
             |
       trap-admin Worker
       - bearer-token protected API
       - incident details and evidence
       - status changes and notes
       - event and analytics endpoints
             ^
             | Vite development proxy
             |
       React SOC dashboard
       - overview and incident list
       - 15-second event polling
       - country-level analytics
       - ATT&CK candidate explorer
       - investigation drawer and evidence timeline
```

The local dashboard stores the admin token in page memory only. It does not write the token to browser storage.

## Repository structure

```text
TrapCloud/
├── apps/
│   ├── trap-ingest/       # Public-facing HTTP decoy and telemetry Worker
│   ├── trap-admin/        # Private incident investigation API
│   └── dashboard/         # React SOC dashboard
├── docs/                  # Architecture and security documentation (planned)
└── README.md
```

## Technology

- **Cloud runtime:** Cloudflare Workers
- **Database:** Cloudflare D1
- **Backend language:** TypeScript
- **Admin API:** Bearer-token protection for local development
- **Frontend:** React, TypeScript, Vite, CSS
- **Tests:** Vitest
- **Local development:** Wrangler

## Local development

Use Node.js 22.12 or later for the current Vite 8 dashboard toolchain.

### 1. Start the Ingest Worker

From the repository root:

```powershell
cd apps/trap-ingest
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

The ingest Worker normally runs at `http://localhost:8787`.

Create a local-only `.dev.vars` with a random `SOURCE_FINGERPRINT_KEY` of at least 32 bytes for source correlation. Never commit this file.

### 2. Start the Admin Worker

In a second terminal:

```powershell
cd apps/trap-admin
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

The Admin API normally runs at `http://localhost:8788`.

Create a local-only `.dev.vars` containing a random `ADMIN_API_TOKEN` of at least 32 bytes. Never commit or share this file.

### 3. Start the React dashboard

In a third terminal:

```powershell
cd apps/dashboard
npm install
npm run typecheck
npm run build
npm run dev
```

Open `http://127.0.0.1:5173`. Keep the Admin Worker running. The dashboard's Vite development server proxies `/api` and `/health` to port 8788.

At sign-in, paste the local Admin API token from `apps/trap-admin/.dev.vars`. The token remains in memory for the active page session only.

## Detection and correlation rules

Initial event scoring is implemented in `apps/trap-ingest/src/detection.ts`.

- Decoy login page view: 5 points.
- Decoy login submission: 20 points.
- Synthetic configuration discovery: 25 points.
- Automation/tool user-agent heuristic: +5 points.
- Oversized decoy form submission: +10 points.

Correlation candidates are implemented in `apps/trap-ingest/src/correlation.ts`.

- Three distinct decoy endpoints within 15 minutes: reconnaissance candidate (ATT&CK T1595).
- Five decoy login submissions within 10 minutes: repeated authentication guessing candidate (ATT&CK T1110).

These are explainable engineering heuristics, not calibrated probabilities or proof of malicious intent. IP-based fingerprints can group multiple people behind shared NAT, VPN, or proxy infrastructure. ATT&CK labels are behavioral candidates, not actor attribution.

## Security and privacy

- Only use synthetic credentials when testing decoy forms.
- Decoys do not authenticate users and do not connect to real systems.
- Incoming payloads are not executed, replayed, or forwarded.
- Never store real credentials, API keys, or secret values in decoy responses.
- Keep `.dev.vars`, local database state, `node_modules`, and build output out of Git.
- The current dashboard proxy and local bearer-token workflow are for development only.
- Before deployment, protect the Admin Worker with Cloudflare Access and review the production identity model, origin design, rate limits, retention, logs, and free-tier limits.

## Security and deployment planning

- [v0.8.0 security audit](docs/security/SECURITY_AUDIT_V0.8.md)
- [v0.8.0 zero-cost cloud architecture](docs/architecture/CLOUD_DEPLOYMENT_V0.8.md)

## Development roadmap

- [x] HTTP decoy endpoints and minimized telemetry
- [x] D1 event persistence
- [x] Event-level detection and risk scoring
- [x] Source fingerprinting and incident correlation
- [x] Incident investigation API
- [x] Initial local SOC dashboard
- [x] Live event monitoring and analytics endpoints
- [x] Country-level request metadata breakdown
- [x] ATT&CK technique-candidate explorer
- [ ] Dashboard testing and refinement
- [ ] Production authentication and Cloudflare Access integration
- [x] Initial ingestion rate guard and bounded retention implementation (local validation pending)
- [ ] Cloud deployment and CI/CD hardening
