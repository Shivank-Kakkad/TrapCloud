# TrapCloud - Admin API

The private incident investigation API for TrapCloud. This Worker is separate
from the public honeypot ingest service.

## Security

- Every `/api/*` endpoint requires a bearer token.
- The local development token must be at least 32 UTF-8 bytes.
- Local development: store the token in `.dev.vars`; the existing local flow remains compatible when `AUTH_MODE` is unset or set to `local-token`.
- Production: set `AUTH_MODE=cloudflare-access`, `CF_ACCESS_TEAM_DOMAIN`, and `CF_ACCESS_AUD`. In this mode, only a valid `Cf-Access-Jwt-Assertion` is accepted; there is no bearer-token fallback.
- Never commit the token or `.dev.vars`.
- The deployed Worker must additionally be protected with Cloudflare Access.
- No CORS policy is enabled.
- Request JSON bodies are bounded to 4 KiB.
- Notes are plain text and limited to 2,000 characters.
- Source fingerprints are never returned by this API.

## Endpoints

- `GET /health` - Minimal service health.
- `GET /api/incidents` - List incidents; optional `status`, `severity`,
  `limit`, and `offset` query parameters.
- `GET /api/events` - List recent sanitized security events; supports `limit`,
  `offset`, and an optional validated `category` filter.
- `GET /api/analytics/overview` - Event and incident totals, recent activity,
  and time-window counts.
- `GET /api/analytics/geography` - Aggregated country and ASN-count metadata.
- `GET /api/analytics/techniques` - Incident-backed ATT&CK technique candidates.
- `GET /api/incidents/:id` - Incident, linked events, notes and status history.
- `PATCH /api/incidents/:id/status` - Change status to
  `open`, `investigating`, `resolved`, or `false_positive`.
- `POST /api/incidents/:id/notes` - Add a plain-text investigation note.

## Local development

This Worker shares the local D1 state directory with `trap-ingest`:

`../trap-ingest/.wrangler/state`

Run these commands from this directory:

```bash
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

The API runs at http://localhost:8788.

## Cloudflare Access production mode

The Admin Worker supports Cloudflare Access JWT verification using the
`jose` library and Cloudflare's published rotating JWKS endpoint. Before
enabling this mode:

1. Create an Access self-hosted application for the eventual console hostname.
2. Configure an allow policy restricted to the intended operator identity.
3. Copy the exact team domain, for example
   `https://your-team.cloudflareaccess.com`.
4. Copy the application's exact AUD tag.
5. Protect the console hostname with Access at the edge.
6. Set these non-secret Worker variables in the production Wrangler
   configuration:

```jsonc
"vars": {
  "AUTH_MODE": "cloudflare-access",
  "CF_ACCESS_TEAM_DOMAIN": "https://your-team.cloudflareaccess.com",
  "CF_ACCESS_AUD": "paste-the-exact-application-aud-tag"
}
```

Do not set `ADMIN_API_TOKEN` in the production Worker. Do not deploy this mode
until the Access application and restrictive policy are active. The Worker
validates the assertion's signature, issuer, audience, and expiration.

## Create a local admin token

In PowerShell, from this directory, generate a random 32-byte token.
This writes only to the ignored local `.dev.vars` file:

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$rng.Dispose()
$token = [Convert]::ToBase64String($bytes)
Set-Content -Path .dev.vars -Value "ADMIN_API_TOKEN=$token"
```

Do not paste the token into chat, screenshots, GitHub, or the public README.

## Example API workflow

Run the following in a second PowerShell window in this directory.
It reads the token locally from `.dev.vars` without printing it:

```powershell
$token = (Get-Content .dev.vars | Where-Object { $_ -match '^ADMIN_API_TOKEN=' }) -replace '^ADMIN_API_TOKEN=', ''
$headers = @{ Authorization = "Bearer $token" }

# List recent incidents
$result = Invoke-RestMethod "http://localhost:8788/api/incidents?limit=20" -Headers $headers
$result.incidents | Format-Table incident_id, incident_type, status, severity, risk_score, event_count

# Select the newest incident and retrieve its details
$incidentId = $result.incidents[0].incident_id
$detail = Invoke-RestMethod "http://localhost:8788/api/incidents/$incidentId" -Headers $headers
$detail.events | Format-Table occurred_at, route, category, risk_score

# Add a plain-text investigation note
$noteBody = @{ note = "Reviewed the synthetic event sequence during local testing." } | ConvertTo-Json
Invoke-RestMethod "http://localhost:8788/api/incidents/$incidentId/notes" -Method POST -Headers $headers -ContentType "application/json" -Body $noteBody

# Move the incident to investigating
$statusBody = @{ status = "investigating" } | ConvertTo-Json
Invoke-RestMethod "http://localhost:8788/api/incidents/$incidentId/status" -Method PATCH -Headers $headers -ContentType "application/json" -Body $statusBody

# Retrieve the incident again to see its note and status history
Invoke-RestMethod "http://localhost:8788/api/incidents/$incidentId" -Headers $headers
```

Replace no IDs manually; the example selects the newest incident returned by D1.
If the incident list is empty, generate local test events through `trap-ingest`
first.

## Tests

```bash
npm run typecheck
npm test
```

Tests cover bearer-token validation, the minimal health endpoint, and rejection
of unauthenticated access to incident, event, and analytics APIs.

## Analytics semantics

- Event APIs never return source fingerprints or plaintext IP addresses.
- Country data is coarse edge metadata and is not a precise physical location.
- Technique mappings are candidates supported by correlation rules, not proof
  of successful technique execution or actor attribution.
- The event feed is designed for polling by the local dashboard; it is not a
  WebSocket or push stream.


## Deployment gate

Do not deploy until a production secret is configured, Cloudflare Access is
enabled for the Worker, and access policy, database binding, logging, retention,
and free-tier usage have been reviewed.
