# TrapCloud - Admin API

The private incident investigation API for TrapCloud. This Worker is separate
from the public honeypot ingest service.

## Security

- Every `/api/*` endpoint requires a bearer token.
- The token must be at least 32 UTF-8 bytes.
- Store it in local `.dev.vars` or as a Cloudflare Worker secret.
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

Create a local-only `.dev.vars` file with a random token of at least 32 bytes:

```dotenv
ADMIN_API_TOKEN=replace-with-a-random-secret-at-least-32-bytes
```

Do not use the example value. Generate a random secret locally and never
commit the file.

## Example requests

PowerShell:

```powershell
$token = (Get-Content .dev.vars | Where-Object { $_ -match '^ADMIN_API_TOKEN=' }) -replace '^ADMIN_API_TOKEN=', ''
$headers = @{ Authorization = "Bearer $token" }

Invoke-RestMethod "http://localhost:8788/api/incidents" -Headers $headers
```

Incident details:

```powershell
Invoke-RestMethod "http://localhost:8788/api/incidents/INCIDENT-UUID" -Headers $headers
```

Add a note:

```powershell
$body = @{ note = "Reviewed the synthetic event sequence." } | ConvertTo-Json
Invoke-RestMethod "http://localhost:8788/api/incidents/INCIDENT-UUID/notes" -Method POST -Headers $headers -ContentType "application/json" -Body $body
```

Update status:

```powershell
$body = @{ status = "investigating" } | ConvertTo-Json
Invoke-RestMethod "http://localhost:8788/api/incidents/INCIDENT-UUID/status" -Method PATCH -Headers $headers -ContentType "application/json" -Body $body
```

Replace `INCIDENT-UUID` with a real ID returned by the list endpoint.

## Deployment gate

Do not deploy until the Worker has a production secret configured, Cloudflare
Access is enabled for the Worker, and a review of access policy, database
binding, logging, retention and free-tier usage has been completed.
