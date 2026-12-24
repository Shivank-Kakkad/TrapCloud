# TrapCloud - Ingest Worker

The public-facing HTTP decoy service for TrapCloud, a cloud-native honeypot
and cyber threat intelligence platform.

## Current implementation

- `GET /health` - Health check for D1, detection, correlation, and fingerprint configuration.
- `GET /` - Service status.
- `GET /admin/login` - Synthetic administration login decoy.
- `GET /wp-admin` - Synthetic content-management login decoy.
- `GET /phpmyadmin` - Synthetic database-administration login decoy.
- `POST` to the three login routes - Records field-presence metadata only;
  it never authenticates or retains submitted values.
- `GET /.env` - Returns a synthetic configuration decoy containing no real secrets.
- Sanitized event metadata and explainable risk scores are persisted in D1.
- HMAC-SHA-256 source fingerprints support short-window correlation without
  storing or logging plaintext source IP addresses.
- Correlated reconnaissance and repeated decoy-login patterns create incidents.
- A Cloudflare Rate Limiting binding checks an HMAC-fingerprint-plus-route key before D1 writes. The threshold is 60 observations per 60 seconds per key and Cloudflare location. If the check fails or is unavailable, the Worker continues serving the decoy response but skips telemetry persistence.
- A daily Cron Trigger runs bounded retention cleanup: events not linked to any retained incident and older than 30 days are eligible; resolved/false-positive incidents older than 180 days have their notes, status-history rows, and evidence links deleted in separate batches before the incident itself is removed. Open/investigating incidents and their evidence are preserved.
- Retention uses at most five batches of 100 rows per table per scheduled run.
- Incident evidence links events to the incident record.
- Unknown paths return JSON 404 responses.

## Technology

- TypeScript
- Cloudflare Workers
- Wrangler
- Cloudflare D1
- Web Crypto API (HMAC-SHA-256)
- Cloudflare Workers Rate Limiting API
- Cloudflare Cron Triggers
- Vitest

## Local development

From this directory:

```bash
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

Wrangler serves the Worker locally, usually at http://localhost:8787.
The local D1 database is stored under Wrangler's local state directory.

## Local source fingerprint key

For local correlation tests, create a local-only secret file in this directory.
Do not commit this file or share its contents.

In PowerShell:

```powershell
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$key = [Convert]::ToBase64String($bytes)
Set-Content -Path .dev.vars -Value "SOURCE_FINGERPRINT_KEY=$key"
```

The root `.gitignore` excludes `.dev.vars*`.

The Worker reads Cloudflare's `CF-Connecting-IP` header and immediately
transforms its value with HMAC-SHA-256 using this secret. Only the HMAC
fingerprint is stored. The raw address is not stored or logged.

For a local test, you can send the documentation-only IP address
`203.0.113.42` in the `CF-Connecting-IP` header. Use this only against
your local Worker. In a deployed Worker, Cloudflare supplies the visitor
header; do not rely on user-controlled forwarded-for headers.

## Correlation rules

| Rule ID | Pattern | Window | Threshold | ATT&CK candidate |
|---|---|---:|---:|---|
| TC-CORR-RECON-001 | Distinct decoy endpoint interactions | 15 minutes | 3 endpoints | T1595 |
| TC-CORR-BRUTE-001 | Decoy login submissions | 10 minutes | 5 submissions | T1110 |

These are evidence-based behavioral candidates, not proof of malicious intent
or attribution to a person. IP-based grouping can combine multiple people
behind NAT, corporate gateways, VPNs, or shared proxies. ATT&CK mapping is
shown only when the relevant correlation threshold is reached.

## Detection rules

| Rule ID | Observation | Baseline points |
|---|---|---:|
| TC-OBS-001 | Decoy login page view | 5 |
| TC-AUTH-001 | Decoy login submission | 20 |
| TC-REC-001 | Synthetic configuration discovery | 25 |
| TC-CLIENT-001 | Broad automation/tool heuristic | +5 |
| TC-INPUT-001 | Request exceeds the decoy form-body limit | +10 |

Severity thresholds:

- 0: unclassified
- 1-19: low
- 20-39: medium
- 40-69: high
- 70-100: critical

Scores are initial, explainable engineering heuristics. They are not
calibrated probabilities.

## Database migrations

Migrations are located in `migrations/`.

- `0001_initial.sql` creates the sanitized event table and indexes.
- `0002_detection_results.sql` adds event-level detection output and
  backfills prior test events with baseline scores.
- `0003_incident_correlation.sql` adds the keyed source fingerprint column,
  incidents, event-to-incident relationships, and supporting indexes.
- `0004_incident_investigation.sql` adds investigation notes and status history.
- `0005_retention_indexes.sql` adds an index for resolved-incident retention queries.

Apply migrations locally:

```bash
npm run db:migrate:local
```

Inspect recent events:

```bash
npm run db:inspect:local
```

Inspect incidents:

```bash
npm run db:inspect:incidents
```

Inspect incident evidence links:

```bash
npm run db:inspect:incident-events
```

## Rate limiting

The Worker configures an `OBSERVATION_LIMITER` binding at 60 calls per 60
seconds, keyed by the HMAC source fingerprint plus decoy route. This avoids
passing plaintext IP addresses to the binding. The route suffix narrows the
effect of shared NAT or gateway identities.

Cloudflare's Workers Rate Limiting API is approximate and local to each
Cloudflare location. Requests can exceed the configured threshold before
counters synchronize. It is an abuse-reduction layer, not a strict global cap
or a guarantee that D1 daily quotas cannot be exhausted.

If the binding rejects the request, the Worker continues serving the same decoy
response but skips telemetry persistence and logs
`TRAPCLOUD_OBSERVATION_RATE_LIMITED`. If the binding is missing or throws,
it logs `TRAPCLOUD_OBSERVATION_RATE_LIMITER_UNAVAILABLE`. Neither marker contains
source identifiers or request contents.

Rate-limit checks can be tested locally with Wrangler's configured binding.
The Cloudflare-managed counters are not a substitute for application tests or
Cloudflare account usage monitoring.

## Data retention

Default policy (local and future production configuration):

| Data | Retention |
|---|---:|
| Unlinked security events | 30 days |
| Resolved/false-positive incidents | 180 days after last update |
| Open/investigating incidents | Never automatically deleted |
| Events linked to any retained incident | Preserved while the incident link exists |

The daily Cron Trigger is scheduled for 03:15 UTC, but cleanup is **disabled by default**. The handler does nothing unless the explicit non-secret variable `RETENTION_ENABLED=true` is configured. Only set this after you have approved the policy and tested it on disposable data. When enabled, it removes eligible closed
old notes, status-history rows, and incident-event links first, each in bounded
batches. A resolved/false-positive incident is removed only after no child rows
remain. It then deletes only events older than 30 days that are not linked to
any remaining incident.

Each table cleanup is limited to five batches of 100 rows per scheduled run.
The scheduled handler logs aggregate counts only, not event IDs, incident IDs,
source fingerprints, or IP addresses.

**Do not set `RETENTION_ENABLED=true` or invoke cleanup against your existing
local database until you have reviewed and accepted these retention periods.**
Test against a disposable database first when validating referential integrity. Cron Triggers do not run automatically in local
development; invoke the local scheduled endpoint manually for testing.

To manually test the local scheduled handler after approval, start Wrangler and
run this in a second PowerShell window:

```powershell
Invoke-RestMethod "http://localhost:8787/cdn-cgi/local/scheduled?format=json"
```

The handler uses the scheduled invocation timestamp as its cleanup clock.

## Local correlation simulation

Start the Worker after creating `.dev.vars` and applying migrations.

In a second PowerShell window, set a documentation-only source address:

```powershell
$headers = @{ "CF-Connecting-IP" = "203.0.113.42" }
```

Generate three distinct endpoint observations:

```powershell
Invoke-WebRequest "http://localhost:8787/admin/login" -Headers $headers
Invoke-WebRequest "http://localhost:8787/wp-admin" -Headers $headers
Invoke-WebRequest "http://localhost:8787/.env" -Headers $headers
```

The third distinct endpoint should meet the initial reconnaissance correlation
threshold if the local runtime passes the test header through to the Worker.

Generate five synthetic login submissions from the same test source:

```powershell
1..5 | ForEach-Object {
  Invoke-WebRequest -Uri "http://localhost:8787/admin/login" `
    -Method POST `
    -Headers $headers `
    -ContentType "application/x-www-form-urlencoded" `
    -Body "username=synthetic-test&password=not-a-real-password"
}
```

These requests use synthetic values and target only your local Worker.

## Telemetry and privacy safeguards

- Does not store or log source IP addresses.
- Does not store raw request bodies, submitted usernames, or passwords.
- Does not log cookies, authorization headers, query strings, or full user-agent strings.
- Reads at most 4 KiB of login request-body data in memory to identify field presence, then discards the values.
- Uses coarse Cloudflare country and ASN metadata when available.
- Uses a keyed HMAC source fingerprint for correlation; it is pseudonymous data,
  not anonymous data.
- Does not execute, forward, or replay submitted payloads.
- Uses synthetic values only in the `/.env` decoy.
- D1 write/correlation failures do not expose database details to visitors.

## Security principles

- Decoy routes are non-functional and do not authenticate users.
- Never use real credentials to test the decoys.
- Never add real secrets to synthetic decoy responses.
- Keep the administrative dashboard separate from public decoy routes.
- Do not deploy until access control, rate limiting, retention, and billing
  safeguards have been reviewed.
