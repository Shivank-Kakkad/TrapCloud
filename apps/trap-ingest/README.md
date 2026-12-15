# TrapCloud - Ingest Worker

The public-facing HTTP decoy service for TrapCloud, a cloud-native honeypot
and cyber threat intelligence platform.

## Current implementation

- `GET /health` - JSON health check including D1 and detection status.
- `GET /` - Service status.
- `GET /admin/login` - Synthetic administration login decoy.
- `GET /wp-admin` - Synthetic content-management login decoy.
- `GET /phpmyadmin` - Synthetic database-administration login decoy.
- `POST` to the three login routes - Records field-presence metadata only;
  it never authenticates or retains submitted values.
- `GET /.env` - Returns a synthetic configuration decoy containing no real
  secrets.
- Sanitized event metadata, event-level risk scores, severity, and rule
  explanations are written to D1 when the binding is available.
- Existing events are backfilled by migration `0002_detection_results.sql`.
- Unknown paths return JSON 404 responses.

## Technology

- TypeScript
- Cloudflare Workers
- Wrangler
- Cloudflare D1
- Vitest

## Local development

Use Node.js 20 or later for the current development toolchain.

From this directory:

```bash
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

Wrangler serves the Worker locally, usually at http://localhost:8787.
The local D1 database is created under Wrangler's local state directory.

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

Scores are initial, explainable engineering heuristics. They are not calibrated
probabilities and do not establish that a visitor is malicious. A single event
is scored independently; multi-event correlation will be implemented
separately. Critical severity is reserved for future multi-signal detections.

Single observations do not receive MITRE ATT&CK technique claims. Technique
mapping is deferred until a correlation rule can establish stronger evidence.

## Local database inspection

After generating test events, open a second terminal in this directory and run:

```bash
npm run db:inspect:local
```

To inspect all columns for the latest events:

```bash
npx wrangler d1 execute trapcloud-events --local --command "SELECT * FROM security_events ORDER BY occurred_at DESC LIMIT 10;"
```

## Safe test examples

Open these paths in a browser:

- http://localhost:8787/health
- http://localhost:8787/admin/login
- http://localhost:8787/wp-admin
- http://localhost:8787/phpmyadmin
- http://localhost:8787/.env

To submit synthetic test data in PowerShell, use only dummy values:

```powershell
Invoke-WebRequest -Uri "http://localhost:8787/admin/login" `
  -Method POST `
  -ContentType "application/x-www-form-urlencoded" `
  -Body "username=synthetic-test&password=not-a-real-password"
```

The Worker emits a structured `TRAPCLOUD_OBSERVATION` line in the local
Wrangler terminal. It records only whether the username and password fields
were present, not their values. If the configured D1 binding is available,
the minimized observation is persisted with its score and detection signals.

## Telemetry and privacy safeguards

- Does not store or log source IP addresses.
- Does not store raw request bodies, submitted usernames, or passwords.
- Does not log cookies, authorization headers, query strings, or full
  user-agent strings.
- Reads at most 4 KiB of login request-body data in memory to identify
  field presence, then discards the values.
- Uses coarse Cloudflare country and ASN metadata when available.
- Uses synthetic values only in the `/.env` decoy.
- Does not execute, forward, or replay submitted payloads.
- D1 write failures do not expose database error details to visitors.

## Database schema

Migrations are located in `migrations/`.

- `0001_initial.sql` creates the sanitized event table and indexes.
- `0002_detection_results.sql` adds event-level detection output and
  backfills prior test events with baseline scores.

The database stores event identifiers, timestamps, routes, methods,
categories, coarse country/ASN metadata, client category, bounded request
size, field-presence indicators, risk scores, severity, and explainable
detection signals. It does not store submitted values.

## Security principles

- Decoy routes are non-functional and do not authenticate users.
- Never use real credentials to test the decoys.
- Never add real secrets to synthetic decoy responses.
- Keep the administrative dashboard separate from public decoy routes.
