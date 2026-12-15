# TrapCloud - Ingest Worker

The public-facing HTTP decoy service for TrapCloud, a cloud-native honeypot
and cyber threat intelligence platform.

## Current implementation

- `GET /health` - JSON health check including whether the D1 binding exists.
- `GET /` - Service status.
- `GET /admin/login` - Synthetic administration login decoy.
- `GET /wp-admin` - Synthetic content-management login decoy.
- `GET /phpmyadmin` - Synthetic database-administration login decoy.
- `POST` to the three login routes - Records field-presence metadata only;
  it never authenticates or retains submitted values.
- `GET /.env` - Returns a synthetic configuration decoy containing no real
  secrets.
- Sanitized event metadata is written to D1 when the binding is available.
- Unknown paths return JSON 404 responses.

## Technology

- TypeScript
- Cloudflare Workers
- Wrangler
- Cloudflare D1

## Local development

From this directory:

```bash
npm install
npm run typecheck
npm run db:migrate:local
npm run dev
```

Wrangler serves the Worker locally, usually at http://localhost:8787.
The local D1 database is created under Wrangler's local state directory.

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
the same minimized observation is persisted in the local D1 database.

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

The initial migration is located at `migrations/0001_initial.sql`.
It stores event identifiers, timestamps, routes, methods, categories,
coarse country/ASN metadata, client category, bounded request size, and
boolean field-presence indicators. It does not store submitted values.

## Security principles

- Decoy routes are non-functional and do not authenticate users.
- Never use real credentials to test the decoys.
- Never add real secrets to synthetic decoy responses.
- Keep the administrative dashboard separate from public decoy routes.
