# TrapCloud Dashboard

The local React-based security operations dashboard for TrapCloud.

## Features

- Admin API token sign-in.
- Overview metrics from the Admin API.
- Live event view with 15-second polling.
- Country-level and ASN-count activity breakdown.
- ATT&CK technique candidate explorer linked to supporting incidents.
- Incident list, search, and status/severity filters.
- Incident investigation drawer.
- Linked event evidence timeline.
- MITRE ATT&CK candidate labels returned by the backend.
- Investigation note creation.
- Incident status updates and history.
- Responsive dark SOC-style interface.

## Security model for this development build

- The dashboard does not contain a hard-coded API token.
- The analyst enters the local Admin API token at sign-in.
- The token is held in React component memory only.
- The token is not written to localStorage, sessionStorage, cookies, or URL parameters.
- Refreshing the page or disconnecting clears the token.
- In local development, Vite proxies `/api` and `/health` to the Admin Worker.
- Do not expose this local development setup to the public internet.

For a public deployment, use Cloudflare Access and a reviewed same-origin or authenticated API architecture. Do not place a long-lived admin token in frontend source code or build-time environment variables.

## Technology

- React 19
- TypeScript
- Vite
- CSS (responsive custom SOC interface)

## Requirements

Use Node.js 22.12 or later for the current Vite 8 toolchain.

## Local setup

Start all three local processes in separate PowerShell windows.

### 1. Ingest Worker

```powershell
cd apps/trap-ingest
npm install
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

It should be available at `http://localhost:8787`. Keep the existing local
`.dev.vars` containing `SOURCE_FINGERPRINT_KEY`; do not regenerate it unless
you intentionally want to start a new local fingerprint namespace.

### 2. Admin Worker

```powershell
cd apps/trap-admin
npm install
npm run typecheck
npm test
npm run dev
```

It should be available at `http://localhost:8788`. It shares the Ingest
Worker's local D1 state directory. Keep the local `.dev.vars` containing
`ADMIN_API_TOKEN`.

### 3. Dashboard

```powershell
cd apps/dashboard
npm install
npm run typecheck
npm run build
npm run dev
```

Open `http://127.0.0.1:5173`.

## Sign in

The sign-in screen asks for the local Admin API token. It is stored only in the active page's memory.

If the local token was generated in `apps/trap-admin/.dev.vars`, copy it to the clipboard without printing it:

```powershell
$line = Get-Content ..\trap-admin\.dev.vars |
  Where-Object { $_ -match '^ADMIN_API_TOKEN=' } |
  Select-Object -First 1
$token = $line.Substring('ADMIN_API_TOKEN='.Length).Trim()
Set-Clipboard -Value $token
```

Paste it into the dashboard sign-in form.

Never paste the token into chat, screenshots, GitHub, or README files.

## API proxy

The Vite development server proxies:

- `/health` -> `http://127.0.0.1:8788/health`
- `/api/*` -> `http://127.0.0.1:8788/api/*`

This avoids changing the Admin API CORS policy during local development.

## Current scope

The dashboard displays sanitized event metadata and analytics returned by `trap-admin`. The event view polls every 15 seconds while open. Generate controlled test observations against your own local Ingest Worker at `http://localhost:8787` to see new events appear. These may be synthetic test events; the application does not claim they are unsolicited attacks.

Geographic analytics are country-level aggregates, not a precise map or visitor location. The ATT&CK view displays only technique candidates returned from evidence-backed correlation rules; it is not a full ATT&CK matrix.

## Deployment

Do not deploy this dashboard yet. The current Vite proxy is for local development only. Production hosting, Cloudflare Access, API origin design, security headers, and free-tier usage controls must be configured and reviewed first.
