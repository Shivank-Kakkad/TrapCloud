# TrapCloud v0.8.0 — Production Readiness Security Audit

**Assessment date:** 24 December 2026  
**Scope:** Repository source review of `trap-ingest`, `trap-admin`, the React dashboard, D1 migrations, Wrangler configuration, and GitHub Actions.  
**Environment observed:** Local development. No remote Worker or D1 deployment was performed as part of this review.

> This is a source/configuration review, not a penetration test, Cloudflare account audit, or certification. Findings describe the current repository state and must be rechecked after remediation.

## Executive summary

TrapCloud has a useful defensive foundation: non-functional decoys, bounded login-body inspection, minimized event records, parameterized SQL, a separate administrative API, a browser token held in memory, and automated checks.

**Production deployment is not approved yet.** The primary blockers are public-ingest abuse controls, production identity for the administrative surface, data lifecycle controls, and a deployable same-origin console architecture.

## Findings

| ID | Severity | Finding | Evidence / impact |
|---|---|---|---|
| TC-SEC-01 | High | Public ingestion rate limiting is approximate and not a hard account-wide write budget. | v0.8.0 adds a 60-per-minute per-HMAC-fingerprint-and-route Workers Rate Limiting binding. It skips telemetry persistence when the guard rejects or fails. Cloudflare counters are approximate and location-scoped, so this reduces abuse but cannot guarantee Free-plan daily quota protection. Account usage monitoring and additional application safeguards remain required. |
| TC-SEC-02 | High | Production Access authentication is not yet activated. | v0.8.0 adds a Cloudflare Access JWT verification mode using the published JWKS, issuer, audience, and expiration checks. It is only activated when `AUTH_MODE=cloudflare-access` and the exact team domain/AUD are configured. The Access application, policy, and production configuration are not yet created, so this remains a deployment blocker. |
| TC-SEC-03 | High | Retention policy is implemented but not yet exercised against production data. | v0.8.0 adds a daily Cron cleanup: unlinked events older than 30 days and resolved/false-positive incidents older than 180 days are eligible. Open/investigating incidents are preserved; cleanup is bounded to five batches of 100 per table per run. The policy must be approved and tested on disposable data before production enablement. |
| TC-SEC-04 | High | The dashboard deployment path is development-only. | `apps/dashboard/vite.config.ts` proxies API requests to localhost:8788. The Admin Worker has no static-assets binding. This topology cannot be deployed as-is as one production console. |
| TC-SEC-05 | Medium | Correlation work is performed in the public request path. | `emitObservation()` awaits D1 persistence and correlation before returning the decoy response. The correlation function queries up to 100 same-fingerprint events and may update an incident and link multiple events. This increases per-request database work and couples decoy availability to database latency. |
| TC-SEC-06 | Medium | Source fingerprints have no key-version field or lifecycle. | HMAC-SHA-256 protects the raw address from direct storage, but a fingerprint remains pseudonymous data. Secret rotation changes the fingerprint namespace and may split correlation history. |
| TC-SEC-07 | Low | Public root/health endpoints reveal implementation metadata. | `/` and `/health` on the Admin Worker are unauthenticated. Their current response is limited to service status and route names; no incident data or secret is returned. Reassess before publication. |
| TC-SEC-08 | Medium | Automated checks do not currently include dependency auditing or a production deployment gate. | CI runs typecheck, tests, and local D1 migrations/builds. It does not run `npm audit`, enforce lockfile-based `npm ci`, or perform a deployment dry-run. |

## Existing controls worth preserving

- Login decoys do not authenticate users or store submitted username/password values.
- Login body inspection is bounded to 4 KiB and reads only field-presence metadata.
- Raw request bodies, query strings, cookies, authorization headers, full user-agent strings, and plaintext IP addresses are excluded from event persistence.
- Source correlation uses a keyed HMAC-SHA-256 fingerprint, not a plaintext address.
- D1 SQL uses bound parameters for request-derived values. Pagination inputs are converted to bounded integers before use.
- Admin API write routes require a bearer token; the verifier fails closed if no configured token is present.
- The dashboard keeps the local token in React memory and does not write it to localStorage/sessionStorage.
- `.gitignore` excludes `.dev.vars*`, `.wrangler/`, `node_modules/`, and build output.
- Admin API responses set `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.

## Required remediation before any public deployment

### P0 — must complete before deployment

1. **Protect the console with Cloudflare Access.**
   - Create one Access application for the console hostname.
   - Restrict its policy to the owner's approved identity.
   - Validate the signed `Cf-Access-Jwt-Assertion` at the Worker origin using the Cloudflare team issuer, application AUD, expiry, not-before, and the published JWKS.
   - Remove the shared `ADMIN_API_TOKEN` fallback from the production auth mode. Retain it only for local development.
   - Do not rely only on an edge Access policy: the origin Worker must reject requests that do not carry a valid application assertion.

2. **Add ingestion abuse and write-budget controls.**
   - Add a documented, tested per-source / per-route rate limit that is compatible with the Workers Free plan.
   - Keep limits approximate if using the Workers Rate Limiting API; Cloudflare documents that its counters are per location and may temporarily allow requests above the threshold.
   - Add a fail-safe behavior for D1 quota/overload errors. The decoy page may remain available, but telemetry persistence failures must be observable through non-sensitive counters/logs.
   - Do not use a user-controlled `X-Forwarded-For` value as an identity key.

3. **Define and enforce data retention.**
   - Proposed starting policy for review: retain raw security events for 30 days; retain resolved/false-positive incidents and their notes/history for 180 days; never automatically delete open or investigating incidents.
   - Make retention periods explicit configuration, run bounded/batched deletes, preserve referential integrity, and test that active incidents retain their evidence.
   - Document that HMAC fingerprints are pseudonymous data and define a key-rotation procedure.

4. **Deploy the dashboard and API as a same-origin console.**
   - Build the React app into static assets and serve it through a dedicated `trap-console` Worker.
   - Route `/api/*` and health/metadata paths to the Worker script first; serve the static SPA through Workers Static Assets.
   - Protect the whole console hostname with Cloudflare Access.
   - Keep `trap-ingest` as the separate public decoy Worker.
   - The existing local `trap-admin` and Vite proxy remain available for development until the console is tested.

### P1 — complete before calling the service production-ready

5. Add CI dependency auditing, lockfile-based installs, migration smoke tests, and an explicit deployment approval gate.
6. Add structured operational metrics for accepted, rate-limited, persisted, and dropped observations without logging secrets, IPs, fingerprints, request bodies, or credentials.
7. Review and minimize public health responses; keep all admin diagnostics behind Access.
8. Add an incident concurrency/idempotency review so simultaneous correlation requests cannot create duplicate or inconsistent incident updates.
9. Test authentication failure, authorization policy, oversized requests, D1 quota failures, D1 overload, retention deletion, and recovery from Worker restarts.

## Zero-cost constraints and current documented limits

The project will target the Cloudflare Free plans and will not run a deployment command or upgrade the account without explicit approval.

As documented on 24 December 2026:
- Workers Free: 100,000 requests/day and 10 ms CPU time per invocation.
- Workers static asset requests: free and unlimited.
- D1 Free: 5 million rows read/day, 100,000 rows written/day, 500 MB per database, and 5 GB total account storage.
- D1 daily read/write limits are hard limits on Free: queries fail until the daily reset; exceeding them does not automatically become paid overage.
- Cloudflare Zero Trust Free advertises a 50-user limit, which is sufficient for a single-analyst development console.

Limits and plan terms can change. Recheck official pricing before creating resources. Do not change the Cloudflare account to Workers Paid or Zero Trust Pay-as-you-go.

## Deployment go/no-go checklist

- [ ] User has confirmed the Cloudflare account is on the intended Free plan.
- [ ] Remote D1 database ID has been created and recorded (do not use the local placeholder ID).
- [ ] Production secrets are configured with Wrangler secrets, never source/vars.
- [ ] Access app and restrictive allow policy are configured.
- [ ] Worker-side Access JWT validation is enabled and tested.
- [ ] Ingestion rate controls and D1 failure behavior are tested.
- [ ] Retention job is tested against a disposable local database.
- [ ] Console static assets and API are same-origin and tested.
- [ ] No public route exposes Admin API operations without Access.
- [ ] CI passes and an explicit deployment approval is recorded.

**Current decision: NO-GO for public deployment. Access JWT verification code is committed but not activated; the rate guard is approximate; and the retention job has not yet been validated on disposable data. Continue with local remediation and testing.**
