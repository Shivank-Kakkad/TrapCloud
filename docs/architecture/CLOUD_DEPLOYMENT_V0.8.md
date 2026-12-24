# TrapCloud v0.8.0 — Zero-Cost Cloud Architecture

**Status:** Proposed target; not deployed.  
**Constraint:** Use Free plans only. Do not upgrade, create paid add-ons, or enable billable services.

## Target topology

```text
                         Public Internet
                               |
                  Cloudflare edge / TLS / DDoS
                               |
                  trap-ingest Worker (public)
                  - non-functional HTTP decoys
                  - bounded request inspection
                  - source HMAC (no raw IP persistence)
                  - edge/application rate guard
                  - minimized event write
                               |
                               v
                      Cloudflare D1 (Free)
                  - security_events
                  - incidents
                  - incident_events
                  - incident_notes
                  - incident_status_history
                               ^
                               |
       Owner browser           |           Cloudflare Access
       (single origin)         |           authentication/policy
              |                |                    |
              v                |                    v
      trap-console Worker <----+---- Access JWT assertion
      - validates issuer + audience + signature
      - routes authenticated /api/* endpoints
      - serves React static assets for SPA routes
      - D1 binding to same database
              |
              v
      React SOC dashboard
```

## Why two Workers

- `trap-ingest` must be reachable by visitors so the decoys can collect observations.
- `trap-console` is private and should only be usable by the console owner after Access authentication.
- The dashboard and Admin API share one origin, avoiding a permissive CORS policy and avoiding a frontend-held production API token.
- The existing `trap-admin` Worker remains the local development API until `trap-console` is integrated and verified.

## Static asset routing

Use Workers Static Assets on `trap-console` with the dashboard build directory. Configure SPA fallback behavior and `run_worker_first` for `/api/*` and any health/metadata routes that must execute Worker code. Static files should be served by the asset layer, not by a custom file server.

Do not add the Vite development proxy to production configuration. Vite proxy exists only for local development.

## Identity and access flow

1. Access protects the entire console hostname with a single-user allow policy.
2. The browser obtains an Access session through the Cloudflare login flow.
3. Cloudflare sends the signed `Cf-Access-Jwt-Assertion` header to the origin Worker.
4. `trap-console` validates the JWT signature from Cloudflare's published JWKS and checks issuer and application audience.
5. Only then may `/api/*` routes read or modify D1.
6. Production auth mode fails closed if team domain or audience is missing. There is no production fallback to the local shared bearer token.

Access policy is an edge gate; Worker-side JWT validation is defense in depth and protects against accidental origin exposure.

## Data lifecycle proposal

| Data | Proposed retention | Rule |
|---|---:|---|
| Security events | 30 days | Delete in bounded batches, except evidence linked to active incidents |
| Open / investigating incidents | Until manually resolved | Never auto-delete |
| Resolved / false-positive incidents | 180 days | Delete incident and child notes/status history/evidence links after review period |
| HMAC source fingerprints | Same lifetime as parent event/incident | Pseudonymous; rotate key with an explicit versioning/migration plan |

These are proposed initial values, not implemented policy. Confirm or adjust before enabling a scheduled cleanup.

## Free-plan operating envelope

The design uses one D1 database and two Workers. It does not require Durable Objects, R2, Queues, or a paid third-party service for the first production prototype.

Important constraints:
- Workers Free has a 100,000-request/day ceiling and a 10 ms CPU ceiling per invocation.
- D1 Free has 5 million rows read/day, 100,000 rows written/day, 500 MB per database, and 5 GB total storage per account.
- When D1 daily read/write limits are reached, D1 queries fail until reset. The application should not rely on an automatic paid overage.
- Static asset requests on Workers are free and unlimited, but API and Worker-script requests are still subject to Workers limits.
- The Zero Trust Free plan advertises a 50-user allowance; the intended project is single-analyst.

## Resource creation and deployment gates

Before creating any remote resource:
1. Confirm the Cloudflare account plan in the dashboard.
2. Confirm the user accepts the proposed event and incident retention policy.
3. Create the D1 database only after the account plan is confirmed.
4. Apply migrations to the remote database only after a local backup/export and local migration test.
5. Store `SOURCE_FINGERPRINT_KEY` and any production-only secrets with Wrangler secrets.
6. Create an Access application and obtain its exact team domain and application AUD.
7. Deploy the ingest Worker and console Worker only after the go/no-go checklist in `docs/security/SECURITY_AUDIT_V0.8.md` is complete.

No remote D1 database or Worker is created by this architecture document.
