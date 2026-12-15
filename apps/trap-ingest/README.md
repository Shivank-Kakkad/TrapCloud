
# TrapCloud - Ingest Worker

## Overview

The TrapCloud Ingest Worker is the public-facing
HTTP entry point of the TrapCloud cybersecurity platform.

It will eventually provide decoy services, collect
sanitized security telemetry, and forward observations
to the threat detection pipeline.

## Technology Stack

- TypeScript
- Cloudflare Workers
- Wrangler
- Hono (planned)
- Cloudflare D1 (planned)
- Cloudflare KV (planned)

## Current Features

- HTTP request handling
- Health-check endpoint
- JSON responses
- HTTP method validation

## Planned Features

- Decoy administrative endpoints
- Fake authentication interfaces
- Security telemetry collection
- Privacy-preserving source fingerprinting
- Behavioral threat detection
- Risk scoring
- Event persistence

## Development

Install dependencies:

```bash
npm install
```

Start local development:

```bash
npm run dev
```

Run TypeScript validation:

```bash
npm run typecheck
```

## Security Principles

- Never execute incoming payloads.
- Never retain submitted passwords.
- Never expose administrative APIs publicly.
- Sanitize all collected telemetry.
