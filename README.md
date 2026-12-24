# Website Security Checker

[![CI](https://github.com/Jayden-Yangsc/website-security-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/Jayden-Yangsc/website-security-checker/actions/workflows/ci.yml)

A full-stack, defensive website security checker. Enter a URL and the server
inspects the site's public security posture — HTTPS, TLS certificate,
redirects, security response headers and cookie flags — then returns a 0–100 score, a letter
grade and per-check remediation advice.

> Defensive only: this tool reads public response headers and the TLS
> certificate. It does not
> perform vulnerability scanning, port scanning, login attempts or any
> bypass. Only scan sites you own or are authorised to check.

This is the classic, fixed-pipeline edition. An agent-architecture edition
that lets a model choose which checks to run as tools is available at
[website-security-checker-agent](https://github.com/Jayden-Yangsc/website-security-checker-agent).

## Implemented features

- URL input with server-side validation and SSRF protection
- Redirect chain recording, with every hop re-validated
- HTTPS check
- TLS certificate check: expiry date, days remaining, issuer and whether
  the certificate validates for the hostname (expired, untrusted or
  expiring-within-30-days certificates lose points)
- Security headers: `Strict-Transport-Security` (HSTS),
  `Content-Security-Policy`, clickjacking protection
  (`X-Frame-Options` / CSP `frame-ancestors`), `X-Content-Type-Options`
  and `Referrer-Policy`
- Cookie flags: `Secure`, `HttpOnly`, `SameSite` (scored only when the
  response actually sets cookies)
- Overall score (0–100), A–F grade and remediation advice per check
- Report UI showing the score, final URL, redirect chain and every check
- Per-IP rate limiting and concurrency caps on the scan/history APIs
  (429 + `Retry-After`, configurable via `*_RATE_LIMIT_*` env vars)
- Optional MySQL scan history: completed scans are stored and listed in
  the UI (click one to reopen its report); the scanner runs fine without
  a database, and a database failure never fails a scan
- 36 backend tests covering the scoring rules, scanner, TLS inspection,
  SSRF guard and history layer (plus a MySQL integration test that runs
  when TEST_DB_* is configured)

Scan history is opt-in: apply `server/database/schema.sql`, then uncomment
the `DB_*` settings in `server/.env`.

## Tech stack

- Frontend: React + Vite
- Backend: Node.js + Express
- Database: MySQL (optional, for scan history; schema in
  `server/database/schema.sql`)
- Tests: Node.js built-in test runner (`node --test`)

## Project structure

```text
client/   React frontend (Vite)
server/   Express API
  routes/     API routes (scan, history)
  db/         MySQL scan-history layer
  middleware/ Rate limiting and concurrency caps
  utils/      SSRF guard, scanner, TLS inspection and scoring rules
  tests/      Unit tests (no network dependency)
  database/   MySQL schema
docs/     Project documentation (database design)
```

## Setup

Prerequisites: Node.js 20+. MySQL 8 is optional and only needed for scan
history; without it the scanner and report UI work as-is.

```bash
# 1. Backend
cd server
cp .env.example .env
npm install
npm run dev            # http://localhost:5000

# 2. Frontend (new terminal)
cd client
cp .env.example .env
npm install
npm run dev            # http://localhost:5173
```

Run the backend tests with `cd server && npm test`, and build the frontend
with `cd client && npm run build`. GitHub Actions CI runs the backend tests,
builds the frontend and applies the MySQL schema twice on every push to
`main` and on pull requests.

## API

```bash
curl -X POST http://localhost:5000/api/scan \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'
```

The response contains the submitted and final URLs, HTTP status, redirect
chain, score, grade and the per-check results with remediation advice, plus
`historyId`/`historySaved` when history is configured.

```bash
# Recent scans (503 when history is not configured)
curl 'http://localhost:5000/api/history?limit=10'

# One stored scan with its full result
curl http://localhost:5000/api/history/42
```

## Security design notes

Because the server fetches a user-supplied URL, SSRF protection is built in
from the start (`server/utils/ssrfGuard.js`):

- Only `http:` and `https:` URLs are accepted; embedded credentials are rejected.
- `localhost` and `.local` / `.internal` hostnames are rejected.
- The hostname is resolved via DNS and **every** resolved IP is validated;
  private, loopback, link-local (including the cloud metadata address
  `169.254.169.254`), CGNAT, multicast and reserved ranges are rejected for
  both IPv4 and IPv6 (including IPv4-mapped IPv6 addresses).
- Redirects are followed manually (max 5), every hop is re-validated, requests
  time out after 8s, and the response body is discarded unread.
- The scanner's own HTTP request does not enforce TLS validation, so a
  site with an expired or self-signed certificate still gets a full report
  (with the TLS check failed) instead of a connection error.
- Rate limiting is in-memory per instance (30 scans / 15 min / IP by
  default, plus concurrency caps); a multi-instance deployment should move
  counters to Redis or limit at the reverse proxy. `TRUST_PROXY` must only
  be enabled behind a proxy you control.
- Known limitation: DNS is re-resolved by the HTTP/TLS connection after
  validation, so a DNS-rebinding (TOCTOU) window remains; pinning the
  validated IP is a planned hardening step.

## Roadmap

1. PDF report export
