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
- 26 backend tests covering the scoring rules, scanner, TLS inspection
  and SSRF guard

MySQL scan-history persistence is on the roadmap below; the MySQL schema
is already included.

## Tech stack

- Frontend: React + Vite
- Backend: Node.js + Express
- Database: MySQL schema included (`server/database/schema.sql`)
- Tests: Node.js built-in test runner (`node --test`)

## Project structure

```text
client/   React frontend (Vite)
server/   Express API
  routes/     API routes (scan)
  utils/      SSRF guard, scanner, TLS inspection and scoring rules
  tests/      Unit tests (no network dependency)
  database/   MySQL schema
docs/     Project documentation (database design)
```

## Setup

Prerequisites: Node.js 20+. MySQL is not required to run the current
scanner; it will be used by the scan-history feature on the roadmap.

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
chain, score, grade and the per-check results with remediation advice.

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
- Known limitation: DNS is re-resolved by the HTTP/TLS connection after
  validation, so a
  DNS-rebinding (TOCTOU) window remains. Pinning the validated IP and adding
  per-user rate limiting are planned hardening steps.

## Roadmap

1. Persist scans to MySQL and expose a scan-history API and UI
2. Rate limiting and abuse controls
3. PDF report export
