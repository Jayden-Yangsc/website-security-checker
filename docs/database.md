# Database design

MySQL 8, database `website_security_checker`. Schema lives in
`server/database/schema.sql` and is safe to re-run.

## `scans`

One row per completed scan, written by `server/db/scanHistory.js` when
`DB_HOST`/`DB_USER`/`DB_NAME` are configured and read back by
`GET /api/history` and `GET /api/history/:id`.

| Column      | Type               | Notes                                              |
| ----------- | ------------------ | -------------------------------------------------- |
| `id`        | INT UNSIGNED PK    | Auto-increment                                     |
| `url`       | VARCHAR(2048)      | URL as submitted by the user                       |
| `final_url` | VARCHAR(2048) NULL | URL after following redirects                      |
| `score`     | TINYINT UNSIGNED   | Overall score 0–100 (CHECK constraint), NULL until scored |
| `results`   | JSON NULL          | Per-check results: redirect chain, headers, cookies, TLS, advice |
| `created_at`| TIMESTAMP          | Defaults to insertion time; indexed for history listing |

The detailed check output is stored as JSON because the set of checks will
grow over time; the score and timestamps stay as real columns so history can
be sorted and charted without parsing JSON.
