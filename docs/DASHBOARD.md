# Local security dashboard foundation

Phase 10 delivers the local-first, read-only AccessProof security dashboard foundation in
[app/dashboard.py](../app/dashboard.py), [app/templates/](../app/templates/base.html) and
[app/static/](../app/static/css/dashboard.css).

## Open the dashboard locally

Start the application container on VM loopback and open the local dashboard in your browser:

```bash
make up
```

Then open [http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard) (opening
`http://127.0.0.1:8000/` in a browser redirects `303 See Other` to `/dashboard`, while API
clients requesting JSON receive the service identification object). Stop the Python services
with `make down` when finished.

## Routes and views

| Route | Purpose |
|---|---|
| `GET /dashboard` | Main security overview displaying actual stored audit state, KPI cards, Chart.js outcome breakdown, recent runs and recent snapshots — or an explicit empty/error state. |
| `GET /dashboard/partials/summary` | HTMX fragment powering the **Refresh Summary** button without reloading the full page. |
| `GET /dashboard/inventory` | Live Phase 11 view displaying persisted complete snapshots across searchable **Identities**, **Roles** and **Groups** tabs with direct, group-derived and composite assignment provenance. |
| `GET /dashboard/partials/inventory` | HTMX fragment powering live search, tab switching, provenance filtering and historical snapshot selection. |
| `GET /dashboard/matrix` | Live Phase 12 view presenting the interactive 6×8 (48-cell) expected-versus-observed access matrix, verdict highlight filters, session issues and historical run selector. |
| `GET /dashboard/partials/matrix` | HTMX fragment powering run history switching, verdict filtering and matrix refresh. |
| `GET /dashboard/partials/matrix/cell` | HTMX fragment displaying sanitized, reproducible per-case evidence for any clicked matrix cell. |
| `GET /dashboard/drift` | Live Phase 13 view comparing any two complete persisted snapshots to highlight direct, group-derived and composite permission additions or removals, with complete/incomplete snapshot timeline. |
| `GET /dashboard/partials/drift` | HTMX fragment powering baseline/current snapshot selection and change-type filtering. |
| `GET /dashboard/findings` | Live Phase 14 view classifying excessive access, incorrect denials, authentication/infrastructure errors and session issues with reproducible evidence links and export controls. |
| `GET /dashboard/partials/findings` | HTMX fragment powering run switching, severity filtering and finding category filtering. |
| `GET /dashboard/exports/audit.json` | Hardened attachment download returning a versioned (`1.0`), secret-free JSON audit report (`run`, `summary`, `snapshot`, `findings`, `results`, `drift_events`). |
| `GET /dashboard/exports/findings.csv` | Hardened attachment download returning RFC 4180 formula-safe CSV findings for the selected run. |
| `GET /dashboard/exports/results.csv` | Hardened attachment download returning RFC 4180 formula-safe CSV authorization case results (all 48 baseline cases). |
| `/static/*` | Local custom CSS, dashboard JS and vendored `htmx.min.js` (`2.0.11`) and `chart.umd.min.js` (`4.6.3`). |

## Honest state handling

- **Populated state:** Reads actual persisted records from SQLite via `AuditRepository`.
  Separately displays `Allowed (Match)`, `Denied 403 (Match)`, `Anonymous 401 (Match)`,
  `Unexpected Allow`, `Unexpected Deny` and `Errors / Not Executed`, along with explicit run
  statuses (`completed`, `incomplete`, `failed`, `in_progress`) and complete vs. incomplete
  snapshot counts.
- **Explicit empty state:** When the configured database file does not exist yet or has zero
  runs and snapshots, the dashboard reports an explicit empty state without creating stray
  database files or fabricating metrics.
- **Sanitized error state (HTTP 503):** If the local database file is unreadable, corrupted or
  has an unsupported schema version, the dashboard and HTMX partial render a sanitized error
  banner without exposing raw SQLite errors, filesystem paths or stack traces.

## Security and privacy design

- **Loopback-only & zero external CDNs:** HTMX (`htmx.org@2.0.11`, 0BSD) and Chart.js
  (`chart.js@4.6.3`, MIT) are integrity-verified and vendored locally under
  `app/static/vendor/` (see `app/static/vendor/THIRD_PARTY_NOTICES.md`). No external fonts,
  scripts or stylesheets are loaded at runtime.
- **Strict HTTP security headers:** Every dashboard response sets
  `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`),
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
  and `Cache-Control: no-store`.
- **Safe output escaping:** Jinja2 auto-escaping is enabled for all HTML templates; Chart.js
  data is serialized via `safe_json_for_script()` (escaping `<`, `>`, `&`, `\u2028`, `\u2029`)
  inside `<script type="application/json">` and parsed by external `app/static/js/dashboard.js`.
- **Read-only & secret-free:** Dashboard routes perform read-only SQLite queries and never
  read or display passwords, bearer tokens, refresh tokens, client secrets or cookies.

## Validation

```bash
.venv/bin/python -m pytest tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py -v
make up
ACCESSPROOF_SMOKE=1 .venv/bin/python -m pytest -ra tests/integration/test_dashboard_smoke.py
make lint
make security-check
make down
```

Phase 14 upgrades `/dashboard/findings` from a planned shell to the live security findings and
report export console backed by `app/findings.py` and `app/reporting.py`, completing all five
V1 dashboard sections (`Overview`, `Identities & Roles`, `Access Matrix`, `Permission Drift` and
`Findings & Exports`). See [DRIFT_DETECTION.md](DRIFT_DETECTION.md) and
[FINDINGS_AND_REPORTING.md](FINDINGS_AND_REPORTING.md).
