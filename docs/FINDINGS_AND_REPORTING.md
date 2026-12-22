# Security findings and report exports

Phase 14 turns raw persisted authorization outcomes and identity snapshots into actionable,
reproducible security findings and portable **JSON** and **CSV** reports—while keeping all
credentials, tokens, cookies and raw HTTP payloads strictly out of stored evidence and exported
files.

## Implemented modules

| Module | Responsibility |
|---|---|
| [app/findings.py](../app/findings.py) | Deterministic findings classification (`generate_findings`, `generate_and_save_findings`), severity rules, snapshot provenance summaries and reproducible `evidence_reference` links. |
| [app/reporting.py](../app/reporting.py) | Versioned JSON report builder (`schema_version = "1.0"`), RFC 4180 formula-safe CSV exporters (`findings.csv`, `results.csv`), OWASP spreadsheet injection mitigation (`sanitize_csv_cell`) and final secret-pattern guard (`assert_secret_free_export`). |
| [app/dashboard_findings.py](../app/dashboard_findings.py) | Read-only SQLite view and export payload loader for `/dashboard/findings` and download endpoints. |
| [app/templates/findings.html](../app/templates/findings.html) & [findings_panel.html](../app/templates/partials/findings_panel.html) | Interactive HTMX findings filter view, severity/category pills, matrix & snapshot deep-links and one-click export downloads. |

All Phase 14 modules are intentionally browser-free and packaged inside `accessproof-app` only;
the independent `demo_resource_api` remains untouched.

## Finding categories and severity rules

A clean 48/48 baseline audit produces **0 findings**. Any discrepancy, failure, unexecuted case
or session issue is classified distinctly—never collapsing authentication failures or
infrastructure errors into valid denials:

| Finding type | Trigger | Severity | Meaning |
|---|---|---|---|
| `unexpected_allow` | Expected `deny`, observed `allowed` (`HTTP 200`) | `critical` (anonymous or `admin.read` / write / deploy) · `high` (authenticated read) | Unauthorized or excessive access. Includes factual configured role provenance from the linked snapshot (if available) without guessing or redefining policy. |
| `unexpected_deny` | Expected `allow`, observed `denied` (`HTTP 403`) | `medium` | Incorrect access denial (availability/regression issue). Includes configured snapshot roles to help distinguish missing IAM grants from overly strict API rules. |
| `authentication_error` | Authenticated case received `HTTP 401` | `high` | Authentication failed at the resource API; kept distinct and never counted as a valid authorization denial. |
| `infrastructure_error` | Timeout, transport failure or `5xx` server error | `high` | Inconclusive test due to service or network error; never treated as a successful denial. |
| `unexpected_response` | Non-contract status, malformed JSON or oversized body | `medium` | Response violated the expected API contract so authorization could not be verified. |
| `not_executed` | Case was not executed (e.g., failed login or missing credential) | `medium` | Incomplete coverage; run cannot pass. |
| `session_issue` | Synthetic login (`session_failed`) or logout (`cleanup_failed`) failed | `high` (`session_failed`) · `low` (`cleanup_failed`) | Session lifecycle problem recorded separately from API authorization outcomes. |

Every finding includes a deterministic, reproducible `evidence_reference`:
- Case findings: `run:<run_id>/case:<seq>:<identity>:<operation_id>`
- Session issues: `run:<run_id>/issue:<identity>:<kind>`

When `make audit` runs (`app/persistence_cli.py` or `scripts/run_audit.py --local-db`), findings
are generated and persisted idempotently into SQLite and reported via `finding_count`. For
historical runs saved before Phase 14, `/dashboard/findings` and the export endpoints derive
findings read-only in memory without mutating the database.

## Export formats and security defenses

### 1. Audit Report JSON (`GET /dashboard/exports/audit.json?run_id=...`)
Exports a versioned (`schema_version: "1.0"`), self-contained JSON document with:
- `project`: name, version, `sanitized: true`
- `run`: run metadata, UTC timestamps, policy version, SHA-256 `policy_digest`, status, `passed`, `issues`
- `summary`: breakdown of `allowed_matches`, `denied_matches`, `anonymous_matches`, `unexpected_allow`, `unexpected_deny`, `errors`, `finding_count`, `findings_by_severity`, `findings_by_type`, `drift_event_count`
- `snapshot`: linked snapshot metadata (or `null`)
- `findings`: all findings with structured `reproduction` fields (`http_method`, `resource_path`, `expected`, `observed`, `verdict`, `evidence`, `http_status`, `attempted`, `measured_at`)
- `results`: all recorded authorization cases in `sequence_index` order (all 48 in a complete baseline)
- `drift_events`: persisted drift events associated with the run's snapshot (if any)

### 2. Findings CSV (`GET /dashboard/exports/findings.csv?run_id=...`)
Exports RFC 4180 CSV with 19 columns: `run_id`, `finding_id`, `severity`, `finding_type`,
`identity`, `provider_identity_id`, `operation_id`, `http_method`, `resource_path`, `expected`,
`observed`, `verdict`, `evidence`, `http_status`, `summary`, `explanation`, `evidence_reference`,
`snapshot_id`, `created_at`. Clean baseline runs emit a valid header-only CSV (0 data rows).

### 3. Authorization Results CSV (`GET /dashboard/exports/results.csv?run_id=...`)
Exports all recorded authorization test cases (48 rows for a complete baseline) with 16 columns:
`run_id`, `sequence_index`, `identity`, `provider_identity_id`, `operation_id`, `http_method`,
`resource_path`, `policy_version`, `expected`, `observed`, `verdict`, `evidence`, `http_status`,
`attempted`, `measured_at`, `duration_ms`.

### Export security controls
- **OWASP CSV formula-injection mitigation (`sanitize_csv_cell`):** Any text starting with
  `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, or leading whitespace followed by `=`, `+`, `-`, `@` is
  prefixed with a single leading apostrophe (`'`) so spreadsheet tools (Excel, LibreOffice Calc,
  Google Sheets) treat the cell strictly as literal text rather than an executable formula.
- **Secret-free defense-in-depth (`assert_secret_free_export`):** Every finalized JSON and CSV
  export is scanned before returning to reject JWT shapes (`eyJ...`), `Bearer <token>`,
  `access_token`, `refresh_token`, `id_token`, `client_secret`, `Authorization:`, `Cookie:`,
  `Set-Cookie`, `password=` and NUL bytes.
- **Hardened download headers:** All export responses enforce
  `Content-Disposition: attachment; filename="accessproof-<kind>-<safe-id>.<ext>"` (strictly
  sanitized ASCII filename), `Content-Security-Policy: default-src 'none'`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store`.

## Validation commands

```bash
.venv/bin/python -m pytest tests/unit/test_findings_and_reporting.py -v
make up
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_dashboard_smoke.py
make lint
make security-check
make down
```
