# Phase 14 validation report — Security findings and report exports

1. **Phase name:** Phase 14 — Security findings and report exports
2. **Completion status:** **PASS**
3. **Implemented functionality:**
   - Implemented the browser-free findings classification engine in `app/findings.py` (`generate_findings`, `generate_and_save_findings`, `FindingsError`) categorizing `unexpected_allow` (`critical`/`high`), `unexpected_deny` (`medium`), `authentication_error` (`high`), `infrastructure_error` (`high`), `unexpected_response` (`medium`), `not_executed` (`medium`) and `session_issue` (`high`/`low`) with factual snapshot provenance context and deterministic `evidence_reference` strings.
   - Implemented sanitized JSON (`schema_version = "1.0"`) and RFC 4180 formula-safe CSV (`findings.csv`, `results.csv`) report exporters in `app/reporting.py`, including OWASP CSV formula-injection neutralization (`sanitize_csv_cell`), header-safe filenames (`safe_export_filename`) and a final secret-pattern export guard (`assert_secret_free_export`).
   - Implemented the read-only `/dashboard/findings` page, `/dashboard/partials/findings` HTMX filter partial, and three hardened download endpoints (`/dashboard/exports/audit.json`, `/dashboard/exports/findings.csv`, `/dashboard/exports/results.csv`) in `app/dashboard_findings.py`, `app/dashboard.py`, `app/templates/findings.html`, `app/templates/partials/findings_panel.html`, `app/templates/base.html` and `app/static/css/dashboard.css`. Removed now-unused `PLANNED_VIEWS` from `app/dashboard.py`; all five V1 dashboard sections are now `Live`.
   - Wired automatic idempotent findings persistence into `app/persistence_cli.py` and `scripts/run_audit.py` (`finding_count` reported in JSON output) and updated `Dockerfile.app`, `.dockerignore` and `app/main.py` with zero new Python dependencies.
4. **Files created:**
   - `app/findings.py`
   - `app/reporting.py`
   - `app/dashboard_findings.py`
   - `app/templates/findings.html`
   - `app/templates/partials/findings_panel.html`
   - `tests/unit/test_findings_and_reporting.py`
   - `docs/FINDINGS_AND_REPORTING.md`
   - `docs/PHASE_14_VALIDATION.md`
5. **Files modified:**
   - `app/dashboard.py`
   - `app/main.py`
   - `app/persistence_cli.py`
   - `app/templates/base.html`
   - `app/static/css/dashboard.css`
   - `scripts/run_audit.py`
   - `infrastructure/docker/Dockerfile.app`
   - `.dockerignore`
   - `tests/unit/test_dashboard.py`
   - `tests/unit/test_services.py`
   - `tests/unit/test_deployment_config.py`
   - `tests/integration/test_dashboard_smoke.py`
   - `docs/DASHBOARD.md`
   - `README.md`
   - `docs/PROJECT_STATUS.md`
   - `docs/ARCHITECTURE.md`
   - `docs/DEVELOPMENT_ROADMAP.md`
   - `docs/PROJECT_PLAN.md`
6. **Commands executed:**
   - `make lint`
   - `.venv/bin/python -m pytest tests/unit/test_findings_and_reporting.py tests/unit/test_drift.py tests/unit/test_dashboard_matrix.py tests/unit/test_dashboard_inventory.py tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py -v`
   - `make config && make build && make up`
   - `docker compose exec -T accessproof-app python -m pip check && docker compose exec -T accessproof-resource-api python -m pip check`
   - `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`
   - `make security-check`
   - `make keycloak-check`
   - `docker inspect` (non-root UID/GID, read-only rootfs, dropped caps, `no-new-privileges`, memory limits, loopback-only port bindings)
   - `make down && make status && make test`
   - Post-doc relative Markdown link check, non-ignored file privacy scan, `make lint` and `docker compose ps -a`
7. **Test results:**
   - Targeted unit suite (Phase 14 findings/reporting + drift + dashboard + services + deployment config): **91 passed, 0 failed, 0 skipped** (3.23s).
   - Full live non-browser suite (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **454 passed, 0 failed, 13 skipped** (40.91s), including live in-container `/dashboard/findings`, `/dashboard/partials/findings`, `/dashboard/exports/audit.json`, `/dashboard/exports/findings.csv` and `/dashboard/exports/results.csv` verification against a real 48-case Keycloak+API run. (The 13 skipped tests are the existing `ACCESSPROOF_BROWSER_TEST=1` Playwright Chromium tests gated by the agent shell's Ubuntu AppArmor user-namespace restriction.)
   - Offline unit suite (`make test` after `make down`): **418 passed, 49 skipped, 0 failed** (5.62s).
   - `make lint`: **All checks passed**.
   - `make security-check`: **No known vulnerabilities found** (59 locked packages in `requirements-dev.lock`, 28 in `requirements.lock`).
   - In-container `pip check`: **No broken requirements found** in both services.
   - `make keycloak-check`: **PASS** (baseline untouched and verified).
8. **Security and privacy review:**
   - Verified OWASP CSV formula-injection neutralization across `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, leading-whitespace formulas, commas and embedded quotes, plus strict RFC 4180 round-trip parsing.
   - Verified final export secret guard rejects JWT shapes, `Bearer <token>`, `access_token`, `refresh_token`, `id_token`, `client_secret`, `Authorization:`, `Cookie:`, `Set-Cookie`, `password=` and NUL bytes.
   - Verified attachment download endpoints enforce `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and path-traversal-safe filenames.
   - Verified XSS output escaping on stored findings/run IDs and sanitized `503` responses with zero path leakage on corrupt databases.
   - Container hardening preserved (`user=10001:10001`, `ro=true`, `capDrop=[ALL]`, `no-new-privileges:true`, `256 MiB`, loopback-only `127.0.0.1:8000` and `127.0.0.1:8001`).
   - Zero generated local secrets found in non-ignored repository files; `credentials.json` remained mode `0600`.
9. **Architectural decisions:**
   - Kept `app/findings.py`, `app/reporting.py` and `app/dashboard_findings.py` browser-free inside `accessproof-app`, without touching `demo_resource_api` or adding external dependencies.
   - Made `generate_and_save_findings` idempotent with canonical deterministic sorting (severity → type → identity → operation → ID), and made read-only views/exports derive findings in memory for any historical pre-Phase-14 runs without mutating SQLite.
   - Kept expected policy independent: snapshot role provenance is attached strictly as factual context to explain discrepancies, never to recalculate expected decisions.
10. **Assumptions:** Local Keycloak remains healthy on `127.0.0.1:8080`; full 467-test Chromium browser suite (`ACCESSPROOF_BROWSER_TEST=1`) continues to run cleanly from the owner's VS Code terminal.
11. **Known limitations:** Controlled live misconfiguration demonstrations (granting excessive IAM roles / misconfiguring API rules / restoring baseline) belong to **Phase 15**; PDF reporting remains an explicitly deferred optional enhancement; pre-existing `StarletteDeprecationWarning` and `pip-audit` `--no-deps` advisory remain nonblocking.
12. **Unresolved issues:** None.
13. **Manual actions required from the owner:** Optional full 467-test browser regression run from VS Code terminal, optional browser review of `http://127.0.0.1:8000/dashboard/findings` and downloaded JSON/CSV exports, and manual Git review/staging/commit.
14. **Suggested next phase:** **Phase 15 — Controlled cybersecurity demonstration scenarios**, once explicitly authorized.
