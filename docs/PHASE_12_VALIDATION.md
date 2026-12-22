# Phase 12 completion report

1. **Phase name:** Phase 12 — Access Matrix and Audit History.
2. **Completion status: PASS.** All Phase 12 roadmap deliverables and validation criteria (interactive 48-cell expected-versus-observed matrix, sanitized per-case evidence inspection, historical run navigation, safe native `make audit` persistence trigger, explicit incomplete/anonymous/infrastructure distinction, strict CSP and XSS escaping) are implemented and verified. Work stopped at the Phase 12 boundary.
3. **Implemented functionality:** Added read-only 48-cell matrix and run history loader in `app/dashboard_matrix.py`; wired `GET /dashboard/matrix`, `GET /dashboard/partials/matrix` and `GET /dashboard/partials/matrix/cell` in `app/dashboard.py`; created `app/templates/matrix.html`, `app/templates/partials/matrix_panel.html` and `app/templates/partials/case_detail.html`; updated sidebar navigation (`Access Matrix` now `Live`) and `app/static/css/dashboard.css` with distinct color-coded cell classes (`ALLOW · 200`, `DENY · 403`, `ANON · 401`, `LEAK`, `BLOCKED`, `AUTH ERR`, `INFRA ERR`, `BAD RESP`, `NOT RUN`, `MISSING`); added browser-free `app/persistence_cli.py` and native VM `scripts/run_audit.py` + `make audit` to persist sanitized 48-case audits into `accessproof-app`'s SQLite volume without exposing credentials or Playwright inside the container.
4. **Files created:** `app/dashboard_matrix.py`, `app/persistence_cli.py`, `scripts/run_audit.py`, `app/templates/matrix.html`, `app/templates/partials/matrix_panel.html`, `app/templates/partials/case_detail.html`, `tests/unit/test_dashboard_matrix.py`, `docs/PHASE_12_VALIDATION.md`.
5. **Files modified:** `app/dashboard.py`, `app/main.py`, `app/templates/base.html`, `app/templates/partials/summary.html`, `app/static/css/dashboard.css`, `infrastructure/docker/Dockerfile.app`, `.dockerignore`, `Makefile`, `tests/unit/test_dashboard.py`, `tests/unit/test_services.py`, `tests/unit/test_deployment_config.py`, `tests/integration/test_dashboard_smoke.py`, `docs/DASHBOARD.md`, `README.md`, `docs/PROJECT_STATUS.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_ROADMAP.md`, `docs/PROJECT_PLAN.md`. Preserved `AGENTS.md`, `demo_resource_api/`, `app/persistence/`, `app/authorization.py`, `app/authentication.py`, `policies/baseline.yaml`, pinned dependencies, IAM data/credentials, named volumes and Git state.
6. **Commands executed:**
   ```bash
   .venv/bin/python -m ruff format app/dashboard.py app/dashboard_matrix.py app/persistence_cli.py app/main.py scripts/run_audit.py tests/unit/test_dashboard_matrix.py tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py tests/integration/test_dashboard_smoke.py
   make lint
   .venv/bin/python -m pytest tests/unit/test_dashboard_matrix.py tests/unit/test_dashboard_inventory.py tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py -v
   make config
   make build
   make up
   docker compose exec -T accessproof-app python -m pip check
   docker compose exec -T accessproof-resource-api python -m pip check
   ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_dashboard_smoke.py
   ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
   make security-check
   make keycloak-check
   docker inspect ... accessproof-accessproof-app-1 accessproof-accessproof-resource-api-1
   make down
   make status
   make test
   ```
   Plus scoped privacy and markdown-link checks across all non-ignored project files and recent Python container logs without printing credentials.
7. **Test results: PASS.**
   - Targeted unit suite (`test_dashboard_matrix.py`, `test_dashboard_inventory.py`, `test_dashboard.py`, `test_services.py`, `test_deployment_config.py`): **51 passed, 0 failed, 0 skipped** (2.02s). Reconciled all 48 baseline cells individually against stored results, verified authenticated vs. anonymous cell evidence, discrepancies (`LEAK · 200`, `BLOCKED · 403`), infrastructure errors (`INFRA ERR · 503`), login failures (`NOT RUN` + `session_failed`), partial interrupted runs (`MISSING`), history switching, verdict filtering, XSS escaping, sanitized 404/503 responses and `app.persistence_cli` validation/redaction.
   - Live Docker dashboard/inventory/matrix reconciliation suite (`test_dashboard_smoke.py`): **4 passed, 0 failed** (7.89s). Persisted a real 48-case PKCE audit via `docker compose exec -T accessproof-app python -m app.persistence_cli`, reconciled all 48 displayed cells (19 allows, 21 authenticated denials, 8 anonymous rejections), tested history selection across two runs and inspected authenticated (`david`/`admin.read`) and anonymous (`anonymous`/`hr.read`) evidence panels.
   - Live non-browser regression (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **413 passed, 0 failed, 13 existing browser tests skipped** (37.90s).
   - Default offline unit suite after `make down` (`make test`): **378 passed, 48 skipped, 0 failed** (4.35s).
   - `make lint`, `make config`, host + container `pip check`, `make security-check` (**No known vulnerabilities found** in 59 locked packages) and `make keycloak-check` all passed. One pre-existing Starlette `TestClient` HTTPX deprecation warning remains.
8. **Security and privacy review: PASS within Phase 12 scope.** Credentials and Playwright browser execution stay strictly on the VM host (`make audit`); `app.persistence_cli` accepts only allowlisted sanitized JSON envelopes and rejects extra/malformed payloads without echoing input. Matrix and cell evidence views display only allowlisted evidence codes, HTTP status, method/path, timings and UTC timestamps — zero tokens, cookies, passwords, headers or response bodies. Strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and Jinja2 XSS auto-escaping verified. Privacy scan found **0 secret hits across all non-ignored files and recent service logs**; `infrastructure/keycloak/local/credentials.json` remained mode `0600`. Containers retained UID/GID `10001`, read-only rootfs, `cap_drop=[ALL]`, `no-new-privileges:true`, 256 MiB memory limit and loopback-only publishing.
9. **Architectural decisions:** Kept zero new Python dependencies and zero Playwright inside `accessproof-app`. Used `scripts/run_audit.py` + `app/persistence_cli.py` (ephemeral stdin of sanitized JSON only) to bridge native browser audits into the container's `/var/lib/accessproof` SQLite volume cleanly without mounting host secrets. Preserved progressive HTML URLs alongside HTMX attributes for cell inspection, run switching and verdict filtering.
10. **Assumptions:** V1 matrix uses the fixed 6×8 reviewed baseline (`BASELINE_IDENTITIES` × `OPERATIONS`); operators run `make audit` from a local terminal whose AppArmor profile allows Chromium's user-namespace sandbox (e.g., VS Code terminal).
11. **Known limitations:** Audit execution is triggered via `make audit` on the VM host rather than an unauthenticated web button so container trust boundaries stay strict. Drift comparison (Phase 13) and findings/report exports (Phase 14) remain planned views. Not production-ready.
12. **Unresolved issues:** No mandatory Phase 12 blocker remains. Pre-existing Starlette `TestClient` warning and owner-controlled Git operations remain outside Phase 12 scope.
13. **Manual owner actions:**
    - Optional live dashboard test from your VS Code terminal: run `make up && make audit`, open `http://127.0.0.1:8000/dashboard/matrix` (and `/dashboard` + `/dashboard/inventory`) to explore live persisted data interactively, then run `make down`.
    - Optional full 426-test browser regression from VS Code terminal: `make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test && make down`.
    - Review changes and stage, commit and push manually whenever ready. Both Python containers are stopped (`Exited (0)`), Keycloak remains healthy on `127.0.0.1:8080`, and both named volumes are preserved.
14. **Suggested next phase:** Phase 13 — Permission Snapshots and Drift Detection, only after separate explicit owner authorization.
