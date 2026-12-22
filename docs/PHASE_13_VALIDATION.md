# Phase 13 completion report

1. **Phase name:** Phase 13 — Permission Snapshots and Drift Detection.
2. **Completion status: PASS.** All Phase 13 roadmap deliverables and validation criteria (complete normalized snapshot capture, deterministic direct/group/composite drift comparison algorithm, incomplete-snapshot safety handling, interactive `/dashboard/drift` view, controlled synthetic live Keycloak add/remove scenario with verified baseline restoration) are implemented and verified. Work stopped at the Phase 13 boundary.
3. **Implemented functionality:** Added `app/drift.py` (`compute_drift`, `capture_snapshot`, `compare_and_record_drift`, `compare_with_previous`, `DriftReport`, `DriftError`) detecting exact direct/group/composite assignment path additions and removals alongside membership, identity (`added`, `removed`, `enabled`), role and group changes; wired automatic drift recording into `app/persistence_cli.py`; built read-only `app/dashboard_drift.py`, `GET /dashboard/drift`, `GET /dashboard/partials/drift`, `app/templates/drift.html`, and `app/templates/partials/drift_panel.html`; updated `app/templates/base.html` (`Permission Drift` now `Live`) and `Dockerfile.app`/`.dockerignore` for `accessproof-app` only.
4. **Files created:** `app/drift.py`, `app/dashboard_drift.py`, `app/templates/drift.html`, `app/templates/partials/drift_panel.html`, `tests/unit/test_drift.py`, `tests/integration/test_live_drift.py`, `docs/DRIFT_DETECTION.md`, `docs/PHASE_13_VALIDATION.md`.
5. **Files modified:** `app/dashboard.py`, `app/persistence_cli.py`, `app/main.py`, `app/templates/base.html`, `infrastructure/docker/Dockerfile.app`, `.dockerignore`, `tests/unit/test_dashboard.py`, `tests/unit/test_services.py`, `tests/unit/test_deployment_config.py`, `tests/integration/test_dashboard_smoke.py`, `docs/DASHBOARD.md`, `README.md`, `docs/PROJECT_STATUS.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_ROADMAP.md`, `docs/PROJECT_PLAN.md`. Preserved `AGENTS.md`, `demo_resource_api/`, `app/persistence/`, `app/authorization.py`, `app/authentication.py`, `policies/baseline.yaml`, pinned dependencies, IAM credentials, named volumes and Git state.
6. **Commands executed:**
   ```bash
   .venv/bin/python -m ruff format app/drift.py app/dashboard_drift.py app/dashboard.py app/persistence_cli.py app/main.py tests/unit/test_drift.py tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py tests/integration/test_live_drift.py tests/integration/test_dashboard_smoke.py
   make lint
   .venv/bin/python -m pytest tests/unit/test_drift.py tests/unit/test_dashboard_matrix.py tests/unit/test_dashboard_inventory.py tests/unit/test_dashboard.py tests/unit/test_services.py tests/unit/test_deployment_config.py -v
   make config
   make build
   make up
   docker compose exec -T accessproof-app python -m pip check
   docker compose exec -T accessproof-resource-api python -m pip check
   ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_live_drift.py tests/integration/test_dashboard_smoke.py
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
   - Targeted unit suite (`test_drift.py`, `test_dashboard_matrix.py`, `test_dashboard_inventory.py`, `test_dashboard.py`, `test_services.py`, `test_deployment_config.py`): **55 passed, 0 failed, 0 skipped** (2.53s). Covered identical snapshots (0 drift), direct/group/composite additions and removals with provenance, identity/role/group/enabled changes, incomplete-snapshot rejection and automatic skipping, cross-realm/same-snapshot guards, idempotent persistence, all `/dashboard/drift` states (`empty`, `incomplete_only`, `single_snapshot`, `populated`, `404`, `503`), change filters and XSS escaping.
   - Controlled live Keycloak drift + dashboard suite (`test_live_drift.py`, `test_dashboard_smoke.py`): **5 passed, 0 failed** (8.67s). Temporarily granted synthetic direct (`finance-user`) and group (`Human Resources`) permissions on `emma`, verified exact 5 additions (1 membership + 1 direct + 1 group + 2 composite paths), recorded an intervening `incomplete` snapshot and confirmed `compare_with_previous` skipped it, restored the baseline in `finally`, verified exact 5 removals and 0 net drift (`baseline == restored`), verified zero credentials/JWTs in SQLite bytes, and confirmed live `/dashboard/drift` inside `accessproof-app`.
   - Live non-browser regression (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **418 passed, 0 failed, 13 existing browser tests skipped** (39.37s).
   - Default offline unit suite after `make down` (`make test`): **382 passed, 49 skipped, 0 failed** (4.97s).
   - `make keycloak-check` passed independently afterward confirming exact baseline restoration. `make lint`, `make config`, host + container `pip check`, and `make security-check` (**No known vulnerabilities found** in 59 locked packages) all passed. One pre-existing Starlette `TestClient` HTTPX deprecation warning remains.
8. **Security and privacy review: PASS within Phase 13 scope.** Controlled live drift test targeted only the local synthetic `accessproof-demo` realm and restored the exact baseline inside `finally`, independently re-verified by `make keycloak-check`. Incomplete snapshots are strictly blocked from drift comparisons at both engine (`DriftError`) and database (`PersistenceError`) layers. Drift UI enforces strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and Jinja2 XSS auto-escaping. Raw SQLite bytes contained zero credentials or JWTs; privacy scan found **0 secret hits across all non-ignored files and recent service logs**; `infrastructure/keycloak/local/credentials.json` remained mode `0600`. Containers retained UID/GID `10001`, read-only rootfs, `cap_drop=[ALL]`, `no-new-privileges:true`, 256 MiB memory limit and loopback-only publishing.
9. **Architectural decisions:** Added zero new Python dependencies and kept `app/drift.py` browser-free inside `accessproof-app`. Keyed assignment diffs on full normalized provenance tuples (`identity_id`, `role_id`, `source`, `membership_group_id`, `source_group_id`, `role_path`) so overlapping paths are never collapsed. Made `compare_and_record_drift` idempotent per `(baseline_snapshot_id, current_snapshot_id)` pair and kept `/dashboard/drift` strictly read-only.
10. **Assumptions:** Snapshots compared for drift belong to the same `(provider, realm)` and are complete normalized collections; temporary controlled mutations in live integration tests run exclusively on the isolated local synthetic laboratory.
11. **Known limitations:** Drift comparison operates on persisted complete snapshots; scheduled background polling and automatic access remediation remain intentionally out of V1.0 scope. Security findings and CSV/JSON exports remain Phase 14 work. Not production-ready.
12. **Unresolved issues:** No mandatory Phase 13 blocker remains. Pre-existing Starlette `TestClient` warning and owner-controlled Git operations remain outside Phase 13 scope.
13. **Manual owner actions:**
    - Optional visual check: run `make up`, open `http://127.0.0.1:8000/dashboard/drift`, then run `make down`.
    - Optional full 431-test browser regression from VS Code terminal: `make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test && make down`.
    - Review changes and stage, commit and push manually whenever ready. Both Python containers are stopped (`Exited (0)`), Keycloak remains healthy on `127.0.0.1:8080`, and both named volumes are preserved.
14. **Suggested next phase:** Phase 14 — Security Findings and Report Exports, only after separate explicit owner authorization.
