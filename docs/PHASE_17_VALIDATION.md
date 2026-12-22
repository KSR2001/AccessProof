# Phase 17 validation report — Automated acceptance tests and bug fixes

1. **Phase name:** Phase 17 — Automated acceptance tests and bug fixes
2. **Completion status:** **PASS**
3. **Implemented functionality:**
   - Implemented the release-level V1.0 Definition-of-Done automated acceptance suite in `tests/acceptance/test_v1_acceptance.py` and added `make test-acceptance` to `Makefile`.
   - Verified all mandatory V1.0 acceptance checks against the real deployed local stack:
     - `test_dod_01_deployed_services_and_real_keycloak_inventory`: live liveness, HTTP security headers, OIDC discovery, and exact 5-user / 6-business-role / 5-group / 15-path (1 direct, 4 group, 10 composite) Keycloak inventory.
     - `test_dod_02_all_48_secure_baseline_authorization_cases_pass`: exact 48-case baseline matrix against the independent deployed resource API (**19 allowed `HTTP 200`**, **21 authenticated `HTTP 403` denials**, **8 anonymous `HTTP 401` rejections**, 0 discrepancies, 0 errors, `passed is True`).
     - `test_dod_03_invalid_tokens_rejected_and_infra_errors_never_count_as_denials`: live rejection (`HTTP 401`) of missing, malformed, tampered-signature, wrong-audience inventory and oversized >16 KiB bearer tokens, plus unreachable-port audit proving all 48 infrastructure failures become `infrastructure_error` findings and never valid denials.
     - `test_dod_04_and_05_discrepancies_drift_dashboard_history_and_secret_free_exports`: all five controlled demonstration scenarios (`baseline`, `excessive-iam`, `api-over-permissive`, `api-incorrect-deny`, `permission-drift`), all five live dashboard views, HTMX partials, historical run/snapshot switching, sanitized JSON (`1.0`) and RFC 4180 CSV downloads, zero secrets in HTML/JSON/CSV/SQLite bytes, and verified baseline restoration.
   - **Verified defect fixed & regression tested:** Identified that `run_id`, `snapshot_id` and `current_id` query parameters across five Jinja2 templates (`drift_panel.html`, `findings_panel.html`, `inventory_panel.html`, `matrix_panel.html`, `matrix.html`) were not passed through `| urlencode`, which would break query links if an identifier contained `&` or `#`. Added `| urlencode` across all 13 affected template links, rebuilt `accessproof-app`, and added a dedicated regression test (`test_template_query_links_urlencode_special_run_and_snapshot_ids`) in `tests/unit/test_security_hardening.py`.
4. **Files created:**
   - `tests/acceptance/test_v1_acceptance.py`
   - `docs/PHASE_17_VALIDATION.md`
5. **Files modified:**
   - `Makefile`
   - `app/templates/matrix.html`
   - `app/templates/partials/drift_panel.html`
   - `app/templates/partials/findings_panel.html`
   - `app/templates/partials/inventory_panel.html`
   - `app/templates/partials/matrix_panel.html`
   - `tests/unit/test_security_hardening.py`
   - `README.md`
   - `docs/PROJECT_STATUS.md`
   - `docs/ARCHITECTURE.md`
   - `docs/DEVELOPMENT_ROADMAP.md`
   - `docs/PROJECT_PLAN.md`
6. **Commands executed:**
   - `make lint`
   - `make build && make up`
   - `make test-acceptance`
   - `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`
   - `make security-check`
   - `make keycloak-check`
   - `make down && make status && make test`
   - Post-doc Markdown link check, 7-secret privacy scan across all non-ignored files, `make lint` and `docker compose ps -a`
7. **Test results:**
   - V1.0 Automated Acceptance Suite (`make test-acceptance`): **4 passed, 0 failed, 0 skipped** (14.76s).
   - Full live non-browser regression suite (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **474 passed, 0 failed, 13 skipped** (67.03s; the 13 skipped are the existing `ACCESSPROOF_BROWSER_TEST=1` Playwright Chromium tests restricted by the agent shell's Ubuntu AppArmor profile).
   - Offline unit suite (`make test` after `make down`): **433 passed, 54 skipped, 0 failed** (6.67s).
   - `make lint` (`E, F, I, UP, B, S`): **All checks passed**.
   - `make security-check`: **No known vulnerabilities found** in both `requirements.lock` (28 packages) and `requirements-dev.lock` (59 packages).
   - `make keycloak-check`: **PASS** (exact baseline verified after all acceptance runs).
8. **Security and privacy review:**
   - Verified zero JWTs, `Bearer ` prefixes, or any of the 7 local generated credentials appeared in HTML dashboard responses, exported JSON/CSV files, raw SQLite bytes or any non-ignored repository file (`credentials.json` mode `0o600`).
   - Fixed template query-link encoding (`| urlencode`) for special characters across all five dashboard templates; zero new dependencies added.
9. **Architectural decisions:**
   - Kept the V1.0 acceptance suite under `tests/acceptance/test_v1_acceptance.py` with the same opt-in live environment gates (`ACCESSPROOF_SMOKE=1`, `ACCESSPROOF_KEYCLOAK_TEST=1`) so offline unit runs stay fast (`~6.7s`) while `make test-acceptance` runs the full DoD check in `~15s`.
10. **Assumptions:** Local Keycloak remains healthy on `127.0.0.1:8080`; running `ACCESSPROOF_BROWSER_TEST=1` from the owner's VS Code terminal executes all **487** tests including Chromium browser flows.
11. **Known limitations:** Pre-existing `StarletteDeprecationWarning` on `TestClient` and `pip-audit` `--no-deps` advisory remain nonblocking; portfolio documentation polish and final clean deployment review belong to Phases 18 and 19.
12. **Unresolved issues:** None.
13. **Manual actions required from the owner:** Optional full 487-test browser regression run from VS Code terminal; optional Git review/staging/commit.
14. **Suggested next phase:** **Phase 18 — Documentation and demonstration preparation**, once explicitly authorized.
