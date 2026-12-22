# Phase 15 validation report — Controlled cybersecurity demonstration scenarios

1. **Phase name:** Phase 15 — Controlled cybersecurity demonstration scenarios
2. **Completion status:** **PASS**
3. **Implemented functionality:**
   - Implemented the controlled local demonstration runner in `scripts/demo_scenarios.py` supporting all five planned scenarios (`baseline`, `excessive-iam`, `api-over-permissive`, `api-incorrect-deny`, `permission-drift`), idempotent baseline restoration (`restore_keycloak_baseline`), strictly loopback ephemeral misconfigured demo APIs (`build_misconfigured_resource_app`, `ephemeral_resource_server`) that keep full RS256 JWT validation intact without altering `demo_resource_api/`, and real OIDC Authorization Code + S256 PKCE authentication (`KeycloakAuthentication` default or `--pkce-direct` RS256-verified flow).
   - Added `make demo-scenarios` and `make demo-restore` targets to `Makefile`.
   - Added 6 offline unit tests (`tests/unit/test_demo_scenarios.py`) verifying JWT enforcement (anonymous and expired tokens still receive `401`) on both misconfigured demo APIs, single-rule isolation, and strict `127.0.0.1` loopback binding/shutdown.
   - Added the live end-to-end scenario integration suite (`tests/integration/test_live_demo_scenarios.py`) verifying all five controlled scenarios, exact findings, exact drift additions/removals, sanitized JSON/CSV exports, zero secrets/JWTs in raw SQLite bytes, and guaranteed baseline restoration.
4. **Files created:**
   - `scripts/demo_scenarios.py`
   - `tests/unit/test_demo_scenarios.py`
   - `tests/integration/test_live_demo_scenarios.py`
   - `docs/DEMO_SCENARIOS.md`
   - `docs/PHASE_15_VALIDATION.md`
5. **Files modified:**
   - `Makefile`
   - `README.md`
   - `docs/PROJECT_STATUS.md`
   - `docs/ARCHITECTURE.md`
   - `docs/DEVELOPMENT_ROADMAP.md`
   - `docs/PROJECT_PLAN.md`
6. **Commands executed:**
   - `make lint`
   - `.venv/bin/python -m pytest tests/unit/test_demo_scenarios.py -v`
   - `make up`
   - `.venv/bin/python -m scripts.demo_scenarios run --scenario all --pkce-direct --db-path tmp/phase15-cli-check.sqlite3`
   - `.venv/bin/python -m scripts.demo_scenarios restore`
   - `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`
   - `make security-check`
   - `make keycloak-check`
   - `make down && make status && make test`
   - Post-documentation Markdown link check, 7-secret privacy scan across all non-ignored files, `make lint` and `docker compose ps -a`
7. **Test results:**
   - Targeted unit suite (`tests/unit/test_demo_scenarios.py`): **6 passed, 0 failed, 0 skipped** (0.93s).
   - Live CLI run (`scripts.demo_scenarios run --scenario all --pkce-direct`): all 5 scenarios executed cleanly with `all_restored: true`:
     - `baseline`: `48/48` matched, `0` findings, `0` drift, `passed: true`.
     - `excessive-iam`: `2` excessive allows (`emma` on `finance.write` critical + `finance.read` high), `2` drift additions / `2` removals, `restored_baseline_verified: true`.
     - `api-over-permissive`: `3` excessive allows (`alice`, `charlie`, `emma` on `finance.read` high), `0` drift, `restored_baseline_verified: true`.
     - `api-incorrect-deny`: `1` incorrect denial (`alice` on `hr.read` medium), `0` drift, `restored_baseline_verified: true`.
     - `permission-drift`: `5` drift additions / `5` removals, `0` net drift, `restored_baseline_verified: true`.
   - `scripts.demo_scenarios restore`: `{"restored": true, "realm": "accessproof-demo"}` + Phase 2 checks passed.
   - Full live non-browser suite (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **461 passed, 0 failed, 13 skipped** (50.63s; the 13 skipped are the existing `ACCESSPROOF_BROWSER_TEST=1` Playwright Chromium tests gated by the agent shell's Ubuntu AppArmor user-namespace restriction).
   - Offline unit suite (`make test` after `make down`): **424 passed, 50 skipped, 0 failed** (6.10s).
   - `make lint`: **All checks passed**.
   - `make security-check`: **No known vulnerabilities found** (59 locked dev packages, 28 runtime).
   - `make keycloak-check`: **PASS** (exact secure baseline confirmed after all demonstrations).
8. **Security and privacy review:**
   - Every controlled misconfiguration stayed strictly on `127.0.0.1`; `demo_resource_api/` and `policies/baseline.yaml` were never modified; JWT signature, issuer, audience and expiration checks stayed 100% enforced even in ephemeral misconfigured APIs.
   - Raw SQLite byte inspection in `test_live_demo_scenarios.py` confirmed zero JWTs and zero synthetic passwords persisted; CLI output passed `assert_secret_free_export`; scoped privacy scan confirmed 0 secret hits across all non-ignored repository files and `credentials.json` mode `0o600`.
   - Zero new Python dependencies or Docker image modifications were required.
9. **Architectural decisions:**
   - Used ephemeral loopback FastAPI servers (`127.0.0.1:<ephemeral-port>`) sharing `demo_resource_api.security.require_roles` for API misconfiguration demonstrations so the deployed secure `accessproof-resource-api` container never needs an insecure feature flag or permanent code weakening.
   - Built `VerifiedPKCEAuthentication` inside `scripts/demo_scenarios.py` (strictly validating RS256 JWKS, issuer, audience, `azp`, `exp`, `iat`, `sub`) without asserting baseline-only role equality so legitimate excessive-role tokens from Keycloak are tested honestly while keeping Playwright `KeycloakAuthentication` as the default CLI mode.
10. **Assumptions:** Local Keycloak (`127.0.0.1:8080`) remains healthy; interactive Chromium browser mode (`make demo-scenarios` without `--pkce-direct`) runs in the owner's VS Code terminal where the `code` AppArmor profile allows Chromium sandboxing.
11. **Known limitations:** Pre-existing `StarletteDeprecationWarning` on `TestClient` and `pip-audit` `--no-deps` advisory remain nonblocking; deeper security hardening review and release acceptance suite belong to Phases 16 and 17.
12. **Unresolved issues:** None.
13. **Manual actions required from the owner:** Optional interactive browser run of `make demo-scenarios` or the full 474-test browser suite from VS Code terminal; manual Git review/staging/commit.
14. **Suggested next phase:** **Phase 16 — Security hardening and dependency review**, once explicitly authorized.
