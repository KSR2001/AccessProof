# Phase 16 validation report — Security hardening and dependency review

1. **Phase name:** Phase 16 — Security hardening and dependency review
2. **Completion status:** **PASS**
3. **Implemented functionality:**
   - Performed a full security code audit across JWT validation, authorization controls, HTTP security headers, input/body/stdin bounds, YAML/SQLite/export sanitization, secret/log handling, Ruff Bandit (`S`) + Bugbear (`B`) static analysis, and dual-lockfile `pip-audit` dependency review.
   - Applied eight targeted hardening fixes: enabled Ruff `B` + `S` lint rules in `pyproject.toml`, expanded `make security-check` to audit both `requirements.lock` and `requirements-dev.lock`, removed runtime `assert` statements in `app/persistence/repository.py` and `scripts/demo_scenarios.py`, added `MAX_BEARER_TOKEN_BYTES`/`MAX_JWKS_BYTES`/`MAX_WRITE_BODY_BYTES`/`MAX_AUDIT_ENVELOPE_BYTES` bounds, added default security-header middleware to both FastAPI services (`demo_resource_api/main.py`, `app/main.py`), added `<meta name="htmx-config">` hardening to `app/templates/base.html`, added SQLite symlink rejection in `app/persistence/engine.py`, fixed explicit `snapshot_id` handling in `record_incomplete_snapshot`, and percent-encoded finding deep-link URLs in `app/dashboard_findings.py`.
   - Added 8 negative security hardening tests in `tests/unit/test_security_hardening.py` and published the complete [Threat Model and Security Review](THREAT_MODEL.md).
4. **Files created:**
   - `tests/unit/test_security_hardening.py`
   - `docs/THREAT_MODEL.md`
   - `docs/PHASE_16_VALIDATION.md`
5. **Files modified:**
   - `pyproject.toml`
   - `Makefile`
   - `demo_resource_api/security.py`
   - `demo_resource_api/main.py`
   - `app/main.py`
   - `app/templates/base.html`
   - `app/persistence/engine.py`
   - `app/persistence/repository.py`
   - `app/persistence_cli.py`
   - `app/dashboard_findings.py`
   - `app/policy.py`
   - `scripts/demo_scenarios.py`
   - `README.md`
   - `docs/PROJECT_STATUS.md`
   - `docs/ARCHITECTURE.md`
   - `docs/DEVELOPMENT_ROADMAP.md`
   - `docs/PROJECT_PLAN.md`
6. **Commands executed:**
   - `.venv/bin/python -m ruff check --select S,B app demo_resource_api scripts`
   - `make lint`
   - `.venv/bin/python -m pytest tests/unit/test_security_hardening.py -v`
   - `make config && make build && make up`
   - `docker compose exec -T accessproof-app python -m pip check && docker compose exec -T accessproof-resource-api python -m pip check`
   - `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`
   - `make security-check` (both `requirements.lock` and `requirements-dev.lock`)
   - `make keycloak-check`
   - `docker inspect` (container hardening & loopback bindings)
   - `make down && make status && make test`
   - Post-doc Markdown link check, 7-secret privacy scan across all non-ignored files, `make lint` and `docker compose ps -a`
7. **Test results:**
   - Ruff lint with `E, F, I, UP, B, S` rules: **All checks passed** (0 issues).
   - Phase 16 negative security hardening suite (`tests/unit/test_security_hardening.py`): **8 passed, 0 failed, 0 skipped** (0.84s).
   - Full live non-browser suite (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **469 passed, 0 failed, 13 skipped** (53.67s; the 13 skipped are the existing `ACCESSPROOF_BROWSER_TEST=1` Playwright Chromium browser tests restricted by the agent shell's Ubuntu AppArmor profile).
   - Offline unit suite (`make test` after `make down`): **432 passed, 50 skipped, 0 failed** (6.64s).
   - `make security-check`: **No known vulnerabilities found** in both `requirements.lock` (28 packages) and `requirements-dev.lock` (59 packages).
   - Host + both container `pip check`: **No broken requirements found**.
   - `make keycloak-check`: **PASS**.
8. **Security and privacy review:**
   - Verified oversized token (`401`), oversized JWKS (`503`), oversized write body (`422`), oversized CLI stdin (`exit 1`), SQLite symlink refusal (`PersistenceError`), percent-encoded finding URLs, HTMX `allowEval:false`/`allowScriptTags:false`, and HTTP security headers on both services.
   - Container runtime inspection reconfirmed `user=10001:10001`, `ro=true`, `capDrop=[ALL]`, `no-new-privileges:true`, `256 MiB`, and loopback-only bindings `127.0.0.1:8000` and `127.0.0.1:8001`.
   - Zero secret hits across all non-ignored repository files (`credentials.json` mode `0o600`); zero new dependencies added.
9. **Architectural decisions:**
   - Enforced Ruff Bandit (`S`) + Bugbear (`B`) permanently in `pyproject.toml` with full enforcement on runtime packages (`app/`, `demo_resource_api/`) and narrow documented ignores only for test fixtures and fixed local helper scripts.
   - Kept `demo_resource_api` completely independent of `app/` while adding symmetric HTTP security headers and DoS bounds to both services.
10. **Assumptions:** Local isolated VM scope only; production hardening items (TLS, production Keycloak, external HA database, operator authentication) remain explicitly documented as out-of-scope for V1.0 in [THREAT_MODEL.md](THREAT_MODEL.md).
11. **Known limitations:** Documented with explicit dispositions in [THREAT_MODEL.md](THREAT_MODEL.md) (isolated loopback HTTP, `start-dev` Keycloak, nonblocking Starlette/`pip-audit` informational warnings, AppArmor userns profile boundary).
12. **Unresolved issues:** None.
13. **Manual actions required from the owner:** Review residual risk dispositions in [docs/THREAT_MODEL.md](THREAT_MODEL.md); optional full 482-test browser regression run from VS Code terminal; manual Git review/staging/commit.
14. **Suggested next phase:** **Phase 17 — Automated acceptance tests and bug fixes**, once explicitly authorized.
