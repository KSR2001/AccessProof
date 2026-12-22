# Phase 8 completion report

1. **Phase name:** Phase 8 — Database Persistence.
2. **Completion status: PASS.** All mandatory Phase 8 persistence deliverables, constraints, transactional rollback guarantees, reopen/restart durability (host disk and `accessproof-app` Docker volume), live Keycloak/API/browser persistence checks, lint, Compose validation and dependency security audits passed (**389 passed, 0 failed, 0 skipped** in the owner-executed full live suite). Work stopped at the Phase 8 boundary.
3. **Implemented functionality:** Hardened SQLite/SQLAlchemy 2.0 persistence layer (`app/persistence/`), enforced connection PRAGMAs (`foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`, `secure_delete=ON`), owner-only `0600` database file permissions, strict `UTCDateTime` type, idempotent `initialize_database()` with `schema_metadata` version verification, 12 relational ORM tables (`schema_metadata`, `identity_snapshots`, `snapshot_identities`, `snapshot_roles`, `snapshot_groups`, `snapshot_memberships`, `snapshot_assignments`, `audit_runs`, `audit_run_issues`, `authorization_results`, `findings`, `drift_events`) with foreign keys, unique keys, indexes and security-enforcing `CHECK` constraints, transactional `AuditRepository` supporting atomic full runs, crash-safe incremental runs (`in_progress` / `incomplete` / `failed` / `completed`), complete and explicitly incomplete snapshots, findings/drift relationship persistence, secret-pattern rejection, validated `ACCESSPROOF_DATABASE_PATH` setting and browser-free packaging into `accessproof-app`.
4. **Files created:** `app/persistence/__init__.py`, `app/persistence/engine.py`, `app/persistence/models.py`, `app/persistence/repository.py`, `tests/unit/test_persistence.py`, `tests/integration/test_live_persistence.py`, `docs/PERSISTENCE.md`, `docs/PHASE_8_VALIDATION.md`.
5. **Files modified:** `pyproject.toml`, `requirements.lock`, `requirements-dev.lock`, `app/config.py`, `docker-compose.yml`, `infrastructure/docker/Dockerfile.app`, `.dockerignore`, `tests/unit/test_config.py`, `tests/unit/test_deployment_config.py`, `README.md`, `docs/PROJECT_STATUS.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_ROADMAP.md`, `docs/PROJECT_PLAN.md`, `docs/AUTHORIZATION_TESTING.md`, `docs/IAM_LAB.md`. Preserved `AGENTS.md`, `app/main.py` routes, `app/authorization.py`, `app/authentication.py`, `demo_resource_api/`, `policies/baseline.yaml`, IAM realm data/credentials, named Docker volumes and Git state.
6. **Commands executed:**
   - Read-only repository/service inspection: `find`, `git status --short`, `git branch --show-current`, `docker ps`, `docker volume ls`, `pgrep`, `.venv/bin/python -m pip list`, read-only AppArmor/sysctl inspection.
   - Dependency pinning and install:
     ```bash
     UV_CACHE_DIR="$PWD/tmp/uv-cache" ./tmp/phase1-tools/bin/uv pip compile --python .venv/bin/python --generate-hashes --only-binary :all: --output-file requirements.lock pyproject.toml
     UV_CACHE_DIR="$PWD/tmp/uv-cache" ./tmp/phase1-tools/bin/uv pip compile --python .venv/bin/python --generate-hashes --only-binary :all: --extra dev --constraint requirements.lock --output-file requirements-dev.lock pyproject.toml
     .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
     .venv/bin/python -m pip check
     ```
   - Formatting, lint, build, deployment and validation:
     ```bash
     .venv/bin/python -m ruff format app/persistence app/config.py tests/unit/test_persistence.py tests/unit/test_config.py tests/unit/test_deployment_config.py tests/integration/test_live_persistence.py
     make lint
     .venv/bin/python -m pytest tests/unit/test_persistence.py tests/unit/test_config.py tests/unit/test_deployment_config.py -v
     make config
     make build
     make up
     docker compose exec -T accessproof-app python -m pip check
     docker compose exec -T accessproof-resource-api python -m pip check
     ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test
     ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
     make security-check
     make keycloak-check
     docker inspect ... accessproof-accessproof-app-1 accessproof-accessproof-resource-api-1
     make down
     make status
     make test
     ```
   - Scoped privacy scan comparing local generated credential values against all 68 non-ignored project files and recent Python container logs without printing secret values.
7. **Test results:**
   - Targeted unit suite (`test_persistence.py`, `test_config.py`, `test_deployment_config.py`): **45 passed, 0 failed, 0 skipped**.
   - Live smoke + Keycloak + resource API + inventory + persistence suite (`ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`): **378 passed, 0 failed, 11 browser tests skipped** in 17.54s. Includes real Keycloak inventory snapshot round-trip (5 employees, 9 roles, 5 groups, 15 assignment paths), real 48-case PKCE `AuthorizationEngine` run persistence and reopen (19 allows, 21 denials, 8 anonymous rejections, `status="completed"`, `passed=True`, `0600` file permissions, zero real secrets or JWTs in raw SQLite bytes), and real `accessproof-app` Docker container `/var/lib/accessproof` named-volume persistence across container restart.
   - **Full live regression suite (owner-run in VS Code terminal with AppArmor userns support):** `make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test && make down` reported **389 passed, 0 failed, 0 skipped** in 32.85s (351 unit and 38 live integration cases, including all 8 browser authentication cases, both live authorization engine cases, and all 3 live persistence cases: real PKCE 48-case persistence, real sandboxed Chromium browser 48-case persistence, and real `accessproof-app` container volume restart durability). Earlier inside the agent's `unconfined` AppArmor shell, the 11 Chromium browser tests failed with `FATAL: No usable sandbox!` under `kernel.apparmor_restrict_unprivileged_userns = 1`; neither Chromium sandboxing nor host AppArmor settings were weakened.
   - Default offline unit suite after `make down` (`make test`): **351 passed, 38 integration tests skipped, 0 failed** in 3.04s.
   - One initial negative unit test caught SQLAlchemy ORM's default nullification of nullable `audit_runs.snapshot_id` during parent deletion; added `passive_deletes="all"` and `passive_deletes=True` so SQLite `ON DELETE RESTRICT` and `ON DELETE CASCADE` enforce integrity directly with zero `SAWarning`s.
   - `make lint`, `make config`, host and both container `pip check`, `make security-check` (0 known vulnerabilities in the 57-package lock), and `make keycloak-check` all passed. One pre-existing Starlette `TestClient` HTTPX deprecation warning remains.
8. **Security and privacy review: PASS within Phase 8 scope.** Parameterized SQLAlchemy ORM queries only; `echo=False` always; `PRAGMA foreign_keys=ON` and `PRAGMA secure_delete=ON` enforced per connection; database files restricted to mode `0600`; strict allowlisted vocabularies and secret-pattern rejection on finding text; IPv4 loopback-only `resource_url` validation; `PersistenceError` never echoes submitted values or SQL parameters; DB-level `CHECK` constraints prevent incomplete runs or infrastructure/authentication errors from being stored as passed/matched. Raw SQLite bytes after live runs contained zero real passwords, inventory secrets or JWT-shaped tokens. Scoped privacy scan found **0 secret matches across 68 non-ignored files and recent service logs**; `infrastructure/keycloak/local/credentials.json` remained ignored and mode `0600`. Both Python containers retained UID/GID `10001`, read-only rootfs, `cap_drop=[ALL]`, `no-new-privileges:true`, 256 MiB memory limit and loopback-only publishing. No Git mutation, privileged command or host security modification occurred.
9. **Architectural decisions:** Added pinned `SQLAlchemy==2.0.59` (runtime lock 24 -> 26 with already-dev-pinned `greenlet==3.5.6`; dev lock 56 -> 57; zero drift on existing pins). Kept `app/persistence/` browser-free (no runtime import of Playwright-backed `app/authentication.py` or `app/authorization.py`) so `accessproof-app` container images stay lean and browser-free while native Phase 7 `AuthorizationRun` objects persist directly. Kept `demo_resource_api` completely independent without persistence code or volumes. Used fixed-width UTC ISO-8601 strings and deterministic SHA-256 `provenance_key` for SQLite uniqueness across nullable group columns. Implemented schema/relationship storage for `findings` and `drift_events` without implementing Phase 13/14 computation engines.
10. **Assumptions:** Single-node local SQLite with WAL mode and 5-second busy timeout fits the isolated V1.0 laboratory. Policy baseline remains the V1 48-case matrix. Container runtime uses `/var/lib/accessproof/accessproof.sqlite3` on the existing named `accessproof-data` volume; native host runs default to Git-ignored `tmp/accessproof.sqlite3`.
11. **Known limitations:** No schema migration framework (Alembic) is included; V1 uses idempotent `schema_version = 1` initialization. No findings generation engine (Phase 14), drift calculation algorithm (Phase 13), dashboard UI/API endpoints (Phases 10–12) or Phase 9 end-to-end suite is implemented. The 11 Playwright Chromium browser tests could not run inside this `unconfined` agent shell under Ubuntu 26.04 AppArmor userns restrictions. Not production-ready.
12. **Unresolved issues:** No mandatory Phase 8 blocker remains. The pre-existing Starlette `TestClient` HTTPX deprecation warning and owner-controlled Git operations remain outside Phase 8 scope.
13. **Manual owner actions:**
    - Owner already completed the full 389-test live browser regression verification (`389 passed, 0 failed, 0 skipped`) and stopped both Python containers (`make down`).
    - Review changes and stage, commit and push manually if desired.
    - Keycloak remains running and healthy on `127.0.0.1:8080`, and both named volumes (`accessproof_accessproof-data`, `accessproof_keycloak-data`) are preserved intact.
14. **Suggested next phase:** Phase 9 — Core Integration Testing, only after separate explicit owner authorization.
