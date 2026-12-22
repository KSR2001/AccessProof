# Database persistence

Phase 8 adds durable local SQLite storage using SQLAlchemy 2.0 in
[app/persistence/](../app/persistence/__init__.py). Audit runs, per-case authorization
evidence, normalized identity snapshots, and relational tables for findings and permission
drift now survive process and container restarts without saving authentication secrets.

## Why persistence matters in IAM auditing

An in-memory authorization check tells you what happened right now. Durable persistence lets
security practitioners and learners answer harder questions reliably:

- **Reproducibility:** Which reviewed policy version and SHA-256 digest governed an audit?
- **Historical comparison:** What direct, group, and composite role paths existed in Keycloak
  at the time of the audit, even after someone later edits the realm?
- **Honest failure tracking:** Did an audit finish all 48 cases, crash halfway through, or
  encounter a broken identity provider? An incomplete audit or failed inventory read must
  never be misread as "all denials passed" or "everyone lost their roles."

## Schema overview

All tables are created idempotently by `initialize_database()` (tracked by `schema_metadata`
at `schema_version = 1`). Every SQLite connection enforces `PRAGMA foreign_keys = ON`,
`PRAGMA busy_timeout = 5000`, `PRAGMA secure_delete = ON`, `PRAGMA synchronous = FULL`, and
(for file-backed databases) `PRAGMA journal_mode = WAL`. Database files are created with
owner-only mode `0600`.

| Table | Purpose |
|---|---|
| `schema_metadata` | Records the local schema version (`1`) and UTC update time. |
| `identity_snapshots` | Timestamped provider/realm snapshot header with explicit `complete` / `incomplete` status and counts. |
| `snapshot_identities` | Normalized user IDs, usernames, enabled flags and direct role IDs (no email/profile PII or passwords). |
| `snapshot_roles` | Normalized realm roles and direct composite child role IDs. |
| `snapshot_groups` | Normalized group hierarchy (`parent_group_id` self-referencing FK) and direct group role IDs. |
| `snapshot_memberships` | Direct user-to-group memberships with composite FKs into the same snapshot. |
| `snapshot_assignments` | Every direct, group and composite assignment path (`role_path_json`) with a deterministic SHA-256 `provenance_key` preventing duplicates even when group IDs are `NULL`. |
| `audit_runs` | Run ID, optional linked `snapshot_id`, UTC start/finish times, loopback `resource_url`, `policy_version`, 64-hex `policy_digest`, completion `status`, `passed` and `all_cases_attempted`. |
| `audit_run_issues` | Sanitized `session_failed` and `cleanup_failed` issues per identity. |
| `authorization_results` | Up to 48 ordered per-case records (`sequence_index` 0..47) storing expected decision, observed category, comparison verdict, allowlisted evidence code, HTTP status, attempt flag and timing. |
| `findings` | Relational table linking future Phase 14 security findings to `audit_runs`, `authorization_results` and optional `identity_snapshots`. |
| `drift_events` | Relational table linking future Phase 13 permission drift records to two distinct, complete `identity_snapshots`. |

## Security and data-integrity invariants

AccessProof enforces key IAM rules both in Pydantic boundary validation and directly in SQLite
`CHECK`, `UNIQUE`, and `FOREIGN KEY` constraints:

- **UTC-only timestamps:** `UTCDateTime` rejects naive timestamps and stores fixed-width UTC
  ISO-8601 strings (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
- **Errors can never look like passing denials:** SQLite rejects any `authorization_results`
  row where `observed` is `infrastructure_error`, `authentication_failed`,
  `unexpected_response`, or `not_executed` unless `verdict = 'error'`. Unexecuted cases must
  have `attempted = 0` and `http_status IS NULL`.
- **Incomplete runs can never pass:** `audit_runs` distinguishes `in_progress`, `incomplete`,
  `failed`, and `completed`. SQLite rejects `passed = 1` unless `status = 'completed'`,
  `all_cases_attempted = 1`, and `recorded_case_count = expected_case_count`.
- **Crash-safe incremental lifecycle:** `start_audit_run()`, `record_case_result()`,
  `record_run_issue()`, and `finalize_audit_run()` commit each step atomically. If a process
  stops mid-audit, reopening the database clearly shows `status = 'in_progress'` and
  `passed = False` with all already-recorded cases intact. Finalized runs cannot be mutated.
- **Incomplete snapshots cannot drive drift or audits:** `record_incomplete_snapshot()` records
  failed provider collections with `status = 'incomplete'` and an explicit error category
  rather than zero-permission rows. `save_drift_events()` refuses any snapshot whose status is
  not `complete`, and `save_audit_run()` refuses linking to an incomplete snapshot.
- **Referential protection:** `ON DELETE RESTRICT` (with SQLAlchemy `passive_deletes="all"`)
  prevents silently deleting or nullifying an `identity_snapshot` referenced by an audit run or
  drift event.
- **No secrets persisted:** Raw request/response headers, response bodies, passwords, bearer
  tokens, refresh tokens, cookies, and client secrets are never accepted or stored. Finding
  text fields reject JWT-shaped strings and secret markers, `resource_url` is restricted to
  explicit IPv4 loopback origins without credentials or query strings, SQLAlchemy `echo` is
  always disabled, and `PersistenceError` never echoes submitted input values.

## Configuration and container boundary

| Setting | Native default | Docker Compose (`accessproof-app`) |
|---|---|---|
| `ACCESSPROOF_DATABASE_PATH` | `tmp/accessproof.sqlite3` | `/var/lib/accessproof/accessproof.sqlite3` |

`app/persistence/` intentionally avoids importing Playwright-backed modules so it runs inside
the browser-free `accessproof-app` container on the mounted `accessproof-data` volume while
still accepting native Phase 7 `AuthorizationRun` and Phase 4 `Inventory` objects directly on
the VM host. The independent `demo_resource_api` service has no database package and no
persistent volume.

## Local usage example

```bash
.venv/bin/python - <<'PY'
from pathlib import Path
from app.inventory import Inventory
from app.persistence import AuditRepository, create_sqlite_engine

db_path = Path("tmp/example-phase8.sqlite3")
engine = create_sqlite_engine(db_path)
try:
    repo = AuditRepository(engine)
    schema_version = repo.initialize()
    snap = repo.save_inventory_snapshot(
        Inventory(provider="keycloak", realm="accessproof-demo", identities=(), roles=(), groups=())
    )
    print(f"Schema v{schema_version}; stored snapshot {snap.snapshot_id} ({snap.status})")
finally:
    engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
PY
```

## Validation and phase boundary

```bash
.venv/bin/python -m pytest tests/unit/test_persistence.py tests/unit/test_config.py tests/unit/test_deployment_config.py -v
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
make lint
make config
make security-check
```

Unit tests verify schema idempotency, PRAGMAs, `0600` permissions, UTC handling, full snapshot
provenance round-trips, all 48 case outcomes, discrepancy/error/issue statuses, crash recovery,
transactional rollback, SQLite FK/UNIQUE/CHECK constraints, findings/drift relationships, and
secret rejection. Opt-in live integration tests in `tests/integration/test_live_persistence.py`
verify real Keycloak inventory + 48-case authorization persistence, raw `.sqlite3` secret scans,
and actual `accessproof-app` container restart persistence on `/var/lib/accessproof`.

Phase 8 implements durable storage and relationships only. End-to-end Phase 9 integration
suites, dashboard views (Phases 10–12), drift calculation algorithms (Phase 13), and findings
generation/exports (Phase 14) remain later authorized phases.
