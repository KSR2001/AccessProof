# Core integration testing

Phase 9 adds a repeatable, end-to-end core integration suite in
[tests/integration/test_core_pipeline.py](../tests/integration/test_core_pipeline.py) that
connects every core AccessProof layer against the real local services:

1. **Keycloak** (`127.0.0.1:8080`) — real synthetic realm, roles, groups and OIDC tokens
2. **Inventory connector** (`app/providers/keycloak.py`) — read-only normalized identities and provenance
3. **Expected policy engine** (`app/policy.py`, `policies/baseline.yaml`) — independent organizational decisions
4. **Authentication** (`app/authentication.py` / real Keycloak PKCE) — real short-lived synthetic tokens
5. **Authorization testing engine** (`app/authorization.py`) — sequential 48-case HTTPX requests and comparison
6. **Independent resource API** (`127.0.0.1:8001`) — independent RS256 JWT validation and RBAC enforcement
7. **SQLite persistence** (`app/persistence/`) — durable snapshots, runs, results, issues and constraints

## Run the core integration suite

From the repository root (in a local terminal whose AppArmor context permits Chromium's
unprivileged user-namespace sandbox, such as VS Code's terminal on Ubuntu 26.04):

```bash
make keycloak-up
make up
make test-core-integration
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test
make down
```

To run only the non-browser live integration scenarios (without launching Chromium):

```bash
make up
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_core_pipeline.py
make down
```

Offline unit tests (`make test` without opt-in flags) skip all live integration cases cleanly.

## End-to-end scenarios verified

| Test case | Real services exercised | What it proves |
|---|---|---|
| `test_core_pipeline_baseline_repeatable_end_to_end` | Keycloak + Chromium + Resource API + SQLite | Runs two consecutive full 48-case baseline audits into one database, reopens from disk, asserts every single cell (`19` HTTP 200 allows, `21` HTTP 403 denials, `8` HTTP 401 anonymous rejections), direct/group/composite provenance, distinct `run_id`/`snapshot_id` history, identical `policy_digest`, `0600` file permissions and zero secrets/JWTs in SQLite bytes. |
| `test_core_pipeline_negative_tokens_recorded_as_auth_errors_not_denials` | Keycloak + Resource API + SQLite | Sends real tampered-signature, real ID token and real wrong-audience inventory tokens through `AuthorizationEngine`; confirms the deployed API rejects all 24 requests with HTTP 401 and SQLite records `observed="authentication_failed"`, `verdict="error"` (even when policy expects `deny`) with `status="failed"`. |
| `test_core_pipeline_wrong_password_persists_incomplete_run_and_issue` | Keycloak + Chromium + Resource API + SQLite | Fails `alice`'s browser login with a synthetic wrong password while `bob`, `charlie`, `david`, `emma` and `anonymous` succeed; confirms SQLite persists `status="incomplete"`, `passed=False`, `RunIssue(identity="alice", kind="session_failed")`, 8 `not_executed` cases and 40 matching cases with zero leaked passwords. |
| `test_core_pipeline_infrastructure_errors_and_incomplete_snapshot_guard` | Keycloak + closed loopback sockets + SQLite | Confirms an unreachable local Keycloak port yields an `incomplete` snapshot rejected for audit or drift linkage, and an unreachable local resource port persists 48 `infrastructure_error` / `verdict="error"` cases as `status="failed"` (never successful denials). |
| `test_core_pipeline_independent_policy_detects_unexpected_allow_and_deny` | Keycloak + Resource API + SQLite | Loads a temporary alternate policy in `tmp_path` without mutating `policies/baseline.yaml`, Keycloak or the API; confirms end-to-end detection of real `unexpected_allow` (`alice`/`directory.read`) and `unexpected_deny` (`emma`/`hr.read`) persisted as `status="completed"`, `passed=False`. |
| `test_core_pipeline_container_inventory_persists_across_app_restart` | `accessproof-app` container + Keycloak + `/var/lib/accessproof` volume | Collects live Keycloak inventory via `make inventory`, persists into a temporary SQLite file on the app container's named volume, restarts `accessproof-app`, confirms exact round-trip of 5 identities, 9 roles, 5 groups and 15 assignment paths, and deletes only the temporary test file. |

## Diagnosing failures from persisted evidence

When an audit does not pass (`passed == False`), persisted SQLite records tell you **why**
without exposing secrets:

- **`status == "completed"` and `passed == False`:** Every test reached a conclusive API
  decision, and at least one `authorization_results` row has `verdict == "unexpected_allow"`
  or `verdict == "unexpected_deny"`. Inspect `identity`, `operation_id`, `expected`,
  `observed` and `http_status` to reproduce the discrepancy.
- **`status == "incomplete"`:** One or more cases were never attempted (for example,
  `observed == "not_executed"` after a `session_failed` issue in `audit_run_issues`) or the
  run was finalized with fewer than 48 cases.
- **`status == "failed"`:** All 48 cases were attempted, but at least one produced an
  inconclusive error (`authentication_failed`, `infrastructure_error` or
  `unexpected_response`) or a session `cleanup_failed` issue.
- **`identity_snapshots.status == "incomplete"`:** Provider collection failed with a recorded
  `error_category`; AccessProof refuses to link audit runs or compute permission drift against
  an incomplete snapshot.

## Phase boundary

Phase 9 verifies the core end-to-end audit pipeline against real local services without
modifying IAM baseline data, API authorization rules or runtime dependencies. Dashboard views
(Phases 10–12), drift calculation (Phase 13), findings/report exports (Phase 14) and
controlled misconfiguration demos (Phase 15) remain later authorized phases.
