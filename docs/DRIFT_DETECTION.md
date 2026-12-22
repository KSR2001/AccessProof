# Permission snapshots and drift detection

Phase 13 adds the snapshot and permission drift engine in [app/drift.py](../app/drift.py) and
the interactive drift dashboard view in [app/dashboard_drift.py](../app/dashboard_drift.py)
(`/dashboard/drift` and `/dashboard/partials/drift`).

## Why permission drift matters in IAM

Access permissions change over time: someone adds a temporary role, joins a new department
group, or edits a composite role. Because Keycloak roles can be inherited through groups and
composite chains, a single click in an IAM console can grant multiple indirect permissions.

AccessProof tracks **permission drift** by comparing two **complete** timestamped identity
snapshots stored in SQLite (`identity_snapshots` and its normalized provenance tables).

## What drift detection compares

`compute_drift(baseline, current)` uses stable provider object IDs (`identity.id`, `role.id`,
`group.id`) and full assignment provenance tuples to produce deterministic, sorted
`DriftEventInput` records:

| Category | Detected change types |
|---|---|
| Role assignments | `assignment_added`, `assignment_removed` (preserving `direct`, `group`, or `composite` source and exact `role_path`) |
| Group memberships | `membership_added`, `membership_removed` |
| Identities | `identity_added`, `identity_removed`, `identity_enabled_changed` |
| Realm roles | `role_added`, `role_removed` |
| Groups | `group_added`, `group_removed` |

Because every independent assignment path is tracked separately, adding a direct role
`finance-user` to an employee surfaces **both** the direct `finance-user` grant and the
inherited composite path `finance-user -> employee`. Removing one path when another path still
grants `employee` accurately reports only the removed path.

## Incomplete-snapshot safety rule

A failed Keycloak collection (for example, a network timeout or rejected credential) does
**not** mean every employee lost their permissions.

- `capture_snapshot()` records a failed collection as an explicit `status = 'incomplete'`
  snapshot with its redacted `error_category`.
- `compute_drift()` raises `DriftError` if either snapshot is `incomplete`, identical
  (`baseline == current`), or from a different provider/realm.
- `compare_with_previous()` automatically skips intervening `incomplete` snapshots and
  compares a newly captured complete snapshot against the most recent earlier **complete**
  snapshot for the same provider and realm.
- `compare_and_record_drift()` persists drift events idempotently to `drift_events` (re-running
  against the same pair never duplicates rows). `app.persistence_cli` (`make audit`) invokes
  `compare_with_previous(..., persist=True)` automatically when persisting a new audit snapshot.

## Dashboard view (`/dashboard/drift`)

Start the application (`make up`) and open
[http://127.0.0.1:8000/dashboard/drift](http://127.0.0.1:8000/dashboard/drift):

- Selects the latest two complete snapshots by default and lets reviewers compare any two
  complete snapshots via HTMX selectors or URL parameters (`baseline_id`, `current_id`,
  `change`).
- Displays total changes, added/removed assignment counts, readable `role_path` chains
  (`hr-manager -> employee`), and the full snapshot timeline showing both `complete` and
  excluded `incomplete` snapshots.
- Explicitly handles empty, incomplete-only, single-snapshot, invalid comparison (`404`), and
  corrupt database (`503`) states under strict CSP and Jinja2 auto-escaping.

## Validation

```bash
.venv/bin/python -m pytest tests/unit/test_drift.py -v
make keycloak-up
make up
ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_live_drift.py
make keycloak-check
make down
```

The controlled live integration test in `tests/integration/test_live_drift.py` temporarily
grants synthetic direct (`finance-user`) and group (`Human Resources`) assignments to `emma`
inside a `try ... finally` block, captures before/during/after snapshots plus an intervening
incomplete snapshot, verifies exact direct and composite additions and removals, confirms zero
net drift between baseline and restored state, and verifies `make keycloak-check` passes.

Phase 13 delivers snapshot/drift engines and the drift UI. Security findings categorization
and CSV/JSON report exports belong to Phase 14.
