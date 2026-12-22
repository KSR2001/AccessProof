"""Unit tests for Phase 8 SQLite/SQLAlchemy persistence, constraints, transactions and privacy."""

from __future__ import annotations

import hashlib
import stat
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import get_args

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.authorization import (
    AuthorizationRun,
    CaseResult,
    RunIssue,
)
from app.authorization import (
    Evidence as AuthEvidence,
)
from app.authorization import (
    Observed as AuthObserved,
)
from app.authorization import (
    Verdict as AuthVerdict,
)
from app.inventory import Group, Identity, Inventory, Role, resolve_assignments
from app.persistence import (
    SCHEMA_VERSION,
    AuditRepository,
    AuditRunRow,
    AuthorizationResultRow,
    DriftEventInput,
    DriftEventRow,
    Evidence,
    FindingInput,
    FindingRow,
    IdentitySnapshotRow,
    Observed,
    PersistenceError,
    RunIssueKind,
    SchemaMetadataRow,
    SnapshotAssignmentRow,
    SnapshotMembershipRow,
    Verdict,
    create_session_factory,
    create_sqlite_engine,
    initialize_database,
    session_scope,
    validate_database_path,
)
from app.policy import ExpectedCase, load_policy, resolve_operation
from tests.unit.test_authorization_engine import (
    PASSWORDS,
    Authentication,
    baseline_response,
)
from tests.unit.test_authorization_engine import engine as auth_engine


def rich_inventory() -> Inventory:
    """Synthetic inventory covering direct, group, nested-group and composite provenance."""
    roles = (
        Role(id="role-emp", name="employee"),
        Role(id="role-hr", name="hr-manager", composite_role_ids=("role-emp",)),
        Role(id="role-fin", name="finance-user", composite_role_ids=("role-emp",)),
        Role(id="role-dev", name="developer", composite_role_ids=("role-emp",)),
        Role(id="role-int", name="intern", composite_role_ids=("role-emp",)),
        Role(
            id="role-admin",
            name="administrator",
            composite_role_ids=("role-hr", "role-fin", "role-dev"),
        ),
    )
    role_map = {role.id: role for role in roles}
    groups = (
        Group(id="grp-corp", name="Corp", path="/Corp", parent_id=None, direct_role_ids=()),
        Group(
            id="grp-hr",
            name="Human Resources",
            path="/Corp/Human Resources",
            parent_id="grp-corp",
            direct_role_ids=("role-hr",),
        ),
        Group(
            id="grp-fin",
            name="Finance",
            path="/Finance",
            parent_id=None,
            direct_role_ids=("role-fin",),
        ),
        Group(
            id="grp-eng",
            name="Engineering",
            path="/Engineering",
            parent_id=None,
            direct_role_ids=("role-dev",),
        ),
        Group(
            id="grp-admin",
            name="Administration",
            path="/Administration",
            parent_id=None,
            direct_role_ids=(),
        ),
        Group(
            id="grp-int",
            name="Interns",
            path="/Interns",
            parent_id=None,
            direct_role_ids=("role-int",),
        ),
    )
    group_map = {group.id: group for group in groups}
    identities = (
        Identity(
            id="id-alice",
            username="alice",
            enabled=True,
            group_ids=("grp-hr",),
            direct_role_ids=(),
            assignments=resolve_assignments((), ("grp-hr",), role_map, group_map),
        ),
        Identity(
            id="id-bob",
            username="bob",
            enabled=True,
            group_ids=("grp-fin",),
            direct_role_ids=(),
            assignments=resolve_assignments((), ("grp-fin",), role_map, group_map),
        ),
        Identity(
            id="id-charlie",
            username="charlie",
            enabled=True,
            group_ids=("grp-eng",),
            direct_role_ids=(),
            assignments=resolve_assignments((), ("grp-eng",), role_map, group_map),
        ),
        Identity(
            id="id-david",
            username="david",
            enabled=True,
            group_ids=("grp-admin",),
            direct_role_ids=("role-admin",),
            assignments=resolve_assignments(("role-admin",), ("grp-admin",), role_map, group_map),
        ),
        Identity(
            id="id-emma",
            username="emma",
            enabled=True,
            group_ids=("grp-int",),
            direct_role_ids=(),
            assignments=resolve_assignments((), ("grp-int",), role_map, group_map),
        ),
    )
    return Inventory(
        provider="keycloak",
        realm="accessproof-demo",
        identities=identities,
        roles=roles,
        groups=groups,
    )


def sample_run(handler=baseline_response, auth=None) -> AuthorizationRun:
    return auth_engine(handler, auth).run(load_policy(), rich_inventory(), PASSWORDS)


def _read_raw_sqlite_bytes(db_path: Path) -> bytes:
    payload = bytearray()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            payload.extend(candidate.read_bytes())
    return bytes(payload)


def test_allowlisted_vocabularies_match_authorization_engine() -> None:
    assert set(get_args(Observed)) == set(get_args(AuthObserved))
    assert set(get_args(Verdict)) == set(get_args(AuthVerdict))
    assert set(get_args(Evidence)) == set(get_args(AuthEvidence))
    assert set(get_args(RunIssueKind)) == set(get_args(RunIssue.model_fields["kind"].annotation))


def test_file_database_initialization_pragmas_permissions_and_idempotency(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "accessproof.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        assert initialize_database(engine, database_path=db_path) == SCHEMA_VERSION
        # Calling initialize_database repeatedly must be idempotent.
        assert initialize_database(engine, database_path=db_path) == SCHEMA_VERSION

        mode = stat.S_IMODE(db_path.stat().st_mode)
        assert mode == 0o600

        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
            assert conn.execute(text("PRAGMA journal_mode")).scalar_one().lower() == "wal"
            assert conn.execute(text("PRAGMA synchronous")).scalar_one() == 2
            assert conn.execute(text("PRAGMA busy_timeout")).scalar_one() == 5000
            assert conn.execute(text("PRAGMA secure_delete")).scalar_one() == 1
            version = conn.execute(
                text("SELECT value FROM schema_metadata WHERE key = 'schema_version'")
            ).scalar_one()
            assert version == str(SCHEMA_VERSION)
    finally:
        engine.dispose()


def test_unsupported_schema_version_fails_initialization(tmp_path: Path) -> None:
    db_path = tmp_path / "version.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        initialize_database(engine, database_path=db_path)
        with Session(engine) as session:
            with session.begin():
                row = session.get(SchemaMetadataRow, "schema_version")
                assert row is not None
                row.value = "99"
        with pytest.raises(PersistenceError, match="Unsupported persisted database schema version"):
            initialize_database(engine, database_path=db_path)
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        ":memory:",
        "sqlite:///tmp/private-marker.sqlite3",
        "file:private-marker.sqlite3?mode=ro",
        "../private-marker.sqlite3",
        "dir/private-marker/",
        "bad\x00path.sqlite3",
    ],
)
def test_invalid_database_paths_rejected_without_echoing_input(bad_path: str) -> None:
    with pytest.raises(PersistenceError) as error:
        validate_database_path(bad_path)
    assert "private-marker" not in str(error.value)


def test_directory_path_rejected_for_database_file(tmp_path: Path) -> None:
    with pytest.raises(PersistenceError):
        create_sqlite_engine(tmp_path)


def test_in_memory_and_filesystem_path_conflict_rejected(tmp_path: Path) -> None:
    with pytest.raises(PersistenceError):
        create_sqlite_engine(tmp_path / "conflict.sqlite3", in_memory=True)


def test_snapshot_round_trip_preserves_direct_group_and_composite_provenance(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "snapshots.sqlite3"
    original = rich_inventory()
    non_utc = datetime(2026, 12, 22, 14, 30, 0, 123456, tzinfo=timezone(timedelta(hours=2)))

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        stored = repo1.save_inventory_snapshot(original, captured_at=non_utc)
        snapshot_id = stored.snapshot_id
        assert stored.status == "complete"
        assert stored.error_category is None
        assert stored.captured_at == non_utc.astimezone(UTC)
        assert stored.captured_at.tzinfo is UTC
        assert stored.identity_count == 5
        assert stored.role_count == 6
        assert stored.group_count == 6
        assert stored.assignment_count == sum(len(u.assignments) for u in original.identities)
    finally:
        engine1.dispose()

    # Reopen on a fresh engine to confirm full restart durability and exact reconstruction.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded = repo2.get_snapshot(snapshot_id)
        assert reloaded is not None
        assert reloaded.status == "complete"
        assert reloaded.inventory is not None
        assert reloaded.inventory.provider == original.provider
        assert reloaded.inventory.realm == original.realm
        assert reloaded.inventory.identities == original.identities
        assert reloaded.inventory.roles == tuple(
            sorted(original.roles, key=lambda r: (r.name, r.id))
        )
        assert reloaded.inventory.groups == tuple(
            sorted(original.groups, key=lambda g: (g.path, g.id))
        )
        # David's three distinct composite paths to employee survive intact.
        david = next(u for u in reloaded.inventory.identities if u.username == "david")
        employee_paths = [a.role_path for a in david.assignments if a.role_id == "role-emp"]
        assert len(employee_paths) == 3
    finally:
        engine2.dispose()


def test_complete_empty_realm_and_incomplete_snapshot_remain_distinct(tmp_path: Path) -> None:
    db_path = tmp_path / "empty_vs_incomplete.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        t1 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        t2 = datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)

        empty_complete = repo.save_inventory_snapshot(
            Inventory(provider="keycloak", realm="empty-realm", identities=(), roles=(), groups=()),
            captured_at=t1,
        )
        incomplete = repo.record_incomplete_snapshot(
            provider="keycloak",
            realm="empty-realm",
            error_category="unavailable",
            captured_at=t2,
        )

        assert empty_complete.status == "complete"
        assert empty_complete.inventory is not None
        assert empty_complete.inventory.identities == ()
        assert incomplete.status == "incomplete"
        assert incomplete.error_category == "unavailable"
        assert incomplete.inventory is None

        all_rows = repo.list_snapshots(provider="keycloak", realm="empty-realm")
        assert [row.snapshot_id for row in all_rows] == [
            incomplete.snapshot_id,
            empty_complete.snapshot_id,
        ]
        complete_only = repo.list_snapshots(
            provider="keycloak", realm="empty-realm", complete_only=True
        )
        assert [row.snapshot_id for row in complete_only] == [empty_complete.snapshot_id]
    finally:
        engine.dispose()


def test_full_48_case_audit_run_survives_reopen_without_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_durability.sqlite3"
    run = sample_run()
    assert run.passed and len(run.results) == 48

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(rich_inventory())
        saved = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert saved.status == "completed"
        assert saved.passed is True
        assert saved.all_cases_attempted is True
        assert saved.recorded_case_count == 48
        assert saved.snapshot_id == snapshot.snapshot_id
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded = repo2.get_audit_run(run.run_id)
        assert reloaded is not None
        assert reloaded.run_id == run.run_id
        assert reloaded.snapshot_id == snapshot.snapshot_id
        assert reloaded.policy_version == run.policy_version
        assert reloaded.policy_digest == run.policy_digest
        assert reloaded.status == "completed"
        assert reloaded.passed is True
        assert reloaded.all_cases_attempted is True
        assert len(reloaded.results) == 48
        assert reloaded.issues == ()
        assert sum(r.observed == "allowed" for r in reloaded.results) == 19
        assert sum(r.observed == "denied" for r in reloaded.results) == 21
        assert sum(r.observed == "anonymous_rejected" for r in reloaded.results) == 8
        assert [r.sequence_index for r in reloaded.results] == list(range(48))
        for original_case, stored_case in zip(run.results, reloaded.results, strict=True):
            assert stored_case.case == original_case.case
            assert stored_case.observed == original_case.observed
            assert stored_case.verdict == original_case.verdict
            assert stored_case.evidence == original_case.evidence
            assert stored_case.http_status == original_case.http_status
            assert stored_case.attempted == original_case.attempted
            assert stored_case.measured_at == original_case.measured_at
            assert stored_case.duration_ms == original_case.duration_ms
    finally:
        engine2.dispose()

    raw_bytes = _read_raw_sqlite_bytes(db_path).lower()
    for secret_marker in (
        b"synthetic-test-password",
        b"test-alice-credential",
        b"bearer ",
        b"access_token",
        b"refresh_token",
        b"set-cookie",
    ):
        assert secret_marker not in raw_bytes


def test_discrepancy_error_and_issue_runs_preserve_distinct_statuses(tmp_path: Path) -> None:
    db_path = tmp_path / "run_states.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()

        # 1. Completed run with an unexpected_allow discrepancy -> completed, passed=False
        def leaky_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/resources/admin/settings":
                return httpx.Response(200, json={"operation": "admin.read", "data": {"leak": True}})
            return baseline_response(request)

        discrepancy_run = sample_run(handler=leaky_handler)
        stored_disc = repo.save_audit_run(discrepancy_run)
        assert stored_disc.status == "completed"
        assert stored_disc.passed is False
        assert stored_disc.all_cases_attempted is True
        assert any(r.verdict == "unexpected_allow" for r in stored_disc.results)

        # 2. Cleanup failure -> failed, passed=False, all_cases_attempted=True, issue retained
        cleanup_run = sample_run(auth=Authentication(cleanup="alice"))
        stored_cleanup = repo.save_audit_run(cleanup_run)
        assert stored_cleanup.status == "failed"
        assert stored_cleanup.passed is False
        assert stored_cleanup.all_cases_attempted is True
        assert [(i.identity, i.kind) for i in stored_cleanup.issues] == [
            ("alice", "cleanup_failed")
        ]

        # 3. Infrastructure 503 failure -> failed, passed=False, error verdicts never match
        infra_run = sample_run(handler=lambda _req: httpx.Response(503, text="down"))
        stored_infra = repo.save_audit_run(infra_run)
        assert stored_infra.status == "failed"
        assert stored_infra.passed is False
        assert stored_infra.all_cases_attempted is True
        assert all(
            r.observed == "infrastructure_error" and r.verdict == "error"
            for r in stored_infra.results
        )

        # 4. Login failure -> incomplete, passed=False, all_cases_attempted=False
        login_fail_run = sample_run(auth=Authentication(failure="bob"))
        stored_login_fail = repo.save_audit_run(login_fail_run)
        assert stored_login_fail.status == "incomplete"
        assert stored_login_fail.passed is False
        assert stored_login_fail.all_cases_attempted is False
        assert sum(not r.attempted for r in stored_login_fail.results) == 8
        assert [(i.identity, i.kind) for i in stored_login_fail.issues] == [
            ("bob", "session_failed")
        ]

        # 5. Partial <48 results run -> incomplete, passed=False
        partial_run = discrepancy_run.model_copy(
            update={"run_id": "partial-run-1", "results": discrepancy_run.results[:12]}
        )
        stored_partial = repo.save_audit_run(partial_run)
        assert stored_partial.status == "incomplete"
        assert stored_partial.passed is False
        assert stored_partial.all_cases_attempted is False
        assert stored_partial.recorded_case_count == 12
        assert len(stored_partial.results) == 12
    finally:
        engine.dispose()


def test_incremental_crash_recovery_and_finalization_immutability(tmp_path: Path) -> None:
    db_path = tmp_path / "crash_recovery.sqlite3"
    full_run = sample_run()
    digest = full_run.policy_digest

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        started = repo1.start_audit_run(
            resource_url=full_run.resource_url,
            policy_version=full_run.policy_version,
            policy_digest=digest,
            started_at=full_run.started_at,
        )
        assert started.status == "in_progress"
        assert started.finished_at is None
        assert started.passed is False

        for idx in range(10):
            repo1.record_case_result(started.run_id, idx, full_run.results[idx])
        repo1.record_run_issue(started.run_id, RunIssue(identity="alice", kind="cleanup_failed"))
        # Simulate abrupt process exit without calling finalize_audit_run.
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        crashed = repo2.get_audit_run(started.run_id)
        assert crashed is not None
        assert crashed.status == "in_progress"
        assert crashed.finished_at is None
        assert crashed.passed is False
        assert crashed.all_cases_attempted is False
        assert crashed.recorded_case_count == 10
        assert len(crashed.results) == 10
        assert [(i.identity, i.kind) for i in crashed.issues] == [("alice", "cleanup_failed")]

        finalized = repo2.finalize_audit_run(started.run_id, finished_at=full_run.finished_at)
        assert finalized.status == "incomplete"
        assert finalized.passed is False
        assert finalized.finished_at == full_run.finished_at
        assert finalized.recorded_case_count == 10

        # Finalized runs are immutable.
        with pytest.raises(PersistenceError, match="finalized"):
            repo2.record_case_result(started.run_id, 10, full_run.results[10])
        with pytest.raises(PersistenceError, match="finalized"):
            repo2.record_run_issue(started.run_id, RunIssue(identity="bob", kind="session_failed"))
        with pytest.raises(PersistenceError, match="already finalized"):
            repo2.finalize_audit_run(started.run_id)
    finally:
        engine2.dispose()


def test_transaction_rollback_leaves_no_partial_records(tmp_path: Path) -> None:
    db_path = tmp_path / "rollback.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        factory = create_session_factory(engine)

        # 1. Explicit session_scope rollback on exception.
        with pytest.raises(RuntimeError, match="forced"):
            with session_scope(factory) as session:
                session.add(
                    IdentitySnapshotRow(
                        id="snap-rolled-back",
                        provider="keycloak",
                        realm="demo",
                        captured_at=datetime.now(UTC),
                        status="complete",
                        error_category=None,
                        identity_count=0,
                        role_count=0,
                        group_count=0,
                        assignment_count=0,
                    )
                )
                session.flush()
                raise RuntimeError("forced")

        assert repo.get_snapshot("snap-rolled-back") is None

        # 2. Duplicate case inside save_audit_run rolls back run + earlier results atomically.
        good_run = sample_run()
        duplicate_case_run = good_run.model_copy(
            update={
                "run_id": "dup-case-run",
                "results": (good_run.results[0], good_run.results[0]),
            }
        )
        with pytest.raises(PersistenceError):
            repo.save_audit_run(duplicate_case_run)
        assert repo.get_audit_run("dup-case-run") is None
        with Session(engine) as session:
            assert session.scalar(select(func.count(AuthorizationResultRow.id))) == 0

        # 3. Invalid reference in snapshot rolls back entire snapshot.
        bad_inv = rich_inventory()
        bad_alice = bad_inv.identities[0].model_copy(update={"group_ids": ("nonexistent-group",)})
        corrupted = bad_inv.model_copy(update={"identities": (bad_alice, *bad_inv.identities[1:])})
        with pytest.raises(PersistenceError):
            repo.save_inventory_snapshot(corrupted, snapshot_id="snap-corrupt")
        assert repo.get_snapshot("snap-corrupt") is None
        with Session(engine) as session:
            assert session.scalar(select(func.count(IdentitySnapshotRow.id))) == 0

        # 4. Batch finding failure rolls back earlier findings in same call.
        stored_run = repo.save_audit_run(good_run)
        valid_finding = FindingInput(
            authorization_result_id=stored_run.results[0].id,
            finding_type="unexpected_allow",
            severity="high",
            identity="alice",
            provider_identity_id="id-alice",
            operation_id="directory.read",
            summary="Synthetic test finding",
            explanation="Explanation without secrets.",
            evidence_reference="success_contract",
        )
        bad_finding = valid_finding.model_copy(update={"authorization_result_id": 999999})
        with pytest.raises(PersistenceError):
            repo.save_findings(stored_run.run_id, [valid_finding, bad_finding])
        assert repo.list_findings(stored_run.run_id) == ()
    finally:
        engine.dispose()


def test_findings_and_drift_relationships_and_incomplete_snapshot_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "relations.sqlite3"
    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snap1 = repo1.save_inventory_snapshot(rich_inventory())
        snap2 = repo1.save_inventory_snapshot(rich_inventory())
        snap_incomplete = repo1.record_incomplete_snapshot(
            provider="keycloak", realm="accessproof-demo", error_category="unavailable"
        )

        # Cannot link an audit run to an incomplete snapshot.
        run1 = sample_run()
        with pytest.raises(PersistenceError, match="complete identity snapshot"):
            repo1.save_audit_run(run1, snapshot_id=snap_incomplete.snapshot_id)

        stored_run1 = repo1.save_audit_run(run1, snapshot_id=snap1.snapshot_id)
        stored_run2 = repo1.save_audit_run(sample_run(), snapshot_id=snap2.snapshot_id)

        # Finding linked to result in another run is rejected.
        cross_run_finding = FindingInput(
            authorization_result_id=stored_run2.results[0].id,
            snapshot_id=snap1.snapshot_id,
            finding_type="unexpected_allow",
            severity="critical",
            identity="alice",
            provider_identity_id="id-alice",
            operation_id="directory.read",
            summary="Cross-run linkage attempt",
            explanation="Should be rejected.",
            evidence_reference="success_contract",
        )
        with pytest.raises(PersistenceError, match="outside this audit run"):
            repo1.save_findings(stored_run1.run_id, [cross_run_finding])

        # Valid finding persists cleanly.
        saved_findings = repo1.save_findings(
            stored_run1.run_id,
            [
                FindingInput(
                    authorization_result_id=stored_run1.results[0].id,
                    snapshot_id=snap1.snapshot_id,
                    finding_type="unexpected_allow",
                    severity="high",
                    identity="alice",
                    provider_identity_id="id-alice",
                    operation_id="directory.read",
                    summary="Synthetic finding linkage test",
                    explanation="Verified relational linkage to run, result and snapshot.",
                    evidence_reference="success_contract",
                )
            ],
        )
        assert len(saved_findings) == 1

        # Drift rejects same snapshot or incomplete snapshot.
        drift_item = DriftEventInput(
            change_type="assignment_added",
            provider_identity_id="id-alice",
            username="alice",
            provider_role_id="role-fin",
            role_name="finance-user",
            assignment_source="direct",
            role_path=("role-fin",),
        )
        with pytest.raises(PersistenceError, match="distinct snapshots"):
            repo1.save_drift_events(snap1.snapshot_id, snap1.snapshot_id, [drift_item])
        with pytest.raises(PersistenceError, match="incomplete identity snapshot"):
            repo1.save_drift_events(snap1.snapshot_id, snap_incomplete.snapshot_id, [drift_item])
        with pytest.raises(PersistenceError, match="incomplete identity snapshot"):
            repo1.save_drift_events(snap_incomplete.snapshot_id, snap2.snapshot_id, [drift_item])

        # Valid drift between two complete snapshots persists cleanly.
        saved_drift = repo1.save_drift_events(snap1.snapshot_id, snap2.snapshot_id, [drift_item])
        assert len(saved_drift) == 1
    finally:
        engine1.dispose()

    # Reopen and confirm findings and drift events survived restart.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        loaded_findings = repo2.list_findings(stored_run1.run_id)
        assert len(loaded_findings) == 1
        assert loaded_findings[0].authorization_result_id == stored_run1.results[0].id
        assert loaded_findings[0].snapshot_id == snap1.snapshot_id

        loaded_drift = repo2.list_drift_events(
            baseline_snapshot_id=snap1.snapshot_id, current_snapshot_id=snap2.snapshot_id
        )
        assert len(loaded_drift) == 1
        assert loaded_drift[0].role_path == ("role-fin",)
    finally:
        engine2.dispose()


def test_sqlite_foreign_key_unique_and_check_constraints_enforced() -> None:
    engine = create_sqlite_engine(in_memory=True)
    try:
        initialize_database(engine)
        now = datetime.now(UTC)
        earlier = now - timedelta(seconds=5)
        digest = hashlib.sha256(b"policy").hexdigest()

        # 1. FK violation: result for nonexistent run.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuthorizationResultRow(
                            run_id="missing-run",
                            sequence_index=0,
                            identity="anonymous",
                            provider_identity_id=None,
                            operation_id="directory.read",
                            http_method="GET",
                            resource_path="/resources/directory",
                            policy_version="baseline-v1",
                            expected="deny",
                            observed="anonymous_rejected",
                            verdict="match",
                            evidence="anonymous_rejection",
                            http_status=401,
                            attempted=True,
                            measured_at=now,
                            duration_ms=1.0,
                        )
                    )

        # 2. CHECK violation: incomplete run marked passed=True.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuditRunRow(
                            run_id="bad-passed-incomplete",
                            snapshot_id=None,
                            started_at=now,
                            finished_at=now,
                            resource_url="http://127.0.0.1:8001",
                            policy_version="baseline-v1",
                            policy_digest=digest,
                            status="incomplete",
                            passed=True,
                            all_cases_attempted=False,
                            expected_case_count=48,
                            recorded_case_count=10,
                        )
                    )

        # 3. CHECK violation: finished_at < started_at.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuditRunRow(
                            run_id="bad-chronology",
                            snapshot_id=None,
                            started_at=now,
                            finished_at=earlier,
                            resource_url="http://127.0.0.1:8001",
                            policy_version="baseline-v1",
                            policy_digest=digest,
                            status="incomplete",
                            passed=False,
                            all_cases_attempted=False,
                            expected_case_count=48,
                            recorded_case_count=0,
                        )
                    )

        # Seed one valid run for child result constraint tests.
        with Session(engine) as session:
            with session.begin():
                session.add(
                    AuditRunRow(
                        run_id="valid-run",
                        snapshot_id=None,
                        started_at=earlier,
                        finished_at=now,
                        resource_url="http://127.0.0.1:8001",
                        policy_version="baseline-v1",
                        policy_digest=digest,
                        status="incomplete",
                        passed=False,
                        all_cases_attempted=False,
                        expected_case_count=48,
                        recorded_case_count=0,
                    )
                )

        # 4. CHECK violation: infrastructure_error stored as verdict='match'.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuthorizationResultRow(
                            run_id="valid-run",
                            sequence_index=0,
                            identity="alice",
                            provider_identity_id="id-alice",
                            operation_id="directory.read",
                            http_method="GET",
                            resource_path="/resources/directory",
                            policy_version="baseline-v1",
                            expected="deny",
                            observed="infrastructure_error",
                            verdict="match",
                            evidence="timeout",
                            http_status=None,
                            attempted=True,
                            measured_at=now,
                            duration_ms=1.0,
                        )
                    )

        # 5. CHECK violation: not_executed with attempted=True or http_status set.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuthorizationResultRow(
                            run_id="valid-run",
                            sequence_index=0,
                            identity="alice",
                            provider_identity_id="id-alice",
                            operation_id="directory.read",
                            http_method="GET",
                            resource_path="/resources/directory",
                            policy_version="baseline-v1",
                            expected="allow",
                            observed="not_executed",
                            verdict="error",
                            evidence="credential_missing",
                            http_status=403,
                            attempted=True,
                            measured_at=now,
                            duration_ms=0.0,
                        )
                    )

        # 6. CHECK violation: anonymous with non-null provider_identity_id.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        AuthorizationResultRow(
                            run_id="valid-run",
                            sequence_index=0,
                            identity="anonymous",
                            provider_identity_id="unexpected-id",
                            operation_id="directory.read",
                            http_method="GET",
                            resource_path="/resources/directory",
                            policy_version="baseline-v1",
                            expected="deny",
                            observed="anonymous_rejected",
                            verdict="match",
                            evidence="anonymous_rejection",
                            http_status=401,
                            attempted=True,
                            measured_at=now,
                            duration_ms=1.0,
                        )
                    )

        # 7. CHECK violation: drift event referencing same snapshot twice.
        repo = AuditRepository(engine)
        snap = repo.save_inventory_snapshot(rich_inventory())
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        DriftEventRow(
                            id="self-drift",
                            baseline_snapshot_id=snap.snapshot_id,
                            current_snapshot_id=snap.snapshot_id,
                            change_type="role_added",
                            detected_at=now,
                        )
                    )

        # 8. ON DELETE RESTRICT prevents deleting a snapshot referenced by an audit run.
        repo.save_audit_run(sample_run(), snapshot_id=snap.snapshot_id)
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    row = session.get(IdentitySnapshotRow, snap.snapshot_id)
                    assert row is not None
                    session.delete(row)

        # 9. UNIQUE constraint prevents duplicate direct assignment even with NULL group IDs.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    existing = session.scalar(
                        select(SnapshotAssignmentRow).where(
                            SnapshotAssignmentRow.snapshot_id == snap.snapshot_id,
                            SnapshotAssignmentRow.source == "direct",
                        )
                    )
                    assert existing is not None
                    session.add(
                        SnapshotAssignmentRow(
                            snapshot_id=existing.snapshot_id,
                            provider_identity_id=existing.provider_identity_id,
                            provider_role_id=existing.provider_role_id,
                            source=existing.source,
                            membership_group_id=None,
                            source_group_id=None,
                            role_path_json=existing.role_path_json,
                            provenance_key=existing.provenance_key,
                        )
                    )

        # 10. FK violation: membership referencing unknown identity inside existing snapshot.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        SnapshotMembershipRow(
                            snapshot_id=snap.snapshot_id,
                            provider_identity_id="unknown-user",
                            provider_group_id="grp-hr",
                        )
                    )

        # 11. FK violation: finding referencing nonexistent run.
        with pytest.raises(IntegrityError):
            with Session(engine) as session:
                with session.begin():
                    session.add(
                        FindingRow(
                            id="orphan-finding",
                            run_id="missing-run",
                            authorization_result_id=None,
                            snapshot_id=None,
                            finding_type="session_issue",
                            severity="medium",
                            identity="alice",
                            provider_identity_id="id-alice",
                            operation_id=None,
                            summary="Orphan",
                            explanation="Should fail FK",
                            evidence_reference="session_failed",
                            created_at=now,
                        )
                    )
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "secret_text",
    [
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturePayloadValue",
        "Authorization: Bearer syntheticSecretToken12345",
        "Leaked access_token value",
        "Leaked refresh_token value",
        "client_secret leaked here",
        "Set-Cookie: session=abc",
        "Cookie: session=abc",
        "password=synthetic-secret",
    ],
)
def test_sensitive_material_rejected_in_finding_text_without_echoing(secret_text: str) -> None:
    with pytest.raises(ValidationError) as error:
        FindingInput(
            finding_type="unexpected_allow",
            severity="high",
            identity="alice",
            provider_identity_id="id-alice",
            operation_id="directory.read",
            summary="Synthetic summary",
            explanation=secret_text,
            evidence_reference="success_contract",
        )
    assert secret_text not in str(error.value)


def test_naive_timestamp_and_non_loopback_target_rejected() -> None:
    engine = create_sqlite_engine(in_memory=True)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        naive = datetime(2026, 12, 22, 12, 0, 0)
        with pytest.raises(PersistenceError, match="UTC"):
            repo.save_inventory_snapshot(rich_inventory(), captured_at=naive)

        run = sample_run()
        bad_url_run = run.model_copy(
            update={"resource_url": "http://user:private-secret@127.0.0.1:8001"}
        )
        with pytest.raises(PersistenceError) as error:
            repo.save_audit_run(bad_url_run)
        assert "private-secret" not in str(error.value)

        # Operation mismatch against audited catalog is rejected.
        bad_case = CaseResult(
            case=ExpectedCase(
                identity="alice",
                identity_id="id-alice",
                operation=resolve_operation("directory.read").model_copy(
                    update={"path": "/resources/tampered"}
                ),
                expected="allow",
                policy_version="baseline-v1",
            ),
            observed="allowed",
            verdict="match",
            evidence="success_contract",
            http_status=200,
            attempted=True,
            measured_at=datetime.now(UTC),
            duration_ms=1.0,
        )
        tampered_run = run.model_copy(update={"results": (bad_case,)})
        with pytest.raises(PersistenceError, match="catalog"):
            repo.save_audit_run(tampered_run)
    finally:
        engine.dispose()


def test_list_audit_runs_ordered_reverse_chronologically_and_validates_limit() -> None:
    engine = create_sqlite_engine(in_memory=True)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        base = sample_run()
        t1 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        t2 = datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
        r1 = base.model_copy(update={"run_id": "run-older", "started_at": t1, "finished_at": t1})
        r2 = base.model_copy(update={"run_id": "run-newer", "started_at": t2, "finished_at": t2})
        repo.save_audit_run(r1)
        repo.save_audit_run(r2)

        listed = repo.list_audit_runs()
        assert [item.run_id for item in listed] == ["run-newer", "run-older"]
        assert [item.run_id for item in repo.list_audit_runs(limit=1)] == ["run-newer"]

        with pytest.raises(PersistenceError):
            repo.list_audit_runs(limit=0)
        with pytest.raises(PersistenceError):
            repo.list_snapshots(limit=501)
    finally:
        engine.dispose()
