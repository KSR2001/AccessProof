"""Unit tests for Phase 13 snapshot engine, permission drift detection and drift dashboard UI."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.dashboard import DASHBOARD_CSP
from app.drift import (
    DriftError,
    capture_snapshot,
    compare_and_record_drift,
    compare_with_previous,
    compute_drift,
)
from app.inventory import Group, Identity, Inventory, InventoryError, Role, resolve_assignments
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine
from tests.unit.test_persistence import rich_inventory


def _client_for_db(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> TestClient:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    return TestClient(create_app())


def _with_emma_direct_and_group_grants(base: Inventory) -> Inventory:
    """Grant emma direct finance-user + Human Resources group membership (with composite paths)."""
    roles_by_id = {r.id: r for r in base.roles}
    groups_by_id = {g.id: g for g in base.groups}
    updated_identities = []
    for user in base.identities:
        if user.username == "emma":
            direct = ("role-fin",)
            groups = ("grp-int", "grp-hr")
            updated_identities.append(
                user.model_copy(
                    update={
                        "direct_role_ids": direct,
                        "group_ids": groups,
                        "assignments": resolve_assignments(
                            direct, groups, roles_by_id, groups_by_id
                        ),
                    }
                )
            )
        else:
            updated_identities.append(user)
    return base.model_copy(update={"identities": tuple(updated_identities)})


def test_identical_snapshots_report_zero_drift(tmp_path: Path) -> None:
    engine = create_sqlite_engine(tmp_path / "identical.sqlite3")
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        inv = rich_inventory()
        s1 = repo.save_inventory_snapshot(
            inv, captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        )
        s2 = repo.save_inventory_snapshot(
            inv, captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
        )
        report, saved = compare_and_record_drift(repo, s1.snapshot_id, s2.snapshot_id)
        assert report.has_drift is False
        assert report.events == ()
        assert saved == ()
    finally:
        engine.dispose()


def test_direct_group_and_composite_additions_and_removals_detected_with_provenance(
    tmp_path: Path,
) -> None:
    engine = create_sqlite_engine(tmp_path / "drift.sqlite3")
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        base = rich_inventory()
        drifted = _with_emma_direct_and_group_grants(base)

        s1 = repo.save_inventory_snapshot(
            base, captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        )
        s2 = repo.save_inventory_snapshot(
            drifted, captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
        )
        s3 = repo.save_inventory_snapshot(
            base, captured_at=datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
        )

        # Additions: 1 membership + 1 direct + 1 group + 2 composite paths to employee.
        add_report, saved_adds = compare_and_record_drift(repo, s1.snapshot_id, s2.snapshot_id)
        assert add_report.has_drift is True
        assert add_report.assignment_added_count == 4
        assert add_report.assignment_removed_count == 0
        assert len(saved_adds) == 5

        signatures = {
            (
                ev.change_type,
                ev.username,
                ev.role_name,
                ev.group_name,
                ev.assignment_source,
                ev.role_path,
            )
            for ev in add_report.events
        }
        assert signatures == {
            ("membership_added", "emma", None, "Human Resources", None, None),
            ("assignment_added", "emma", "finance-user", None, "direct", ("role-fin",)),
            (
                "assignment_added",
                "emma",
                "employee",
                None,
                "composite",
                ("role-fin", "role-emp"),
            ),
            ("assignment_added", "emma", "hr-manager", "Human Resources", "group", ("role-hr",)),
            (
                "assignment_added",
                "emma",
                "employee",
                "Human Resources",
                "composite",
                ("role-hr", "role-emp"),
            ),
        }

        # Idempotency: re-running compare_and_record_drift does not duplicate DB rows.
        _, saved_again = compare_and_record_drift(repo, s1.snapshot_id, s2.snapshot_id)
        assert len(saved_again) == 5
        assert len(repo.list_drift_events(baseline_snapshot_id=s1.snapshot_id)) == 5

        # Removals when restoring baseline.
        rem_report, saved_rems = compare_and_record_drift(repo, s2.snapshot_id, s3.snapshot_id)
        assert rem_report.assignment_removed_count == 4
        assert rem_report.assignment_added_count == 0
        assert len(saved_rems) == 5

        # Net drift between baseline (s1) and restored (s3) is zero.
        net_report = compute_drift(s1, s3)
        assert net_report.has_drift is False
    finally:
        engine.dispose()


def test_identity_role_group_and_enabled_changes_detected(tmp_path: Path) -> None:
    engine = create_sqlite_engine(tmp_path / "entities.sqlite3")
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        base = rich_inventory()
        new_role = Role(id="role-audit", name="auditor")
        new_group = Group(
            id="grp-sec", name="Security", path="/Security", parent_id=None, direct_role_ids=()
        )
        new_user = Identity(id="id-frank", username="frank", enabled=True)
        modified_users = tuple(
            u.model_copy(update={"enabled": False}) if u.username == "bob" else u
            for u in base.identities
            if u.username != "emma"
        ) + (new_user,)
        changed = base.model_copy(
            update={
                "roles": (*base.roles, new_role),
                "groups": (*base.groups, new_group),
                "identities": modified_users,
            }
        )

        s1 = repo.save_inventory_snapshot(
            base, captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        )
        s2 = repo.save_inventory_snapshot(
            changed, captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
        )
        report = compute_drift(s1, s2)
        types = {(e.change_type, e.username or e.role_name or e.group_name) for e in report.events}
        assert ("role_added", "auditor") in types
        assert ("group_added", "Security") in types
        assert ("identity_added", "frank") in types
        assert ("identity_removed", "emma") in types
        assert ("identity_enabled_changed", "bob") in types
    finally:
        engine.dispose()


def test_incomplete_snapshot_rejected_and_skipped_by_compare_with_previous(tmp_path: Path) -> None:
    engine = create_sqlite_engine(tmp_path / "incomplete_guard.sqlite3")
    try:
        repo = AuditRepository(engine)
        repo.initialize()

        class _FailingProvider:
            def collect(self) -> Inventory:
                raise InventoryError("unavailable", "Keycloak unreachable")

        class _GoodProvider:
            def __init__(self, inv: Inventory) -> None:
                self._inv = inv

            def collect(self) -> Inventory:
                return self._inv

        base = rich_inventory()
        drifted = _with_emma_direct_and_group_grants(base)

        s1 = capture_snapshot(
            repo,
            _GoodProvider(base),
            provider_name="keycloak",
            realm="accessproof-demo",
            captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC),
        )
        # No preceding complete snapshot yet -> None.
        assert compare_with_previous(repo, s1.snapshot_id) is None

        # Provider failure records an explicit incomplete snapshot.
        s_inc = capture_snapshot(
            repo,
            _FailingProvider(),
            provider_name="keycloak",
            realm="accessproof-demo",
            captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
        )
        assert s_inc.status == "incomplete"
        assert s_inc.error_category == "unavailable"

        # Comparing against incomplete snapshot or self or different realm raises DriftError.
        with pytest.raises(DriftError, match="incomplete"):
            compute_drift(s1, s_inc)
        with pytest.raises(DriftError, match="incomplete"):
            compute_drift(s_inc, s1)
        with pytest.raises(DriftError, match="itself"):
            compute_drift(s1, s1)
        with pytest.raises(DriftError, match="Incomplete"):
            compare_with_previous(repo, s_inc.snapshot_id)

        other_realm = repo.save_inventory_snapshot(
            base.model_copy(update={"realm": "other-realm"}),
            captured_at=datetime(2026, 12, 22, 11, 30, 0, tzinfo=UTC),
        )
        with pytest.raises(DriftError, match="different providers or realms"):
            compute_drift(s1, other_realm)

        # Next complete snapshot skips s_inc and compares cleanly against s1!
        s2 = capture_snapshot(
            repo,
            _GoodProvider(drifted),
            provider_name="keycloak",
            realm="accessproof-demo",
            captured_at=datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC),
        )
        outcome = compare_with_previous(repo, s2.snapshot_id)
        assert outcome is not None
        report, saved = outcome
        assert report.baseline_snapshot_id == s1.snapshot_id
        assert report.current_snapshot_id == s2.snapshot_id
        assert report.assignment_added_count == 4
        assert len(saved) == 5
    finally:
        engine.dispose()


def test_drift_dashboard_states_filters_errors_and_xss_escaping(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. Missing DB -> explicit empty state (no stray file created).
    missing = tmp_path / "missing_drift.sqlite3"
    with _client_for_db(monkeypatch, missing) as client:
        resp = client.get("/dashboard/drift")
        assert resp.status_code == 200
        assert resp.headers["content-security-policy"] == DASHBOARD_CSP
        assert "No identity snapshots persisted yet" in resp.text
    assert not missing.exists()

    # 2. Incomplete-only DB -> explicit warning.
    inc_db = tmp_path / "inc_only.sqlite3"
    e_inc = create_sqlite_engine(inc_db)
    try:
        r_inc = AuditRepository(e_inc)
        r_inc.initialize()
        r_inc.record_incomplete_snapshot(
            provider="keycloak", realm="accessproof-demo", error_category="unavailable"
        )
    finally:
        e_inc.dispose()

    with _client_for_db(monkeypatch, inc_db) as client:
        resp = client.get("/dashboard/drift")
        assert resp.status_code == 200
        assert "Cannot Compute Drift — Only Incomplete Snapshots Exist" in resp.text

    # 3. Single complete snapshot -> explicit single-snapshot guidance.
    db_path = tmp_path / "drift_ui.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        base = rich_inventory()
        s1 = repo.save_inventory_snapshot(
            base, captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        )
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        single = client.get("/dashboard/drift")
        assert single.status_code == 200
        assert "One complete snapshot stored" in single.text

    # 4. Add incomplete + drifted snapshot -> UI renders exact drift and excludes incomplete.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        s_inc = repo2.record_incomplete_snapshot(
            provider="keycloak",
            realm="accessproof-demo",
            error_category="unavailable",
            captured_at=datetime(2026, 12, 22, 10, 30, 0, tzinfo=UTC),
        )
        s2 = repo2.save_inventory_snapshot(
            _with_emma_direct_and_group_grants(base),
            captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
        )
        compare_and_record_drift(repo2, s1.snapshot_id, s2.snapshot_id, persist=True)
    finally:
        engine2.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        page = client.get("/dashboard/drift")
        assert page.status_code == 200
        assert page.headers["content-security-policy"] == DASHBOARD_CSP
        assert "Permission Drift Detected — 5 Change(s) Between Snapshots" in page.text
        assert "1 incomplete snapshot(s) excluded" in page.text
        assert "finance-user -&gt; employee" in page.text
        assert "hr-manager -&gt; employee" in page.text

        # HTMX filter for removals only -> 0 removals in s1->s2.
        rem_only = client.get(
            "/dashboard/partials/drift",
            params={
                "baseline_id": s1.snapshot_id,
                "current_id": s2.snapshot_id,
                "change": "removed",
            },
        )
        assert rem_only.status_code == 200
        assert "No changes match the selected change filter" in rem_only.text

        # Comparing same snapshot or incomplete snapshot returns clean 404.
        assert (
            client.get(
                "/dashboard/drift",
                params={"baseline_id": s1.snapshot_id, "current_id": s1.snapshot_id},
            ).status_code
            == 404
        )
        assert (
            client.get(
                "/dashboard/drift",
                params={"baseline_id": s1.snapshot_id, "current_id": s_inc.snapshot_id},
            ).status_code
            == 404
        )

    # 5. Corrupt DB -> sanitized 503.
    corrupt = tmp_path / "secret-drift-dir" / "corrupt.sqlite3"
    corrupt.parent.mkdir(parents=True)
    corrupt.write_bytes(b"corrupt")
    with _client_for_db(monkeypatch, corrupt) as client:
        err = client.get("/dashboard/drift")
        assert err.status_code == 503
        assert "secret-drift-dir" not in err.text
        assert "Traceback" not in err.text

    # 6. XSS escaping on stored role name in drift diff.
    xss_db = tmp_path / "xss_drift.sqlite3"
    xss_name = '<script>alert("drift")</script>'
    e_xss = create_sqlite_engine(xss_db)
    try:
        r_xss = AuditRepository(e_xss)
        r_xss.initialize()
        r_xss.save_inventory_snapshot(
            Inventory(provider="keycloak", realm="demo", identities=(), roles=(), groups=()),
            captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC),
        )
        r_xss.save_inventory_snapshot(
            Inventory(
                provider="keycloak",
                realm="demo",
                identities=(),
                roles=(Role(id="r-xss", name=xss_name),),
                groups=(),
            ),
            captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
        )
    finally:
        e_xss.dispose()

    with _client_for_db(monkeypatch, xss_db) as client:
        resp = client.get("/dashboard/drift")
        assert resp.status_code == 200
        assert xss_name not in resp.text
        assert "&lt;script&gt;alert(&#34;drift&#34;)&lt;/script&gt;" in resp.text
