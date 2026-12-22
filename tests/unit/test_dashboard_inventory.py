"""Unit tests for Phase 11 Identity, Role and Group dashboard interfaces."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.dashboard import DASHBOARD_CSP
from app.dashboard_inventory import load_inventory_view
from app.inventory import Group, Identity, Inventory, Role, resolve_assignments
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine
from tests.unit.test_persistence import rich_inventory


def _client_for_db(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> TestClient:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    return TestClient(create_app())


def _baseline_with_builtins() -> Inventory:
    """Synthetic inventory matching Keycloak's 5 users, 6 business + 3 built-in roles, 5 groups."""
    base = rich_inventory()
    builtins = (
        Role(
            id="role-default",
            name="default-roles-accessproof-demo",
            composite_role_ids=("role-offline", "role-uma"),
        ),
        Role(id="role-offline", name="offline_access"),
        Role(id="role-uma", name="uma_authorization"),
    )
    return base.model_copy(update={"roles": (*base.roles, *builtins)})


def test_inventory_empty_states_do_not_create_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "missing.sqlite3"
    with _client_for_db(monkeypatch, missing) as client:
        page = client.get("/dashboard/inventory")
        assert page.status_code == 200
        assert page.headers["content-security-policy"] == DASHBOARD_CSP
        assert "No identity snapshots persisted yet" in page.text

        partial = client.get("/dashboard/partials/inventory")
        assert partial.status_code == 200
        assert "No identity snapshots persisted yet" in partial.text
    assert not missing.exists()


def test_inventory_incomplete_only_snapshot_never_renders_as_empty_permissions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "incomplete_only.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.record_incomplete_snapshot(
            provider="keycloak", realm="accessproof-demo", error_category="unavailable"
        )
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard/inventory")
        assert response.status_code == 200
        assert "Only Incomplete Identity Snapshots Recorded" in response.text
        assert "unavailable" in response.text


def test_inventory_corrupt_database_returns_sanitized_503(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    corrupt = tmp_path / "private-dir-marker" / "broken.sqlite3"
    corrupt.parent.mkdir(parents=True)
    corrupt.write_bytes(b"corrupt-sqlite")

    with _client_for_db(monkeypatch, corrupt) as client:
        for path in ("/dashboard/inventory", "/dashboard/partials/inventory"):
            response = client.get(path)
            assert response.status_code == 503
            assert response.headers["content-security-policy"] == DASHBOARD_CSP
            assert "Persisted Identity Database Unavailable" in response.text
            assert "private-dir-marker" not in response.text
            assert "Traceback" not in response.text


def test_inventory_renders_identities_roles_groups_and_direct_vs_inherited_provenance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "populated.sqlite3"
    inventory = _baseline_with_builtins()
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(inventory)
    finally:
        engine.dispose()

    view = load_inventory_view(db_path)
    assert view.state == "populated"
    assert view.counts.identities == 5
    assert view.counts.enabled_identities == 5
    assert view.counts.roles == 9
    assert view.counts.business_roles == 6
    assert view.counts.builtin_roles == 3
    assert view.counts.groups == 6
    assert view.counts.memberships == 5
    assert view.counts.assignments == 15
    assert view.counts.direct_assignments == 1
    assert view.counts.group_assignments == 4
    assert view.counts.composite_assignments == 10

    with _client_for_db(monkeypatch, db_path) as client:
        # 1. Identities tab (default)
        identities_page = client.get("/dashboard/inventory")
        assert identities_page.status_code == 200
        assert identities_page.headers["content-security-policy"] == DASHBOARD_CSP
        for name in ("alice", "bob", "charlie", "david", "emma"):
            assert name in identities_page.text
        assert "6 business · 3 built-in" in identities_page.text
        assert "1 direct · 4 group · 10 composite" in identities_page.text
        assert "administrator -&gt; hr-manager -&gt; employee" in identities_page.text
        assert "administrator -&gt; finance-user -&gt; employee" in identities_page.text
        assert "administrator -&gt; developer -&gt; employee" in identities_page.text
        assert "hr-manager -&gt; employee" in identities_page.text
        assert "Composite (Direct)" in identities_page.text
        assert "Composite (via Group)" in identities_page.text

        # 2. Roles tab
        roles_page = client.get("/dashboard/inventory", params={"tab": "roles"})
        assert roles_page.status_code == 200
        for role_name in (
            "employee",
            "hr-manager",
            "finance-user",
            "developer",
            "intern",
            "administrator",
            "offline_access",
            "uma_authorization",
        ):
            assert role_name in roles_page.text
        assert "Business" in roles_page.text
        assert "Built-in" in roles_page.text

        # 3. Groups tab
        groups_page = client.get("/dashboard/inventory", params={"tab": "groups"})
        assert groups_page.status_code == 200
        for group_name in (
            "Corp",
            "Human Resources",
            "Finance",
            "Engineering",
            "Administration",
            "Interns",
        ):
            assert group_name in groups_page.text
        assert "/Corp/Human Resources" in groups_page.text

        # 4. Unknown or incomplete snapshot_id returns 404 cleanly.
        not_found = client.get("/dashboard/inventory", params={"snapshot_id": "does-not-exist"})
        assert not_found.status_code == 404
        assert "Requested Complete Snapshot Not Found" in not_found.text
        assert snap.snapshot_id not in not_found.text


def test_inventory_search_provenance_filter_and_snapshot_selection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "filter.sqlite3"
    inv1 = _baseline_with_builtins()
    # Second snapshot with a disabled user to verify historical snapshot switching.
    roles = (Role(id="r1", name="employee"),)
    groups = (Group(id="g1", name="Ops", path="/Ops", parent_id=None, direct_role_ids=("r1",)),)
    role_map = {r.id: r for r in roles}
    group_map = {g.id: g for g in groups}
    inv2 = Inventory(
        provider="keycloak",
        realm="second-realm",
        identities=(
            Identity(
                id="u-disabled",
                username="frank",
                enabled=False,
                group_ids=("g1",),
                direct_role_ids=(),
                assignments=resolve_assignments((), ("g1",), role_map, group_map),
            ),
        ),
        roles=roles,
        groups=groups,
    )

    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap1 = repo.save_inventory_snapshot(
            inv1, captured_at=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
        )
        snap2 = repo.save_inventory_snapshot(
            inv2, captured_at=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
        )
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        # Latest snapshot is snap2 ("frank", Disabled).
        latest = client.get("/dashboard/inventory")
        assert latest.status_code == 200
        assert "frank" in latest.text
        assert "Disabled" in latest.text

        # Select snap1 and filter provenance=direct -> only david has a direct role.
        direct_only = client.get(
            "/dashboard/partials/inventory",
            params={"snapshot_id": snap1.snapshot_id, "source": "direct"},
        )
        assert direct_only.status_code == 200
        assert "david" in direct_only.text
        assert "Identity alice" not in direct_only.text

        # Search query filters cleanly across identities, roles and groups.
        search_user = client.get(
            "/dashboard/partials/inventory",
            params={"snapshot_id": snap1.snapshot_id, "q": "Engineering"},
        )
        assert search_user.status_code == 200
        assert "charlie" in search_user.text
        assert "Identity alice" not in search_user.text

        # Unmatched search returns explicit empty-filter feedback.
        no_match = client.get(
            "/dashboard/partials/inventory",
            params={"snapshot_id": snap1.snapshot_id, "q": "no-such-match"},
        )
        assert no_match.status_code == 200
        assert "No identities match" in no_match.text

        # Invalid tab/source fall back safely without 500.
        invalid_params = client.get(
            "/dashboard/inventory",
            params={"snapshot_id": snap2.snapshot_id, "tab": "bogus", "source": "bogus"},
        )
        assert invalid_params.status_code == 200
        assert "frank" in invalid_params.text


def test_inventory_escapes_xss_in_stored_fields_and_search_query(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "xss_inv.sqlite3"
    xss = '<script>alert("inv-xss")</script>'
    role = Role(id="r-xss", name=xss)
    group = Group(id="g-xss", name=xss, path=f"/{xss}", parent_id=None, direct_role_ids=("r-xss",))
    inv = Inventory(
        provider="keycloak",
        realm="demo",
        identities=(
            Identity(
                id="u-xss",
                username=xss,
                enabled=True,
                group_ids=("g-xss",),
                direct_role_ids=(),
                assignments=resolve_assignments((), ("g-xss",), {"r-xss": role}, {"g-xss": group}),
            ),
        ),
        roles=(role,),
        groups=(group,),
    )
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.save_inventory_snapshot(inv)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        for tab in ("identities", "roles", "groups"):
            resp = client.get(
                "/dashboard/inventory",
                params={"tab": tab, "q": "<img src=x onerror=alert(1)>"},
            )
            assert resp.status_code == 200
            assert xss not in resp.text
            assert "<img src=x onerror=alert(1)>" not in resp.text
            assert "&lt;img src=x onerror=alert(1)&gt;" in resp.text
