"""Opt-in controlled live Keycloak permission drift test with guaranteed baseline restoration."""

from __future__ import annotations

import os
import re
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.drift import (
    DriftError,
    capture_snapshot,
    compare_and_record_drift,
    compare_with_previous,
    compute_drift,
)
from app.inventory import Inventory, InventoryError
from app.persistence import AuditRepository, create_sqlite_engine
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import (
    BASE_URL,
    INVENTORY,
    REALM,
    local_credentials,
    operator_token,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires the provisioned local Keycloak laboratory",
)

_JWT_BYTES_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def _connector(credentials: dict) -> KeycloakConnector:
    return KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    )


def test_controlled_live_direct_and_inherited_drift_and_baseline_restoration(
    tmp_path: Path,
) -> None:
    """Temporarily grant direct + group permissions to emma, verify exact diffs, and restore."""
    credentials = local_credentials()
    db_path = tmp_path / "live_drift.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        connector = _connector(credentials)

        # 1. Capture baseline snapshot before any controlled change.
        snap_baseline = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
        assert snap_baseline.status == "complete"
        assert snap_baseline.inventory is not None

        emma = next(u for u in snap_baseline.inventory.identities if u.username == "emma")
        finance_role = next(r for r in snap_baseline.inventory.roles if r.name == "finance-user")
        hr_group = next(g for g in snap_baseline.inventory.groups if g.name == "Human Resources")

        # 2. Controlled synthetic change on isolated local realm with guaranteed finally rollback.
        with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as admin:
            admin_jwt = operator_token(admin, credentials)
            headers = {"Authorization": f"Bearer {admin_jwt}"}
            realm_root = f"/admin/realms/{REALM}"
            role_payload = [{"id": finance_role.id, "name": finance_role.name}]
            role_url = f"{realm_root}/users/{emma.id}/role-mappings/realm"
            group_url = f"{realm_root}/users/{emma.id}/groups/{hr_group.id}"

            try:
                add_role = admin.post(role_url, headers=headers, json=role_payload)
                assert add_role.status_code == 204
                add_group = admin.put(group_url, headers=headers)
                assert add_group.status_code == 204

                # 3. Capture drifted snapshot using the read-only inventory connector.
                snap_drifted = capture_snapshot(
                    repo, connector, provider_name="keycloak", realm=REALM
                )
                assert snap_drifted.status == "complete"
                assert snap_drifted.assignment_count == snap_baseline.assignment_count + 4

                # Record an intervening incomplete snapshot to prove it is skipped safely.
                class _UnavailableProvider:
                    def collect(self) -> Inventory:
                        raise InventoryError("unavailable", "Simulated transient outage")

                snap_incomplete = capture_snapshot(
                    repo, _UnavailableProvider(), provider_name="keycloak", realm=REALM
                )
                assert snap_incomplete.status == "incomplete"
                with pytest.raises(DriftError, match="incomplete"):
                    compute_drift(snap_drifted, snap_incomplete)
            finally:
                # 4. Always restore the exact secure baseline even if an assertion failed.
                del_role = admin.request("DELETE", role_url, headers=headers, json=role_payload)
                del_group = admin.delete(group_url, headers=headers)
                assert del_role.status_code in {204, 404}
                assert del_group.status_code in {204, 404}

        # 5. Capture restored snapshot and verify additions, removals and zero net drift.
        snap_restored = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
        assert snap_restored.status == "complete"
        assert snap_restored.assignment_count == snap_baseline.assignment_count

        add_report, saved_adds = compare_and_record_drift(
            repo, snap_baseline.snapshot_id, snap_drifted.snapshot_id
        )
        assert add_report.assignment_added_count == 4
        assert add_report.assignment_removed_count == 0
        assert len(saved_adds) == 5

        role_names = {r.id: r.name for r in snap_baseline.inventory.roles}
        added_sigs = {
            (
                ev.change_type,
                ev.username,
                ev.role_name,
                ev.group_name,
                ev.assignment_source,
                tuple(role_names[s] for s in ev.role_path) if ev.role_path else None,
            )
            for ev in add_report.events
        }
        assert added_sigs == {
            ("membership_added", "emma", None, "Human Resources", None, None),
            ("assignment_added", "emma", "finance-user", None, "direct", ("finance-user",)),
            (
                "assignment_added",
                "emma",
                "employee",
                None,
                "composite",
                ("finance-user", "employee"),
            ),
            ("assignment_added", "emma", "hr-manager", "Human Resources", "group", ("hr-manager",)),
            (
                "assignment_added",
                "emma",
                "employee",
                "Human Resources",
                "composite",
                ("hr-manager", "employee"),
            ),
        }

        # compare_with_previous skips snap_incomplete and compares snap_drifted -> snap_restored.
        restored_outcome = compare_with_previous(repo, snap_restored.snapshot_id, persist=True)
        assert restored_outcome is not None
        rem_report, saved_rems = restored_outcome
        assert rem_report.baseline_snapshot_id == snap_drifted.snapshot_id
        assert rem_report.current_snapshot_id == snap_restored.snapshot_id
        assert rem_report.assignment_removed_count == 4
        assert rem_report.assignment_added_count == 0
        assert len(saved_rems) == 5

        # Net drift between baseline and restored snapshot must be exactly zero.
        net_report = compute_drift(snap_baseline, snap_restored)
        assert net_report.has_drift is False
    finally:
        engine.dispose()

    # Verify zero laboratory credentials or JWTs exist in SQLite files.
    raw = bytearray()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            raw.extend(p.read_bytes())
    raw_bytes = bytes(raw)
    assert not _JWT_BYTES_PATTERN.search(raw_bytes)
    for secret in (
        credentials["admin_password"],
        credentials["inventory_secret"],
        *credentials["employee_passwords"].values(),
    ):
        assert secret.encode("utf-8") not in raw_bytes
