"""Opt-in live Docker smoke checks for the Phase 10 Dashboard Foundation."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import httpx
import pytest

from app.dashboard import DASHBOARD_CSP

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1",
    reason="requires the running local Docker AccessProof application service",
)


def _app_base_url() -> str:
    port = int(os.environ.get("ACCESSPROOF_PORT", "8000"))
    return f"http://127.0.0.1:{port}"


def test_deployed_dashboard_routes_and_local_assets() -> None:
    with httpx.Client(base_url=_app_base_url(), timeout=5, trust_env=False) as client:
        # Browser Accept on / redirects to /dashboard; JSON caller still gets JSON.
        redirect = client.get(
            "/", headers={"Accept": "text/html,application/xhtml+xml"}, follow_redirects=False
        )
        assert redirect.status_code == 303
        assert redirect.headers["location"] == "/dashboard"

        for path in (
            "/dashboard",
            "/dashboard/partials/summary",
            "/dashboard/inventory",
            "/dashboard/matrix",
            "/dashboard/drift",
            "/dashboard/findings",
        ):
            response = client.get(path)
            assert response.status_code == 200, f"Unexpected status for {path}"
            assert response.headers["content-security-policy"] == DASHBOARD_CSP
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert not re.search(r'<script[^>]+src="https?://', response.text, re.IGNORECASE)
            assert not re.search(r'<link[^>]+href="https?://', response.text, re.IGNORECASE)

        for asset in (
            "/static/css/dashboard.css",
            "/static/js/dashboard.js",
            "/static/vendor/htmx.min.js",
            "/static/vendor/chart.umd.min.js",
        ):
            asset_resp = client.get(asset)
            assert asset_resp.status_code == 200
            assert len(asset_resp.content) > 200


def test_deployed_container_dashboard_renders_populated_and_corrupt_db_states() -> None:
    """Verify inside accessproof-app container that dashboard reads volume SQLite cleanly."""
    temp_db = "/var/lib/accessproof/phase10_dashboard_smoke.sqlite3"
    probe = f"""
import os
from datetime import UTC, datetime
from pathlib import Path
from fastapi.testclient import TestClient
from app.inventory import Inventory
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine

db = Path({temp_db!r})
try:
    os.environ["ACCESSPROOF_DATABASE_PATH"] = str(db)
    # 1. Missing DB -> explicit empty state (200).
    with TestClient(create_app()) as client:
        r_empty = client.get("/dashboard")
        assert r_empty.status_code == 200
        assert "Explicit Empty State" in r_empty.text

    # 2. Populated snapshot DB -> populated state (200).
    engine = create_sqlite_engine(db)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        inv = Inventory(
            provider="keycloak", realm="container-ui", identities=(), roles=(), groups=()
        )
        repo.save_inventory_snapshot(
            inv,
            captured_at=datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC),
        )
    finally:
        engine.dispose()

    with TestClient(create_app()) as client:
        r_pop = client.get("/dashboard")
        assert r_pop.status_code == 200
        assert "container-ui" in r_pop.text

    # 3. Corrupt DB -> sanitized 503 error state.
    db.write_bytes(b"corrupt-marker")
    with TestClient(create_app()) as client:
        r_err = client.get("/dashboard")
        assert r_err.status_code == 503
        assert "Persisted Audit Database Unavailable" in r_err.text
        assert "phase10_dashboard_smoke" not in r_err.text
finally:
    for suffix in ("", "-wal", "-shm"):
        p = Path({temp_db!r} + suffix)
        if p.exists():
            p.unlink()
"""
    root = Path(__file__).resolve().parents[2]
    subprocess.run(
        ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", probe],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires the provisioned local Keycloak laboratory",
)
def test_deployed_inventory_ui_reconciles_with_real_keycloak_inventory() -> None:
    """Reconcile Phase 11 dashboard inventory views against real live Keycloak inventory."""
    from pydantic import SecretStr

    from app.providers.keycloak import KeycloakConnector, KeycloakSettings
    from scripts.keycloak_lab import BASE_URL, INVENTORY, REALM, local_credentials

    live_inv = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(local_credentials()["inventory_secret"]),
    ).collect()

    temp_db = "/var/lib/accessproof/phase11_inventory_ui_smoke.sqlite3"
    probe = f"""
import os, sys
from pathlib import Path
from fastapi.testclient import TestClient
from app.inventory import Inventory
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine

inv = Inventory.model_validate_json(sys.stdin.read())
db = Path({temp_db!r})
try:
    engine = create_sqlite_engine(db)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.save_inventory_snapshot(inv)
    finally:
        engine.dispose()

    os.environ["ACCESSPROOF_DATABASE_PATH"] = str(db)
    with TestClient(create_app()) as client:
        identities = client.get("/dashboard/inventory")
        assert identities.status_code == 200
        for name in ("alice", "bob", "charlie", "david", "emma"):
            assert name in identities.text
        assert "6 business · 3 built-in" in identities.text
        assert "1 direct · 4 group · 10 composite" in identities.text
        assert "administrator -&gt; hr-manager -&gt; employee" in identities.text

        roles = client.get("/dashboard/inventory", params={{"tab": "roles"}})
        assert roles.status_code == 200
        for role_name in (
            "employee",
            "hr-manager",
            "finance-user",
            "developer",
            "intern",
            "administrator",
        ):
            assert role_name in roles.text

        groups = client.get("/dashboard/inventory", params={{"tab": "groups"}})
        assert groups.status_code == 200
        for group_name in (
            "Human Resources",
            "Finance",
            "Engineering",
            "Administration",
            "Interns",
        ):
            assert group_name in groups.text

        partial = client.get(
            "/dashboard/partials/inventory", params={{"source": "direct"}}
        )
        assert partial.status_code == 200
        assert "david" in partial.text
        assert "Identity alice" not in partial.text
finally:
    for suffix in ("", "-wal", "-shm"):
        p = Path({temp_db!r} + suffix)
        if p.exists():
            p.unlink()
"""
    root = Path(__file__).resolve().parents[2]
    subprocess.run(
        ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", probe],
        cwd=root,
        input=live_inv.model_dump_json(),
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires the provisioned local Keycloak laboratory",
)
def test_deployed_matrix_ui_reconciles_all_48_real_cells_and_history() -> None:
    """Persist real 48-case audit via app.persistence_cli and reconcile all 48 matrix cells."""
    import json

    from pydantic import SecretStr

    from app.authorization import AuthorizationEngine, AuthorizationSettings
    from app.policy import load_policy
    from app.providers.keycloak import KeycloakConnector, KeycloakSettings
    from scripts.keycloak_lab import BASE_URL, INVENTORY, REALM, local_credentials
    from tests.integration.test_core_pipeline import _VerifiedPKCEProvider

    credentials = local_credentials()
    inventory = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {
        name: SecretStr(value) for name, value in credentials["employee_passwords"].items()
    }
    resource_port = int(os.environ.get("RESOURCE_API_PORT", "8001"))
    run1 = AuthorizationEngine(
        _VerifiedPKCEProvider(),
        AuthorizationSettings(resource_url=f"http://127.0.0.1:{resource_port}"),
    ).run(load_policy(), inventory, passwords)
    assert run1.passed and len(run1.results) == 48

    # Second run to verify historical run switching without doubling Keycloak calls.
    run2 = run1.model_copy(update={"run_id": f"{run1.run_id[:28]}-hist2"})

    temp_db = "/var/lib/accessproof/phase12_matrix_ui_smoke.sqlite3"
    root = Path(__file__).resolve().parents[2]
    try:
        for current_run in (run1, run2):
            envelope = json.dumps(
                {
                    "inventory": json.loads(inventory.model_dump_json()),
                    "run": json.loads(current_run.model_dump_json()),
                }
            )
            persisted = subprocess.run(
                [
                    "docker",
                    "compose",
                    "exec",
                    "-T",
                    "accessproof-app",
                    "python",
                    "-m",
                    "app.persistence_cli",
                    "--database-path",
                    temp_db,
                ],
                cwd=root,
                input=envelope,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            summary = json.loads(persisted.stdout.strip())
            assert summary["passed"] is True
            assert summary["recorded_case_count"] == 48

        probe = f"""
import os
from pathlib import Path
from fastapi.testclient import TestClient
from app.dashboard_matrix import load_matrix_view
from app.main import create_app

db = Path({temp_db!r})
os.environ["ACCESSPROOF_DATABASE_PATH"] = str(db)

view = load_matrix_view(db, run_id={run1.run_id!r})
assert view.state == "populated"
assert view.counts.total_recorded == 48
assert view.counts.allowed_matches == 19
assert view.counts.denied_matches == 21
assert view.counts.anonymous_matches == 8
assert len(view.available_runs) == 2

with TestClient(create_app()) as client:
    page = client.get("/dashboard/matrix")
    assert page.status_code == 200
    assert "Audit Passed — 48 / 48 Expectations Matched" in page.text
    assert {run1.run_id!r} in page.text
    assert {run2.run_id!r} in page.text

    # History selection back to run1
    hist = client.get("/dashboard/partials/matrix", params={{"run_id": {run1.run_id!r}}})
    assert hist.status_code == 200
    assert {run1.run_id!r} in hist.text

    # Cell evidence detail for authenticated and anonymous cases
    cell_ok = client.get(
        "/dashboard/partials/matrix/cell",
        params={{"run_id": {run1.run_id!r}, "identity": "david", "operation_id": "admin.read"}},
    )
    assert cell_ok.status_code == 200
    assert "GET /resources/admin/settings" in cell_ok.text
    assert "success_contract" in cell_ok.text

    cell_anon = client.get(
        "/dashboard/partials/matrix/cell",
        params={{"run_id": {run1.run_id!r}, "identity": "anonymous", "operation_id": "hr.read"}},
    )
    assert cell_anon.status_code == 200
    assert "Anonymous — no provider ID" in cell_anon.text
    assert "anonymous_rejection" in cell_anon.text

    # Phase 13 drift view compares the two persisted complete snapshots -> zero drift.
    drift_page = client.get("/dashboard/drift")
    assert drift_page.status_code == 200
    assert "No Permission Drift Detected" in drift_page.text
    drift_partial = client.get("/dashboard/partials/drift")
    assert drift_partial.status_code == 200
    assert "No Permission Drift Detected" in drift_partial.text

    # Phase 14 findings view & sanitized JSON/CSV exports reconcile with the 48-case baseline.
    import csv, io
    findings_page = client.get("/dashboard/findings", params={{"run_id": {run1.run_id!r}}})
    assert findings_page.status_code == 200
    assert "No Security Findings" in findings_page.text
    findings_partial = client.get(
        "/dashboard/partials/findings", params={{"run_id": {run1.run_id!r}}}
    )
    assert findings_partial.status_code == 200

    audit_json = client.get("/dashboard/exports/audit.json", params={{"run_id": {run1.run_id!r}}})
    assert audit_json.status_code == 200
    assert audit_json.headers["content-security-policy"] == "default-src 'none'"
    report = audit_json.json()
    assert report["schema_version"] == "1.0"
    assert report["summary"]["matches"] == 48
    assert report["summary"]["allowed_matches"] == 19
    assert report["summary"]["denied_matches"] == 21
    assert report["summary"]["anonymous_matches"] == 8
    assert report["summary"]["finding_count"] == 0
    assert "Bearer " not in audit_json.text
    assert "eyJ" not in audit_json.text

    fcsv = client.get("/dashboard/exports/findings.csv", params={{"run_id": {run1.run_id!r}}})
    assert fcsv.status_code == 200
    assert len(list(csv.reader(io.StringIO(fcsv.text)))) == 1

    rcsv = client.get("/dashboard/exports/results.csv", params={{"run_id": {run1.run_id!r}}})
    assert rcsv.status_code == 200
    assert len(list(csv.reader(io.StringIO(rcsv.text)))) == 49
    assert "Bearer " not in rcsv.text
    assert "eyJ" not in rcsv.text
"""
        subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", probe],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        cleanup = f"""
from pathlib import Path
for suffix in ("", "-wal", "-shm"):
    p = Path({temp_db!r} + suffix)
    if p.exists():
        p.unlink()
"""
        subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", cleanup],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
