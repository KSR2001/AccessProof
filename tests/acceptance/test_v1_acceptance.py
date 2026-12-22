"""Phase 17 V1.0 Definition-of-Done automated acceptance test suite.

Verifies every mandatory V1.0 release criterion end-to-end against the real deployed
local services (Keycloak, independent Resource API, AccessProof dashboard/app and SQLite):
  1. Deployed service liveness, security headers and real Keycloak inventory (5 users, 6 roles,
     5 groups, 15 direct/group/composite provenance paths).
  2. All 48 secure-baseline authorization tests (19 allowed, 21 authenticated 403 denials,
     8 anonymous 401 rejections).
  3. Invalid access tokens rejected (401) and infrastructure failures never counted as denials.
  4. Excessive IAM permissions, overly permissive API rule, incorrect API denial and
     direct/inherited permission drift detected with reproducible evidence + baseline restored.
  5. All five live dashboard views, historical run/snapshot navigation, HTMX partials and
     sanitized JSON/CSV exports faithfully reflect measured results with zero secrets.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import socket
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.dashboard import DASHBOARD_CSP
from app.findings import generate_and_save_findings
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine
from app.policy import BASELINE_IDENTITIES, OPERATIONS, load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from app.reporting import FINDINGS_CSV_COLUMNS, REPORT_SCHEMA_VERSION, RESULTS_CSV_COLUMNS
from scripts.demo_scenarios import (
    VerifiedPKCEAuthentication,
    execute_scenarios,
    restore_keycloak_baseline,
)
from scripts.keycloak_lab import (
    BASE_URL,
    INVENTORY,
    ISSUER,
    REALM,
    local_credentials,
    token,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1"
    or os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires deployed local Python services and provisioned Keycloak laboratory",
)

_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_JWT_BYTES_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

_EXPECTED_ALLOWED: dict[str, set[str]] = {
    "alice": {"directory.read", "hr.read", "hr.write"},
    "bob": {"directory.read", "finance.read", "finance.write"},
    "charlie": {"directory.read", "it.read", "it.deploy"},
    "david": {op.id for op in OPERATIONS},
    "emma": {"directory.read", "it.read"},
    "anonymous": set(),
}


def _app_url() -> str:
    return f"http://127.0.0.1:{int(os.environ.get('ACCESSPROOF_PORT', '8000'))}"


def _resource_url() -> str:
    return f"http://127.0.0.1:{int(os.environ.get('RESOURCE_API_PORT', '8001'))}"


def _all_local_secrets(credentials: dict) -> tuple[str, ...]:
    return (
        credentials["admin_password"],
        credentials["inventory_secret"],
        *credentials["employee_passwords"].values(),
    )


def _assert_text_secret_free(text: str, credentials: dict) -> None:
    assert not _JWT_PATTERN.search(text)
    assert "Bearer " not in text
    for secret in _all_local_secrets(credentials):
        assert secret not in text


def _assert_sqlite_secret_free(db_path: Path, credentials: dict) -> None:
    raw = bytearray()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            raw.extend(p.read_bytes())
    raw_bytes = bytes(raw)
    assert not _JWT_BYTES_PATTERN.search(raw_bytes)
    for secret in _all_local_secrets(credentials):
        assert secret.encode("utf-8") not in raw_bytes


def test_dod_01_deployed_services_and_real_keycloak_inventory() -> None:
    """Verify deployed liveness, security headers and 5-user / 6-role / 15-path inventory."""
    with httpx.Client(timeout=5, trust_env=False) as client:
        app_health = client.get(f"{_app_url()}/api/v1/health")
        assert app_health.status_code == 200
        assert app_health.json()["status"] == "ok"
        assert app_health.headers["x-content-type-options"] == "nosniff"
        assert app_health.headers["x-frame-options"] == "DENY"
        assert app_health.headers["referrer-policy"] == "no-referrer"

        api_health = client.get(f"{_resource_url()}/api/v1/health")
        assert api_health.status_code == 200
        assert api_health.json() == {"service": "accessproof-resource-api", "status": "ok"}
        assert api_health.headers["cache-control"] == "no-store"
        assert api_health.headers["x-content-type-options"] == "nosniff"
        assert api_health.headers["x-frame-options"] == "DENY"

        discovery = client.get(f"{BASE_URL}/realms/{REALM}/.well-known/openid-configuration")
        assert discovery.status_code == 200
        assert discovery.json()["issuer"] == ISSUER

    credentials = local_credentials()
    inv = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()

    assert {u.username for u in inv.identities} == {"alice", "bob", "charlie", "david", "emma"}
    business_roles = {
        "employee",
        "hr-manager",
        "finance-user",
        "developer",
        "intern",
        "administrator",
    }
    assert business_roles.issubset({r.name for r in inv.roles})
    assert {g.name for g in inv.groups} == {
        "Human Resources",
        "Finance",
        "Engineering",
        "Administration",
        "Interns",
    }

    all_assignments = [grant for user in inv.identities for grant in user.assignments]
    assert len(all_assignments) == 15
    assert sum(g.source == "direct" for g in all_assignments) == 1
    assert sum(g.source == "group" for g in all_assignments) == 4
    assert sum(g.source == "composite" for g in all_assignments) == 10


def test_dod_02_all_48_secure_baseline_authorization_cases_pass() -> None:
    """Verify exact 48-case matrix: 19 allowed, 21 authenticated 403 denials, 8 anonymous 401."""
    credentials = local_credentials()
    inv = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {k: SecretStr(v) for k, v in credentials["employee_passwords"].items()}

    run = AuthorizationEngine(
        VerifiedPKCEAuthentication(),
        AuthorizationSettings(resource_url=_resource_url()),
    ).run(load_policy(), inv, passwords)

    assert run.passed is True
    assert run.all_cases_attempted is True
    assert len(run.results) == 48
    assert run.issues == ()

    allowed = denied = anon_rejected = 0
    for result in run.results:
        identity = result.case.identity
        op_id = result.case.operation.id
        should_allow = op_id in _EXPECTED_ALLOWED[identity]
        assert result.case.expected == ("allow" if should_allow else "deny")
        assert result.verdict == "match"
        if should_allow:
            assert result.observed == "allowed" and result.http_status == 200
            allowed += 1
        elif identity == "anonymous":
            assert result.observed == "anonymous_rejected" and result.http_status == 401
            anon_rejected += 1
        else:
            assert result.observed == "denied" and result.http_status == 403
            denied += 1

    assert allowed == 19
    assert denied == 21
    assert anon_rejected == 8
    assert denied + anon_rejected == 29


def test_dod_03_invalid_tokens_rejected_and_infra_errors_never_count_as_denials(
    tmp_path: Path,
) -> None:
    """Verify live API rejects invalid tokens (401) and unreachable API yields error findings."""
    credentials = local_credentials()
    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as kc:
        inventory_jwt = token(
            kc,
            REALM,
            grant_type="client_credentials",
            client_id=INVENTORY,
            client_secret=credentials["inventory_secret"],
        )

    auth = VerifiedPKCEAuthentication()
    with auth.authenticate("alice", SecretStr(credentials["employee_passwords"]["alice"])) as sess:
        valid_jwt = sess.authorization_headers()["Authorization"].split(" ", 1)[1]
    parts = valid_jwt.split(".")
    flipped = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    tampered_jwt = f"{parts[0]}.{parts[1]}.{flipped}"

    with httpx.Client(base_url=_resource_url(), timeout=5, trust_env=False) as api:
        for headers in (
            {},
            {"Authorization": "Bearer not-a-jwt"},
            {"Authorization": f"Bearer {tampered_jwt}"},
            {"Authorization": f"Bearer {inventory_jwt}"},
            {"Authorization": "Bearer " + ("X" * 17_000)},
        ):
            resp = api.get("/resources/directory", headers=headers)
            assert resp.status_code == 401
            assert resp.headers["WWW-Authenticate"] == "Bearer"

    # Unreachable local port must produce 48 infrastructure_error cases & findings, never denials.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        unused_port = sock.getsockname()[1]

    inv = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {k: SecretStr(v) for k, v in credentials["employee_passwords"].items()}
    failed_run = AuthorizationEngine(
        VerifiedPKCEAuthentication(),
        AuthorizationSettings(resource_url=f"http://127.0.0.1:{unused_port}", timeout_seconds=1.5),
    ).run(load_policy(), inv, passwords)

    assert failed_run.passed is False
    assert len(failed_run.results) == 48
    assert all(
        r.observed == "infrastructure_error" and r.verdict == "error" for r in failed_run.results
    )

    db_path = tmp_path / "infra_acceptance.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        stored = repo.save_audit_run(failed_run)
        assert stored.status == "failed" and stored.passed is False
        findings = generate_and_save_findings(repo, stored.run_id)
        assert len(findings) == 48
        assert all(f.finding_type == "infrastructure_error" for f in findings)
    finally:
        engine.dispose()
    _assert_sqlite_secret_free(db_path, credentials)


def test_dod_04_and_05_discrepancies_drift_dashboard_history_and_secret_free_exports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify full V1.0 lifecycle: discrepancies, drift, dashboard, history, exports & restore."""
    credentials = local_credentials()
    db_path = tmp_path / "v1_acceptance.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        outcomes = execute_scenarios(repo, VerifiedPKCEAuthentication(), credentials)
        by_name = {item.scenario: item for item in outcomes}

        # Mandatory scenario outcomes
        assert by_name["baseline"].passed is True
        assert by_name["excessive-iam"].unexpected_allow == 2
        assert by_name["excessive-iam"].drift_added_count == 2
        assert by_name["excessive-iam"].drift_removed_count == 2
        assert by_name["api-over-permissive"].unexpected_allow == 3
        assert by_name["api-over-permissive"].drift_added_count == 0
        assert by_name["api-incorrect-deny"].unexpected_deny == 1
        assert by_name["api-incorrect-deny"].drift_added_count == 0
        assert by_name["permission-drift"].drift_added_count == 5
        assert by_name["permission-drift"].drift_removed_count == 5
        assert all(item.restored_baseline_verified for item in outcomes)

        runs = repo.list_audit_runs(limit=25)
        snapshots = repo.list_snapshots(complete_only=True, limit=25)
        assert len(runs) >= 5
        assert len(snapshots) >= 6

        excessive_run_id = by_name["excessive-iam"].run_id
        baseline_run_id = by_name["baseline"].run_id
        assert excessive_run_id is not None and baseline_run_id is not None
    finally:
        engine.dispose()

    # Exercise all 5 dashboard views, HTMX partials, history switching and downloads on this DB.
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    with TestClient(create_app()) as client:
        # 1. Overview & summary partial
        overview = client.get("/dashboard")
        assert overview.status_code == 200
        assert overview.headers["content-security-policy"] == DASHBOARD_CSP
        assert "Baseline Verified" in overview.text
        _assert_text_secret_free(overview.text, credentials)

        # 2. Inventory & provenance
        inv_page = client.get("/dashboard/inventory")
        assert inv_page.status_code == 200
        for name in ("alice", "bob", "charlie", "david", "emma"):
            assert name in inv_page.text
        assert "1 direct · 4 group · 10 composite" in inv_page.text
        _assert_text_secret_free(inv_page.text, credentials)

        # 3. Access matrix + historical switch to excessive-iam run + cell detail
        cell_params = {
            "run_id": excessive_run_id,
            "identity": "emma",
            "operation_id": "finance.write",
        }
        matrix_disc = client.get("/dashboard/matrix", params=cell_params)
        assert matrix_disc.status_code == 200
        assert "LEAK · 200" in matrix_disc.text
        _assert_text_secret_free(matrix_disc.text, credentials)

        cell_partial = client.get("/dashboard/partials/matrix/cell", params=cell_params)
        assert cell_partial.status_code == 200
        assert "POST /resources/finance/transactions" in cell_partial.text
        assert "unexpected_allow" in cell_partial.text

        matrix_base = client.get("/dashboard/partials/matrix", params={"run_id": baseline_run_id})
        assert matrix_base.status_code == 200
        assert "48 / 48 Expectations Matched" in matrix_base.text

        # 4. Permission drift view
        drift_page = client.get("/dashboard/drift")
        assert drift_page.status_code == 200
        assert "Snapshot History Timeline" in drift_page.text
        _assert_text_secret_free(drift_page.text, credentials)

        # 5. Findings view + severity filter + matrix/snapshot deep-links
        findings_page = client.get("/dashboard/findings", params={"run_id": excessive_run_id})
        assert findings_page.status_code == 200
        assert "Excessive Access" in findings_page.text
        assert "finance-user (direct)" in findings_page.text
        assert "Inspect in Access Matrix" in findings_page.text
        assert "Inspect Snapshot Provenance" in findings_page.text
        _assert_text_secret_free(findings_page.text, credentials)

        crit_partial = client.get(
            "/dashboard/partials/findings",
            params={"run_id": excessive_run_id, "severity": "critical"},
        )
        assert crit_partial.status_code == 200
        assert "1 displayed of 2" in crit_partial.text

        # 6. Sanitized JSON & CSV exports for both discrepancy and clean baseline runs
        disc_json = client.get("/dashboard/exports/audit.json", params={"run_id": excessive_run_id})
        assert disc_json.status_code == 200
        assert disc_json.headers["content-security-policy"] == "default-src 'none'"
        assert disc_json.headers["content-disposition"].startswith("attachment; filename=")
        _assert_text_secret_free(disc_json.text, credentials)
        doc = json.loads(disc_json.text)
        assert doc["schema_version"] == REPORT_SCHEMA_VERSION
        assert doc["summary"]["unexpected_allow"] == 2
        assert doc["summary"]["finding_count"] == 2
        assert len(doc["results"]) == 48

        disc_fcsv = client.get(
            "/dashboard/exports/findings.csv", params={"run_id": excessive_run_id}
        )
        assert disc_fcsv.status_code == 200
        _assert_text_secret_free(disc_fcsv.text, credentials)
        frows = list(csv.reader(io.StringIO(disc_fcsv.text)))
        assert tuple(frows[0]) == FINDINGS_CSV_COLUMNS
        assert len(frows) == 3  # header + 2 findings

        base_rcsv = client.get("/dashboard/exports/results.csv", params={"run_id": baseline_run_id})
        assert base_rcsv.status_code == 200
        _assert_text_secret_free(base_rcsv.text, credentials)
        rrows = list(csv.reader(io.StringIO(base_rcsv.text)))
        assert tuple(rrows[0]) == RESULTS_CSV_COLUMNS
        assert len(rrows) == 49  # header + 48 cases
        assert {row[2] for row in rrows[1:]} == set(BASELINE_IDENTITIES)

    # Confirm zero secrets in SQLite and exact baseline restored in Keycloak.
    _assert_sqlite_secret_free(db_path, credentials)
    restore_keycloak_baseline(credentials)
