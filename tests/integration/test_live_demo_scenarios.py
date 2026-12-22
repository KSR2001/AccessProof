"""Opt-in live integration suite for Phase 15 controlled cybersecurity demonstration scenarios.

Executes all five controlled scenarios strictly against the isolated local IAM laboratory
(127.0.0.1), verifies every expected discrepancy, finding, drift event and sanitized export,
confirms zero credential/JWT leakage in SQLite, and guarantees full baseline restoration.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from app.persistence import AuditRepository, create_sqlite_engine
from scripts.demo_scenarios import (
    VerifiedPKCEAuthentication,
    execute_scenarios,
)
from scripts.keycloak_lab import local_credentials

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1"
    or os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires deployed Python services and provisioned local Keycloak laboratory",
)

_JWT_BYTES_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def test_all_five_controlled_cybersecurity_scenarios_and_baseline_restoration(
    tmp_path: Path,
) -> None:
    credentials = local_credentials()
    db_path = tmp_path / "phase15_live_scenarios.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        auth = VerifiedPKCEAuthentication()
        outcomes = execute_scenarios(repo, auth, credentials)
        by_name = {item.scenario: item for item in outcomes}

        # 1. Clean baseline
        base = by_name["baseline"]
        assert base.passed is True
        assert base.recorded_cases == 48
        assert base.unexpected_allow == 0
        assert base.unexpected_deny == 0
        assert base.errors == 0
        assert base.finding_count == 0
        assert base.export_findings_csv_rows == 0
        assert base.export_results_csv_rows == 48
        assert base.restored_baseline_verified is True

        # 2. Excessive IAM permission (direct finance-user granted to emma)
        excessive = by_name["excessive-iam"]
        assert excessive.passed is False
        assert excessive.recorded_cases == 48
        assert excessive.unexpected_allow == 2
        assert excessive.unexpected_deny == 0
        assert excessive.errors == 0
        assert excessive.finding_count == 2
        assert excessive.drift_added_count == 2
        assert excessive.drift_removed_count == 2
        assert excessive.export_findings_csv_rows == 2
        assert excessive.restored_baseline_verified is True
        assert excessive.run_id is not None
        excessive_findings = repo.list_findings(excessive.run_id)
        excessive_sigs = {
            (f.identity, f.operation_id, f.finding_type, f.severity) for f in excessive_findings
        }
        assert excessive_sigs == {
            ("emma", "finance.read", "unexpected_allow", "high"),
            ("emma", "finance.write", "unexpected_allow", "critical"),
        }
        assert all("finance-user (direct)" in f.explanation for f in excessive_findings)

        # 3. Overly permissive API rule (finance.read accepts employee; Keycloak clean)
        over_perm = by_name["api-over-permissive"]
        assert over_perm.passed is False
        assert over_perm.recorded_cases == 48
        assert over_perm.unexpected_allow == 3
        assert over_perm.unexpected_deny == 0
        assert over_perm.errors == 0
        assert over_perm.finding_count == 3
        assert over_perm.drift_added_count == 0
        assert over_perm.drift_removed_count == 0
        assert over_perm.export_findings_csv_rows == 3
        assert over_perm.restored_baseline_verified is True
        assert over_perm.run_id is not None
        over_findings = repo.list_findings(over_perm.run_id)
        over_sigs = {
            (f.identity, f.operation_id, f.finding_type, f.severity) for f in over_findings
        }
        assert over_sigs == {
            ("alice", "finance.read", "unexpected_allow", "high"),
            ("charlie", "finance.read", "unexpected_allow", "high"),
            ("emma", "finance.read", "unexpected_allow", "high"),
        }

        # 4. Incorrect API denial (hr.read requires administrator; Keycloak clean)
        inc_deny = by_name["api-incorrect-deny"]
        assert inc_deny.passed is False
        assert inc_deny.recorded_cases == 48
        assert inc_deny.unexpected_allow == 0
        assert inc_deny.unexpected_deny == 1
        assert inc_deny.errors == 0
        assert inc_deny.finding_count == 1
        assert inc_deny.drift_added_count == 0
        assert inc_deny.drift_removed_count == 0
        assert inc_deny.export_findings_csv_rows == 1
        assert inc_deny.restored_baseline_verified is True
        assert inc_deny.run_id is not None
        deny_findings = repo.list_findings(inc_deny.run_id)
        assert len(deny_findings) == 1
        assert deny_findings[0].identity == "alice"
        assert deny_findings[0].operation_id == "hr.read"
        assert deny_findings[0].finding_type == "unexpected_deny"
        assert deny_findings[0].severity == "medium"
        assert "hr-manager (group: Human Resources)" in deny_findings[0].explanation

        # 5. Permission addition & removal across snapshots (direct + group + composite)
        drift = by_name["permission-drift"]
        assert drift.passed is True
        assert drift.drift_added_count == 5
        assert drift.drift_removed_count == 5
        assert drift.finding_count == 0
        assert drift.restored_baseline_verified is True
    finally:
        engine.dispose()

    # Verify zero local credentials or JWTs exist anywhere in the SQLite files.
    raw = bytearray()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            raw.extend(candidate.read_bytes())
    raw_bytes = bytes(raw)
    assert not _JWT_BYTES_PATTERN.search(raw_bytes)
    for secret in (
        credentials["admin_password"],
        credentials["inventory_secret"],
        *credentials["employee_passwords"].values(),
    ):
        assert secret.encode("utf-8") not in raw_bytes
