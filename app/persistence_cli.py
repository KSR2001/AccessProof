"""Browser-free CLI to persist a sanitized inventory snapshot and audit run into SQLite.

Receives ONLY sanitized Inventory and AuthorizationRun JSON over stdin — never passwords,
bearer tokens, refresh tokens, client secrets or raw HTTP headers/bodies.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from app.config import Settings
from app.drift import compare_with_previous
from app.findings import generate_and_save_findings
from app.inventory import Inventory
from app.persistence import (
    AuditRepository,
    Evidence,
    Observed,
    PersistenceError,
    RunIssueKind,
    Verdict,
    create_sqlite_engine,
)
from app.policy import ExpectedCase, Identifier

MAX_AUDIT_ENVELOPE_BYTES = 5_242_880


class _CasePayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    case: ExpectedCase
    observed: Observed
    verdict: Verdict
    evidence: Evidence
    http_status: int | None
    attempted: bool
    measured_at: datetime
    duration_ms: float


class _IssuePayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    identity: Identifier
    kind: RunIssueKind


class _RunPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    run_id: str
    started_at: datetime
    finished_at: datetime
    resource_url: str
    policy_version: Identifier
    policy_digest: str
    results: tuple[_CasePayload, ...]
    issues: tuple[_IssuePayload, ...]


class _AuditEnvelope(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    inventory: Inventory
    run: _RunPayload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Persist a sanitized AccessProof snapshot and audit run to local SQLite."
    )
    parser.add_argument(
        "--database-path",
        type=Path,
        default=None,
        help="Optional override path for local SQLite storage.",
    )
    args = parser.parse_args(argv)

    raw_stdin = sys.stdin.read(MAX_AUDIT_ENVELOPE_BYTES + 1)
    if len(raw_stdin.encode("utf-8")) > MAX_AUDIT_ENVELOPE_BYTES:
        print("Audit payload exceeds safety size limit", file=sys.stderr)
        return 1
    if not raw_stdin.strip():
        print("No sanitized audit payload supplied on stdin", file=sys.stderr)
        return 1

    try:
        envelope = _AuditEnvelope.model_validate_json(raw_stdin)
    except (ValidationError, ValueError):
        print("Invalid sanitized audit payload", file=sys.stderr)
        return 1

    db_path = args.database_path if args.database_path is not None else Settings().database_path
    engine = None
    try:
        engine = create_sqlite_engine(db_path)
        repo = AuditRepository(engine)
        repo.initialize()
        snapshot = repo.save_inventory_snapshot(envelope.inventory)
        stored_run = repo.save_audit_run(envelope.run, snapshot_id=snapshot.snapshot_id)
        saved_findings = generate_and_save_findings(repo, stored_run.run_id)
        drift_outcome = compare_with_previous(repo, snapshot.snapshot_id, persist=True)
        drift_count = len(drift_outcome[0].events) if drift_outcome is not None else 0
    except PersistenceError as error:
        print(str(error), file=sys.stderr)
        return 1
    finally:
        if engine is not None:
            engine.dispose()

    print(
        json.dumps(
            {
                "snapshot_id": snapshot.snapshot_id,
                "run_id": stored_run.run_id,
                "status": stored_run.status,
                "passed": stored_run.passed,
                "recorded_case_count": stored_run.recorded_case_count,
                "expected_case_count": stored_run.expected_case_count,
                "finding_count": len(saved_findings),
                "drift_event_count": drift_count,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
