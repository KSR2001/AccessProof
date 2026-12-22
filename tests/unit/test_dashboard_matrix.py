"""Unit tests for Phase 12 Access Matrix, Audit History, Cell Evidence and Persistence CLI."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.dashboard import DASHBOARD_CSP
from app.dashboard_matrix import load_matrix_view
from app.main import create_app
from app.persistence import AuditRepository, create_sqlite_engine
from app.persistence_cli import main as persistence_cli_main
from app.policy import BASELINE_IDENTITIES, OPERATIONS
from tests.unit.test_authorization_engine import Authentication, baseline_response
from tests.unit.test_persistence import rich_inventory, sample_run


def _client_for_db(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> TestClient:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    return TestClient(create_app())


def test_matrix_empty_state_does_not_create_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "missing_matrix.sqlite3"
    with _client_for_db(monkeypatch, missing) as client:
        page = client.get("/dashboard/matrix")
        assert page.status_code == 200
        assert page.headers["content-security-policy"] == DASHBOARD_CSP
        assert "No persisted authorization audit runs yet" in page.text
        assert "make audit" in page.text

        partial = client.get("/dashboard/partials/matrix")
        assert partial.status_code == 200
        assert "No persisted authorization audit runs yet" in partial.text
    assert not missing.exists()


def test_matrix_corrupt_database_returns_sanitized_503(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    corrupt = tmp_path / "secret-dir-marker" / "broken.sqlite3"
    corrupt.parent.mkdir(parents=True)
    corrupt.write_bytes(b"corrupt-sqlite-bytes")

    with _client_for_db(monkeypatch, corrupt) as client:
        for path in (
            "/dashboard/matrix",
            "/dashboard/partials/matrix",
            "/dashboard/partials/matrix/cell?run_id=r1&identity=alice&operation_id=directory.read",
        ):
            resp = client.get(path)
            assert resp.status_code == 503
            assert resp.headers["content-security-policy"] == DASHBOARD_CSP
            assert "secret-dir-marker" not in resp.text
            assert "Traceback" not in resp.text


def test_matrix_reconciles_all_48_baseline_cells_and_cell_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "baseline_matrix.sqlite3"
    run = sample_run()
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory())
        repo.save_audit_run(run, snapshot_id=snap.snapshot_id)
    finally:
        engine.dispose()

    view = load_matrix_view(db_path)
    assert view.state == "populated"
    assert view.counts.total_recorded == 48
    assert view.counts.matches == 48
    assert view.counts.allowed_matches == 19
    assert view.counts.denied_matches == 21
    assert view.counts.anonymous_matches == 8
    assert view.counts.unexpected_allows == 0
    assert view.counts.unexpected_denies == 0
    assert view.counts.errors == 0
    assert view.counts.missing_cells == 0
    assert len(view.rows) == len(BASELINE_IDENTITIES) == 6
    assert all(len(row.cells) == len(OPERATIONS) == 8 for row in view.rows)

    # Reconcile every single cell against stored results.
    stored_by_pair = {(r.case.identity, r.case.operation.id): r for r in run.results}
    for row in view.rows:
        for cell in row.cells:
            stored = stored_by_pair[(cell.identity, cell.operation_id)]
            assert cell.recorded is True
            assert cell.expected == stored.case.expected
            assert cell.observed == stored.observed
            assert cell.verdict == stored.verdict
            assert cell.http_status == stored.http_status
            assert cell.evidence == stored.evidence

    with _client_for_db(monkeypatch, db_path) as client:
        page = client.get("/dashboard/matrix")
        assert page.status_code == 200
        assert page.headers["content-security-policy"] == DASHBOARD_CSP
        assert "Audit Passed — 48 / 48 Expectations Matched" in page.text
        assert page.text.count("ALLOW · 200") >= 19
        assert page.text.count("DENY · 403") >= 21
        assert page.text.count("ANON · 401") >= 8
        assert "synthetic-test-password" not in page.text
        assert "Bearer " not in page.text

        # Inspect an authenticated cell via HTMX partial.
        auth_cell = client.get(
            "/dashboard/partials/matrix/cell",
            params={"run_id": run.run_id, "identity": "alice", "operation_id": "hr.write"},
        )
        assert auth_cell.status_code == 200
        assert "POST /resources/hr/records" in auth_cell.text
        assert "success_contract" in auth_cell.text
        assert "id-alice" in auth_cell.text

        # Inspect an anonymous cell — must clearly show no provider ID and 401 rejection.
        anon_cell = client.get(
            "/dashboard/partials/matrix/cell",
            params={
                "run_id": run.run_id,
                "identity": "anonymous",
                "operation_id": "directory.read",
            },
        )
        assert anon_cell.status_code == 200
        assert "Anonymous — no provider ID" in anon_cell.text
        assert "anonymous_rejection" in anon_cell.text
        assert "401" in anon_cell.text

        # Unknown run or invalid cell returns 404 cleanly.
        assert client.get("/dashboard/matrix", params={"run_id": "no-such-run"}).status_code == 404
        assert (
            client.get(
                "/dashboard/partials/matrix/cell",
                params={"run_id": run.run_id, "identity": "alice", "operation_id": "bad.op"},
            ).status_code
            == 404
        )


def test_matrix_distinguishes_discrepancies_infra_errors_incomplete_and_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "history_states.sqlite3"
    t1 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC)
    t3 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    t4 = datetime(2026, 12, 22, 13, 0, 0, tzinfo=UTC)

    # 1. Discrepancy run: alice/finance.read unexpected_allow, alice/hr.read unexpected_deny.
    def discrepancy_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/finance/reports" and "alice" in request.headers.get(
            "authorization", ""
        ):
            return httpx.Response(200, json={"operation": "finance.read", "data": {"leak": True}})
        if request.url.path == "/resources/hr/records" and request.method == "GET":
            return httpx.Response(403, json={"detail": "Insufficient permissions"})
        return baseline_response(request)

    disc_run = sample_run(handler=discrepancy_handler).model_copy(
        update={"run_id": "run-discrepancy", "started_at": t1, "finished_at": t1}
    )
    # 2. Infrastructure error run (503).
    infra_run = sample_run(handler=lambda _r: httpx.Response(503, text="down")).model_copy(
        update={"run_id": "run-infra", "started_at": t2, "finished_at": t2}
    )
    # 3. Login failure run (alice not_executed + session_failed).
    login_fail_run = sample_run(auth=Authentication(failure="alice")).model_copy(
        update={"run_id": "run-login-fail", "started_at": t3, "finished_at": t3}
    )

    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.save_audit_run(disc_run)
        repo.save_audit_run(infra_run)
        repo.save_audit_run(login_fail_run)
        # 4. Partial interrupted run (only 10 of 48 cases recorded, in_progress).
        started = repo.start_audit_run(
            run_id="run-partial",
            started_at=t4,
            resource_url=disc_run.resource_url,
            policy_version=disc_run.policy_version,
            policy_digest=disc_run.policy_digest,
        )
        for idx in range(10):
            repo.record_case_result(started.run_id, idx, disc_run.results[idx])
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        # Latest run is run-partial (10 recorded, 38 MISSING).
        latest = client.get("/dashboard/matrix")
        assert latest.status_code == 200
        assert "In-Progress Audit Run — 10 / 48 Recorded (38 Missing)" in latest.text
        assert "MISSING" in latest.text

        # History selection: switch to run-discrepancy with discrepancies filter.
        disc = client.get(
            "/dashboard/partials/matrix",
            params={"run_id": "run-discrepancy", "verdict": "discrepancies"},
        )
        assert disc.status_code == 200
        assert "LEAK · 200" in disc.text
        assert "BLOCKED · 403" in disc.text
        assert "is-dimmed" in disc.text

        # History selection: switch to run-infra -> INFRA ERR · 503 (never DENY).
        infra = client.get("/dashboard/partials/matrix", params={"run_id": "run-infra"})
        assert infra.status_code == 200
        assert "INFRA ERR · 503" in infra.text
        assert "Failed Audit Run" in infra.text

        # History selection: switch to run-login-fail -> NOT RUN + session_failed issue table.
        login_fail = client.get("/dashboard/partials/matrix", params={"run_id": "run-login-fail"})
        assert login_fail.status_code == 200
        assert "NOT RUN" in login_fail.text
        assert "session_failed" in login_fail.text
        assert "Recorded Session &amp; Cleanup Issues" in login_fail.text


def test_matrix_escapes_xss_in_run_id_and_policy_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "xss_matrix.sqlite3"
    xss_run_id = '<script>alert("matrix")</script>'
    run = sample_run().model_copy(update={"run_id": xss_run_id})
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.save_audit_run(run)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        resp = client.get("/dashboard/matrix")
        assert resp.status_code == 200
        assert xss_run_id not in resp.text
        assert "&lt;script&gt;alert(&#34;matrix&#34;)&lt;/script&gt;" in resp.text


def test_persistence_cli_persists_sanitized_envelope_and_rejects_bad_input(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli_persist.sqlite3"
    inv = rich_inventory()
    run = sample_run()
    envelope = json.dumps(
        {
            "inventory": json.loads(inv.model_dump_json()),
            "run": json.loads(run.model_dump_json()),
        }
    )

    monkeypatch.setattr("sys.stdin", io.StringIO(envelope))
    code = persistence_cli_main(["--database-path", str(db_path)])
    captured = capsys.readouterr()
    assert code == 0
    out = json.loads(captured.out)
    assert out["run_id"] == run.run_id
    assert out["status"] == "completed"
    assert out["passed"] is True
    assert out["recorded_case_count"] == 48

    # Reject malformed or extra-field input without echoing submitted payload.
    monkeypatch.setattr("sys.stdin", io.StringIO('{"secret": "private-cli-marker"}'))
    bad_code = persistence_cli_main(["--database-path", str(db_path)])
    bad_out = capsys.readouterr()
    assert bad_code == 1
    assert "private-cli-marker" not in bad_out.err
    assert "private-cli-marker" not in bad_out.out
