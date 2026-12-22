"""Unit tests for Phase 14 Security Findings Engine, Report Exports and Findings UI."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.dashboard import DASHBOARD_CSP
from app.findings import FindingsError, generate_and_save_findings, generate_findings
from app.main import create_app
from app.persistence import (
    AuditRepository,
    FindingInput,
    create_sqlite_engine,
)
from app.persistence_cli import main as persistence_cli_main
from app.reporting import (
    FINDINGS_CSV_COLUMNS,
    REPORT_SCHEMA_VERSION,
    RESULTS_CSV_COLUMNS,
    ReportExportError,
    assert_secret_free_export,
    export_audit_report_json,
    export_findings_csv,
    export_results_csv,
    safe_export_filename,
    sanitize_csv_cell,
)
from tests.unit.test_authorization_engine import Authentication, baseline_response
from tests.unit.test_persistence import rich_inventory, sample_run


def _client_for_db(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> TestClient:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    return TestClient(create_app())


def _parse_csv(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text)))


def test_clean_baseline_generates_zero_findings_and_exports_valid_json_and_csv(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "baseline.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory())
        stored_run = repo.save_audit_run(sample_run(), snapshot_id=snap.snapshot_id)

        findings = generate_and_save_findings(repo, stored_run.run_id)
        assert findings == ()
        assert repo.list_findings(stored_run.run_id) == ()

        report_text = export_audit_report_json(
            repo,
            stored_run.run_id,
            generated_at=datetime(2026, 12, 22, 15, 0, 0, tzinfo=UTC),
        )
        report = json.loads(report_text)
        assert report["schema_version"] == REPORT_SCHEMA_VERSION
        assert report["generated_at"] == "2026-12-22T15:00:00Z"
        assert report["project"]["sanitized"] is True
        assert report["run"]["run_id"] == stored_run.run_id
        assert report["run"]["passed"] is True
        assert report["summary"]["total_results"] == 48
        assert report["summary"]["matches"] == 48
        assert report["summary"]["allowed_matches"] == 19
        assert report["summary"]["denied_matches"] == 21
        assert report["summary"]["anonymous_matches"] == 8
        assert report["summary"]["finding_count"] == 0
        assert report["findings"] == []
        assert len(report["results"]) == 48
        assert report["snapshot"]["snapshot_id"] == snap.snapshot_id

        findings_csv = _parse_csv(export_findings_csv(repo, stored_run.run_id))
        assert tuple(findings_csv[0]) == FINDINGS_CSV_COLUMNS
        assert len(findings_csv) == 1

        results_csv = _parse_csv(export_results_csv(repo, stored_run.run_id))
        assert tuple(results_csv[0]) == RESULTS_CSV_COLUMNS
        assert len(results_csv) == 49
        assert all("Bearer " not in ",".join(row) for row in results_csv)
    finally:
        engine.dispose()


def test_excessive_access_and_incorrect_denial_classification_with_provenance(
    tmp_path: Path,
) -> None:
    def misconfigured_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization")
        # 1. Anonymous excessive access to admin.read -> critical
        if auth is None and request.url.path == "/resources/admin/settings":
            return httpx.Response(200, json={"operation": "admin.read", "data": {"ok": True}})
        # 2. Emma excessive read access to hr.read -> high
        if auth == "Bearer test-emma-credential" and request.url.path == "/resources/hr/records":
            if request.method == "GET":
                return httpx.Response(200, json={"operation": "hr.read", "data": {"ok": True}})
        # 3. Emma excessive write access to finance.write -> critical
        if (
            auth == "Bearer test-emma-credential"
            and request.url.path == "/resources/finance/transactions"
        ):
            return httpx.Response(200, json={"operation": "finance.write", "data": {"ok": True}})
        # 4. Alice incorrect denial on hr.read -> medium
        if (
            auth == "Bearer test-alice-credential"
            and request.method == "GET"
            and request.url.path == "/resources/hr/records"
        ):
            return httpx.Response(403, json={"detail": "Insufficient permissions"})
        return baseline_response(request)

    db_path = tmp_path / "discrepancies.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory())
        stored_run = repo.save_audit_run(
            sample_run(handler=misconfigured_handler), snapshot_id=snap.snapshot_id
        )

        first = generate_and_save_findings(repo, stored_run.run_id)
        second = generate_and_save_findings(repo, stored_run.run_id)
        # Idempotent: second call returns identical persisted rows without duplicating.
        assert first == second
        assert len(first) == 4

        by_key = {(f.identity, f.operation_id): f for f in first}

        anon_admin = by_key[("anonymous", "admin.read")]
        assert anon_admin.finding_type == "unexpected_allow"
        assert anon_admin.severity == "critical"
        assert "Unauthenticated access" in anon_admin.summary
        assert anon_admin.provider_identity_id is None
        assert anon_admin.evidence_reference.startswith(f"run:{stored_run.run_id}/case:")

        emma_hr = by_key[("emma", "hr.read")]
        assert emma_hr.finding_type == "unexpected_allow"
        assert emma_hr.severity == "high"
        assert "intern (group: Interns)" in emma_hr.explanation
        assert emma_hr.snapshot_id == snap.snapshot_id

        emma_fin = by_key[("emma", "finance.write")]
        assert emma_fin.finding_type == "unexpected_allow"
        assert emma_fin.severity == "critical"

        alice_hr = by_key[("alice", "hr.read")]
        assert alice_hr.finding_type == "unexpected_deny"
        assert alice_hr.severity == "medium"
        assert "hr-manager (group: Human Resources)" in alice_hr.explanation

        # JSON report faithfully exposes all 4 findings and structured reproduction evidence.
        report = json.loads(export_audit_report_json(repo, stored_run.run_id))
        assert report["summary"]["unexpected_allow"] == 3
        assert report["summary"]["unexpected_deny"] == 1
        assert report["summary"]["finding_count"] == 4
        assert report["summary"]["findings_by_severity"]["critical"] == 2
        assert report["summary"]["findings_by_severity"]["high"] == 1
        assert report["summary"]["findings_by_severity"]["medium"] == 1
        for entry in report["findings"]:
            assert entry["reproduction"] is not None
            assert entry["reproduction"]["http_status"] in {200, 403}

        # Findings CSV contains header + 4 rows.
        csv_rows = _parse_csv(export_findings_csv(repo, stored_run.run_id))
        assert len(csv_rows) == 5
    finally:
        engine.dispose()


def test_auth_infra_unexpected_unexecuted_and_session_issues_stay_distinct(
    tmp_path: Path,
) -> None:
    def fault_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization")
        if (
            auth == "Bearer test-bob-credential"
            and request.url.path == "/resources/finance/reports"
        ):
            # Authenticated user receives 401 -> authentication_error
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": "Bearer"},
                json={"detail": "Valid bearer access token required"},
            )
        if (
            auth == "Bearer test-charlie-credential"
            and request.url.path == "/resources/it/repository"
        ):
            # 503 server error -> infrastructure_error
            return httpx.Response(503, json={"detail": "Service unavailable"})
        if (
            auth == "Bearer test-david-credential"
            and request.url.path == "/resources/admin/settings"
        ):
            # Non-contract status -> unexpected_response
            return httpx.Response(418, json={"detail": "Teapot"})
        return baseline_response(request)

    db_path = tmp_path / "errors.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        run = sample_run(
            handler=fault_handler,
            auth=Authentication(failure="alice", cleanup="emma"),
        )
        stored_run = repo.save_audit_run(run)
        findings = generate_and_save_findings(repo, stored_run.run_id)

        types = {f.finding_type for f in findings}
        assert types == {
            "authentication_error",
            "infrastructure_error",
            "unexpected_response",
            "not_executed",
            "session_issue",
        }
        # Alice's 8 cases were not_executed + 1 session_failed issue; Emma has 1 cleanup_failed.
        not_exec = [f for f in findings if f.finding_type == "not_executed"]
        assert len(not_exec) == 8
        assert all(f.identity == "alice" for f in not_exec)

        session_issues = {f.identity: f for f in findings if f.finding_type == "session_issue"}
        assert session_issues["alice"].severity == "high"
        assert session_issues["emma"].severity == "low"

        infra = next(f for f in findings if f.finding_type == "infrastructure_error")
        assert infra.severity == "high"
        assert "never treated as successful access denials" in infra.explanation

        auth_err = next(f for f in findings if f.finding_type == "authentication_error")
        assert auth_err.severity == "high"
        assert "never counted as valid authorization denials" in auth_err.explanation

        with pytest.raises(FindingsError):
            generate_and_save_findings(repo, "nonexistent-run-id")
        with pytest.raises(FindingsError):
            generate_findings(stored_run, created_at=datetime(2026, 12, 22, 12, 0, 0))
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+1+1", "'+1+1"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=1+1", "'\t=1+1"),
        ("\r\n=1+1", "'\r\n=1+1"),
        ("   =HYPERLINK(\"http://example.invalid\")", "'   =HYPERLINK(\"http://example.invalid\")"),
        ("normal text, with \"quotes\"", 'normal text, with "quotes"'),
        (None, ""),
        (True, "true"),
        (False, "false"),
        (200, "200"),
        (12.5, "12.5"),
        (-1, "'-1"),
    ],
)
def test_csv_formula_injection_mitigation_cases(raw: object, expected: str) -> None:
    assert sanitize_csv_cell(raw) == expected


def test_csv_export_neutralizes_formula_payloads_and_escapes_commas_and_quotes(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "csv_formula.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        run = sample_run().model_copy(update={"run_id": "=1+1-run-id"})
        stored_run = repo.save_audit_run(run)
        repo.save_findings(
            stored_run.run_id,
            [
                FindingInput(
                    finding_type="unexpected_allow",
                    severity="critical",
                    identity="emma",
                    operation_id="admin.read",
                    summary='=HYPERLINK("http://evil.invalid","click"), "quoted"',
                    explanation="@SUM(1,2)\n+cmd|' /C calc'!A0",
                    evidence_reference="-2+3/ref",
                )
            ],
        )

        raw_csv = export_findings_csv(repo, stored_run.run_id)
        rows = _parse_csv(raw_csv)
        assert len(rows) == 2
        data = dict(zip(rows[0], rows[1], strict=True))
        assert data["run_id"] == "'=1+1-run-id"
        assert data["summary"] == '\'=HYPERLINK("http://evil.invalid","click"), "quoted"'
        assert data["explanation"] == "'@SUM(1,2)\n+cmd|' /C calc'!A0"
        assert data["evidence_reference"] == "'-2+3/ref"

        results_rows = _parse_csv(export_results_csv(repo, stored_run.run_id))
        assert results_rows[1][0] == "'=1+1-run-id"
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "secret_payload",
    [
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature123456",
        "Authorization: Bearer abcdef123456",
        "Bearer eyJ1234567890",
        "client_secret=super-secret",
        "access_token: something",
        "refresh_token: something",
        "id_token: something",
        "Set-Cookie: session=abc",
        "Cookie: session=abc",
        "password=synthetic-pass",
        "has\x00null",
    ],
)
def test_secret_free_export_guard_rejects_prohibited_material(secret_payload: str) -> None:
    with pytest.raises(ReportExportError):
        assert_secret_free_export(secret_payload)


def test_safe_export_filename_strips_traversal_and_header_injection() -> None:
    assert safe_export_filename("audit", "../../etc/passwd\r\nX-Inject: 1", "json") == (
        "accessproof-audit-etcpasswdX-I.json"
    )
    assert safe_export_filename("findings", "!!!", "csv") == "accessproof-findings-audit.csv"


def test_findings_dashboard_routes_filters_xss_and_downloads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing_db = tmp_path / "missing_findings.sqlite3"
    with _client_for_db(monkeypatch, missing_db) as client:
        empty = client.get("/dashboard/findings")
        assert empty.status_code == 200
        assert empty.headers["content-security-policy"] == DASHBOARD_CSP
        assert "No persisted audit runs recorded yet" in empty.text
        # Exports return 404 when no runs exist and do not create a DB file.
        for export_path in (
            "/dashboard/exports/audit.json",
            "/dashboard/exports/findings.csv",
            "/dashboard/exports/results.csv",
        ):
            r = client.get(export_path)
            assert r.status_code == 404
            assert r.headers["content-security-policy"] == "default-src 'none'"
    assert not missing_db.exists()

    # Populate a run with 1 discrepancy + XSS payload in run_id.
    def one_leak(request: httpx.Request) -> httpx.Response:
        if (
            request.headers.get("Authorization") == "Bearer test-emma-credential"
            and request.url.path == "/resources/admin/settings"
        ):
            return httpx.Response(200, json={"operation": "admin.read", "data": {"ok": True}})
        return baseline_response(request)

    db_path = tmp_path / "findings_ui.sqlite3"
    xss_run_id = '<script>alert("f")</script>'
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory())
        run = sample_run(handler=one_leak).model_copy(update={"run_id": xss_run_id})
        stored_run = repo.save_audit_run(run, snapshot_id=snap.snapshot_id)
        generate_and_save_findings(repo, stored_run.run_id)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        page = client.get("/dashboard/findings")
        assert page.status_code == 200
        assert page.headers["content-security-policy"] == DASHBOARD_CSP
        assert "Excessive Access" in page.text
        assert "emma" in page.text
        assert "admin.read" in page.text
        assert "Inspect in Access Matrix" in page.text
        assert "Inspect Snapshot Provenance" in page.text
        # XSS escaped in rendered HTML.
        assert xss_run_id not in page.text
        assert "&lt;script&gt;alert(&#34;f&#34;)&lt;/script&gt;" in page.text

        # HTMX filter matching critical returns finding; filtering low returns 0 displayed.
        crit = client.get("/dashboard/partials/findings", params={"severity": "critical"})
        assert crit.status_code == 200
        assert "1 displayed of 1" in crit.text

        low = client.get("/dashboard/partials/findings", params={"severity": "low"})
        assert low.status_code == 200
        assert "0 displayed of 1" in low.text
        assert "No findings match the currently selected" in low.text

        # Unknown run_id -> 404.
        missing = client.get("/dashboard/findings", params={"run_id": "unknown-id"})
        assert missing.status_code == 404

        # Download endpoints succeed with strict attachment & security headers.
        dl_json = client.get("/dashboard/exports/audit.json")
        assert dl_json.status_code == 200
        assert dl_json.headers["content-disposition"].startswith(
            'attachment; filename="accessproof-audit-'
        )
        assert dl_json.headers["content-security-policy"] == "default-src 'none'"
        assert dl_json.headers["x-content-type-options"] == "nosniff"
        assert dl_json.headers["cache-control"] == "no-store"
        parsed = dl_json.json()
        assert parsed["summary"]["finding_count"] == 1
        assert parsed["findings"][0]["identity"] == "emma"

        dl_fcsv = client.get("/dashboard/exports/findings.csv")
        assert dl_fcsv.status_code == 200
        assert dl_fcsv.headers["content-type"].startswith("text/csv")
        assert len(_parse_csv(dl_fcsv.text)) == 2

        dl_rcsv = client.get("/dashboard/exports/results.csv")
        assert dl_rcsv.status_code == 200
        assert len(_parse_csv(dl_rcsv.text)) == 49

    # Corrupt DB degrades safely with 503 and no path leakage.
    corrupt_db = tmp_path / "hidden-secret-dir" / "bad.sqlite3"
    corrupt_db.parent.mkdir()
    corrupt_db.write_bytes(b"corrupt-sqlite-bytes")
    with _client_for_db(monkeypatch, corrupt_db) as client:
        for path in (
            "/dashboard/findings",
            "/dashboard/partials/findings",
            "/dashboard/exports/audit.json",
            "/dashboard/exports/findings.csv",
            "/dashboard/exports/results.csv",
        ):
            resp = client.get(path)
            assert resp.status_code == 503
            assert "hidden-secret-dir" not in resp.text


def test_persistence_cli_persists_findings_and_reports_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def one_deny(request: httpx.Request) -> httpx.Response:
        if (
            request.headers.get("Authorization") == "Bearer test-alice-credential"
            and request.url.path == "/resources/directory"
        ):
            return httpx.Response(403, json={"detail": "Insufficient permissions"})
        return baseline_response(request)

    inv = rich_inventory()
    run = sample_run(handler=one_deny)
    envelope = json.dumps(
        {
            "inventory": json.loads(inv.model_dump_json()),
            "run": json.loads(run.model_dump_json()),
        }
    )
    db_path = tmp_path / "cli_findings.sqlite3"
    monkeypatch.setattr("sys.stdin", io.StringIO(envelope))
    rc = persistence_cli_main(["--database-path", str(db_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is False
    assert out["finding_count"] == 1

    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        stored = repo.list_findings(run.run_id)
        assert len(stored) == 1
        assert stored[0].finding_type == "unexpected_deny"
        assert stored[0].identity == "alice"
    finally:
        engine.dispose()
