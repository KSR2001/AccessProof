"""Unit tests for Phase 10 Dashboard Foundation: rendering, states, headers and XSS escaping."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.dashboard import DASHBOARD_CSP, safe_json_for_script
from app.main import create_app
from app.persistence import AuditRepository, SchemaMetadataRow, create_sqlite_engine
from tests.unit.test_authorization_engine import Authentication, baseline_response
from tests.unit.test_persistence import rich_inventory, sample_run


def _client_for_db(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> TestClient:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    return TestClient(create_app())


def _assert_security_headers(response: httpx.Response) -> None:
    assert response.headers["content-security-policy"] == DASHBOARD_CSP
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_root_redirects_browser_and_serves_json_for_api(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with _client_for_db(monkeypatch, tmp_path / "missing.sqlite3") as client:
        browser = client.get(
            "/", headers={"Accept": "text/html,application/xhtml+xml"}, follow_redirects=False
        )
        assert browser.status_code == 303
        assert browser.headers["location"] == "/dashboard"

        api = client.get("/", headers={"Accept": "application/json"})
        assert api.status_code == 200
        assert api.json()["project"] == "AccessProof"


def test_empty_dashboard_renders_explicitly_without_creating_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing_db = tmp_path / "does_not_exist.sqlite3"
    with _client_for_db(monkeypatch, missing_db) as client:
        page = client.get("/dashboard")
        assert page.status_code == 200
        _assert_security_headers(page)
        assert "No persisted audits or identity snapshots recorded yet" in page.text
        assert "Explicit Empty State" in page.text
        assert 'hx-get="/dashboard/partials/summary"' in page.text
        # Zero external CDN links in script or stylesheet tags.
        assert not re.search(r'<script[^>]+src="https?://', page.text, re.IGNORECASE)
        assert not re.search(r'<link[^>]+href="https?://', page.text, re.IGNORECASE)

        partial = client.get("/dashboard/partials/summary")
        assert partial.status_code == 200
        _assert_security_headers(partial)
        assert "No persisted audits or identity snapshots recorded yet" in partial.text

    # Read-only dashboard check must not create stray database files.
    assert not missing_db.exists()


def test_initialized_empty_database_renders_empty_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "empty_init.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        AuditRepository(engine).initialize()
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert "No persisted audits or identity snapshots recorded yet" in response.text


def test_populated_passing_audit_renders_actual_metrics_and_chart_data(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "populated.sqlite3"
    run = sample_run()
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory())
        repo.save_audit_run(run, snapshot_id=snap.snapshot_id)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        page = client.get("/dashboard")
        assert page.status_code == 200
        _assert_security_headers(page)
        assert "Baseline Verified" in page.text
        assert run.run_id in page.text
        assert "48 / 48 cases recorded" in page.text
        assert "19 allow" in page.text
        assert "21 auth deny" in page.text
        assert "8 anon 401" in page.text

        match = re.search(
            r'<script id="audit-chart-data" type="application/json">(.*?)</script>', page.text
        )
        assert match is not None
        chart_data = json.loads(match.group(1))
        assert chart_data["values"] == [19, 21, 8, 0, 0, 0]

        # HTMX refresh partial serves the same actual data.
        partial = client.get("/dashboard/partials/summary", headers={"HX-Request": "true"})
        assert partial.status_code == 200
        _assert_security_headers(partial)
        assert run.run_id in partial.text

        # Ensure no synthetic credentials appear in rendered HTML.
        assert "synthetic-test-password" not in page.text
        assert "Bearer " not in page.text


def test_discrepancy_incomplete_and_failed_runs_render_honest_states(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "states.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()

        def leaky_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/resources/admin/settings":
                return httpx.Response(200, json={"operation": "admin.read", "data": {"ok": True}})
            return baseline_response(request)

        disc_run = sample_run(handler=leaky_handler)
        repo.save_audit_run(disc_run)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert "Security Discrepancies Detected" in response.text
        assert "FAIL" in response.text

    # Add an incomplete run (newer) and confirm latest status reflects incomplete cleanly.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        login_fail = sample_run(auth=Authentication(failure="alice"))
        repo2.save_audit_run(login_fail)
    finally:
        engine2.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert "Incomplete Audit Run" in response.text
        assert "1 session issue(s)" in response.text


def test_snapshots_without_runs_renders_explicit_snapshot_banner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "snaps_only.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        repo.save_inventory_snapshot(rich_inventory())
        repo.record_incomplete_snapshot(
            provider="keycloak", realm="accessproof-demo", error_category="unavailable"
        )
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert "Identity Snapshots Stored — No Audit Runs Yet" in response.text
        assert "1 complete and 1" in response.text


def test_corrupt_or_unsupported_database_renders_sanitized_503_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    corrupt_db = tmp_path / "secret-folder-marker" / "corrupt.sqlite3"
    corrupt_db.parent.mkdir(parents=True)
    corrupt_db.write_bytes(b"definitely-not-a-valid-sqlite-database")

    with _client_for_db(monkeypatch, corrupt_db) as client:
        for path in ("/dashboard", "/dashboard/partials/summary", "/dashboard/findings"):
            response = client.get(path)
            assert response.status_code == 503
            _assert_security_headers(response)
            assert "Persisted Audit Database Unavailable" in response.text
            assert "secret-folder-marker" not in response.text
            assert "Traceback" not in response.text

    # Unsupported schema version also degrades gracefully with 503.
    bad_ver = tmp_path / "bad_ver.sqlite3"
    engine = create_sqlite_engine(bad_ver)
    try:
        AuditRepository(engine).initialize()
        with Session(engine) as session:
            with session.begin():
                row = session.get(SchemaMetadataRow, "schema_version")
                assert row is not None
                row.value = "999"
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, bad_ver) as client:
        response = client.get("/dashboard")
        assert response.status_code == 503
        assert "Persisted Audit Database Unavailable" in response.text


def test_output_escaping_prevents_xss_in_stored_fields_and_script_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "xss.sqlite3"
    xss_realm = '<script>alert("xss")</script>'
    xss_run_id = '<img src=x onerror="alert(1)">'
    inv = rich_inventory().model_copy(update={"realm": xss_realm})
    run = sample_run().model_copy(update={"run_id": xss_run_id})

    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(inv)
        repo.save_audit_run(run, snapshot_id=snap.snapshot_id)
    finally:
        engine.dispose()

    with _client_for_db(monkeypatch, db_path) as client:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert xss_realm not in response.text
        assert xss_run_id not in response.text
        assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in response.text
        assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in response.text

    encoded = safe_json_for_script({"payload": "</script><img onerror=1>&"})
    assert "<" not in encoded and ">" not in encoded and "&" not in encoded
    assert json.loads(encoded) == {"payload": "</script><img onerror=1>&"}


@pytest.mark.parametrize(
    "path",
    [
        "/dashboard",
        "/dashboard/inventory",
        "/dashboard/matrix",
        "/dashboard/drift",
        "/dashboard/findings",
    ],
)
def test_all_live_navigation_views_render_cleanly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str
) -> None:
    with _client_for_db(monkeypatch, tmp_path / "empty.sqlite3") as client:
        response = client.get(path)
        assert response.status_code == 200
        _assert_security_headers(response)
        assert "Planned ·" not in response.text
        assert 'href="/dashboard"' in response.text


@pytest.mark.parametrize(
    "asset_path",
    [
        "/static/css/dashboard.css",
        "/static/js/dashboard.js",
        "/static/vendor/htmx.min.js",
        "/static/vendor/chart.umd.min.js",
    ],
)
def test_local_static_assets_served(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, asset_path: str
) -> None:
    with _client_for_db(monkeypatch, tmp_path / "empty.sqlite3") as client:
        response = client.get(asset_path)
        assert response.status_code == 200
        assert len(response.content) > 200
