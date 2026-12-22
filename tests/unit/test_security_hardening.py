"""Phase 16 negative security hardening tests across API, dashboard, persistence and CLI."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.dashboard_findings import load_findings_view
from app.main import create_app as create_auditor_app
from app.persistence import AuditRepository, PersistenceError, create_sqlite_engine
from app.persistence.engine import _restrict_database_permissions, validate_database_path
from app.persistence_cli import MAX_AUDIT_ENVELOPE_BYTES
from app.persistence_cli import main as persistence_cli_main
from demo_resource_api.main import MAX_WRITE_BODY_BYTES
from demo_resource_api.main import create_app as create_resource_app
from demo_resource_api.security import MAX_BEARER_TOKEN_BYTES, MAX_JWKS_BYTES
from demo_resource_api.security import Settings as ResourceSettings
from tests.unit.test_authorization_engine import baseline_response
from tests.unit.test_persistence import rich_inventory, sample_run

ISSUER = "http://127.0.0.1:8080/realms/accessproof-demo"
JWKS = f"{ISSUER}/protocol/openid-connect/certs"


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _signed_token(rsa_key, roles: list[str]) -> str:
    now = int(datetime.now(UTC).timestamp())
    return jwt.encode(
        {
            "iss": ISSUER,
            "aud": "accessproof-resource-api",
            "sub": "synthetic-hardening-user",
            "typ": "Bearer",
            "iat": now,
            "exp": now + 60,
            "realm_access": {"roles": roles},
        },
        rsa_key,
        algorithm="RS256",
        headers={"kid": "hardening-kid"},
    )


def test_resource_api_rejects_oversized_bearer_token_without_calling_jwks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_if_called(*args, **kwargs):
        raise AssertionError("JWKS endpoint must not be called for oversized bearer tokens")

    monkeypatch.setattr("demo_resource_api.security.httpx.get", fail_if_called)
    huge_token = "A" * (MAX_BEARER_TOKEN_BYTES + 64)
    with TestClient(create_resource_app(ResourceSettings(issuer=ISSUER, jwks_url=JWKS))) as client:
        resp = client.get(
            "/resources/directory",
            headers={"Authorization": f"Bearer {huge_token}"},
        )
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "Bearer"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"


def test_resource_api_fails_closed_on_oversized_jwks_document(
    monkeypatch: pytest.MonkeyPatch, rsa_key
) -> None:
    def oversized_jwks(url: str, **kwargs):
        padding = "x" * (MAX_JWKS_BYTES + 128)
        return httpx.Response(
            200,
            content=f'{{"keys":[],"pad":"{padding}"}}'.encode(),
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr("demo_resource_api.security.httpx.get", oversized_jwks)
    token = _signed_token(rsa_key, ["employee"])
    with TestClient(create_resource_app(ResourceSettings(issuer=ISSUER, jwks_url=JWKS))) as client:
        resp = client.get(
            "/resources/directory",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert resp.status_code == 503


def test_resource_api_rejects_oversized_write_body_and_sets_security_headers(
    monkeypatch: pytest.MonkeyPatch, rsa_key
) -> None:
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_key.public_key()))
    key_doc = {"keys": [{**public, "kid": "hardening-kid", "use": "sig", "alg": "RS256"}]}

    def mock_jwks(url: str, **kwargs):
        return httpx.Response(200, json=key_doc, request=httpx.Request("GET", url))

    monkeypatch.setattr("demo_resource_api.security.httpx.get", mock_jwks)
    token = _signed_token(rsa_key, ["hr-manager"])
    oversized = json.dumps({"reference": "demo", "pad": "Z" * (MAX_WRITE_BODY_BYTES + 50)})

    with TestClient(create_resource_app(ResourceSettings(issuer=ISSUER, jwks_url=JWKS))) as client:
        for public_path in ("/", "/api/v1/health"):
            pub = client.get(public_path)
            assert pub.status_code == 200
            assert pub.headers["Cache-Control"] == "no-store"
            assert pub.headers["X-Content-Type-Options"] == "nosniff"
            assert pub.headers["X-Frame-Options"] == "DENY"
            assert pub.headers["Referrer-Policy"] == "no-referrer"

        resp = client.post(
            "/resources/hr/records",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            content=oversized,
        )
    assert resp.status_code == 422
    assert "ZZZZ" not in resp.text


def test_auditor_app_sets_default_security_headers_and_htmx_hardening_meta(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(tmp_path / "empty.sqlite3"))
    with TestClient(create_auditor_app()) as client:
        for path in ("/", "/api/v1/health", "/static/css/dashboard.css", "/auth/callback"):
            resp = client.get(path)
            assert resp.status_code == 200
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
            assert resp.headers["X-Frame-Options"] == "DENY"
            assert resp.headers["Referrer-Policy"] == "no-referrer"

        dash = client.get("/dashboard")
        assert dash.status_code == 200
        assert (
            'name="htmx-config" '
            'content=\'{"allowEval":false,"allowScriptTags":false,'
            '"includeIndicatorStyles":false,"selfRequestsOnly":true}\''
        ) in dash.text


def test_sqlite_engine_rejects_symlinks_for_database_and_sidecars(tmp_path: Path) -> None:
    real_target = tmp_path / "real.sqlite3"
    real_target.write_bytes(b"")
    link_path = tmp_path / "link.sqlite3"
    link_path.symlink_to(real_target)

    with pytest.raises(PersistenceError, match="symlink"):
        validate_database_path(link_path)

    # Also refuse chmod on a symlinked WAL sidecar.
    db_file = tmp_path / "actual.sqlite3"
    db_file.write_bytes(b"")
    wal_target = tmp_path / "wal_target"
    wal_target.write_bytes(b"")
    Path(f"{db_file}-wal").symlink_to(wal_target)
    with pytest.raises(PersistenceError, match="symlink"):
        _restrict_database_permissions(db_file)


def test_record_incomplete_snapshot_accepts_explicit_id_and_rejects_duplicate(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "incomplete_id.sqlite3"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.record_incomplete_snapshot(
            provider="keycloak",
            realm="accessproof-demo",
            error_category="unavailable",
            snapshot_id="custom-incomplete-01",
        )
        assert snap.snapshot_id == "custom-incomplete-01"
        assert snap.status == "incomplete"

        with pytest.raises(PersistenceError):
            repo.record_incomplete_snapshot(
                provider="keycloak",
                realm="accessproof-demo",
                error_category="unavailable",
                snapshot_id="custom-incomplete-01",
            )
    finally:
        engine.dispose()


def test_persistence_cli_rejects_oversized_stdin_payload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    oversized = "{" + (" " * (MAX_AUDIT_ENVELOPE_BYTES + 16)) + "}"
    monkeypatch.setattr("sys.stdin", io.StringIO(oversized))
    rc = persistence_cli_main(["--database-path", str(tmp_path / "never.sqlite3")])
    assert rc == 1
    assert "exceeds safety size limit" in capsys.readouterr().err
    assert not (tmp_path / "never.sqlite3").exists()


def test_findings_deep_links_percent_encode_special_characters(tmp_path: Path) -> None:
    def one_leak(request: httpx.Request) -> httpx.Response:
        if (
            request.headers.get("Authorization") == "Bearer test-emma-credential"
            and request.url.path == "/resources/admin/settings"
        ):
            return httpx.Response(200, json={"operation": "admin.read", "data": {"ok": True}})
        return baseline_response(request)

    db_path = tmp_path / "urlencode.sqlite3"
    tricky_run_id = "run&x=1#frag"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory(), snapshot_id="snap&a=b")
        run = sample_run(handler=one_leak).model_copy(update={"run_id": tricky_run_id})
        repo.save_audit_run(run, snapshot_id=snap.snapshot_id)

        view = load_findings_view(db_path, run_id=tricky_run_id)
        assert view.state == "populated"
        assert len(view.findings) == 1
        item = view.findings[0]
        assert item.matrix_href == (
            "/dashboard/matrix?run_id=run%26x%3D1%23frag&identity=emma&operation_id=admin.read"
        )
        assert item.snapshot_href == "/dashboard/inventory?snapshot_id=snap%26a%3Db"
    finally:
        engine.dispose()


def test_template_query_links_urlencode_special_run_and_snapshot_ids(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Phase 17 regression: special chars in run/snapshot IDs round-trip cleanly in UI links."""
    db_path = tmp_path / "template_urlencode.sqlite3"
    tricky_run = "run&x=1#frag"
    tricky_snap = "snap&a=b#c"
    engine = create_sqlite_engine(db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        snap = repo.save_inventory_snapshot(rich_inventory(), snapshot_id=tricky_snap)
        run = sample_run().model_copy(update={"run_id": tricky_run})
        repo.save_audit_run(run, snapshot_id=snap.snapshot_id)
    finally:
        engine.dispose()

    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", str(db_path))
    with TestClient(create_auditor_app()) as client:
        findings = client.get("/dashboard/findings", params={"run_id": tricky_run})
        assert findings.status_code == 200
        assert "/dashboard/exports/audit.json?run_id=run%26x%3D1%23frag" in findings.text
        assert "/dashboard/inventory?snapshot_id=snap%26a%3Db%23c" in findings.text

        # Follow the exact encoded download URL and confirm HTTP 200 round-trip.
        dl = client.get("/dashboard/exports/audit.json?run_id=run%26x%3D1%23frag")
        assert dl.status_code == 200
        assert dl.json()["run"]["run_id"] == tricky_run

        matrix = client.get("/dashboard/matrix", params={"run_id": tricky_run})
        assert matrix.status_code == 200
        assert "run_id=run%26x%3D1%23frag" in matrix.text
        assert "snapshot_id=snap%26a%3Db%23c" in matrix.text
