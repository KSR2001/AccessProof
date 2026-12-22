"""Opt-in live Phase 8 persistence tests with real Keycloak, resource API and app volume."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from contextlib import contextmanager
from pathlib import Path

import httpx
import jwt
import pytest
from jwt import PyJWKClient
from pydantic import SecretStr

from app.authentication import AuthenticatedSession, KeycloakAuthentication
from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.persistence import AuditRepository, create_sqlite_engine
from app.policy import load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import BASE_URL, ISSUER, browser_token_session, local_credentials

_JWT_BYTES_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

_REQUIRES_SMOKE = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1",
    reason="requires deployed local Docker application services",
)
_REQUIRES_SMOKE_AND_KEYCLOAK = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1"
    or os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires deployed services and provisioned local Keycloak realm",
)
_REQUIRES_FULL_BROWSER = pytest.mark.skipif(
    any(
        os.environ.get(flag) != "1"
        for flag in (
            "ACCESSPROOF_SMOKE",
            "ACCESSPROOF_KEYCLOAK_TEST",
            "ACCESSPROOF_BROWSER_TEST",
        )
    ),
    reason="requires deployed services, provisioned Keycloak and sandboxed Chromium",
)


class _VerifiedPKCEProvider:
    """Real Keycloak PKCE provider verifying RS256 tokens via JWKS (for non-browser live tests)."""

    def __init__(self) -> None:
        response = httpx.get(
            f"{ISSUER}/.well-known/openid-configuration", timeout=10, trust_env=False
        )
        response.raise_for_status()
        self._discovery = response.json()
        self._jwks = PyJWKClient(self._discovery["jwks_uri"])

    @contextmanager
    def authenticate(self, username: str, password: SecretStr):
        with browser_token_session(username, password.get_secret_value(), self._discovery) as tok:
            raw_token = tok["access_token"]
            signing_key = self._jwks.get_signing_key_from_jwt(raw_token)
            claims = jwt.decode(
                raw_token,
                signing_key.key,
                algorithms=["RS256"],
                audience="accessproof-resource-api",
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub"]},
            )
            session = AuthenticatedSession(
                username=claims["preferred_username"],
                subject=claims["sub"],
                expires_at=int(claims["exp"]),
                _access_token=SecretStr(raw_token),
            )
            try:
                yield session
            finally:
                session.close()


def _assert_persisted_baseline_and_privacy(
    db_path: Path,
    snapshot_id: str,
    run_id: str,
    credentials: dict,
) -> None:
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    # Reopen on a fresh engine to verify durability across process restarts.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded_snap = repo2.get_snapshot(snapshot_id)
        assert reloaded_snap is not None
        assert reloaded_snap.status == "complete"
        assert reloaded_snap.identity_count == 5
        assert reloaded_snap.role_count == 9
        assert reloaded_snap.group_count == 5
        assert reloaded_snap.assignment_count == 15
        assert reloaded_snap.inventory is not None
        assert len(reloaded_snap.inventory.identities) == 5

        reloaded_run = repo2.get_audit_run(run_id)
        assert reloaded_run is not None
        assert reloaded_run.snapshot_id == snapshot_id
        assert reloaded_run.status == "completed"
        assert reloaded_run.passed is True
        assert reloaded_run.all_cases_attempted is True
        assert len(reloaded_run.results) == 48
        assert (
            sum(r.http_status == 200 and r.observed == "allowed" for r in reloaded_run.results)
            == 19
        )
        assert (
            sum(r.http_status == 403 and r.observed == "denied" for r in reloaded_run.results) == 21
        )
        assert (
            sum(
                r.http_status == 401 and r.observed == "anonymous_rejected"
                for r in reloaded_run.results
            )
            == 8
        )
    finally:
        engine2.dispose()

    # Verify zero real laboratory secrets or JWTs appear anywhere in SQLite files.
    raw = bytearray()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            raw.extend(candidate.read_bytes())
    raw_bytes = bytes(raw)
    assert not _JWT_BYTES_PATTERN.search(raw_bytes)
    secret_values = [
        credentials["admin_password"],
        credentials["inventory_secret"],
        *credentials["employee_passwords"].values(),
    ]
    for secret in secret_values:
        assert secret.encode("utf-8") not in raw_bytes


@_REQUIRES_SMOKE_AND_KEYCLOAK
def test_real_keycloak_inventory_and_48_case_pkce_audit_persist_across_reopen(
    tmp_path: Path,
) -> None:
    """Persist real Keycloak inventory and 48-case AuthorizationEngine run using real PKCE."""
    credentials = local_credentials()
    inventory = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {
        name: SecretStr(value) for name, value in credentials["employee_passwords"].items()
    }
    settings = AuthorizationSettings(
        resource_url=f"http://127.0.0.1:{os.environ.get('RESOURCE_API_PORT', '8001')}"
    )
    run = AuthorizationEngine(_VerifiedPKCEProvider(), settings).run(
        load_policy(), inventory, passwords
    )
    assert run.passed and len(run.results) == 48

    db_path = tmp_path / "live_phase8_pkce.sqlite3"
    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(inventory)
        stored_run = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert stored_run.status == "completed"
        assert stored_run.passed is True
    finally:
        engine1.dispose()

    _assert_persisted_baseline_and_privacy(db_path, snapshot.snapshot_id, run.run_id, credentials)


@_REQUIRES_FULL_BROWSER
def test_real_browser_audit_persists_across_reopen(tmp_path: Path) -> None:
    """Persist real inventory and 48-case run authenticated via sandboxed Playwright Chromium."""
    credentials = local_credentials()
    inventory = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {
        name: SecretStr(value) for name, value in credentials["employee_passwords"].items()
    }
    settings = AuthorizationSettings(
        resource_url=f"http://127.0.0.1:{os.environ.get('RESOURCE_API_PORT', '8001')}"
    )
    run = AuthorizationEngine(KeycloakAuthentication(), settings).run(
        load_policy(), inventory, passwords
    )
    assert run.passed and len(run.results) == 48

    db_path = tmp_path / "live_phase8_browser.sqlite3"
    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(inventory)
        stored_run = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert stored_run.status == "completed"
        assert stored_run.passed is True
    finally:
        engine1.dispose()

    _assert_persisted_baseline_and_privacy(db_path, snapshot.snapshot_id, run.run_id, credentials)


@_REQUIRES_SMOKE
def test_container_volume_sqlite_persistence_without_playwright() -> None:
    """Verify the deployed app container initializes, persists and reopens SQLite on its volume."""
    temp_db = "/var/lib/accessproof/phase8_volume_test.sqlite3"
    write_script = f"""
import hashlib, json, os, stat
from datetime import UTC, datetime
from pathlib import Path
from app.config import Settings
from app.inventory import Inventory
from app.persistence import AuditRepository, create_sqlite_engine

settings = Settings()
assert str(settings.database_path) == "/var/lib/accessproof/accessproof.sqlite3"

db = Path({temp_db!r})
engine = create_sqlite_engine(db)
try:
    repo = AuditRepository(engine)
    version = repo.initialize()
    snap = repo.save_inventory_snapshot(
        Inventory(provider="keycloak", realm="volume-smoke", identities=(), roles=(), groups=()),
        captured_at=datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC),
    )
    run = repo.start_audit_run(
        resource_url="http://127.0.0.1:8001",
        policy_version="baseline-v1",
        policy_digest=hashlib.sha256(b"volume-smoke").hexdigest(),
        snapshot_id=snap.snapshot_id,
    )
    mode = oct(stat.S_IMODE(db.stat().st_mode))
    payload = {{"version": version, "snap": snap.snapshot_id, "run": run.run_id, "mode": mode}}
    print(json.dumps(payload))
finally:
    engine.dispose()
"""
    read_script_template = """
import json
from pathlib import Path
from app.persistence import AuditRepository, create_sqlite_engine

engine = create_sqlite_engine(Path({temp_db!r}))
try:
    repo = AuditRepository(engine)
    snap = repo.get_snapshot({snap_id!r})
    run = repo.get_audit_run({run_id!r})
    print(json.dumps({{
        "snap_status": snap.status if snap else None,
        "run_status": run.status if run else None,
        "run_passed": run.passed if run else None,
    }}))
finally:
    engine.dispose()
"""
    cleanup_script = f"""
from pathlib import Path
for suffix in ("", "-wal", "-shm"):
    p = Path({temp_db!r} + suffix)
    if p.exists():
        p.unlink()
"""
    try:
        written = subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", write_script],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        metadata = json.loads(written.stdout.strip())
        assert metadata["version"] == 1
        assert metadata["mode"] == "0o600"

        # Restart only the application container to verify volume persistence across restarts.
        subprocess.run(
            ["docker", "compose", "restart", "accessproof-app"],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        subprocess.run(
            ["docker", "compose", "up", "-d", "--wait", "--wait-timeout", "60", "accessproof-app"],
            check=True,
            capture_output=True,
            text=True,
            timeout=70,
        )

        read_script = read_script_template.format(
            temp_db=temp_db, snap_id=metadata["snap"], run_id=metadata["run"]
        )
        loaded = subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", read_script],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        result = json.loads(loaded.stdout.strip())
        assert result == {
            "snap_status": "complete",
            "run_status": "in_progress",
            "run_passed": False,
        }
    finally:
        subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", cleanup_script],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
