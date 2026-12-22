"""Phase 9 repeatable end-to-end core audit pipeline integration suite.

Integrates real local Keycloak, read-only inventory collection, independent YAML policy,
real authentication, sequential 48-case authorization execution against the independent
deployed resource API, and durable SQLite persistence across reopen/restart boundaries.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import stat
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import jwt
import pytest
import yaml
from jwt import PyJWKClient
from pydantic import SecretStr

from app.authentication import AuthenticatedSession, KeycloakAuthentication
from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.inventory import Inventory, InventoryError
from app.persistence import (
    AuditRepository,
    DriftEventInput,
    PersistenceError,
    create_sqlite_engine,
)
from app.policy import BASELINE_IDENTITIES, BASELINE_POLICY, OPERATIONS, load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import (
    BASE_URL,
    INVENTORY,
    ISSUER,
    REALM,
    browser_token_session,
    local_credentials,
    token,
)

_JWT_BYTES_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

# Independent expected baseline oracle from docs/PROJECT_PLAN.md (not imported from API rules).
_EXPECTED_ALLOWED: dict[str, set[str]] = {
    "alice": {"directory.read", "hr.read", "hr.write"},
    "bob": {"directory.read", "finance.read", "finance.write"},
    "charlie": {"directory.read", "it.read", "it.deploy"},
    "david": {operation.id for operation in OPERATIONS},
    "emma": {"directory.read", "it.read"},
    "anonymous": set(),
}

_REQUIRES_SMOKE_AND_KEYCLOAK = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1"
    or os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires deployed Python services and provisioned local Keycloak realm",
)
_REQUIRES_FULL_PIPELINE = pytest.mark.skipif(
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


def _resource_settings(
    port: int | None = None, timeout_seconds: float = 5.0
) -> AuthorizationSettings:
    resolved_port = port or int(os.environ.get("RESOURCE_API_PORT", "8001"))
    return AuthorizationSettings(
        resource_url=f"http://127.0.0.1:{resolved_port}",
        timeout_seconds=timeout_seconds,
    )


def _collect_live_inventory(credentials: dict) -> Inventory:
    return KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()


def _employee_passwords(credentials: dict) -> dict[str, SecretStr]:
    return {name: SecretStr(value) for name, value in credentials["employee_passwords"].items()}


def _assert_no_secrets_in_sqlite(
    db_path: Path, credentials: dict, extra_secrets: tuple[str, ...] = ()
) -> None:
    raw = bytearray()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            raw.extend(candidate.read_bytes())
    raw_bytes = bytes(raw)
    assert not _JWT_BYTES_PATTERN.search(raw_bytes)
    forbidden = [
        credentials["admin_password"],
        credentials["inventory_secret"],
        *credentials["employee_passwords"].values(),
        *extra_secrets,
    ]
    for secret in forbidden:
        assert secret.encode("utf-8") not in raw_bytes


def _fetch_discovery() -> dict:
    response = httpx.get(f"{ISSUER}/.well-known/openid-configuration", timeout=10, trust_env=False)
    response.raise_for_status()
    return response.json()


class _VerifiedPKCEProvider:
    """Real Keycloak OIDC PKCE provider verifying RS256 access tokens with trusted JWKS."""

    def __init__(self) -> None:
        self._discovery = _fetch_discovery()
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


class _NegativeTokenProvider:
    """Supplies real invalid/mis-scoped Keycloak tokens for alice, bob and charlie.

    david and emma receive genuine verified tokens so positive and negative outcomes
    coexist cleanly in the same end-to-end audit run.
    """

    def __init__(self, inventory_secret: str, inventory: Inventory) -> None:
        self._discovery = _fetch_discovery()
        self._jwks = PyJWKClient(self._discovery["jwks_uri"])
        self._inventory_secret = inventory_secret
        self._ids = {identity.username: identity.id for identity in inventory.identities}

    @contextmanager
    def authenticate(self, username: str, password: SecretStr):
        if username == "charlie":
            # Real Keycloak service-account token with wrong audience for resource API.
            with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as provider:
                wrong_aud = token(
                    provider,
                    REALM,
                    grant_type="client_credentials",
                    client_id=INVENTORY,
                    client_secret=self._inventory_secret,
                )
            session = AuthenticatedSession(
                username=username,
                subject=self._ids[username],
                expires_at=int(time.time()) + 300,
                _access_token=SecretStr(wrong_aud),
            )
            try:
                yield session
            finally:
                session.close()
            return

        with browser_token_session(username, password.get_secret_value(), self._discovery) as tok:
            if username == "alice":
                # Tamper one character of the real RS256 signature.
                body, sig = tok["access_token"].rsplit(".", 1)
                bad_token = body + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
                session = AuthenticatedSession(
                    username=username,
                    subject=self._ids[username],
                    expires_at=int(time.time()) + 300,
                    _access_token=SecretStr(bad_token),
                )
            elif username == "bob":
                # Present a real Keycloak ID token instead of a resource API access token.
                session = AuthenticatedSession(
                    username=username,
                    subject=self._ids[username],
                    expires_at=int(time.time()) + 300,
                    _access_token=SecretStr(tok["id_token"]),
                )
            else:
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


@_REQUIRES_FULL_PIPELINE
def test_core_pipeline_baseline_repeatable_end_to_end(tmp_path: Path) -> None:
    """Run two complete real-browser baseline audits into SQLite and verify all 48 cells."""
    credentials = local_credentials()
    passwords = _employee_passwords(credentials)
    policy = load_policy()
    db_path = tmp_path / "core_baseline.sqlite3"

    run_ids: list[str] = []
    snapshot_ids: list[str] = []

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        for _ in range(2):
            inventory = _collect_live_inventory(credentials)
            snapshot = repo1.save_inventory_snapshot(inventory)
            run = AuthorizationEngine(KeycloakAuthentication(), _resource_settings()).run(
                policy, inventory, passwords
            )
            stored = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
            assert stored.status == "completed"
            assert stored.passed is True
            assert stored.all_cases_attempted is True
            run_ids.append(stored.run_id)
            snapshot_ids.append(snapshot.snapshot_id)
    finally:
        engine1.dispose()

    assert len(set(run_ids)) == 2
    assert len(set(snapshot_ids)) == 2
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    # Reopen from disk to prove restart durability and repeatable evidence.
    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        listed_runs = repo2.list_audit_runs()
        listed_snaps = repo2.list_snapshots(complete_only=True)
        assert [item.run_id for item in listed_runs] == list(reversed(run_ids))
        assert [item.snapshot_id for item in listed_snaps] == list(reversed(snapshot_ids))

        digests = set()
        for run_id, snapshot_id in zip(run_ids, snapshot_ids, strict=True):
            reloaded_snap = repo2.get_snapshot(snapshot_id)
            assert reloaded_snap is not None and reloaded_snap.inventory is not None
            assert reloaded_snap.identity_count == 5
            assert reloaded_snap.role_count == 9
            assert reloaded_snap.group_count == 5
            assert reloaded_snap.assignment_count == 15
            user_ids = {u.username: u.id for u in reloaded_snap.inventory.identities}

            # Verify direct/group/composite provenance survived reopen.
            roles_by_id = {r.id: r.name for r in reloaded_snap.inventory.roles}
            david = next(u for u in reloaded_snap.inventory.identities if u.username == "david")
            david_emp_paths = [a for a in david.assignments if roles_by_id[a.role_id] == "employee"]
            assert len(david_emp_paths) == 3

            reloaded_run = repo2.get_audit_run(run_id)
            assert reloaded_run is not None
            digests.add(reloaded_run.policy_digest)
            assert reloaded_run.snapshot_id == snapshot_id
            assert reloaded_run.status == "completed"
            assert reloaded_run.passed is True
            assert reloaded_run.all_cases_attempted is True
            assert reloaded_run.issues == ()
            assert len(reloaded_run.results) == 48

            allow_count = 0
            auth_deny_count = 0
            anon_reject_count = 0
            for idx, item in enumerate(reloaded_run.results):
                assert item.sequence_index == idx
                assert item.attempted is True
                assert item.verdict == "match"
                identity = item.case.identity
                op_id = item.case.operation.id
                should_allow = op_id in _EXPECTED_ALLOWED[identity]
                assert item.case.expected == ("allow" if should_allow else "deny")
                if identity == "anonymous":
                    assert item.case.identity_id is None
                    assert item.observed == "anonymous_rejected"
                    assert item.http_status == 401
                    assert item.evidence == "anonymous_rejection"
                    anon_reject_count += 1
                elif should_allow:
                    assert item.case.identity_id == user_ids[identity]
                    assert item.observed == "allowed"
                    assert item.http_status == 200
                    assert item.evidence == "success_contract"
                    allow_count += 1
                else:
                    assert item.case.identity_id == user_ids[identity]
                    assert item.observed == "denied"
                    assert item.http_status == 403
                    assert item.evidence == "authorization_denial"
                    auth_deny_count += 1

            assert allow_count == 19
            assert auth_deny_count == 21
            assert anon_reject_count == 8
            assert allow_count + auth_deny_count + anon_reject_count == 48

        assert len(digests) == 1
    finally:
        engine2.dispose()

    _assert_no_secrets_in_sqlite(db_path, credentials)


@_REQUIRES_SMOKE_AND_KEYCLOAK
def test_core_pipeline_negative_tokens_recorded_as_auth_errors_not_denials(
    tmp_path: Path,
) -> None:
    """Tampered, ID and wrong-audience real tokens fail with 401/error even on expected denies."""
    credentials = local_credentials()
    inventory = _collect_live_inventory(credentials)
    passwords = _employee_passwords(credentials)
    db_path = tmp_path / "core_negative_tokens.sqlite3"

    provider = _NegativeTokenProvider(credentials["inventory_secret"], inventory)
    run = AuthorizationEngine(provider, _resource_settings()).run(
        load_policy(), inventory, passwords
    )

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(inventory)
        saved = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert saved.status == "failed"
        assert saved.passed is False
        assert saved.all_cases_attempted is True
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded = repo2.get_audit_run(run.run_id)
        assert reloaded is not None
        assert reloaded.status == "failed"
        assert reloaded.passed is False
        assert len(reloaded.results) == 48

        bad_identities = {"alice", "bob", "charlie"}
        bad_results = [r for r in reloaded.results if r.case.identity in bad_identities]
        good_results = [r for r in reloaded.results if r.case.identity not in bad_identities]
        assert len(bad_results) == 24
        assert len(good_results) == 24
        # Must stay error even on operations where expected == "deny".
        assert any(r.case.expected == "deny" for r in bad_results)
        assert all(
            r.observed == "authentication_failed"
            and r.verdict == "error"
            and r.evidence == "api_authentication_failed"
            and r.http_status == 401
            and r.attempted is True
            for r in bad_results
        )
        assert all(r.verdict == "match" for r in good_results)
    finally:
        engine2.dispose()

    _assert_no_secrets_in_sqlite(db_path, credentials)


@_REQUIRES_FULL_PIPELINE
def test_core_pipeline_wrong_password_persists_incomplete_run_and_issue(tmp_path: Path) -> None:
    """Failed real Chromium login persists explicit incomplete status and session_failed issue."""
    credentials = local_credentials()
    inventory = _collect_live_inventory(credentials)
    wrong_password = f"wrong-synthetic-{secrets.token_urlsafe(18)}"
    passwords = _employee_passwords(credentials)
    passwords["alice"] = SecretStr(wrong_password)
    db_path = tmp_path / "core_wrong_password.sqlite3"

    run = AuthorizationEngine(KeycloakAuthentication(), _resource_settings()).run(
        load_policy(), inventory, passwords
    )

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(inventory)
        saved = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert saved.status == "incomplete"
        assert saved.passed is False
        assert saved.all_cases_attempted is False
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded = repo2.get_audit_run(run.run_id)
        assert reloaded is not None
        assert reloaded.status == "incomplete"
        assert reloaded.passed is False
        assert reloaded.all_cases_attempted is False
        assert [(i.identity, i.kind) for i in reloaded.issues] == [("alice", "session_failed")]
        alice_results = [r for r in reloaded.results if r.case.identity == "alice"]
        other_results = [r for r in reloaded.results if r.case.identity != "alice"]
        assert len(alice_results) == 8
        assert all(
            r.observed == "not_executed"
            and r.verdict == "error"
            and r.evidence == "authentication_failed"
            and r.http_status is None
            and r.attempted is False
            for r in alice_results
        )
        assert len(other_results) == 40
        assert all(r.verdict == "match" and r.attempted is True for r in other_results)
    finally:
        engine2.dispose()

    _assert_no_secrets_in_sqlite(db_path, credentials, extra_secrets=(wrong_password,))


@_REQUIRES_SMOKE_AND_KEYCLOAK
def test_core_pipeline_infrastructure_errors_and_incomplete_snapshot_guard(
    tmp_path: Path,
) -> None:
    """Unavailable Keycloak/API produce explicit incomplete snapshot and failed audit evidence."""
    credentials = local_credentials()
    db_path = tmp_path / "core_infra_errors.sqlite3"

    # 1. Unavailable local Keycloak port -> InventoryError -> explicit incomplete snapshot.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_kc:
        closed_kc.bind(("127.0.0.1", 0))
        kc_port = closed_kc.getsockname()[1]
        with pytest.raises(InventoryError) as inv_error:
            KeycloakConnector(
                KeycloakSettings(
                    internal_url=f"http://127.0.0.1:{kc_port}",
                    realm=REALM,
                    inventory_client_id=INVENTORY,
                ),
                SecretStr(credentials["inventory_secret"]),
            ).collect()
        assert inv_error.value.kind == "unavailable"

    # 2. Real inventory + unavailable local resource API port -> 48 infrastructure errors.
    inventory = _collect_live_inventory(credentials)
    passwords = _employee_passwords(credentials)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_api:
        closed_api.bind(("127.0.0.1", 0))
        api_port = closed_api.getsockname()[1]
        run = AuthorizationEngine(
            _VerifiedPKCEProvider(), _resource_settings(port=api_port, timeout_seconds=1.0)
        ).run(load_policy(), inventory, passwords)

    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        incomplete_snap = repo1.record_incomplete_snapshot(
            provider="keycloak", realm=REALM, error_category=inv_error.value.kind
        )
        complete_snap = repo1.save_inventory_snapshot(inventory)

        # Incomplete snapshot cannot be linked to an audit run or drift comparison.
        with pytest.raises(PersistenceError, match="complete identity snapshot"):
            repo1.save_audit_run(run, snapshot_id=incomplete_snap.snapshot_id)
        with pytest.raises(PersistenceError, match="incomplete identity snapshot"):
            repo1.save_drift_events(
                complete_snap.snapshot_id,
                incomplete_snap.snapshot_id,
                [DriftEventInput(change_type="role_removed", role_name="employee")],
            )

        saved_run = repo1.save_audit_run(run, snapshot_id=complete_snap.snapshot_id)
        assert saved_run.status == "failed"
        assert saved_run.passed is False
        assert saved_run.all_cases_attempted is True
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded_incomplete = repo2.get_snapshot(incomplete_snap.snapshot_id)
        assert reloaded_incomplete is not None
        assert reloaded_incomplete.status == "incomplete"
        assert reloaded_incomplete.error_category == "unavailable"
        assert reloaded_incomplete.inventory is None

        reloaded_run = repo2.get_audit_run(run.run_id)
        assert reloaded_run is not None
        assert reloaded_run.status == "failed"
        assert reloaded_run.passed is False
        assert len(reloaded_run.results) == 48
        assert all(
            r.observed == "infrastructure_error"
            and r.verdict == "error"
            and r.evidence == "transport_error"
            and r.http_status is None
            and r.attempted is True
            for r in reloaded_run.results
        )
    finally:
        engine2.dispose()

    _assert_no_secrets_in_sqlite(db_path, credentials)


@_REQUIRES_SMOKE_AND_KEYCLOAK
def test_core_pipeline_independent_policy_detects_unexpected_allow_and_deny(
    tmp_path: Path,
) -> None:
    """An alternate reviewed policy detects real API discrepancies without mutating the lab."""
    credentials = local_credentials()
    inventory = _collect_live_inventory(credentials)
    passwords = _employee_passwords(credentials)
    baseline = load_policy()

    # Build a temporary alternate policy flipping two expectations:
    # - alice/directory.read: allow -> deny (real API returns 200 -> unexpected_allow)
    # - emma/hr.read: deny -> allow (real API returns 403 -> unexpected_deny)
    doc = yaml.safe_load(BASELINE_POLICY.read_text(encoding="utf-8"))
    doc["policy_version"] = "discrepancy-check-v1"
    for row in doc["rows"]:
        if row["identity"] == "alice":
            row["allow"].remove("directory.read")
            row["deny"].append("directory.read")
        elif row["identity"] == "emma":
            row["deny"].remove("hr.read")
            row["allow"].append("hr.read")
    alt_policy_path = tmp_path / "alt-policy.yaml"
    alt_policy_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    alt_policy = load_policy(alt_policy_path)

    run = AuthorizationEngine(_VerifiedPKCEProvider(), _resource_settings()).run(
        alt_policy, inventory, passwords
    )
    db_path = tmp_path / "core_discrepancy.sqlite3"
    engine1 = create_sqlite_engine(db_path)
    try:
        repo1 = AuditRepository(engine1)
        repo1.initialize()
        snapshot = repo1.save_inventory_snapshot(inventory)
        saved = repo1.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
        assert saved.status == "completed"
        assert saved.passed is False
        assert saved.all_cases_attempted is True
    finally:
        engine1.dispose()

    engine2 = create_sqlite_engine(db_path)
    try:
        repo2 = AuditRepository(engine2)
        reloaded = repo2.get_audit_run(run.run_id)
        assert reloaded is not None
        assert reloaded.policy_version == "discrepancy-check-v1"
        assert reloaded.status == "completed"
        assert reloaded.passed is False
        assert reloaded.all_cases_attempted is True
        by_pair = {(r.case.identity, r.case.operation.id): r for r in reloaded.results}
        assert len(by_pair) == 48
        assert set(r.case.identity for r in reloaded.results) == set(BASELINE_IDENTITIES)

        unexpected_allow = by_pair[("alice", "directory.read")]
        assert unexpected_allow.case.expected == "deny"
        assert unexpected_allow.observed == "allowed"
        assert unexpected_allow.http_status == 200
        assert unexpected_allow.verdict == "unexpected_allow"

        unexpected_deny = by_pair[("emma", "hr.read")]
        assert unexpected_deny.case.expected == "allow"
        assert unexpected_deny.observed == "denied"
        assert unexpected_deny.http_status == 403
        assert unexpected_deny.verdict == "unexpected_deny"

        matches = [r for r in reloaded.results if r.verdict == "match"]
        assert len(matches) == 46
        # Verify the baseline policy itself was never mutated.
        assert baseline.decision("alice", "directory.read") == "allow"
        assert baseline.decision("emma", "hr.read") == "deny"
    finally:
        engine2.dispose()

    _assert_no_secrets_in_sqlite(db_path, credentials)


@_REQUIRES_SMOKE_AND_KEYCLOAK
def test_core_pipeline_container_inventory_persists_across_app_restart() -> None:
    """Real deployed container inventory persists on /var/lib/accessproof across restart."""
    root = Path(__file__).resolve().parents[2]
    inv_result = subprocess.run(
        ["make", "--no-print-directory", "inventory"],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=60,
        check=True,
    )
    secret = local_credentials()["inventory_secret"]
    assert secret not in inv_result.stdout and secret not in inv_result.stderr
    live_inv = Inventory.model_validate_json(inv_result.stdout)

    temp_db = "/var/lib/accessproof/phase9_core_volume_test.sqlite3"
    save_probe = f"""
import json, sys
from pathlib import Path
from app.inventory import Inventory
from app.persistence import AuditRepository, create_sqlite_engine

inv = Inventory.model_validate_json(sys.stdin.read())
engine = create_sqlite_engine(Path({temp_db!r}))
try:
    repo = AuditRepository(engine)
    repo.initialize()
    snap = repo.save_inventory_snapshot(inv)
    print(json.dumps({{"snapshot_id": snap.snapshot_id}}))
finally:
    engine.dispose()
"""
    load_probe_template = """
import json
from pathlib import Path
from app.persistence import AuditRepository, create_sqlite_engine

engine = create_sqlite_engine(Path({temp_db!r}))
try:
    repo = AuditRepository(engine)
    snap = repo.get_snapshot({snapshot_id!r})
    assert snap is not None and snap.inventory is not None
    print(snap.inventory.model_dump_json())
finally:
    engine.dispose()
"""
    cleanup_probe = f"""
from pathlib import Path
for suffix in ("", "-wal", "-shm"):
    p = Path({temp_db!r} + suffix)
    if p.exists():
        p.unlink()
"""
    try:
        saved = subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", save_probe],
            cwd=root,
            input=live_inv.model_dump_json(),
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        snapshot_id = json.loads(saved.stdout.strip())["snapshot_id"]

        subprocess.run(
            ["docker", "compose", "restart", "accessproof-app"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        subprocess.run(
            ["docker", "compose", "up", "-d", "--wait", "--wait-timeout", "60", "accessproof-app"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            timeout=70,
        )

        load_probe = load_probe_template.format(temp_db=temp_db, snapshot_id=snapshot_id)
        loaded = subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", load_probe],
            cwd=root,
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        reloaded = Inventory.model_validate_json(loaded.stdout.strip())
        assert reloaded.provider == live_inv.provider
        assert reloaded.realm == live_inv.realm
        assert len(reloaded.identities) == 5
        assert len(reloaded.roles) == 9
        assert len(reloaded.groups) == 5
        assert sum(len(u.assignments) for u in reloaded.identities) == 15
        assert {u.username: u.effective_role_ids for u in reloaded.identities} == {
            u.username: u.effective_role_ids for u in live_inv.identities
        }
    finally:
        subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", cleanup_probe],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
