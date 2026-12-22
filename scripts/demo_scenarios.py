"""Controlled local cybersecurity demonstration scenarios with guaranteed restoration (Phase 15).

All scenarios execute strictly against the isolated loopback IAM laboratory (127.0.0.1) using
synthetic identities and data. Every temporary Keycloak mutation runs inside try/finally with
deterministic rollback, and ephemeral misconfigured resource API instances keep full RS256 JWT
signature, issuer, audience and expiration validation intact without modifying demo_resource_api.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
import jwt
import uvicorn
from fastapi import Depends, FastAPI, Request
from jwt import PyJWKClient
from pydantic import SecretStr

from app.authentication import AuthenticatedSession, AuthenticationError, KeycloakAuthentication
from app.authorization import AuthenticationProvider, AuthorizationEngine, AuthorizationSettings
from app.drift import (
    capture_snapshot,
    compare_and_record_drift,
    compare_with_previous,
    compute_drift,
)
from app.findings import generate_and_save_findings
from app.persistence import AuditRepository, create_sqlite_engine
from app.policy import load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from app.reporting import (
    assert_secret_free_export,
    export_audit_report_json,
    export_findings_csv,
    export_results_csv,
)
from demo_resource_api.main import validate_write
from demo_resource_api.security import Settings as ResourceSettings
from demo_resource_api.security import require_roles
from scripts.keycloak_lab import (
    BASE_URL,
    BROWSER,
    CALLBACK,
    INVENTORY,
    ISSUER,
    REALM,
    RESOURCE_API,
    TEMPLATE,
    LoginForm,
    LoopbackCookiePolicy,
    local_credentials,
    operator_token,
    verify,
)

ScenarioName = Literal[
    "baseline",
    "excessive-iam",
    "api-over-permissive",
    "api-incorrect-deny",
    "permission-drift",
]
ALL_SCENARIOS: tuple[ScenarioName, ...] = (
    "baseline",
    "excessive-iam",
    "api-over-permissive",
    "api-incorrect-deny",
    "permission-drift",
)
MisconfigMode = Literal["over_permissive", "incorrect_deny"]


@dataclass(frozen=True)
class ScenarioOutcome:
    scenario: str
    description: str
    run_id: str | None
    passed: bool | None
    recorded_cases: int
    unexpected_allow: int
    unexpected_deny: int
    errors: int
    finding_count: int
    finding_summaries: tuple[str, ...]
    drift_added_count: int
    drift_removed_count: int
    restored_baseline_verified: bool
    export_json_bytes: int
    export_findings_csv_rows: int
    export_results_csv_rows: int


class VerifiedPKCEAuthentication:
    """Real OIDC Authorization Code + S256 PKCE flow with full RS256 JWKS verification.

    Unlike scripts.keycloak_lab.browser_token_session, this helper never asserts baseline-only
    role sets so controlled excessive-permission scenarios authenticate legitimately while still
    enforcing RS256 signature, issuer, audience, azp, expiration and subject checks.
    """

    def __init__(self, *, timeout_seconds: float = 10.0) -> None:
        self._timeout = timeout_seconds
        with httpx.Client(base_url=BASE_URL, timeout=timeout_seconds, trust_env=False) as client:
            resp = client.get(f"/realms/{REALM}/.well-known/openid-configuration")
            resp.raise_for_status()
            self._discovery = resp.json()
        self._jwk_client = PyJWKClient(self._discovery["jwks_uri"])

    @contextmanager
    def authenticate(self, username: str, password: SecretStr) -> Iterator[AuthenticatedSession]:
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        state = secrets.token_urlsafe(24)
        auth_params = {
            "client_id": BROWSER,
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": CALLBACK,
            "state": state,
            "nonce": secrets.token_urlsafe(24),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        cookies = CookieJar(policy=LoopbackCookiePolicy())
        with httpx.Client(
            timeout=self._timeout, trust_env=False, follow_redirects=False, cookies=cookies
        ) as browser:
            form_resp = browser.get(self._discovery["authorization_endpoint"], params=auth_params)
            if form_resp.status_code != 200:
                raise AuthenticationError("provider_unavailable", "Login form unavailable")
            parser = LoginForm()
            parser.feed(form_resp.text)
            if parser.action is None:
                raise AuthenticationError("invalid_response", "Login form action missing")
            action = urljoin(BASE_URL, parser.action)
            if urlsplit(action).netloc != urlsplit(BASE_URL).netloc:
                raise AuthenticationError("invalid_response", "Login action outside local provider")

            login_req = browser.build_request(
                "POST",
                action,
                data={
                    "username": username,
                    "password": password.get_secret_value(),
                    "credentialId": "",
                },
            )
            login_req.headers.pop("Cookie", None)
            browser.cookies.set_cookie_header(login_req)
            login_resp = browser.send(login_req)
            if login_resp.status_code not in {302, 303}:
                raise AuthenticationError("credentials_rejected", "Synthetic login rejected")

            location = urlsplit(login_resp.headers.get("Location", ""))
            actual_callback = f"{location.scheme}://{location.netloc}{location.path}"
            params = parse_qs(location.query)
            if (
                actual_callback != CALLBACK
                or params.get("state") != [state]
                or len(params.get("code", [])) != 1
            ):
                raise AuthenticationError("callback_mismatch", "Callback state/URI mismatch")

            token_resp = browser.post(
                self._discovery["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "client_id": BROWSER,
                    "redirect_uri": CALLBACK,
                    "code": params["code"][0],
                    "code_verifier": verifier,
                },
            )
            if token_resp.status_code != 200:
                raise AuthenticationError("exchange_failed", "PKCE code exchange failed")
            tokens = token_resp.json()
            access_token = tokens["access_token"]
            refresh_token = tokens["refresh_token"]

            try:
                signing_key = self._jwk_client.get_signing_key_from_jwt(access_token)
                payload = jwt.decode(
                    access_token,
                    signing_key.key,
                    algorithms=["RS256"],
                    issuer=ISSUER,
                    audience=RESOURCE_API,
                    options={"require": ["exp", "iat", "sub", "iss", "aud"]},
                )
                if payload.get("azp") != BROWSER or payload.get("preferred_username") != username:
                    raise AuthenticationError("token_invalid", "Verified token claim mismatch")
                session = AuthenticatedSession(
                    username=username,
                    subject=str(payload["sub"]),
                    expires_at=int(payload["exp"]),
                    _access_token=SecretStr(access_token),
                )
                try:
                    yield session
                finally:
                    session.close()
            finally:
                browser.post(
                    f"{ISSUER}/protocol/openid-connect/logout",
                    data={"client_id": BROWSER, "refresh_token": refresh_token},
                )


def build_misconfigured_resource_app(
    mode: MisconfigMode,
    *,
    settings: ResourceSettings | None = None,
) -> FastAPI:
    """Build an isolated demonstration API with ONE intentional RBAC bug and intact JWT checks.

    Never weakens RS256 signature, issuer, audience or expiration verification; only alters
    a single endpoint's required role list so AccessProof's independent detection is verified.
    """
    resolved_settings = settings or ResourceSettings(
        issuer=ISSUER,
        jwks_url=f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/certs",
    )
    app = FastAPI(
        title=f"AccessProof controlled demo API ({mode})",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = resolved_settings

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"service": "accessproof-demo-misconfig", "status": "ok", "mode": mode}

    @app.get("/resources/directory", dependencies=[Depends(require_roles("employee"))])
    def directory() -> dict:
        return {"operation": "directory.read", "data": {"department": "Demo Corporation"}}

    # Intentional incorrect denial: requires administrator instead of hr-manager.
    hr_read_roles = ("administrator",) if mode == "incorrect_deny" else ("hr-manager",)

    @app.get("/resources/hr/records", dependencies=[Depends(require_roles(*hr_read_roles))])
    def hr_read() -> dict:
        return {"operation": "hr.read", "data": {"record_id": "demo-employee-001"}}

    @app.post("/resources/hr/records", dependencies=[Depends(require_roles("hr-manager"))])
    async def hr_write(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "hr.write", "data": {"simulation": "record update accepted"}}

    # Intentional overly permissive rule: allows any employee to read finance reports.
    finance_read_roles = (
        ("finance-user", "employee") if mode == "over_permissive" else ("finance-user",)
    )

    @app.get(
        "/resources/finance/reports",
        dependencies=[Depends(require_roles(*finance_read_roles))],
    )
    def finance_read() -> dict:
        return {"operation": "finance.read", "data": {"report_id": "demo-report-001"}}

    @app.post(
        "/resources/finance/transactions", dependencies=[Depends(require_roles("finance-user"))]
    )
    async def finance_write(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "finance.write", "data": {"simulation": "transaction accepted"}}

    @app.get(
        "/resources/it/repository", dependencies=[Depends(require_roles("developer", "intern"))]
    )
    def it_read() -> dict:
        return {"operation": "it.read", "data": {"repository": "demo-repository"}}

    @app.post("/resources/it/deployment", dependencies=[Depends(require_roles("developer"))])
    async def it_deploy(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "it.deploy", "data": {"simulation": "deployment accepted"}}

    @app.get("/resources/admin/settings", dependencies=[Depends(require_roles("administrator"))])
    def admin_read() -> dict:
        return {"operation": "admin.read", "data": {"mode": "synthetic-laboratory"}}

    return app


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def ephemeral_resource_server(app: FastAPI) -> Iterator[str]:
    """Run an ephemeral demonstration API strictly on 127.0.0.1 and tear it down in finally."""
    port = _allocate_loopback_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            try:
                resp = httpx.get(f"{base_url}/api/v1/health", timeout=1.0, trust_env=False)
                if resp.status_code == 200:
                    ready = True
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
        if not ready:
            raise RuntimeError("Ephemeral loopback demonstration API did not become ready")
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def _connector(credentials: dict) -> KeycloakConnector:
    return KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    )


def _passwords(credentials: dict) -> dict[str, SecretStr]:
    return {name: SecretStr(val) for name, val in credentials["employee_passwords"].items()}


def _deployed_resource_url() -> str:
    port = int(os.environ.get("RESOURCE_API_PORT", "8001"))
    return f"http://127.0.0.1:{port}"


def restore_keycloak_baseline(credentials: dict) -> None:
    """Idempotently restore every synthetic employee's direct roles and group memberships."""
    baseline = json.loads(TEMPLATE.read_text())
    realm_root = f"/admin/realms/{REALM}"
    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as client:
        headers = {"Authorization": f"Bearer {operator_token(client, credentials)}"}
        roles_by_name = {
            r["name"]: r for r in client.get(f"{realm_root}/roles", headers=headers).json()
        }
        groups_by_path = {
            g["path"]: g for g in client.get(f"{realm_root}/groups", headers=headers).json()
        }
        users = client.get(
            f"{realm_root}/users", headers=headers, params={"first": 0, "max": 100}
        ).json()
        users_by_name = {u["username"]: u for u in users}

        for expected_user in baseline["users"]:
            username = expected_user["username"]
            user = users_by_name[username]
            uid = user["id"]

            # Reconcile direct realm roles.
            want_roles = set(expected_user.get("realmRoles", []))
            current_roles = client.get(
                f"{realm_root}/users/{uid}/role-mappings/realm", headers=headers
            ).json()
            built_in = {f"default-roles-{REALM}", "offline_access", "uma_authorization"}
            current_business = {
                r["name"]: r
                for r in current_roles
                if r["name"] in roles_by_name and r["name"] not in built_in
            }
            to_remove = [current_business[n] for n in sorted(set(current_business) - want_roles)]
            to_add = [roles_by_name[n] for n in sorted(want_roles - set(current_business))]
            if to_remove:
                r = client.request(
                    "DELETE",
                    f"{realm_root}/users/{uid}/role-mappings/realm",
                    headers=headers,
                    json=to_remove,
                )
                r.raise_for_status()
            if to_add:
                r = client.post(
                    f"{realm_root}/users/{uid}/role-mappings/realm",
                    headers=headers,
                    json=to_add,
                )
                r.raise_for_status()

            # Reconcile direct group memberships.
            want_groups = set(expected_user.get("groups", []))
            current_groups = {
                g["path"]: g
                for g in client.get(f"{realm_root}/users/{uid}/groups", headers=headers).json()
            }
            for path in sorted(set(current_groups) - want_groups):
                r = client.delete(
                    f"{realm_root}/users/{uid}/groups/{current_groups[path]['id']}",
                    headers=headers,
                )
                r.raise_for_status()
            for path in sorted(want_groups - set(current_groups)):
                r = client.put(
                    f"{realm_root}/users/{uid}/groups/{groups_by_path[path]['id']}",
                    headers=headers,
                )
                r.raise_for_status()

    # Re-verify the complete Phase 2 realm baseline contract.
    verify(credentials)


def _execute_and_persist(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
    *,
    resource_url: str,
) -> tuple[str, str, int, int, int, int, tuple[str, ...], int, int, int]:
    """Collect snapshot, execute 48-case audit, persist findings/drift and validate exports."""
    connector = _connector(credentials)
    snapshot = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
    if snapshot.status != "complete" or snapshot.inventory is None:
        raise RuntimeError("Complete inventory snapshot is required to execute scenario")
    policy = load_policy()
    run = AuthorizationEngine(
        auth_provider,
        AuthorizationSettings(resource_url=resource_url),
    ).run(policy, snapshot.inventory, _passwords(credentials))
    stored_run = repo.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
    findings = generate_and_save_findings(repo, stored_run.run_id)
    compare_with_previous(repo, snapshot.snapshot_id, persist=True)

    # Validate JSON and CSV export generation & secret-free invariant for every scenario.
    json_report = export_audit_report_json(repo, stored_run.run_id)
    fcsv = export_findings_csv(repo, stored_run.run_id)
    rcsv = export_results_csv(repo, stored_run.run_id)
    assert_secret_free_export(json_report)
    assert_secret_free_export(fcsv)
    assert_secret_free_export(rcsv)

    unexpected_allow = sum(1 for r in stored_run.results if r.verdict == "unexpected_allow")
    unexpected_deny = sum(1 for r in stored_run.results if r.verdict == "unexpected_deny")
    errors = sum(1 for r in stored_run.results if r.verdict == "error")
    summaries = tuple(f.summary for f in findings)
    return (
        snapshot.snapshot_id,
        stored_run.run_id,
        len(stored_run.results),
        unexpected_allow,
        unexpected_deny,
        errors,
        summaries,
        len(json_report.encode("utf-8")),
        max(0, len(fcsv.splitlines()) - 1),
        max(0, len(rcsv.splitlines()) - 1),
    )


def run_baseline_scenario(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
) -> ScenarioOutcome:
    """Scenario 1: Verify the clean 48-case baseline against deployed local services."""
    (
        _snap_id,
        run_id,
        recorded,
        u_allow,
        u_deny,
        errors,
        summaries,
        json_bytes,
        fcsv_rows,
        rcsv_rows,
    ) = _execute_and_persist(
        repo, auth_provider, credentials, resource_url=_deployed_resource_url()
    )
    stored = repo.get_audit_run(run_id)
    if stored is None:
        raise RuntimeError("Persisted baseline audit run could not be reloaded")
    return ScenarioOutcome(
        scenario="baseline",
        description="Clean 48-case secure baseline against deployed Keycloak and Resource API",
        run_id=run_id,
        passed=stored.passed,
        recorded_cases=recorded,
        unexpected_allow=u_allow,
        unexpected_deny=u_deny,
        errors=errors,
        finding_count=len(summaries),
        finding_summaries=summaries,
        drift_added_count=0,
        drift_removed_count=0,
        restored_baseline_verified=stored.passed,
        export_json_bytes=json_bytes,
        export_findings_csv_rows=fcsv_rows,
        export_results_csv_rows=rcsv_rows,
    )


def run_excessive_iam_scenario(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
) -> ScenarioOutcome:
    """Scenario 2: Grant direct finance-user to emma, detect drift + 2 excessive allows, restore."""
    connector = _connector(credentials)
    snap_before = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
    if snap_before.inventory is None:
        raise RuntimeError("Complete baseline snapshot is required before excessive-iam scenario")
    emma = next(u for u in snap_before.inventory.identities if u.username == "emma")
    finance_role = next(r for r in snap_before.inventory.roles if r.name == "finance-user")

    realm_root = f"/admin/realms/{REALM}"
    role_url = f"{realm_root}/users/{emma.id}/role-mappings/realm"
    role_payload = [{"id": finance_role.id, "name": finance_role.name}]

    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as admin:
        headers = {"Authorization": f"Bearer {operator_token(admin, credentials)}"}
        try:
            resp = admin.post(role_url, headers=headers, json=role_payload)
            resp.raise_for_status()

            (
                drifted_snap_id,
                run_id,
                recorded,
                u_allow,
                u_deny,
                errors,
                summaries,
                json_bytes,
                fcsv_rows,
                rcsv_rows,
            ) = _execute_and_persist(
                repo, auth_provider, credentials, resource_url=_deployed_resource_url()
            )
            add_report, _ = compare_and_record_drift(
                repo, snap_before.snapshot_id, drifted_snap_id, persist=True
            )
        finally:
            admin.request("DELETE", role_url, headers=headers, json=role_payload)

    # Restore verification: snapshot + removal drift + 48-case baseline rerun.
    snap_after = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
    rem_report, _ = compare_and_record_drift(
        repo, drifted_snap_id, snap_after.snapshot_id, persist=True
    )
    net_drift = compute_drift(snap_before, snap_after)
    post_baseline = run_baseline_scenario(repo, auth_provider, credentials)
    restored_ok = (not net_drift.has_drift) and bool(post_baseline.passed)

    return ScenarioOutcome(
        scenario="excessive-iam",
        description=(
            "Grant direct finance-user role to emma in Keycloak; detect drift and 2 excessive "
            "finance access findings against deployed API, then restore and re-verify baseline"
        ),
        run_id=run_id,
        passed=False if (u_allow or u_deny or errors) else True,
        recorded_cases=recorded,
        unexpected_allow=u_allow,
        unexpected_deny=u_deny,
        errors=errors,
        finding_count=len(summaries),
        finding_summaries=summaries,
        drift_added_count=add_report.assignment_added_count,
        drift_removed_count=rem_report.assignment_removed_count,
        restored_baseline_verified=restored_ok,
        export_json_bytes=json_bytes,
        export_findings_csv_rows=fcsv_rows,
        export_results_csv_rows=rcsv_rows,
    )


def run_api_misconfig_scenario(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
    *,
    mode: MisconfigMode,
) -> ScenarioOutcome:
    """Scenarios 3 & 4: Ephemeral loopback API misconfiguration with untouched Keycloak."""
    scenario_name = "api-over-permissive" if mode == "over_permissive" else "api-incorrect-deny"
    description = (
        "Ephemeral loopback API permits any employee on finance.read while Keycloak stays clean; "
        "detect 3 unexpected allows independently of IAM inventory"
        if mode == "over_permissive"
        else "Ephemeral loopback API restricts hr.read to administrator only while Keycloak stays "
        "clean; detect 1 unexpected denial for alice"
    )
    misconfig_app = build_misconfigured_resource_app(mode)
    with ephemeral_resource_server(misconfig_app) as ephemeral_url:
        (
            _snap_id,
            run_id,
            recorded,
            u_allow,
            u_deny,
            errors,
            summaries,
            json_bytes,
            fcsv_rows,
            rcsv_rows,
        ) = _execute_and_persist(repo, auth_provider, credentials, resource_url=ephemeral_url)

    # Confirm the deployed secure resource API remains untouched and passes 48/48.
    post_baseline = run_baseline_scenario(repo, auth_provider, credentials)
    return ScenarioOutcome(
        scenario=scenario_name,
        description=description,
        run_id=run_id,
        passed=False if (u_allow or u_deny or errors) else True,
        recorded_cases=recorded,
        unexpected_allow=u_allow,
        unexpected_deny=u_deny,
        errors=errors,
        finding_count=len(summaries),
        finding_summaries=summaries,
        drift_added_count=0,
        drift_removed_count=0,
        restored_baseline_verified=bool(post_baseline.passed),
        export_json_bytes=json_bytes,
        export_findings_csv_rows=fcsv_rows,
        export_results_csv_rows=rcsv_rows,
    )


def run_permission_drift_scenario(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
) -> ScenarioOutcome:
    """Scenario 5: Direct + group permission additions and removals across snapshots."""
    connector = _connector(credentials)
    snap_before = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
    if snap_before.inventory is None:
        raise RuntimeError("Complete baseline snapshot is required before excessive-iam scenario")
    emma = next(u for u in snap_before.inventory.identities if u.username == "emma")
    finance_role = next(r for r in snap_before.inventory.roles if r.name == "finance-user")
    hr_group = next(g for g in snap_before.inventory.groups if g.name == "Human Resources")

    realm_root = f"/admin/realms/{REALM}"
    role_url = f"{realm_root}/users/{emma.id}/role-mappings/realm"
    group_url = f"{realm_root}/users/{emma.id}/groups/{hr_group.id}"
    role_payload = [{"id": finance_role.id, "name": finance_role.name}]

    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as admin:
        headers = {"Authorization": f"Bearer {operator_token(admin, credentials)}"}
        try:
            admin.post(role_url, headers=headers, json=role_payload).raise_for_status()
            admin.put(group_url, headers=headers).raise_for_status()
            snap_drifted = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
        finally:
            admin.request("DELETE", role_url, headers=headers, json=role_payload)
            admin.delete(group_url, headers=headers)

    snap_restored = capture_snapshot(repo, connector, provider_name="keycloak", realm=REALM)
    add_report, _ = compare_and_record_drift(
        repo, snap_before.snapshot_id, snap_drifted.snapshot_id, persist=True
    )
    rem_report, _ = compare_and_record_drift(
        repo, snap_drifted.snapshot_id, snap_restored.snapshot_id, persist=True
    )
    net_drift = compute_drift(snap_before, snap_restored)
    post_baseline = run_baseline_scenario(repo, auth_provider, credentials)

    return ScenarioOutcome(
        scenario="permission-drift",
        description=(
            "Add and remove direct finance-user role and Human Resources group membership on "
            "emma; verify exact direct/group/composite additions, removals and 0 net drift"
        ),
        run_id=post_baseline.run_id,
        passed=post_baseline.passed,
        recorded_cases=post_baseline.recorded_cases,
        unexpected_allow=post_baseline.unexpected_allow,
        unexpected_deny=post_baseline.unexpected_deny,
        errors=post_baseline.errors,
        finding_count=post_baseline.finding_count,
        finding_summaries=post_baseline.finding_summaries,
        drift_added_count=len(add_report.events),
        drift_removed_count=len(rem_report.events),
        restored_baseline_verified=(not net_drift.has_drift) and bool(post_baseline.passed),
        export_json_bytes=post_baseline.export_json_bytes,
        export_findings_csv_rows=post_baseline.export_findings_csv_rows,
        export_results_csv_rows=post_baseline.export_results_csv_rows,
    )


def execute_scenarios(
    repo: AuditRepository,
    auth_provider: AuthenticationProvider,
    credentials: dict,
    scenarios: tuple[ScenarioName, ...] = ALL_SCENARIOS,
) -> tuple[ScenarioOutcome, ...]:
    """Execute one or more controlled scenarios with guaranteed final baseline restoration."""
    outcomes: list[ScenarioOutcome] = []
    try:
        for name in scenarios:
            if name == "baseline":
                outcomes.append(run_baseline_scenario(repo, auth_provider, credentials))
            elif name == "excessive-iam":
                outcomes.append(run_excessive_iam_scenario(repo, auth_provider, credentials))
            elif name == "api-over-permissive":
                outcomes.append(
                    run_api_misconfig_scenario(
                        repo, auth_provider, credentials, mode="over_permissive"
                    )
                )
            elif name == "api-incorrect-deny":
                outcomes.append(
                    run_api_misconfig_scenario(
                        repo, auth_provider, credentials, mode="incorrect_deny"
                    )
                )
            elif name == "permission-drift":
                outcomes.append(run_permission_drift_scenario(repo, auth_provider, credentials))
    finally:
        restore_keycloak_baseline(credentials)
    return tuple(outcomes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run controlled local IAM cybersecurity demonstration scenarios."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Execute controlled local scenarios and restore baseline.")
    run_cmd.add_argument(
        "--scenario",
        choices=("all", *ALL_SCENARIOS),
        default="all",
        help="Scenario to run (default: all).",
    )
    run_cmd.add_argument(
        "--db-path",
        type=Path,
        default=Path("tmp/phase15-demo.sqlite3"),
        help="Local SQLite file to record scenario runs, findings and drift.",
    )
    run_cmd.add_argument(
        "--pkce-direct",
        action="store_true",
        help="Use direct RS256-verified OIDC PKCE helper instead of Playwright Chromium.",
    )

    sub.add_parser("restore", help="Restore and verify the exact synthetic Keycloak baseline.")
    args = parser.parse_args(argv)
    credentials = local_credentials()

    if args.command == "restore":
        restore_keycloak_baseline(credentials)
        print(json.dumps({"restored": True, "realm": REALM}))
        return 0

    selected: tuple[ScenarioName, ...] = (
        ALL_SCENARIOS if args.scenario == "all" else (args.scenario,)
    )
    auth_provider: AuthenticationProvider = (
        VerifiedPKCEAuthentication() if args.pkce_direct else KeycloakAuthentication()
    )

    engine = create_sqlite_engine(args.db_path)
    try:
        repo = AuditRepository(engine)
        repo.initialize()
        outcomes = execute_scenarios(repo, auth_provider, credentials, scenarios=selected)
    finally:
        engine.dispose()

    payload = json.dumps(
        {
            "realm": REALM,
            "database_path": str(args.db_path),
            "scenarios": [asdict(item) for item in outcomes],
            "all_restored": all(item.restored_baseline_verified for item in outcomes),
        },
        indent=2,
    )
    assert_secret_free_export(payload)
    print(payload)
    return 0 if all(item.restored_baseline_verified for item in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
