"""Opt-in real Keycloak and deployed independent resource API authorization checks."""

import os
import subprocess
from pathlib import Path
from textwrap import dedent

import httpx
import pytest

from scripts.keycloak_lab import (
    BASE_URL,
    INVENTORY,
    ISSUER,
    REALM,
    browser_token_session,
    local_credentials,
    token,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1"
    or os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires both deployed Python services and the configured local Keycloak realm",
)

# Explicit Phase 0 review matrix. No imports from the resource API or role mappings.
OPERATIONS = [
    ("directory.read", "GET", "/resources/directory"),
    ("hr.read", "GET", "/resources/hr/records"),
    ("hr.write", "POST", "/resources/hr/records"),
    ("finance.read", "GET", "/resources/finance/reports"),
    ("finance.write", "POST", "/resources/finance/transactions"),
    ("it.read", "GET", "/resources/it/repository"),
    ("it.deploy", "POST", "/resources/it/deployment"),
    ("admin.read", "GET", "/resources/admin/settings"),
]


@pytest.fixture
def api():
    port = int(os.environ.get("RESOURCE_API_PORT", "8001"))
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10, trust_env=False) as client:
        yield client


@pytest.fixture(scope="module")
def discovery():
    response = httpx.get(f"{ISSUER}/.well-known/openid-configuration", timeout=10, trust_env=False)
    response.raise_for_status()
    document = response.json()
    for key, suffix in {
        "issuer": "",
        "authorization_endpoint": "/protocol/openid-connect/auth",
        "token_endpoint": "/protocol/openid-connect/token",
        "userinfo_endpoint": "/protocol/openid-connect/userinfo",
    }.items():
        assert document[key] == ISSUER + suffix
    return document


def assert_operation(api, operation, method, path, expected, headers=None):
    kwargs = {"json": {"reference": "demo"}} if method == "POST" else {}
    response = api.request(method, path, headers=headers, **kwargs)
    assert response.status_code == expected, f"{operation} expected {expected}"
    if expected == 200:
        assert response.json()["operation"] == operation
        assert isinstance(response.json()["data"], dict)
    elif expected == 401:
        assert response.headers["WWW-Authenticate"] == "Bearer"
    else:
        assert response.json() == {"detail": "Insufficient permissions"}


@pytest.mark.parametrize(
    ("username", "allowed"),
    [
        ("alice", {"directory.read", "hr.read", "hr.write"}),
        ("bob", {"directory.read", "finance.read", "finance.write"}),
        ("charlie", {"directory.read", "it.read", "it.deploy"}),
        ("david", {op[0] for op in OPERATIONS}),
        ("emma", {"directory.read", "it.read"}),
    ],
)
def test_real_identity_operation_matrix(api, discovery, username, allowed):
    password = local_credentials()["employee_passwords"][username]
    with browser_token_session(username, password, discovery) as tokens:
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}
        for operation, method, path in OPERATIONS:
            assert_operation(
                api, operation, method, path, 200 if operation in allowed else 403, headers
            )


@pytest.mark.parametrize(("operation", "method", "path"), OPERATIONS)
def test_real_anonymous_operation(api, operation, method, path):
    assert_operation(api, operation, method, path, 401)


def test_real_invalid_tokens(api, discovery):
    password = local_credentials()["employee_passwords"]["alice"]
    with browser_token_session("alice", password, discovery) as tokens:
        body, signature = tokens["access_token"].rsplit(".", 1)
        changed = body + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
        for invalid in (changed, tokens["id_token"], "invalid.token"):
            response = api.get(
                "/resources/directory", headers={"Authorization": f"Bearer {invalid}"}
            )
            assert response.status_code == 401
            assert response.json() == {"detail": "Valid bearer access token required"}


def test_real_inventory_token_wrong_audience(api):
    # The scoped read-only inventory token has the same realm issuer but a different audience.
    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as provider:
        access_token = token(
            provider,
            REALM,
            grant_type="client_credentials",
            client_id=INVENTORY,
            client_secret=local_credentials()["inventory_secret"],
        )
    response = api.get("/resources/directory", headers={"Authorization": f"Bearer {access_token}"})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_container_verification_failure_boundaries(discovery):
    # Exercise actual container networking with a real token. The separate probe process
    # constructs test app instances without changing the running API or Keycloak settings.
    probe = dedent("""
        import asyncio
        import sys

        import httpx

        from demo_resource_api.main import create_app
        from demo_resource_api.security import Settings

        async def verify():
            token = sys.stdin.read()
            headers = {"Authorization": f"Bearer {token}"}
            defaults = Settings()
            for settings, expected in (
                (defaults, 200),
                (Settings(issuer="http://127.0.0.1:8080/realms/wrong",
                          jwks_url=defaults.jwks_url), 401),
                (Settings(issuer=defaults.issuer,
                          jwks_url="http://127.0.0.1:1/unavailable"), 503),
            ):
                transport = httpx.ASGITransport(app=create_app(settings))
                async with httpx.AsyncClient(transport=transport, base_url="http://probe") as api:
                    response = await api.get("/resources/directory", headers=headers)
                    assert response.status_code == expected, f"Expected HTTP {expected}"
                    assert (await api.get("/api/v1/health")).status_code == 200

        asyncio.run(verify())
    """)
    root = Path(__file__).resolve().parents[2]
    subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=root, check=True)
    password = local_credentials()["employee_passwords"]["alice"]
    with browser_token_session("alice", password, discovery) as tokens:
        subprocess.run(
            ["docker", "compose", "exec", "-T", "accessproof-resource-api", "python", "-c", probe],
            cwd=root,
            input=tokens["access_token"],
            text=True,
            timeout=30,
            check=True,
        )
