"""Offline unit tests for Phase 15 controlled cybersecurity demonstration scenarios."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from demo_resource_api.security import Settings as ResourceSettings
from scripts.demo_scenarios import (
    ALL_SCENARIOS,
    build_misconfigured_resource_app,
    ephemeral_resource_server,
)

ISSUER = "http://127.0.0.1:8080/realms/accessproof-demo"
JWKS = f"{ISSUER}/protocol/openid-connect/certs"


@pytest.fixture(scope="module")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def mock_jwks(monkeypatch: pytest.MonkeyPatch, private_key) -> None:
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    key_doc = {"keys": [{**public, "kid": "demo-key", "use": "sig", "alg": "RS256"}]}

    def fake_get(url: str, **kwargs):
        assert url == JWKS
        return httpx.Response(200, json=key_doc, request=httpx.Request("GET", url))

    monkeypatch.setattr("demo_resource_api.security.httpx.get", fake_get)


def _issue_token(private_key, roles: list[str], *, expired: bool = False) -> str:
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "iss": ISSUER,
        "aud": "accessproof-resource-api",
        "sub": "synthetic-demo-user",
        "typ": "Bearer",
        "iat": now - 120 if expired else now,
        "exp": now - 10 if expired else now + 60,
        "realm_access": {"roles": roles},
    }
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "demo-key"})


def test_all_five_planned_scenarios_are_registered() -> None:
    assert ALL_SCENARIOS == (
        "baseline",
        "excessive-iam",
        "api-over-permissive",
        "api-incorrect-deny",
        "permission-drift",
    )


@pytest.mark.parametrize("mode", ["over_permissive", "incorrect_deny"])
def test_misconfigured_demo_apis_never_bypass_jwt_authentication(
    mock_jwks: None, private_key, mode: str
) -> None:
    app = build_misconfigured_resource_app(
        mode, settings=ResourceSettings(issuer=ISSUER, jwks_url=JWKS)
    )
    expired = _issue_token(private_key, ["administrator", "employee"], expired=True)
    with TestClient(app) as client:
        for method, path in (
            ("GET", "/resources/directory"),
            ("GET", "/resources/hr/records"),
            ("POST", "/resources/hr/records"),
            ("GET", "/resources/finance/reports"),
            ("POST", "/resources/finance/transactions"),
            ("GET", "/resources/it/repository"),
            ("POST", "/resources/it/deployment"),
            ("GET", "/resources/admin/settings"),
        ):
            # Anonymous requests must still receive 401.
            anon = client.request(method, path)
            assert anon.status_code == 401
            assert anon.headers["WWW-Authenticate"] == "Bearer"

            # Expired tokens must still receive 401.
            exp_resp = client.request(method, path, headers={"Authorization": f"Bearer {expired}"})
            assert exp_resp.status_code == 401


def test_over_permissive_demo_api_changes_only_finance_read(
    mock_jwks: None, private_key
) -> None:
    app = build_misconfigured_resource_app(
        "over_permissive", settings=ResourceSettings(issuer=ISSUER, jwks_url=JWKS)
    )
    intern_token = _issue_token(private_key, ["employee", "intern"])
    headers = {"Authorization": f"Bearer {intern_token}"}
    with TestClient(app) as client:
        # Misconfigured endpoint allows employee unexpectedly.
        fin_read = client.get("/resources/finance/reports", headers=headers)
        assert fin_read.status_code == 200
        assert fin_read.json()["operation"] == "finance.read"

        # Other protected operations remain strictly enforced.
        fin_write = client.post(
            "/resources/finance/transactions", headers=headers, json={"reference": "demo"}
        )
        assert fin_write.status_code == 403
        assert client.get("/resources/admin/settings", headers=headers).status_code == 403
        assert client.get("/resources/hr/records", headers=headers).status_code == 403


def test_incorrect_deny_demo_api_changes_only_hr_read(mock_jwks: None, private_key) -> None:
    app = build_misconfigured_resource_app(
        "incorrect_deny", settings=ResourceSettings(issuer=ISSUER, jwks_url=JWKS)
    )
    hr_token = _issue_token(private_key, ["employee", "hr-manager"])
    admin_token = _issue_token(private_key, ["employee", "hr-manager", "administrator"])
    with TestClient(app) as client:
        # HR manager is incorrectly denied on hr.read.
        hr_read = client.get(
            "/resources/hr/records", headers={"Authorization": f"Bearer {hr_token}"}
        )
        assert hr_read.status_code == 403

        # HR write still works for hr-manager, and admin still passes hr.read.
        hr_write = client.post(
            "/resources/hr/records",
            headers={"Authorization": f"Bearer {hr_token}"},
            json={"reference": "demo"},
        )
        assert hr_write.status_code == 200
        assert (
            client.get(
                "/resources/hr/records", headers={"Authorization": f"Bearer {admin_token}"}
            ).status_code
            == 200
        )


def test_ephemeral_resource_server_binds_strictly_to_loopback_and_shuts_down() -> None:
    app = build_misconfigured_resource_app("over_permissive")
    with ephemeral_resource_server(app) as base_url:
        assert base_url.startswith("http://127.0.0.1:")
        resp = httpx.get(f"{base_url}/api/v1/health", timeout=2.0, trust_env=False)
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
        assert resp.json()["mode"] == "over_permissive"

    # Server must no longer accept connections after exiting context.
    with pytest.raises(httpx.HTTPError):
        httpx.get(f"{base_url}/api/v1/health", timeout=1.0, trust_env=False)
