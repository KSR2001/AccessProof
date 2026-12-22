"""Exercise real RSA verification with ephemeral test keys and a mocked JWKS response."""

import json
from datetime import UTC, datetime

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from demo_resource_api.main import create_app
from demo_resource_api.security import Settings

ISSUER = "http://127.0.0.1:8080/realms/accessproof-demo"
JWKS = f"{ISSUER}/protocol/openid-connect/certs"
DIRECTORY = "/resources/directory"


@pytest.fixture(scope="module")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def key_document(private_key):
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    return {"keys": [{**public, "kid": "test-key", "use": "sig", "alg": "RS256"}]}


@pytest.fixture
def client(monkeypatch, key_document):
    def get_keys(url, **kwargs):
        assert url == JWKS
        assert kwargs == {"timeout": 3, "trust_env": False, "follow_redirects": False}
        return httpx.Response(200, json=key_document, request=httpx.Request("GET", url))

    monkeypatch.setattr("demo_resource_api.security.httpx.get", get_keys)
    with TestClient(create_app(Settings(issuer=ISSUER, jwks_url=JWKS))) as test_client:
        yield test_client


def issue(private_key, changes=None, remove=(), headers=None, algorithm="RS256"):
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "iss": ISSUER,
        "aud": "accessproof-resource-api",
        "sub": "synthetic-user",
        "typ": "Bearer",
        "iat": now,
        "exp": now + 60,
        "realm_access": {"roles": ["employee"]},
    }
    claims.update(changes or {})
    for name in remove:
        del claims[name]
    return jwt.encode(
        claims,
        private_key,
        algorithm=algorithm,
        headers={"kid": "test-key"} if headers is None else headers,
    )


def access(client, token, method="GET", path=DIRECTORY, **kwargs):
    return client.request(method, path, headers={"Authorization": f"Bearer {token}"}, **kwargs)


@pytest.mark.parametrize(
    "audience", ["accessproof-resource-api", ["other", "accessproof-resource-api"]]
)
def test_valid_token(client, private_key, audience):
    response = access(client, issue(private_key, {"aud": audience}))
    assert response.status_code == 200
    assert response.json()["operation"] == "directory.read"


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "http://127.0.0.1:8080/realms/wrong"},
        {"aud": "different-client"},
        {"aud": ["different-client"]},
        {"exp": 1},
        {"nbf": 4102444800},
        {"iat": 4102444800},
        {"exp": "tomorrow"},
        {"exp": []},
        {"typ": "ID"},
        {"typ": "Refresh"},
        {"sub": ""},
        {"sub": 42},
        {"realm_access": []},
        {"realm_access": {"roles": "employee"}},
        {"realm_access": {"roles": ["employee", 1]}},
    ],
)
def test_invalid_signed_claims(client, private_key, changes):
    response = access(client, issue(private_key, changes))
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.json() == {"detail": "Valid bearer access token required"}


@pytest.mark.parametrize("claim", ["iss", "aud", "exp", "iat", "sub", "typ"])
def test_required_claim(client, private_key, claim):
    assert access(client, issue(private_key, remove=(claim,))).status_code == 401


@pytest.mark.parametrize("roles", [[], ["unknown"], ["Employee"], ["administrator"]])
def test_default_deny_directory(client, private_key, roles):
    response = access(client, issue(private_key, {"realm_access": {"roles": roles}}))
    assert response.status_code == 403
    assert response.json() == {"detail": "Insufficient permissions"}


def test_only_realm_roles_grant_access(client, private_key):
    token = issue(
        private_key,
        {"resource_access": {"accessproof-resource-api": {"roles": ["employee"]}}},
        remove=("realm_access",),
    )
    assert access(client, token).status_code == 403


@pytest.mark.parametrize("header", ["Basic abc", "Bearer", "Bearer invalid", "Bearer a b"])
def test_invalid_authorization_header(client, header):
    assert client.get(DIRECTORY, headers={"Authorization": header}).status_code == 401


def test_duplicate_headers(client, private_key):
    token = issue(private_key)
    headers = [("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")]
    assert client.get(DIRECTORY, headers=headers).status_code == 401


def test_invalid_signature(client, private_key):
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert access(client, issue(rogue_key)).status_code == 401
    token = issue(private_key)
    body, signature = token.rsplit(".", 1)
    altered = body + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
    assert access(client, altered).status_code == 401


@pytest.mark.parametrize("headers", [{"kid": "unknown"}, {"kid": ""}, {}])
def test_unknown_or_missing_key(client, private_key, headers):
    assert access(client, issue(private_key, headers=headers)).status_code == 401


def test_untrusted_algorithms(client, private_key):
    assert access(client, issue("a" * 32, algorithm="HS256")).status_code == 401
    assert access(client, issue(None, algorithm="none")).status_code == 401


def test_jwt_key_url_cannot_override_trusted_endpoint(client, private_key):
    token = issue(private_key, headers={"kid": "test-key", "jku": "http://127.0.0.1:1/ignored"})
    assert access(client, token).status_code == 200


@pytest.mark.parametrize("document", [None, [], {}, {"keys": []}, {"keys": [1]}])
def test_malformed_provider_document(client, monkeypatch, private_key, document):
    monkeypatch.setattr(
        "demo_resource_api.security.httpx.get",
        lambda url, **kwargs: httpx.Response(200, json=document, request=httpx.Request("GET", url)),
    )
    assert access(client, issue(private_key)).status_code == 503


@pytest.mark.parametrize("status", [302, 404, 500])
def test_provider_error(client, monkeypatch, private_key, status):
    monkeypatch.setattr(
        "demo_resource_api.security.httpx.get",
        lambda url, **kwargs: httpx.Response(status, request=httpx.Request("GET", url)),
    )
    assert access(client, issue(private_key)).status_code == 503


def test_provider_timeout(client, monkeypatch, private_key):
    def unavailable(*args, **kwargs):
        raise httpx.ConnectTimeout("test timeout")

    monkeypatch.setattr("demo_resource_api.security.httpx.get", unavailable)
    response = access(client, issue(private_key))
    assert response.status_code == 503
    assert response.json() == {"detail": "Token verification service unavailable"}
    assert client.get(DIRECTORY).status_code == 401
    assert client.get("/api/v1/health").status_code == 200


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("/resources/hr/records", "hr-manager"),
        ("/resources/finance/transactions", "finance-user"),
        ("/resources/it/deployment", "developer"),
    ],
)
def test_safe_writes(client, private_key, path, role):
    permitted = issue(private_key, {"realm_access": {"roles": [role]}})
    forbidden = issue(private_key)
    assert client.post(path, content="bad json").status_code == 401
    assert access(client, forbidden, "POST", path, content="bad json").status_code == 403
    assert access(client, permitted, "POST", path, content="bad json").status_code == 422
    for payload in ({}, {"reference": "wrong"}, {"reference": "demo", "extra": "value"}):
        assert access(client, permitted, "POST", path, json=payload).status_code == 422
    first = access(client, permitted, "POST", path, json={"reference": "demo"})
    second = access(client, permitted, "POST", path, json={"reference": "demo"})
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()


def test_query_parameter_cannot_authenticate(client, private_key):
    response = client.get(DIRECTORY, params={"access_token": issue(private_key)})
    assert response.status_code == 401


def test_duplicate_provider_key_ids(client, monkeypatch, private_key, key_document):
    duplicate_key = {"keys": key_document["keys"] * 2}
    monkeypatch.setattr(
        "demo_resource_api.security.httpx.get",
        lambda url, **kwargs: httpx.Response(
            200, json=duplicate_key, request=httpx.Request("GET", url)
        ),
    )
    assert access(client, issue(private_key)).status_code == 503
