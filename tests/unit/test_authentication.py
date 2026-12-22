"""Verify OIDC protocol validation using ephemeral keys and mocked provider transport."""

import hashlib
import json
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from app.authentication import (
    CLIENT_ID,
    ISSUER,
    PROTOCOL,
    REDIRECT_URI,
    RESOURCE_AUDIENCE,
    AuthenticatedSession,
    AuthenticationError,
    AuthorizationAttempt,
    KeycloakAuthentication,
    _base64url,
    _TokenResponse,
    validate_callback,
    validate_tokens,
    verify_discovery,
)


def callback(attempt, **changes):
    values = {"state": attempt.state, "iss": ISSUER, "code": "fixture-code"}
    values.update(changes)
    return REDIRECT_URI + "?" + urlencode(values, doseq=True)


def test_fresh_transaction_pkce_and_state():
    first, second = AuthorizationAttempt.start(60), AuthorizationAttempt.start(60)
    assert first.state != second.state and first.nonce != second.nonce
    assert first.verifier != second.verifier
    params = parse_qs(urlsplit(first.authorization_url()).query)
    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        _base64url(hashlib.sha256(first.verifier.encode()).digest())
    ]
    assert params["response_type"] == ["code"] and params["redirect_uri"] == [REDIRECT_URI]
    assert params["prompt"] == ["login"]
    assert "code_verifier" not in params
    assert len(first.verifier) >= 43
    if first.state in repr(first) or first.verifier in repr(first):
        pytest.fail("Authorization transaction representation exposed secret data")
    assert validate_callback(callback(first), first) == "fixture-code"


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "wrong"},
        {"state": ["wrong", "duplicate"]},
        {"iss": "wrong"},
        {"code": ""},
        {"code": ["one", "two"]},
        {"access_token": "fixture"},
        {"error": "denied"},
        {"state": ""},
    ],
)
def test_invalid_callback(changes):
    attempt = AuthorizationAttempt.start(60)
    with pytest.raises(AuthenticationError) as error:
        validate_callback(callback(attempt, **changes), attempt)
    assert error.value.kind == "invalid_callback"
    assert "fixture-code" not in str(error.value)


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:8000/wrong",
        "http://127.0.0.1:8080/auth/callback",
        "http://127.0.0.1:8000/auth/callback/",
        "http://localhost:8000/auth/callback",
    ],
)
def test_mismatched_redirect_uri(target):
    attempt = AuthorizationAttempt.start(60)
    with pytest.raises(AuthenticationError) as error:
        validate_callback(callback(attempt).replace(REDIRECT_URI, target), attempt)
    assert error.value.kind == "invalid_callback"


def test_expired_transaction_and_provider_error():
    attempt = AuthorizationAttempt.start(60)
    expired = replace(attempt, deadline=time.monotonic() - 1)
    with pytest.raises(AuthenticationError) as error:
        validate_callback(callback(expired), expired)
    assert error.value.kind == "expired"
    url = (
        REDIRECT_URI
        + "?"
        + urlencode(
            {
                "state": attempt.state,
                "iss": ISSUER,
                "error": "access_denied",
                "error_description": "sensitive-fixture",
            }
        )
    )
    with pytest.raises(AuthenticationError) as error:
        validate_callback(url, attempt)
    assert error.value.kind == "token_rejected" and "sensitive-fixture" not in str(error.value)


@pytest.fixture(scope="module")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def keys(private_key):
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    return {"keys": [{**jwk, "kid": "test-key", "use": "sig", "alg": "RS256"}]}


def tokens(
    private_key, attempt, *, id_changes=None, access_changes=None, id_key=None, client=CLIENT_ID
):
    now = int(time.time())
    standard = {
        "iss": ISSUER,
        "exp": now + 60,
        "iat": now,
        "sub": "synthetic-subject",
        "azp": client,
        "preferred_username": "alice",
    }
    access = jwt.encode(
        {**standard, "aud": RESOURCE_AUDIENCE, "typ": "Bearer", **(access_changes or {})},
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )
    identity = jwt.encode(
        {
            **standard,
            "aud": CLIENT_ID,
            "typ": "ID",
            "nonce": attempt.nonce,
            "at_hash": _base64url(hashlib.sha256(access.encode()).digest()[:16]),
            **(id_changes or {}),
        },
        id_key or private_key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )
    return _TokenResponse(
        access_token=SecretStr(access),
        id_token=SecretStr(identity),
        refresh_token=SecretStr("fixture-refresh"),
        token_type="Bearer",
        expires_in=60,
    )


def jwks_client(keys):
    def respond(request):
        assert str(request.url) == f"{PROTOCOL}/certs"
        return httpx.Response(200, json=keys)

    return httpx.Client(transport=httpx.MockTransport(respond), trust_env=False)


def test_valid_tokens_and_transient_session(private_key, keys):
    attempt = AuthorizationAttempt.start(60)
    issued = tokens(private_key, attempt)
    with jwks_client(keys) as client:
        session = validate_tokens(client, issued, attempt, "alice")
    assert session.username == "alice" and session.subject == "synthetic-subject"
    assert session.authorization_headers()["Authorization"].startswith("Bearer ")
    if issued.access_token.get_secret_value() in repr(session):
        pytest.fail("Authentication session representation exposed the token")
    session.close()
    with pytest.raises(AuthenticationError) as error:
        session.authorization_headers()
    assert error.value.kind == "expired"


@pytest.mark.parametrize(
    ("id_changes", "access_changes", "kind"),
    [
        ({"nonce": "wrong"}, {}, "token_rejected"),
        ({"at_hash": "wrong"}, {}, "token_rejected"),
        ({"aud": "wrong"}, {}, "token_rejected"),
        ({"iss": "wrong"}, {}, "token_rejected"),
        ({"typ": "Bearer"}, {}, "token_rejected"),
        ({"preferred_username": "bob"}, {}, "token_rejected"),
        ({"sub": "other"}, {}, "token_rejected"),
        ({"exp": 1}, {}, "expired"),
        ({}, {"exp": 1}, "expired"),
        ({}, {"aud": "wrong"}, "token_rejected"),
        ({}, {"iss": "wrong"}, "token_rejected"),
        ({}, {"typ": "ID"}, "token_rejected"),
        ({}, {"azp": "wrong"}, "token_rejected"),
        ({}, {"preferred_username": "bob"}, "token_rejected"),
        ({}, {"exp": "not-date"}, "token_rejected"),
    ],
)
def test_invalid_signed_tokens(private_key, keys, id_changes, access_changes, kind):
    attempt = AuthorizationAttempt.start(60)
    issued = tokens(private_key, attempt, id_changes=id_changes, access_changes=access_changes)
    with jwks_client(keys) as client, pytest.raises(AuthenticationError) as error:
        validate_tokens(client, issued, attempt, "alice")
    assert error.value.kind == kind
    if issued.access_token.get_secret_value() in str(error.value):
        pytest.fail("Token validation diagnostic exposed the token")


def test_invalid_signature(private_key, keys):
    attempt = AuthorizationAttempt.start(60)
    rogue = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issued = tokens(private_key, attempt, id_key=rogue)
    with jwks_client(keys) as client, pytest.raises(AuthenticationError) as error:
        validate_tokens(client, issued, attempt, "alice")
    assert error.value.kind == "token_rejected"


def test_expired_access_context():
    session = AuthenticatedSession("alice", "subject", int(time.time()) - 1, SecretStr("fixture"))
    with pytest.raises(AuthenticationError) as error:
        session.authorization_headers()
    assert error.value.kind == "expired"


def test_discovery_must_match_local_configuration():
    with (
        httpx.Client(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(
                    200, json={"issuer": ISSUER, "token_endpoint": "http://127.0.0.1:1/untrusted"}
                )
            )
        ) as client,
        pytest.raises(AuthenticationError) as error,
    ):
        verify_discovery(client)
    assert error.value.kind == "protocol_error"


def test_code_exchange_uses_matching_verifier_and_rejects_bad_response():
    attempt = AuthorizationAttempt.start(60)

    def respond(request):
        assert str(request.url) == f"{PROTOCOL}/token"
        data = parse_qs(request.content.decode())
        assert data["grant_type"] == ["authorization_code"]
        assert data["code_verifier"] == [attempt.verifier]
        assert data["redirect_uri"] == [REDIRECT_URI]
        assert data["code"] == ["fixture-code"]
        assert "client_secret" not in data and "password" not in data
        return httpx.Response(400, json={"error_description": "sensitive-fixture"})

    with (
        httpx.Client(transport=httpx.MockTransport(respond)) as client,
        pytest.raises(AuthenticationError) as error,
    ):
        KeycloakAuthentication()._exchange(client, "fixture-code", attempt)
    assert error.value.kind == "token_rejected" and "sensitive-fixture" not in str(error.value)


def test_expired_flow_never_sends_code_exchange():
    attempt = replace(AuthorizationAttempt.start(60), deadline=time.monotonic() - 1)

    def unexpected(request):
        pytest.fail("Expired transaction sent an exchange request")

    with (
        httpx.Client(transport=httpx.MockTransport(unexpected)) as client,
        pytest.raises(AuthenticationError) as error,
    ):
        KeycloakAuthentication()._exchange(client, "fixture-code", attempt)
    assert error.value.kind == "expired"


def test_malformed_token_response_terminates_session():
    paths = []

    def respond(request):
        paths.append(request.url.path)
        if request.url.path.endswith("/token"):
            return httpx.Response(
                200, json={"refresh_token": "fixture-refresh", "token_type": "Bearer"}
            )
        assert request.url.path.endswith("/logout")
        assert parse_qs(request.content.decode())["refresh_token"] == ["fixture-refresh"]
        return httpx.Response(204)

    with (
        httpx.Client(transport=httpx.MockTransport(respond)) as client,
        pytest.raises(AuthenticationError) as error,
    ):
        KeycloakAuthentication()._exchange(client, "fixture-code", AuthorizationAttempt.start(60))
    assert error.value.kind == "protocol_error"
    assert paths == [urlsplit(f"{PROTOCOL}/token").path, urlsplit(f"{PROTOCOL}/logout").path]


def test_context_failure_still_logs_out_and_invalidates_access(monkeypatch, private_key):
    engine = KeycloakAuthentication()
    monkeypatch.setattr("app.authentication.verify_discovery", lambda client: None)
    monkeypatch.setattr(engine, "_authorize", lambda username, password, attempt: "fixture-code")
    monkeypatch.setattr(
        engine, "_exchange", lambda client, code, attempt: tokens(private_key, attempt)
    )
    session = AuthenticatedSession("alice", "subject", int(time.time()) + 60, SecretStr("fixture"))
    monkeypatch.setattr("app.authentication.validate_tokens", lambda *args: session)
    logout_calls = []
    monkeypatch.setattr(engine, "_logout", lambda client, refresh: logout_calls.append(True))
    with pytest.raises(RuntimeError, match="test failure"):
        with engine.authenticate("alice", SecretStr("fixture-password")):
            raise RuntimeError("test failure")
    assert logout_calls == [True]
    with pytest.raises(AuthenticationError):
        session.authorization_headers()


def test_provider_transport_failure_is_redacted():
    def unavailable(request):
        raise httpx.ConnectTimeout("sensitive-fixture")

    with (
        httpx.Client(transport=httpx.MockTransport(unavailable)) as client,
        pytest.raises(AuthenticationError) as error,
    ):
        verify_discovery(client)
    assert error.value.kind == "unavailable" and "sensitive-fixture" not in str(error.value)
