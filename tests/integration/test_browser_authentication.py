"""Real sandboxed Chromium, Keycloak and registered callback integration."""

import os
import secrets
from dataclasses import replace

import httpx
import pytest
from pydantic import SecretStr

from app.authentication import (
    PROTOCOL,
    AuthenticationError,
    AuthorizationAttempt,
    KeycloakAuthentication,
)
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import BASE_URL, EXPECTED_ROLES, local_credentials

pytestmark = pytest.mark.skipif(
    any(
        os.environ.get(flag) != "1"
        for flag in ("ACCESSPROOF_SMOKE", "ACCESSPROOF_KEYCLOAK_TEST", "ACCESSPROOF_BROWSER_TEST")
    ),
    reason="requires deployed services, provisioned Keycloak and local Chromium runtime",
)


@pytest.fixture(scope="module")
def identity_ids():
    result = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL), SecretStr(local_credentials()["inventory_secret"])
    ).collect()
    return {identity.username: identity.id for identity in result.identities}


def password(username):
    return SecretStr(local_credentials()["employee_passwords"][username])


@pytest.mark.parametrize("username", EXPECTED_ROLES)
def test_real_browser_identity_token(username, identity_ids):
    engine = KeycloakAuthentication()
    port = int(os.environ.get("RESOURCE_API_PORT", "8001"))
    with engine.authenticate(username, password(username)) as session:
        assert session.username == username
        assert session.subject == identity_ids[username]
        headers = session.authorization_headers()
        response = httpx.get(
            f"http://127.0.0.1:{port}/resources/directory",
            headers=headers,
            timeout=5,
            trust_env=False,
        )
        assert response.status_code == 200
        assert response.json()["operation"] == "directory.read"
    with pytest.raises(AuthenticationError) as error:
        session.authorization_headers()
    assert error.value.kind == "expired"
    # Keycloak's UserInfo should reject the logged-out session. The independent
    # resource API uses local JWT validation and may accept a token until expiration.
    response = httpx.get(f"{PROTOCOL}/userinfo", headers=headers, timeout=5, trust_env=False)
    assert response.status_code == 401


def test_real_wrong_password_rejected():
    engine = KeycloakAuthentication()
    with pytest.raises(AuthenticationError) as error:
        with engine.authenticate("alice", SecretStr(secrets.token_urlsafe(32))):
            pytest.fail("Wrong credential was accepted")
    assert error.value.kind == "credentials_rejected"
    # A subsequent correct login succeeds in a fresh browser context.
    with engine.authenticate("alice", password("alice")) as session:
        assert session.username == "alice"


def test_real_wrong_pkce_verifier_rejected():
    engine = KeycloakAuthentication()
    attempt = AuthorizationAttempt.start(45)
    code = engine._authorize("bob", password("bob"), attempt)
    wrong = replace(attempt, verifier=secrets.token_urlsafe(48))
    with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
        with pytest.raises(AuthenticationError) as error:
            engine._exchange(client, code, wrong)
        assert error.value.kind == "token_rejected"


def test_real_authorization_code_cannot_be_replayed():
    engine = KeycloakAuthentication()
    attempt = AuthorizationAttempt.start(45)
    code = engine._authorize("charlie", password("charlie"), attempt)
    with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
        tokens = engine._exchange(client, code, attempt)
        try:
            with pytest.raises(AuthenticationError) as error:
                engine._exchange(client, code, attempt)
            assert error.value.kind == "token_rejected"
        finally:
            engine._logout(client, tokens.refresh_token)
