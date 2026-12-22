"""Native VM browser authentication for the isolated Keycloak laboratory."""

import base64
import hashlib
import logging
import os
import re
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import httpx
import jwt
from playwright.sync_api import Error as BrowserError
from playwright.sync_api import TimeoutError as BrowserTimeout
from playwright.sync_api import sync_playwright
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

ISSUER = "http://127.0.0.1:8080/realms/accessproof-demo"
REDIRECT_URI = "http://127.0.0.1:8000/auth/callback"
CLIENT_ID = "accessproof-browser"
RESOURCE_AUDIENCE = "accessproof-resource-api"
PROTOCOL = f"{ISSUER}/protocol/openid-connect"

ErrorKind = Literal[
    "credentials_rejected",
    "invalid_callback",
    "expired",
    "token_rejected",
    "protocol_error",
    "unavailable",
    "browser_unavailable",
    "cleanup_failed",
]


class AuthenticationError(RuntimeError):
    """Credential-free authentication diagnostics, distinct from authorization decisions."""

    def __init__(self, kind: ErrorKind, message: str):
        super().__init__(message)
        self.kind = kind


class AuthenticationSettings(BaseSettings):
    """The Phase 5 worker uses the registered local realm/client coordinates."""

    model_config = SettingsConfigDict(env_prefix="ACCESSPROOF_AUTH_", hide_input_in_errors=True)
    flow_timeout_seconds: int = Field(default=45, ge=1, le=120)


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _valid_bearer(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", value) is not None


def _equals(value: object, expected: str) -> bool:
    return isinstance(value, str) and value.isascii() and secrets.compare_digest(value, expected)


@dataclass(frozen=True)
class AuthorizationAttempt:
    """One short-lived, browser-context-bound authorization transaction."""

    state: str = field(repr=False)
    nonce: str = field(repr=False)
    verifier: str = field(repr=False)
    deadline: float

    @classmethod
    def start(cls, timeout_seconds: int) -> "AuthorizationAttempt":
        return cls(
            secrets.token_urlsafe(32),
            secrets.token_urlsafe(32),
            secrets.token_urlsafe(48),
            time.monotonic() + timeout_seconds,
        )

    @property
    def challenge(self) -> str:
        return _base64url(hashlib.sha256(self.verifier.encode("ascii")).digest())

    def remaining_ms(self) -> int:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AuthenticationError("expired", "Authorization transaction expired")
        return max(1, int(remaining * 1000))

    def authorization_url(self) -> str:
        query = urlencode(
            {
                "client_id": CLIENT_ID,
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": REDIRECT_URI,
                "state": self.state,
                "nonce": self.nonce,
                "code_challenge": self.challenge,
                "code_challenge_method": "S256",
                "prompt": "login",
            }
        )
        return f"{PROTOCOL}/auth?{query}"


def _target(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def validate_callback(url: str, attempt: AuthorizationAttempt) -> str:
    """Validate the actual browser redirect before its one-time code is exchanged."""
    attempt.remaining_ms()
    try:
        parsed = urlsplit(url)
        if _target(url) != REDIRECT_URI or parsed.fragment or parsed.username or parsed.password:
            raise AuthenticationError(
                "invalid_callback", "Unexpected authorization callback target"
            )
        parameters = parse_qs(
            parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=16
        )
    except ValueError:
        raise AuthenticationError("invalid_callback", "Malformed authorization callback") from None
    if any(len(values) != 1 for values in parameters.values()):
        raise AuthenticationError("invalid_callback", "Duplicate authorization callback parameter")
    values = {name: entries[0] for name, entries in parameters.items()}
    if not _equals(values.get("state"), attempt.state):
        raise AuthenticationError("invalid_callback", "Authorization state did not match")
    if values.get("iss") != ISSUER:
        raise AuthenticationError("invalid_callback", "Authorization response issuer did not match")
    if set(values) & {"access_token", "id_token", "refresh_token"}:
        raise AuthenticationError("invalid_callback", "Unexpected token in authorization callback")
    if "error" in values:
        if "code" in values:
            raise AuthenticationError("invalid_callback", "Ambiguous authorization callback")
        raise AuthenticationError("token_rejected", "Provider refused authorization")
    code = values.get("code", "")
    if not code or not code.isascii() or any(character.isspace() for character in code):
        raise AuthenticationError("invalid_callback", "Authorization code was missing or malformed")
    return code


class _TokenResponse(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)
    access_token: SecretStr
    id_token: SecretStr
    refresh_token: SecretStr
    token_type: str
    expires_in: int = Field(gt=0)


@dataclass
class AuthenticatedSession:
    """A transient, validated identity and usable bearer credential inside its context."""

    username: str
    subject: str
    expires_at: int
    _access_token: SecretStr | None = field(repr=False)

    def authorization_headers(self) -> dict[str, str]:
        if self._access_token is None:
            raise AuthenticationError("expired", "Authentication session is closed")
        if time.time() >= self.expires_at:
            raise AuthenticationError("expired", "Access token expired")
        return {"Authorization": f"Bearer {self._access_token.get_secret_value()}"}

    def close(self) -> None:
        self._access_token = None


def _provider_json(client: httpx.Client, method: str, url: str, **kwargs):
    try:
        response = client.request(method, url, **kwargs)
    except httpx.RequestError:
        raise AuthenticationError("unavailable", "Keycloak request failed or timed out") from None
    if response.status_code == 429 or response.status_code >= 500:
        raise AuthenticationError("unavailable", "Keycloak is unavailable")
    if method == "POST" and response.status_code in {400, 401, 403}:
        raise AuthenticationError(
            "token_rejected", "Keycloak rejected the authorization code exchange"
        )
    if response.status_code != 200:
        raise AuthenticationError("protocol_error", "Unexpected Keycloak response status")
    try:
        return response.json()
    except ValueError:
        raise AuthenticationError("protocol_error", "Invalid Keycloak JSON response") from None


def verify_discovery(client: httpx.Client) -> None:
    document = _provider_json(client, "GET", f"{ISSUER}/.well-known/openid-configuration")
    expected = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{PROTOCOL}/auth",
        "token_endpoint": f"{PROTOCOL}/token",
        "jwks_uri": f"{PROTOCOL}/certs",
        "end_session_endpoint": f"{PROTOCOL}/logout",
    }
    if not isinstance(document, dict) or any(
        document.get(key) != value for key, value in expected.items()
    ):
        raise AuthenticationError("protocol_error", "Unexpected OIDC provider discovery metadata")
    methods = document.get("code_challenge_methods_supported")
    if (
        not isinstance(methods, list)
        or "S256" not in methods
        or document.get("authorization_response_iss_parameter_supported") is not True
    ):
        raise AuthenticationError(
            "protocol_error", "Required OIDC security capabilities unavailable"
        )


def _decode(token: str, keys: list[jwt.PyJWK], audience: str, token_type: str) -> dict:
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
            raise ValueError("Invalid signing header")
        matching = [key for key in keys if key.key_id == kid]
        if len(matching) != 1:
            raise ValueError("Unknown signing key")
        claims = jwt.decode(
            token,
            matching[0],
            algorithms=["RS256"],
            issuer=ISSUER,
            audience=audience,
            options={
                "require": ["iss", "aud", "exp", "iat", "sub", "typ", "azp"],
                "enforce_minimum_key_length": True,
            },
        )
        if claims["typ"] != token_type or claims["azp"] != CLIENT_ID or not claims["sub"]:
            raise ValueError("Unexpected token type, client or subject")
        if any(type(claims[name]) is not int for name in ("exp", "iat", "nbf") if name in claims):
            raise ValueError("Malformed numeric date")
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("expired", "Issued token expired") from None
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
        raise AuthenticationError("token_rejected", "Issued token validation failed") from None
    return claims


def validate_tokens(
    client: httpx.Client, tokens: _TokenResponse, attempt: AuthorizationAttempt, username: str
) -> AuthenticatedSession:
    attempt.remaining_ms()
    document = _provider_json(client, "GET", f"{PROTOCOL}/certs")
    try:
        if not isinstance(document, dict):
            raise ValueError("Invalid key document")
        keys = [
            key
            for key in jwt.PyJWKSet.from_dict(document).keys
            if key.algorithm_name == "RS256"
            and key.public_key_use == "sig"
            and isinstance(key.key_id, str)
            and key.key_id
        ]
        if not keys or len({key.key_id for key in keys}) != len(keys):
            raise ValueError("Invalid signing key set")
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        raise AuthenticationError("unavailable", "Trusted signing keys unavailable") from None
    access = tokens.access_token.get_secret_value()
    identity = _decode(tokens.id_token.get_secret_value(), keys, CLIENT_ID, "ID")
    resource = _decode(access, keys, RESOURCE_AUDIENCE, "Bearer")
    if not _equals(identity.get("nonce"), attempt.nonce):
        raise AuthenticationError("token_rejected", "ID token nonce did not match")
    if (
        identity.get("preferred_username") != username
        or resource.get("preferred_username") != username
    ):
        raise AuthenticationError(
            "token_rejected", "Authenticated identity did not match requested employee"
        )
    if identity["sub"] != resource["sub"]:
        raise AuthenticationError("token_rejected", "Issued token subjects did not match")
    if "at_hash" in identity:
        expected_hash = _base64url(hashlib.sha256(access.encode("ascii")).digest()[:16])
        if not _equals(identity["at_hash"], expected_hash):
            raise AuthenticationError("token_rejected", "ID token access-token hash did not match")
    attempt.remaining_ms()
    return AuthenticatedSession(username, resource["sub"], resource["exp"], tokens.access_token)


class KeycloakAuthentication:
    """Authenticate one synthetic employee per isolated browser and token context."""

    def __init__(self, settings: AuthenticationSettings | None = None):
        self.settings = settings or AuthenticationSettings()

    def _authorize(self, username: str, password: SecretStr, attempt: AuthorizationAttempt) -> str:
        # Playwright protocol/debug logging can expose browser data. Credential flows
        # run without tracing, video, storage-state exports or API debug logging.
        debug = os.environ.get("DEBUG", "")
        if os.environ.get("PWDEBUG", "0") not in {"", "0"} or "pw:" in debug or "*" in debug:
            raise AuthenticationError(
                "browser_unavailable", "Disable Playwright debug logging for login"
            )
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(
                    headless=True,
                    chromium_sandbox=True,
                    timeout=attempt.remaining_ms(),
                    args=["--no-proxy-server"],
                )
                try:
                    context = browser.new_context(service_workers="block", accept_downloads=False)
                    try:
                        return self._login_page(context, username, password, attempt)
                    finally:
                        context.close()
                finally:
                    browser.close()
        except BrowserTimeout:
            raise AuthenticationError(
                "expired", "Browser authorization transaction timed out"
            ) from None
        except BrowserError:
            raise AuthenticationError(
                "browser_unavailable", "Browser login could not be completed"
            ) from None

    def _login_page(
        self, context, username: str, password: SecretStr, attempt: AuthorizationAttempt
    ) -> str:
        provider_origin = _origin(ISSUER)

        def restrict_request(route):
            url = route.request.url
            if _origin(url) == provider_origin or _target(url) == REDIRECT_URI:
                route.continue_()
            else:
                route.abort()

        context.route("**/*", restrict_request)
        page = context.new_page()
        callback_status = []

        def record_callback(response):
            if _target(response.url) == REDIRECT_URI:
                callback_status.append(response.status)

        page.on("response", record_callback)
        response = page.goto(
            attempt.authorization_url(),
            wait_until="domcontentloaded",
            timeout=attempt.remaining_ms(),
        )
        if response is None or response.status != 200 or _origin(page.url) != provider_origin:
            raise AuthenticationError(
                "unavailable", "Expected local Keycloak login page unavailable"
            )
        form = page.locator("#kc-form-login")
        action = form.get_attribute("action", timeout=attempt.remaining_ms())
        if not action:
            raise AuthenticationError("protocol_error", "Keycloak login form missing an action")
        action_url = urljoin(page.url, action)
        if _origin(action_url) != provider_origin or not urlsplit(action_url).path.startswith(
            f"{urlsplit(ISSUER).path}/login-actions/"
        ):
            raise AuthenticationError(
                "protocol_error", "Keycloak login action is outside the trusted realm"
            )
        form.locator("#username").fill(username, timeout=attempt.remaining_ms())
        form.locator("#password").fill(password.get_secret_value(), timeout=attempt.remaining_ms())
        with page.expect_response(
            lambda result: (
                result.request.method == "POST" and _target(result.url) == _target(action_url)
            ),
            timeout=attempt.remaining_ms(),
        ) as submitted:
            form.locator("#kc-login").click(timeout=attempt.remaining_ms())
        status = submitted.value.status
        if status == 429 or status >= 500:
            raise AuthenticationError("unavailable", "Keycloak login service failed")
        if status not in {200, 302, 303}:
            raise AuthenticationError("protocol_error", "Unexpected Keycloak login response")
        page.wait_for_function(
            """callback => {
            const errors = document.querySelectorAll(
                '#input-error, #input-error-username, #input-error-password, #kc-error-message'
            );
            return location.origin + location.pathname === callback
                || Array.from(errors).some(element => element.innerText.trim());
        }""",
            arg=REDIRECT_URI,
            timeout=attempt.remaining_ms(),
        )
        if _target(page.url) == REDIRECT_URI:
            page.wait_for_load_state("domcontentloaded", timeout=attempt.remaining_ms())
            if callback_status != [200]:
                raise AuthenticationError(
                    "unavailable", "Registered callback did not respond successfully"
                )
            return validate_callback(page.url, attempt)
        if (
            _origin(page.url) == provider_origin
            and page.locator(
                "#input-error:visible, #input-error-username:visible, #input-error-password:visible"
            ).count()
        ):
            raise AuthenticationError(
                "credentials_rejected", "Keycloak rejected the synthetic credentials"
            )
        raise AuthenticationError("protocol_error", "Keycloak login was not completed")

    def _exchange(
        self, client: httpx.Client, code: str, attempt: AuthorizationAttempt
    ) -> _TokenResponse:
        attempt.remaining_ms()
        data = _provider_json(
            client,
            "POST",
            f"{PROTOCOL}/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code": code,
                "code_verifier": attempt.verifier,
            },
        )
        try:
            tokens = _TokenResponse.model_validate(data)
            if tokens.token_type.lower() != "bearer" or any(
                not _valid_bearer(token.get_secret_value())
                for token in (tokens.access_token, tokens.id_token, tokens.refresh_token)
            ):
                raise ValueError("Invalid token response")
        except (ValidationError, ValueError):
            # Even a malformed response may include a usable refresh credential for
            # terminating the newly created provider session. Do not retain it.
            refresh = data.get("refresh_token") if isinstance(data, dict) else None
            if _valid_bearer(refresh):
                self._cleanup_after_error(client, SecretStr(refresh))
            raise AuthenticationError(
                "protocol_error", "Malformed authorization token response"
            ) from None
        return tokens

    def _logout(self, client: httpx.Client, refresh_token: SecretStr) -> None:
        try:
            response = client.post(
                f"{PROTOCOL}/logout",
                data={
                    "client_id": CLIENT_ID,
                    "refresh_token": refresh_token.get_secret_value(),
                },
            )
        except httpx.RequestError:
            raise AuthenticationError("cleanup_failed", "Keycloak session logout failed") from None
        if response.status_code != 204:
            raise AuthenticationError("cleanup_failed", "Keycloak session logout was rejected")

    def _cleanup_after_error(self, client: httpx.Client, refresh_token: SecretStr) -> None:
        try:
            self._logout(client, refresh_token)
        except AuthenticationError:
            logger.warning("Keycloak session cleanup failed after authentication error")

    @contextmanager
    def authenticate(self, username: str, password: SecretStr) -> Iterator[AuthenticatedSession]:
        """Yield one verified token, then invalidate it locally and end the Keycloak session."""
        if not username or not password.get_secret_value():
            raise AuthenticationError("credentials_rejected", "Synthetic credentials are required")
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
            verify_discovery(client)
            attempt = AuthorizationAttempt.start(self.settings.flow_timeout_seconds)
            code = self._authorize(username, password, attempt)
            tokens = self._exchange(client, code, attempt)
            session = None
            try:
                session = validate_tokens(client, tokens, attempt, username)
                yield session
            except BaseException:
                self._cleanup_after_error(client, tokens.refresh_token)
                raise
            else:
                self._logout(client, tokens.refresh_token)
            finally:
                if session is not None:
                    session.close()
