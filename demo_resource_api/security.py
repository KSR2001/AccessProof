"""Validate Keycloak access tokens and enforce independent realm-role permissions."""

import logging
from collections.abc import Callable
from typing import Annotated

import httpx
import jwt
from fastapi import Depends, HTTPException, Request
from pydantic import HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)
MAX_BEARER_TOKEN_BYTES = 16_384
MAX_JWKS_BYTES = 262_144


class Settings(BaseSettings):
    """Trusted provider coordinates supplied by the resource API operator."""

    model_config = SettingsConfigDict(env_prefix="RESOURCE_API_", hide_input_in_errors=True)

    issuer: HttpUrl = HttpUrl("http://127.0.0.1:8080/realms/accessproof-demo")
    jwks_url: HttpUrl = HttpUrl(
        "http://127.0.0.1:8080/realms/accessproof-demo/protocol/openid-connect/certs"
    )


def unauthorized() -> HTTPException:
    return HTTPException(
        401, "Valid bearer access token required", headers={"WWW-Authenticate": "Bearer"}
    )


def signing_key(settings: Settings, kid: str) -> jwt.PyJWK:
    # Fetch only from the operator-configured URL. Ignore token-supplied key locations,
    # redirects and environment proxies. Each request uses current provider signing keys.
    try:
        response = httpx.get(
            str(settings.jwks_url), timeout=3, trust_env=False, follow_redirects=False
        )
        response.raise_for_status()
        if len(response.content) > MAX_JWKS_BYTES:
            raise ValueError("Signing key document exceeds size bound")
        document = response.json()
        if not isinstance(document, dict):
            raise ValueError("Invalid signing key document")
        keys = jwt.PyJWKSet.from_dict(document).keys
        signing_keys = [
            key
            for key in keys
            if key.algorithm_name == "RS256"
            and key.public_key_use == "sig"
            and isinstance(key.key_id, str)
            and key.key_id
        ]
        if not signing_keys or len({key.key_id for key in signing_keys}) != len(signing_keys):
            raise ValueError("No RS256 signing keys")
    except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError, KeyError):
        logger.warning("Trusted signing keys unavailable")
        raise HTTPException(503, "Token verification service unavailable") from None

    matches = [key for key in signing_keys if key.key_id == kid]
    if len(matches) != 1:
        raise unauthorized()
    return matches[0]


def authenticate(request: Request) -> frozenset[str]:
    """Return only verified effective realm roles; retain no authentication secrets."""
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        raise unauthorized()
    parts = headers[0].split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise unauthorized()
    token = parts[1]
    if len(token.encode("utf-8", errors="ignore")) > MAX_BEARER_TOKEN_BYTES:
        raise unauthorized()
    settings: Settings = request.app.state.settings
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
            raise unauthorized()
        key = signing_key(settings, kid)
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=str(settings.issuer),
            audience="accessproof-resource-api",
            options={
                "require": ["iss", "aud", "exp", "iat", "sub", "typ"],
                "enforce_minimum_key_length": True,
            },
        )
        if claims["typ"] != "Bearer" or not claims["sub"]:
            raise unauthorized()
        # Keycloak emits numeric dates; reject malformed signed claim types as well.
        for name in ("exp", "iat", "nbf"):
            if name in claims and type(claims[name]) is not int:
                raise unauthorized()
        realm_access = claims.get("realm_access", {})
        if not isinstance(realm_access, dict):
            raise unauthorized()
        roles = realm_access.get("roles", [])
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            raise unauthorized()
    except (jwt.PyJWTError, TypeError, ValueError, OverflowError):
        raise unauthorized() from None
    return frozenset(roles)


def require_roles(*allowed: str) -> Callable[..., None]:
    """Authorize only if an explicitly permitted realm role is present."""

    def authorize(roles: Annotated[frozenset[str], Depends(authenticate)]) -> None:
        if roles.isdisjoint(allowed):
            raise HTTPException(403, "Insufficient permissions")

    return authorize
