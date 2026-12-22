"""Read-only Keycloak realm inventory using the dedicated service account."""

import re
from typing import Literal, TypeVar
from urllib.parse import quote

import httpx
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    ValidationError,
    field_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.inventory import (
    Group,
    Identity,
    Inventory,
    InventoryError,
    NonEmpty,
    Role,
    resolve_assignments,
    role_paths,
)


class KeycloakSettings(BaseSettings):
    """Trusted local provider coordinates. The secret is supplied separately."""

    model_config = SettingsConfigDict(env_prefix="KEYCLOAK_", hide_input_in_errors=True)

    internal_url: HttpUrl = HttpUrl("http://127.0.0.1:8080")
    realm: str = Field(default="accessproof-demo", pattern=r"^[a-zA-Z0-9_-]+$")
    inventory_client_id: NonEmpty = "accessproof-inventory"
    inventory_page_size: int = Field(default=100, ge=1, le=500)

    @field_validator("internal_url")
    @classmethod
    def origin_only(cls, value: HttpUrl) -> HttpUrl:
        if value.username or value.password or value.query or value.fragment or value.path != "/":
            raise ValueError("Keycloak URL must be a provider origin without credentials or a path")
        return value


class _Record(BaseModel):
    # Keycloak may return email, credentials, attributes and other details. Keep
    # only fields needed for identity relationships, never raw representations.
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)
    id: NonEmpty


class _User(_Record):
    username: NonEmpty
    enabled: bool


class _Role(_Record):
    name: NonEmpty
    composite: bool
    clientRole: Literal[False]


class _Group(_Record):
    name: NonEmpty
    path: NonEmpty


class _Token(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)
    access_token: SecretStr
    token_type: str


RecordT = TypeVar("RecordT", bound=_Record)


def _segment(value: str) -> str:
    # Identifiers returned by the provider are data, never URL paths.
    if value in {".", ".."} or "/" in value or "\\" in value or any(ord(c) < 32 for c in value):
        raise InventoryError("invalid_response", "Provider returned an invalid object identifier")
    return quote(value, safe="")


class KeycloakConnector:
    """Collect realm users, groups and roles without administrative write permissions."""

    def __init__(
        self,
        settings: KeycloakSettings,
        client_secret: SecretStr,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not client_secret.get_secret_value():
            raise InventoryError("authentication", "Inventory service account secret is required")
        self._settings = settings
        self._secret = client_secret
        self._transport = transport
        self._realm_path = f"/admin/realms/{settings.realm}"

    def _json(self, client: httpx.Client, method: str, path: str, **kwargs):
        try:
            response = client.request(method, path, **kwargs)
        except httpx.RequestError:
            raise InventoryError("unavailable", "Keycloak request failed or timed out") from None
        status = response.status_code
        if status == 401 or (method == "POST" and status == 400):
            raise InventoryError("authentication", "Inventory authentication was rejected", status)
        if status == 403:
            raise InventoryError("forbidden", "Inventory operation was forbidden", status)
        if status == 429 or status >= 500:
            raise InventoryError("unavailable", "Keycloak is unavailable", status)
        if status != 200:
            raise InventoryError("invalid_response", "Unexpected Keycloak response status", status)
        try:
            return response.json()
        except ValueError:
            raise InventoryError("invalid_response", "Keycloak returned invalid JSON") from None

    def _authenticate(self, client: httpx.Client) -> None:
        data = self._json(
            client,
            "POST",
            f"/realms/{self._settings.realm}/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self._settings.inventory_client_id,
                "client_secret": self._secret.get_secret_value(),
            },
        )
        try:
            token = _Token.model_validate(data)
        except ValidationError:
            raise InventoryError(
                "invalid_response", "Invalid service account token response"
            ) from None
        token_value = token.access_token.get_secret_value()
        if (
            token.token_type.lower() != "bearer"
            or not token_value
            or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token_value)
        ):
            raise InventoryError("invalid_response", "Invalid service account bearer credential")
        # The token is an opaque credential issued by the configured provider and
        # returned only to that provider. Keycloak validates it on each Admin API read.
        client.headers["Authorization"] = f"Bearer {token_value}"

    def _records(
        self,
        client: httpx.Client,
        path: str,
        record_type: type[RecordT],
        *,
        paginated: bool = False,
        params: dict | None = None,
    ) -> list[RecordT]:
        records: list[RecordT] = []
        seen: set[str] = set()
        while True:
            query = dict(params or {})
            if paginated:
                query.update(first=len(records), max=self._settings.inventory_page_size)
            data = self._json(client, "GET", self._realm_path + path, params=query)
            if not isinstance(data, list):
                raise InventoryError(
                    "invalid_response", "Keycloak inventory response is not a list"
                )
            try:
                page = [record_type.model_validate(item) for item in data]
            except ValidationError:
                raise InventoryError(
                    "invalid_response", "Invalid Keycloak inventory record"
                ) from None
            for record in page:
                if record.id in seen:
                    raise InventoryError(
                        "inconsistent", "Duplicate inventory record during collection"
                    )
                seen.add(record.id)
            records.extend(page)
            # Continue until an empty page, even if the server returned a short page.
            if not paginated or not page:
                return records

    def _role_ids(
        self, client: httpx.Client, path: str, realm_roles: dict[str, _Role]
    ) -> tuple[str, ...]:
        records = self._records(client, path, _Role)
        for record in records:
            catalog_role = realm_roles.get(record.id)
            if catalog_role is None or catalog_role.name != record.name:
                raise InventoryError(
                    "inconsistent", "Role mapping references an unknown or changed role"
                )
        return tuple(sorted(record.id for record in records))

    def _groups(self, client: httpx.Client, realm_roles: dict[str, _Role]) -> dict[str, Group]:
        groups: dict[str, Group] = {}
        pending: list[tuple[str | None, str]] = [(None, "/groups")]
        while pending:
            parent_id, path = pending.pop()
            for record in self._records(client, path, _Group, paginated=True):
                if record.id in groups:
                    raise InventoryError("inconsistent", "Duplicate or cyclic group hierarchy")
                group_path = f"/groups/{_segment(record.id)}"
                groups[record.id] = Group(
                    id=record.id,
                    name=record.name,
                    path=record.path,
                    parent_id=parent_id,
                    direct_role_ids=self._role_ids(
                        client, group_path + "/role-mappings/realm", realm_roles
                    ),
                )
                pending.append((record.id, group_path + "/children"))
        return groups

    def _collect(self, client: httpx.Client) -> Inventory:
        realm_roles = {
            role.id: role for role in self._records(client, "/roles", _Role, paginated=True)
        }
        roles = {
            role.id: Role(
                id=role.id,
                name=role.name,
                composite_role_ids=self._role_ids(
                    client, f"/roles-by-id/{_segment(role.id)}/composites/realm", realm_roles
                )
                if role.composite
                else (),
            )
            for role in realm_roles.values()
        }
        # Validate all composite relationships, even roles unassigned to any user.
        for role_id in roles:
            for _ in role_paths(role_id, roles):
                pass
        groups = self._groups(client, realm_roles)
        identities = []
        for record in self._records(
            client, "/users", _User, paginated=True, params={"briefRepresentation": "true"}
        ):
            path = f"/users/{_segment(record.id)}"
            memberships = self._records(client, path + "/groups", _Group, paginated=True)
            if any(
                group.id not in groups or groups[group.id].path != group.path
                for group in memberships
            ):
                raise InventoryError(
                    "inconsistent", "Membership references an unknown or changed group"
                )
            group_ids = tuple(sorted(group.id for group in memberships))
            direct_role_ids = self._role_ids(client, path + "/role-mappings/realm", realm_roles)
            identity = Identity(
                id=record.id,
                username=record.username,
                enabled=record.enabled,
                group_ids=group_ids,
                direct_role_ids=direct_role_ids,
                assignments=resolve_assignments(direct_role_ids, group_ids, roles, groups),
            )
            # Reconcile calculated provenance with Keycloak's own effective realm
            # mapping. An unexplained role or changed mapping invalidates the run.
            effective_ids = self._role_ids(
                client, path + "/role-mappings/realm/composite", realm_roles
            )
            if identity.effective_role_ids != set(effective_ids):
                raise InventoryError(
                    "inconsistent", "Calculated roles differ from Keycloak effective roles"
                )
            identities.append(identity)
        return Inventory(
            provider="keycloak",
            realm=self._settings.realm,
            identities=tuple(sorted(identities, key=lambda user: (user.username, user.id))),
            groups=tuple(sorted(groups.values(), key=lambda group: (group.path, group.id))),
            roles=tuple(sorted(roles.values(), key=lambda role: (role.name, role.id))),
        )

    def collect(self) -> Inventory:
        """Use a fresh client-credentials token, then discard the transport and token."""
        with httpx.Client(
            base_url=str(self._settings.internal_url),
            timeout=5,
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        ) as client:
            self._authenticate(client)
            return self._collect(client)
