"""Exercise the complete connector and provenance logic with mocked HTTP responses."""

from collections import defaultdict
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.inventory import InventoryError
from app.providers.keycloak import KeycloakConnector, KeycloakSettings

ROOT = "/admin/realms/accessproof-demo"
TOKEN = "/realms/accessproof-demo/protocol/openid-connect/token"


def role(name, composite=False):
    return {"id": name, "name": name, "composite": composite, "clientRole": False}


def group(name, path):
    return {"id": name, "name": name, "path": path}


def user(name, enabled=True):
    return {
        "id": name,
        "username": name,
        "enabled": enabled,
        "email": "ignored@example.com",
        "credentials": [{"value": "ignored"}],
        "attributes": {"private": ["ignored"]},
    }


class Provider:
    def __init__(self):
        base = role("base")
        team = role("team", True)
        lead = role("lead", True)
        extra = role("extra")
        parent = group("parent", "/parent")
        child = group("child", "/parent/child")
        self.pages = {
            "/roles": [base, team, lead, extra],
            "/groups": [parent],
            "/groups/parent/children": [child],
            "/groups/child/children": [],
            "/users": [user("one"), user("two", False)],
            "/users/one/groups": [child],
            "/users/two/groups": [],
        }
        self.records = {
            "/roles-by-id/team/composites/realm": [base],
            "/roles-by-id/lead/composites/realm": [team, base],
            "/groups/parent/role-mappings/realm": [team],
            "/groups/child/role-mappings/realm": [extra],
            "/users/one/role-mappings/realm": [lead, base],
            "/users/two/role-mappings/realm": [],
            "/users/one/role-mappings/realm/composite": [base, team, lead, extra],
            "/users/two/role-mappings/realm/composite": [],
        }
        self.offsets = defaultdict(list)
        self.token_calls = 0
        self.token_response = {
            "access_token": "mock-token",
            "token_type": "Bearer",
            "private": "ignored",
        }
        self.responses = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.1"
        path = request.url.path
        if path == TOKEN:
            self.token_calls += 1
            assert request.method == "POST"
            assert "authorization" not in request.headers
            assert parse_qs(request.content.decode()) == {
                "grant_type": ["client_credentials"],
                "client_id": ["accessproof-inventory"],
                "client_secret": ["synthetic-fixture"],
            }
            return self.responses.get(path, httpx.Response(200, json=self.token_response))
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Bearer mock-token"
        assert path.startswith(ROOT)
        path = path.removeprefix(ROOT)
        if path in self.responses:
            return self.responses[path]
        if path in self.pages:
            first = int(request.url.params["first"])
            assert int(request.url.params["max"]) == 2
            self.offsets[path].append(first)
            # Simulate Keycloak imposing a smaller page than the requested maximum.
            return httpx.Response(200, json=self.pages[path][first : first + 1])
        assert not request.url.params
        return httpx.Response(200, json=self.records[path])


def connector(provider):
    return KeycloakConnector(
        KeycloakSettings(inventory_page_size=2),
        SecretStr("synthetic-fixture"),
        transport=httpx.MockTransport(provider),
    )


def test_inventory_pagination_provenance_and_minimization():
    provider = Provider()
    result = connector(provider).collect()
    assert result.provider == "keycloak" and result.realm == "accessproof-demo"
    assert [identity.username for identity in result.identities] == ["one", "two"]
    assert provider.offsets["/users"] == [0, 1, 2]
    assert provider.offsets["/roles"] == [0, 1, 2, 3, 4]
    assert provider.offsets["/groups/parent/children"] == [0, 1]
    assert provider.offsets["/users/one/groups"] == [0, 1]
    first, second = result.identities
    assert first.group_ids == ("child",)
    assert first.direct_role_ids == ("base", "lead")
    assert first.effective_role_ids == {"base", "team", "lead", "extra"}
    assert second.enabled is False and not second.effective_role_ids
    assert next(g for g in result.groups if g.id == "child").parent_id == "parent"
    paths = [
        (a.source, a.membership_group_id, a.source_group_id, a.role_path)
        for a in first.assignments
        if a.role_id == "base"
    ]
    assert set(paths) == {
        ("direct", None, None, ("base",)),
        ("composite", None, None, ("lead", "team", "base")),
        ("composite", None, None, ("lead", "base")),
        ("composite", "child", "parent", ("team", "base")),
    }
    assert any(
        a.source == "group" and a.source_group_id == "parent" and a.role_id == "team"
        for a in first.assignments
    )
    serialized = result.model_dump_json()
    assert all(
        value not in serialized
        for value in (
            "ignored",
            "mock-token",
            "synthetic-fixture",
            "credentials",
            "email",
            "attributes",
        )
    )
    assert connector(provider).collect() == result
    assert provider.token_calls == 2


def test_empty_realm_is_a_successful_empty_inventory():
    provider = Provider()
    provider.pages = {"/users": [], "/roles": [], "/groups": []}
    result = connector(provider).collect()
    assert not result.identities and not result.roles and not result.groups


@pytest.mark.parametrize(
    ("path", "status", "kind"),
    [
        (TOKEN, 400, "authentication"),
        (TOKEN, 401, "authentication"),
        ("/users", 401, "authentication"),
        ("/groups", 403, "forbidden"),
        ("/roles", 429, "unavailable"),
        ("/roles", 500, "unavailable"),
        ("/users/one/groups", 302, "invalid_response"),
        ("/users/one/role-mappings/realm", 404, "invalid_response"),
    ],
)
def test_failed_collection_is_not_empty_success(path, status, kind):
    provider = Provider()
    provider.responses[path] = httpx.Response(
        status,
        json={"body": "sensitive-fixture"},
        headers={"Location": "http://127.0.0.1:1/ignored"},
    )
    with pytest.raises(InventoryError) as error:
        connector(provider).collect()
    assert error.value.kind == kind and error.value.status == status
    assert "sensitive-fixture" not in str(error.value)


@pytest.mark.parametrize("exception", [httpx.ConnectTimeout, httpx.ConnectError, httpx.ReadTimeout])
def test_transport_failure(exception):
    def unavailable(request):
        raise exception("sensitive-fixture")

    with pytest.raises(InventoryError) as error:
        connector(unavailable).collect()
    assert error.value.kind == "unavailable"
    assert "sensitive-fixture" not in str(error.value)


@pytest.mark.parametrize(
    "data", [None, {}, ["sensitive-fixture"], [{"id": "one", "enabled": "true"}]]
)
def test_invalid_inventory_records(data):
    provider = Provider()
    provider.responses["/users"] = httpx.Response(200, json=data)
    with pytest.raises(InventoryError) as error:
        connector(provider).collect()
    assert error.value.kind == "invalid_response"
    assert "sensitive-fixture" not in str(error.value)


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"access_token": "", "token_type": "Bearer"},
        {"access_token": "sensitive-fixture", "token_type": "Basic"},
        {"access_token": "sensitive fixture", "token_type": "Bearer"},
        {"access_token": "sénsitive-fixture", "token_type": "Bearer"},
    ],
)
def test_invalid_token_response(response):
    provider = Provider()
    provider.token_response = response
    with pytest.raises(InventoryError) as error:
        connector(provider).collect()
    assert error.value.kind == "invalid_response"
    assert "sensitive-fixture" not in str(error.value)


def test_invalid_json():
    provider = Provider()
    provider.responses["/roles"] = httpx.Response(200, text="sensitive-fixture")
    with pytest.raises(InventoryError) as error:
        connector(provider).collect()
    assert error.value.kind == "invalid_response"
    assert "sensitive-fixture" not in str(error.value)


@pytest.mark.parametrize(
    "problem",
    [
        "duplicate_page",
        "unknown_role",
        "unknown_group",
        "cycle",
        "group_cycle",
        "unexplained_effective_role",
        "role_rename",
    ],
)
def test_inconsistent_inventory_is_rejected(problem):
    provider = Provider()
    if problem == "duplicate_page":
        provider.pages["/users"].append(user("one"))
    elif problem == "unknown_role":
        provider.records["/groups/child/role-mappings/realm"] = [role("unlisted")]
    elif problem == "unknown_group":
        provider.pages["/users/one/groups"] = [group("unlisted", "/unlisted")]
    elif problem == "cycle":
        provider.records["/roles-by-id/team/composites/realm"] = [role("lead", True)]
    elif problem == "group_cycle":
        provider.pages["/groups/child/children"] = [group("parent", "/parent")]
    elif problem == "unexplained_effective_role":
        provider.records["/users/two/role-mappings/realm/composite"] = [role("extra")]
    else:
        provider.records["/users/one/role-mappings/realm"] = [{**role("base"), "name": "renamed"}]
    with pytest.raises(InventoryError) as error:
        connector(provider).collect()
    assert error.value.kind == "inconsistent"


@pytest.mark.parametrize(
    "url",
    [
        "http://user:private@127.0.0.1:8080",
        "http://127.0.0.1:8080/path",
        "http://127.0.0.1:8080?query=value",
    ],
)
def test_provider_origin_rejects_credentials_and_paths(url):
    with pytest.raises(ValidationError) as error:
        KeycloakSettings(internal_url=url)
    assert "private" not in str(error.value)


def test_missing_service_account_secret_fails_before_network():
    provider = Provider()
    with pytest.raises(InventoryError) as error:
        KeycloakConnector(
            KeycloakSettings(), SecretStr(""), transport=httpx.MockTransport(provider)
        )
    assert error.value.kind == "authentication"
    assert provider.token_calls == 0
