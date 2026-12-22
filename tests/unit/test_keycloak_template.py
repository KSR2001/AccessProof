import json
from pathlib import Path

from scripts.keycloak_lab import BUSINESS_ROLES, EXPECTED_ROLES


def test_sanitized_realm_and_role_baseline() -> None:
    root = Path(__file__).resolve().parents[2]
    realm = json.loads((root / "infrastructure/keycloak/accessproof-demo-realm.json").read_text())
    assert realm["realm"] == "accessproof-demo"
    assert realm["registrationAllowed"] is False
    assert realm["bruteForceProtected"] is True
    assert {user["username"] for user in realm["users"]} == set(EXPECTED_ROLES)
    assert {role["name"] for role in realm["roles"]["realm"]} == BUSINESS_ROLES
    assert len(realm["groups"]) == 5
    assert all("credentials" not in user for user in realm["users"])
    assert all("secret" not in client for client in realm["clients"])
    assert all(user["email"].endswith("@example.com") for user in realm["users"])


def test_client_flow_boundaries() -> None:
    root = Path(__file__).resolve().parents[2]
    realm = json.loads((root / "infrastructure/keycloak/accessproof-demo-realm.json").read_text())
    clients = {client["clientId"]: client for client in realm["clients"]}
    browser = clients["accessproof-browser"]
    assert browser["publicClient"] and browser["standardFlowEnabled"]
    assert browser["attributes"]["pkce.code.challenge.method"] == "S256"
    assert browser["redirectUris"] == ["http://127.0.0.1:8000/auth/callback"]
    assert (
        browser["protocolMappers"][0]["config"]["included.client.audience"]
        == "accessproof-resource-api"
    )
    assert clients["accessproof-resource-api"]["bearerOnly"]
    assert clients["accessproof-inventory"]["serviceAccountsEnabled"]
    assert not clients["accessproof-inventory"]["publicClient"]
    assert "kc-admin-api" in clients["accessproof-inventory"]["defaultClientScopes"]
    assert "kc-admin-api" not in browser["defaultClientScopes"]
    assert all(
        not c["directAccessGrantsEnabled"] and not c["implicitFlowEnabled"]
        for c in clients.values()
    )
    assert all(not c["fullScopeAllowed"] for c in clients.values())
