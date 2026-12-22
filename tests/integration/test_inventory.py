"""Verify live normalized inventory and its least-privilege boundary."""

import os
import subprocess
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.inventory import Inventory
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import (
    BASE_URL,
    EXPECTED_ROLES,
    INVENTORY,
    REALM,
    local_credentials,
    token,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires the provisioned local Keycloak laboratory",
)


@pytest.fixture(scope="module")
def live_inventory():
    settings = KeycloakSettings(
        internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY, inventory_page_size=2
    )
    connector = KeycloakConnector(settings, SecretStr(local_credentials()["inventory_secret"]))
    return connector.collect()


def test_live_inventory_and_role_provenance(live_inventory):
    roles = {role.id: role for role in live_inventory.roles}
    groups = {group.id: group for group in live_inventory.groups}
    users = {user.username: user for user in live_inventory.identities}
    assert len(users) == len(live_inventory.identities) == 5
    assert {role.name for role in roles.values()} == {
        "employee",
        "hr-manager",
        "finance-user",
        "developer",
        "intern",
        "administrator",
        "default-roles-accessproof-demo",
        "offline_access",
        "uma_authorization",
    }
    assert {group.name for group in groups.values()} == {
        "Human Resources",
        "Finance",
        "Engineering",
        "Administration",
        "Interns",
    }
    expected_groups = {
        "alice": "Human Resources",
        "bob": "Finance",
        "charlie": "Engineering",
        "david": "Administration",
        "emma": "Interns",
    }
    expected_mappings = {
        "Human Resources": {"hr-manager"},
        "Finance": {"finance-user"},
        "Engineering": {"developer"},
        "Administration": set(),
        "Interns": {"intern"},
    }
    assert {
        g.name: {roles[r].name for r in g.direct_role_ids} for g in groups.values()
    } == expected_mappings
    assert {r.name: {roles[c].name for c in r.composite_role_ids} for r in roles.values()} == {
        "employee": set(),
        "hr-manager": {"employee"},
        "finance-user": {"employee"},
        "developer": {"employee"},
        "intern": {"employee"},
        "administrator": {"hr-manager", "finance-user", "developer"},
        "default-roles-accessproof-demo": {"offline_access", "uma_authorization"},
        "offline_access": set(),
        "uma_authorization": set(),
    }
    assert set(users) == set(EXPECTED_ROLES)
    for username, expected in EXPECTED_ROLES.items():
        identity = users[username]
        assert identity.enabled
        assert {roles[r].name for r in identity.effective_role_ids} == expected
        assert {groups[g].name for g in identity.group_ids} == {expected_groups[username]}
        assert {roles[r].name for r in identity.direct_role_ids} == (
            {"administrator"} if username == "david" else set()
        )
        if username != "david":
            grants = {roles[a.role_id].name: a for a in identity.assignments}
            assert len(grants) == 2
            employee = grants["employee"]
            department = next(iter(expected - {"employee"}))
            assert grants[department].source == "group"
            assert employee.source == "composite"
            assert groups[employee.source_group_id].name == expected_groups[username]
            assert tuple(roles[r].name for r in employee.role_path) == (department, "employee")
    david = users["david"]
    assert {(a.source, tuple(roles[r].name for r in a.role_path)) for a in david.assignments} == {
        ("direct", ("administrator",)),
        ("composite", ("administrator", "hr-manager")),
        ("composite", ("administrator", "finance-user")),
        ("composite", ("administrator", "developer")),
        ("composite", ("administrator", "hr-manager", "employee")),
        ("composite", ("administrator", "finance-user", "employee")),
        ("composite", ("administrator", "developer", "employee")),
    }
    assert all(a.source_group_id is None for a in david.assignments)


def test_live_inventory_account_cannot_administer():
    with httpx.Client(base_url=BASE_URL, timeout=5, trust_env=False) as provider:
        secret = local_credentials()["inventory_secret"]
        access_token = token(
            provider,
            REALM,
            grant_type="client_credentials",
            client_id=INVENTORY,
            client_secret=secret,
        )
        provider.headers["Authorization"] = f"Bearer {access_token}"
        root = f"/admin/realms/{REALM}"
        assert provider.get(root + "/users", params={"max": 1}).status_code == 200
        assert provider.get(root + "/clients").status_code == 403
        # Empty username cannot create an account even if the boundary regresses.
        assert provider.post(root + "/users", json={"username": ""}).status_code == 403
        assert provider.get("/admin/realms/master/users").status_code in {401, 403}


@pytest.mark.skipif(os.environ.get("ACCESSPROOF_SMOKE") != "1", reason="requires app container")
def test_deployed_inventory_command(live_inventory):
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        ["make", "--no-print-directory", "inventory"],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    secret = local_credentials()["inventory_secret"]
    if secret in result.stdout or secret in result.stderr:
        pytest.fail("Inventory command exposed its credential")
    assert result.returncode == 0
    try:
        deployed = Inventory.model_validate_json(result.stdout)
    except ValidationError:
        pytest.fail("Inventory command returned invalid normalized JSON")
    assert deployed == live_inventory


def test_policy_resolves_live_identity_ids(live_inventory):
    from app.policy import load_policy

    cases = load_policy().resolve(live_inventory)
    users = {user.username: user.id for user in live_inventory.identities}
    assert len(cases) == 48
    assert sum(case.expected == "allow" for case in cases) == 19
    assert sum(case.expected == "deny" for case in cases) == 29
    for case in cases:
        assert case.identity_id == users.get(case.identity)
    assert sum(case.identity_id is None for case in cases) == 8


@pytest.mark.skipif(os.environ.get("ACCESSPROOF_SMOKE") != "1", reason="requires app container")
def test_deployed_policy_resolves_same_cases(live_inventory):
    from app.policy import load_policy

    root = Path(__file__).resolve().parents[2]
    subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=root, check=True)
    probe = (
        "import sys; from app.inventory import Inventory; from app.policy import load_policy; "
        "cases = load_policy().resolve(Inventory.model_validate_json(sys.stdin.read())); "
        "print('\\n'.join(case.model_dump_json() for case in cases))"
    )
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", probe],
        cwd=root,
        input=live_inventory.model_dump_json(),
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )
    expected = [case.model_dump_json() for case in load_policy().resolve(live_inventory)]
    assert result.stdout.splitlines() == expected
