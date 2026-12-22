"""Independent policy specification checks; no API enforcement or realm grants imported."""

from copy import deepcopy
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from app.inventory import Identity, Inventory, Role, RoleAssignment
from app.policy import (
    BASELINE_IDENTITIES,
    BASELINE_POLICY,
    MAX_POLICY_BYTES,
    OPERATIONS,
    ExpectedPolicy,
    PolicyError,
    load_policy,
    resolve_operation,
)

# Review oracle transcribed from PROJECT_PLAN.md, never derived from policy grants.
EXPECTED = {
    "alice": "AAADDDDD",
    "bob": "ADDAADDD",
    "charlie": "ADDDDAAD",
    "david": "AAAAAAAA",
    "emma": "ADDDDADD",
    "anonymous": "DDDDDDDD",
}
CATALOG = (
    ("directory.read", "GET", "/resources/directory"),
    ("hr.read", "GET", "/resources/hr/records"),
    ("hr.write", "POST", "/resources/hr/records"),
    ("finance.read", "GET", "/resources/finance/reports"),
    ("finance.write", "POST", "/resources/finance/transactions"),
    ("it.read", "GET", "/resources/it/repository"),
    ("it.deploy", "POST", "/resources/it/deployment"),
    ("admin.read", "GET", "/resources/admin/settings"),
)


def inventory(identities=None):
    return Inventory(
        provider="test",
        realm="demo",
        identities=tuple(identities)
        if identities is not None
        else tuple(
            Identity(id=f"id-{name}", username=name, enabled=True)
            for name in BASELINE_IDENTITIES
            if name != "anonymous"
        ),
        roles=(),
        groups=(),
    )


@pytest.mark.parametrize("username,index", [(u, i) for u in EXPECTED for i in range(8)])
def test_all_reviewed_decisions(username, index):
    assert load_policy().decision(username, CATALOG[index][0]) == (
        "allow" if EXPECTED[username][index] == "A" else "deny"
    )


def test_complete_resolved_matrix():
    policy = load_policy()
    cases = policy.resolve(inventory())
    assert len(cases) == len({(c.identity, c.operation.id) for c in cases}) == 48
    assert sum(c.expected == "allow" for c in cases) == 19
    assert sum(c.expected == "deny" for c in cases) == 29
    assert sum(c.identity_id is None and c.expected == "deny" for c in cases) == 8
    assert cases == policy.resolve(inventory())
    assert all(c.identity_id == f"id-{c.identity}" for c in cases if c.identity != "anonymous")
    assert all(c.policy_version == "baseline-v1" for c in cases)
    assert tuple((op.id, op.method, op.path) for op in OPERATIONS) == CATALOG
    assert all(resolve_operation(c.operation.id) == c.operation for c in cases)
    with pytest.raises(ValidationError):
        policy.rows[0].identity = "bob"


def test_role_changes_cannot_change_expectations():
    original = inventory()
    changed = original.model_copy(
        update={
            "roles": (Role(id="admin", name="administrator"),),
            "identities": tuple(
                user.model_copy(
                    update={
                        "direct_role_ids": ("admin",),
                        "assignments": (
                            RoleAssignment(role_id="admin", source="direct", role_path=("admin",)),
                        ),
                    }
                )
                for user in original.identities
            ),
        }
    )
    assert load_policy().resolve(original) == load_policy().resolve(changed)


@pytest.mark.parametrize(
    "change",
    [
        "missing_row",
        "duplicate_row",
        "unknown_identity",
        "case_identity",
        "missing_decision",
        "unknown_operation",
        "duplicate_allow",
        "duplicate_deny",
        "conflict",
        "anonymous_allow",
        "extra_field",
        "extra_row_field",
        "missing_allow",
        "missing_deny",
        "wrong_version",
        "bool_version",
        "string_version",
        "bool_identity",
        "null_rows",
        "wrong_allow_type",
        "whitespace_identity",
        "empty_version",
    ],
)
def test_reject_invalid_policy(tmp_path, change):
    document = yaml.safe_load(BASELINE_POLICY.read_text())
    row = document["rows"][0]
    if change == "missing_row":
        document["rows"].pop()
    elif change == "duplicate_row":
        document["rows"].append(deepcopy(row))
    elif change == "unknown_identity":
        row["identity"] = "mallory"
    elif change == "case_identity":
        row["identity"] = "Alice"
    elif change == "whitespace_identity":
        row["identity"] = " alice"
    elif change == "missing_decision":
        row["deny"].pop()
    elif change == "unknown_operation":
        row["deny"][-1] = "unknown.read"
    elif change == "duplicate_allow":
        row["allow"].append(row["allow"][0])
    elif change == "duplicate_deny":
        row["deny"].append(row["deny"][0])
    elif change == "conflict":
        row["deny"].append(row["allow"][0])
    elif change == "anonymous_allow":
        anon = document["rows"][-1]
        anon["allow"].append(anon["deny"].pop())
    elif change == "extra_field":
        document["password"] = "private-marker"
    elif change == "extra_row_field":
        row["roles"] = ["administrator"]
    elif change == "missing_allow":
        del row["allow"]
    elif change == "missing_deny":
        del row["deny"]
    elif change == "wrong_version":
        document["schema_version"] = 2
    elif change == "bool_version":
        document["schema_version"] = True
    elif change == "string_version":
        document["schema_version"] = "1"
    elif change == "bool_identity":
        row["identity"] = True
    elif change == "null_rows":
        document["rows"] = None
    elif change == "wrong_allow_type":
        row["allow"] = "directory.read"
    elif change == "empty_version":
        document["policy_version"] = ""
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(PolicyError) as error:
        load_policy(path)
    assert "private-marker" not in str(error.value)
    with pytest.raises(ValidationError):
        ExpectedPolicy.model_validate(document)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"[]",
        b"null",
        b"schema_version: [",
        b"\xff",
        b"---\n{}\n---\n{}",
        b"schema_version: 1\nschema_version: 1",
        b"{rows: {x: 1, x: 2}}",
        b"!!python/object/apply:os.system ['private-marker']",
        b"x: &x [*x]",
        b"x: &x []\nrows: *x",
        b"{? [x, y]: 1}",
        b"x: {<<: {y: 1}}",
        b"#" * (MAX_POLICY_BYTES + 1),
        b"[" * 2000,
    ],
)
def test_reject_unsafe_or_malformed_yaml(tmp_path, content):
    path = tmp_path / "policy.yaml"
    path.write_bytes(content)
    with pytest.raises(PolicyError) as error:
        load_policy(path)
    assert str(error.value) == "Invalid or unreadable expected access policy"


def test_unreadable_file(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.yaml")
    with pytest.raises(PolicyError):
        load_policy(tmp_path)


@pytest.mark.parametrize(
    "change", ["missing", "disabled", "duplicate_name", "duplicate_id", "anonymous"]
)
def test_reject_unresolvable_inventory(change):
    users = list(inventory().identities)
    if change == "missing":
        users.pop()
    elif change == "disabled":
        users[0] = users[0].model_copy(update={"enabled": False})
    elif change == "duplicate_name":
        users.append(users[0].model_copy(update={"id": "new-id"}))
    elif change == "duplicate_id":
        users[1] = users[1].model_copy(update={"id": users[0].id})
    elif change == "anonymous":
        users.append(Identity(id="anon", username="anonymous", enabled=True))
    with pytest.raises(PolicyError):
        load_policy().resolve(inventory(users))


def test_additional_inventory_identity_is_outside_reviewed_scope():
    users = (*inventory().identities, Identity(id="other", username="other", enabled=True))
    assert load_policy().resolve(inventory(users)) == load_policy().resolve(inventory())


@pytest.mark.parametrize(
    "identity,operation",
    [
        ("mallory", "directory.read"),
        ("Alice", "directory.read"),
        ("alice", "hr.delete"),
        ("alice", "/resources/directory"),
    ],
)
def test_unknown_lookup_never_becomes_a_denial(identity, operation):
    with pytest.raises(PolicyError):
        load_policy().decision(identity, operation)


def test_policy_packaged_only_with_auditor():
    root = Path(__file__).resolve().parents[2]
    app_image = (root / "infrastructure/docker/Dockerfile.app").read_text()
    api_image = (root / "infrastructure/docker/Dockerfile.resource-api").read_text()
    allowlist = (root / ".dockerignore").read_text().splitlines()
    for filename in ("app/policy.py", "policies/baseline.yaml"):
        assert filename in app_image and f"!{filename}" in allowlist
        assert filename not in api_image
