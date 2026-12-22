"""Independent, reviewed V1 expected access; never derive grants from inventory roles."""

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from yaml.events import AliasEvent

from app.inventory import Inventory

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9.-]{0,63}$")]
Decision = Literal["allow", "deny"]
BASELINE_IDENTITIES = ("alice", "bob", "charlie", "david", "emma", "anonymous")
BASELINE_POLICY = Path(__file__).resolve().parents[1] / "policies" / "baseline.yaml"
MAX_POLICY_BYTES = 64 * 1024


class PolicyError(ValueError):
    """Invalid policy or unresolved scope: abort planning, never infer an access denial."""


class PolicyModel(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)


class Operation(PolicyModel):
    id: Identifier
    method: Literal["GET", "POST"]
    path: str


# Auditor-owned contract from PROJECT_PLAN.md. No imports from API enforcement.
OPERATIONS = (
    Operation(id="directory.read", method="GET", path="/resources/directory"),
    Operation(id="hr.read", method="GET", path="/resources/hr/records"),
    Operation(id="hr.write", method="POST", path="/resources/hr/records"),
    Operation(id="finance.read", method="GET", path="/resources/finance/reports"),
    Operation(id="finance.write", method="POST", path="/resources/finance/transactions"),
    Operation(id="it.read", method="GET", path="/resources/it/repository"),
    Operation(id="it.deploy", method="POST", path="/resources/it/deployment"),
    Operation(id="admin.read", method="GET", path="/resources/admin/settings"),
)


def resolve_operation(operation_id: str) -> Operation:
    """Resolve an exact operation ID, including its distinct HTTP method."""
    for operation in OPERATIONS:
        if operation.id == operation_id:
            return operation
    raise PolicyError("Unknown policy operation")


class PolicyRow(PolicyModel):
    identity: Identifier
    allow: tuple[Identifier, ...] = Field(strict=False)
    deny: tuple[Identifier, ...] = Field(strict=False)

    @model_validator(mode="after")
    def complete_partition(self) -> "PolicyRow":
        allows, denies = set(self.allow), set(self.deny)
        if len(allows) != len(self.allow) or len(denies) != len(self.deny):
            raise ValueError("Duplicate operation decision")
        if allows & denies:
            raise ValueError("Conflicting operation decisions")
        if allows | denies != {operation.id for operation in OPERATIONS}:
            raise ValueError("Every supported operation requires exactly one explicit decision")
        if self.identity == "anonymous" and allows:
            raise ValueError("Anonymous access must be denied in the V1 laboratory")
        return self


class ExpectedPolicy(PolicyModel):
    """Immutable complete policy; role changes cannot alter its expected decisions."""

    schema_version: Literal[1]
    policy_version: Identifier
    rows: tuple[PolicyRow, ...] = Field(strict=False)

    @field_validator("schema_version", mode="before")
    @classmethod
    def integer_schema_version(cls, value):
        if type(value) is not int:
            raise ValueError("Schema version must be an integer")
        return value

    @model_validator(mode="after")
    def complete_scope(self) -> "ExpectedPolicy":
        names = [row.identity for row in self.rows]
        if len(names) != len(set(names)) or set(names) != set(BASELINE_IDENTITIES):
            raise ValueError("Policy must cover each V1 requester exactly once")
        return self

    def decision(self, identity: str, operation_id: str) -> Decision:
        """Return a reviewed expectation, or fail for an unsupported requester/operation."""
        resolve_operation(operation_id)
        for row in self.rows:
            if row.identity == identity:
                return "allow" if operation_id in row.allow else "deny"
        raise PolicyError("Unknown policy identity")

    def resolve(self, inventory: Inventory) -> tuple["ExpectedCase", ...]:
        """Bind names to unique enabled provider IDs without consulting permissions.

        Additional inventory identities are outside this V1 scope. Missing, disabled
        or ambiguous identities prevent a complete run; anonymous has no provider ID.
        """
        names = [identity.username for identity in inventory.identities]
        ids = [identity.id for identity in inventory.identities]
        if len(names) != len(set(names)) or len(ids) != len(set(ids)):
            raise PolicyError("Ambiguous inventory identity")
        users = {identity.username: identity for identity in inventory.identities}
        if "anonymous" in users:
            raise PolicyError("Inventory identity conflicts with anonymous requester")
        cases = []
        for username in BASELINE_IDENTITIES:
            user = users.get(username)
            if username != "anonymous" and (user is None or not user.enabled):
                raise PolicyError("Required policy identity is missing or disabled")
            for operation in OPERATIONS:
                cases.append(
                    ExpectedCase(
                        identity=username,
                        identity_id=None if user is None else user.id,
                        operation=operation,
                        expected=self.decision(username, operation.id),
                        policy_version=self.policy_version,
                    )
                )
        return tuple(cases)


class ExpectedCase(PolicyModel):
    """An expectation only: no HTTP request or observed outcome is represented."""

    identity: Identifier
    identity_id: str | None
    operation: Operation
    expected: Decision
    policy_version: Identifier


class _PolicyLoader(yaml.SafeLoader):
    """Reject aliases and duplicate keys instead of silently overriding decisions."""

    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            raise PolicyError("YAML aliases are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise PolicyError("YAML mapping keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def load_policy(path: Path = BASELINE_POLICY) -> ExpectedPolicy:
    """Load bounded safe YAML and validate complete V1 scope with redacted errors."""
    try:
        with path.open("rb") as source:
            content = source.read(MAX_POLICY_BYTES + 1)
        if len(content) > MAX_POLICY_BYTES:
            raise PolicyError("Policy exceeds size limit")
        # _PolicyLoader subclasses yaml.SafeLoader and rejects aliases and duplicate keys.
        document = yaml.load(content.decode("utf-8"), Loader=_PolicyLoader)  # noqa: S506
        return ExpectedPolicy.model_validate(document)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError, RecursionError, ValueError):
        # Never include untrusted policy content, path or parser context in output.
        raise PolicyError("Invalid or unreadable expected access policy") from None
