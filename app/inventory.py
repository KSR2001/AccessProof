"""Provider-neutral identity inventory and role assignment provenance."""

from collections.abc import Iterator, Mapping
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, StringConstraints

NonEmpty = Annotated[str, StringConstraints(min_length=1)]
ErrorKind = Literal[
    "authentication", "forbidden", "unavailable", "invalid_response", "inconsistent"
]


class InventoryError(RuntimeError):
    """A failed collection; callers must never interpret it as an empty inventory."""

    def __init__(self, kind: ErrorKind, message: str, status: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.status = status


class InventoryModel(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)


class Role(InventoryModel):
    id: NonEmpty
    name: NonEmpty
    composite_role_ids: tuple[NonEmpty, ...] = ()


class Group(InventoryModel):
    id: NonEmpty
    name: NonEmpty
    path: NonEmpty
    parent_id: NonEmpty | None = None
    direct_role_ids: tuple[NonEmpty, ...] = ()


class RoleAssignment(InventoryModel):
    role_id: NonEmpty
    source: Literal["direct", "group", "composite"]
    membership_group_id: NonEmpty | None = None
    source_group_id: NonEmpty | None = None
    # The first role was explicitly mapped to the user or group. Subsequent
    # roles are direct composite children, ending in the effective role.
    role_path: tuple[NonEmpty, ...]


class Identity(InventoryModel):
    id: NonEmpty
    username: NonEmpty
    enabled: bool
    group_ids: tuple[NonEmpty, ...] = ()
    direct_role_ids: tuple[NonEmpty, ...] = ()
    assignments: tuple[RoleAssignment, ...] = ()

    @property
    def effective_role_ids(self) -> frozenset[str]:
        return frozenset(assignment.role_id for assignment in self.assignments)


class Inventory(InventoryModel):
    """Complete, normalized realm-role inventory from one collection."""

    provider: NonEmpty
    realm: NonEmpty
    identities: tuple[Identity, ...]
    roles: tuple[Role, ...]
    groups: tuple[Group, ...]


class InventoryProvider(Protocol):
    def collect(self) -> Inventory:
        """Return a complete inventory or raise InventoryError."""
        ...


def role_paths(
    role_id: str, roles: Mapping[str, Role], ancestors: tuple[str, ...] = ()
) -> Iterator[tuple[str, ...]]:
    """Walk every composite path, retaining overlapping grants and rejecting cycles."""
    if role_id in ancestors or role_id not in roles:
        raise InventoryError("inconsistent", "Invalid composite role relationship")
    path = (*ancestors, role_id)
    yield path
    for child_id in roles[role_id].composite_role_ids:
        yield from role_paths(child_id, roles, path)


def group_ancestors(group_id: str, groups: Mapping[str, Group]) -> Iterator[Group]:
    """Yield the directly joined group followed by all its parent groups."""
    visited: set[str] = set()
    current_id: str | None = group_id
    while current_id is not None:
        if current_id in visited or current_id not in groups:
            raise InventoryError("inconsistent", "Invalid group hierarchy")
        visited.add(current_id)
        group = groups[current_id]
        yield group
        current_id = group.parent_id


def resolve_assignments(
    direct_role_ids: tuple[str, ...],
    group_ids: tuple[str, ...],
    roles: Mapping[str, Role],
    groups: Mapping[str, Group],
) -> tuple[RoleAssignment, ...]:
    """Derive grants from explicit mappings and preserve each inheritance path."""
    assignments: list[RoleAssignment] = []
    for role_id in direct_role_ids:
        for path in role_paths(role_id, roles):
            assignments.append(
                RoleAssignment(
                    role_id=path[-1],
                    source="direct" if len(path) == 1 else "composite",
                    role_path=path,
                )
            )
    for membership_id in group_ids:
        for group in group_ancestors(membership_id, groups):
            for role_id in group.direct_role_ids:
                for path in role_paths(role_id, roles):
                    assignments.append(
                        RoleAssignment(
                            role_id=path[-1],
                            source="group" if len(path) == 1 else "composite",
                            membership_group_id=membership_id,
                            source_group_id=group.id,
                            role_path=path,
                        )
                    )
    return tuple(
        sorted(
            assignments,
            key=lambda grant: (
                grant.role_id,
                grant.source,
                grant.membership_group_id or "",
                grant.source_group_id or "",
                grant.role_path,
            ),
        )
    )
