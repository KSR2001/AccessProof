"""Read-only inventory view models and filtering for Phase 11 dashboard interfaces."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.inventory import Group, Inventory, Role, RoleAssignment
from app.persistence import (
    SCHEMA_VERSION,
    AuditRepository,
    IdentitySnapshotRow,
    PersistenceError,
    SchemaMetadataRow,
    SnapshotSummary,
    create_sqlite_engine,
)

InventoryViewState = Literal["populated", "empty", "incomplete_only", "not_found", "error"]
InventoryTab = Literal["identities", "roles", "groups"]
ProvenanceFilter = Literal["all", "direct", "group", "composite"]

_SAFE_ERROR_MESSAGE = "Unable to read persisted identity snapshots from the local database."
_BUILTIN_ROLE_NAMES = frozenset({"offline_access", "uma_authorization"})


def is_builtin_role_name(name: str) -> bool:
    """Identify standard Keycloak default/built-in realm roles without hiding them."""
    return name in _BUILTIN_ROLE_NAMES or name.startswith("default-roles-")


def normalize_tab(value: str | None) -> InventoryTab:
    if value in {"identities", "roles", "groups"}:
        return value
    return "identities"


def normalize_source(value: str | None) -> ProvenanceFilter:
    if value in {"all", "direct", "group", "composite"}:
        return value
    return "all"


def normalize_query(value: str | None) -> str:
    if not value:
        return ""
    cleaned = value.replace("\x00", "").strip()
    return cleaned[:64]


def _normalize_snapshot_id(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.replace("\x00", "").strip()
    return cleaned[:64] if cleaned else None


@dataclass(frozen=True)
class AssignmentView:
    role_id: str
    role_name: str
    is_builtin: bool
    source: Literal["direct", "group", "composite"]
    source_label: str
    membership_group_name: str | None
    source_group_name: str | None
    role_path_names: tuple[str, ...]


@dataclass(frozen=True)
class IdentityView:
    id: str
    username: str
    enabled: bool
    group_names: tuple[str, ...]
    group_paths: tuple[str, ...]
    direct_role_names: tuple[str, ...]
    effective_role_names: tuple[str, ...]
    assignments: tuple[AssignmentView, ...]
    direct_count: int
    group_count: int
    composite_count: int


@dataclass(frozen=True)
class RoleView:
    id: str
    name: str
    is_builtin: bool
    composite_child_names: tuple[str, ...]
    included_by_names: tuple[str, ...]
    assigned_group_names: tuple[str, ...]
    direct_usernames: tuple[str, ...]
    effective_usernames: tuple[str, ...]


@dataclass(frozen=True)
class GroupView:
    id: str
    name: str
    path: str
    parent_name: str | None
    depth: int
    direct_role_names: tuple[str, ...]
    member_usernames: tuple[str, ...]


@dataclass(frozen=True)
class InventoryCounts:
    identities: int = 0
    enabled_identities: int = 0
    roles: int = 0
    business_roles: int = 0
    builtin_roles: int = 0
    groups: int = 0
    memberships: int = 0
    assignments: int = 0
    direct_assignments: int = 0
    group_assignments: int = 0
    composite_assignments: int = 0


@dataclass(frozen=True)
class InventoryViewModel:
    state: InventoryViewState
    tab: InventoryTab = "identities"
    source_filter: ProvenanceFilter = "all"
    query: str = ""
    error_message: str | None = None
    selected_snapshot: SnapshotSummary | None = None
    available_snapshots: tuple[SnapshotSummary, ...] = ()
    incomplete_snapshot_count: int = 0
    latest_incomplete_error: str | None = None
    counts: InventoryCounts = InventoryCounts()
    identities: tuple[IdentityView, ...] = ()
    roles: tuple[RoleView, ...] = ()
    groups: tuple[GroupView, ...] = ()


def _source_label(assignment: RoleAssignment) -> str:
    if assignment.source == "direct":
        return "Direct"
    if assignment.source == "group":
        return "Group"
    if assignment.source_group_id is not None:
        return "Composite (via Group)"
    return "Composite (Direct)"


def _build_identities(
    inventory: Inventory,
    roles_by_id: dict[str, Role],
    groups_by_id: dict[str, Group],
    source_filter: ProvenanceFilter,
    needle: str,
) -> tuple[IdentityView, ...]:
    views: list[IdentityView] = []
    for identity in sorted(inventory.identities, key=lambda item: (item.username, item.id)):
        group_names = tuple(
            sorted(groups_by_id[gid].name for gid in identity.group_ids if gid in groups_by_id)
        )
        group_paths = tuple(
            sorted(groups_by_id[gid].path for gid in identity.group_ids if gid in groups_by_id)
        )
        direct_role_names = tuple(
            sorted(roles_by_id[rid].name for rid in identity.direct_role_ids if rid in roles_by_id)
        )
        effective_role_names = tuple(
            sorted(
                roles_by_id[rid].name for rid in identity.effective_role_ids if rid in roles_by_id
            )
        )
        all_assignments = tuple(
            AssignmentView(
                role_id=grant.role_id,
                role_name=roles_by_id[grant.role_id].name
                if grant.role_id in roles_by_id
                else grant.role_id,
                is_builtin=is_builtin_role_name(
                    roles_by_id[grant.role_id].name
                    if grant.role_id in roles_by_id
                    else grant.role_id
                ),
                source=grant.source,
                source_label=_source_label(grant),
                membership_group_name=(
                    groups_by_id[grant.membership_group_id].name
                    if grant.membership_group_id and grant.membership_group_id in groups_by_id
                    else None
                ),
                source_group_name=(
                    groups_by_id[grant.source_group_id].name
                    if grant.source_group_id and grant.source_group_id in groups_by_id
                    else None
                ),
                role_path_names=tuple(
                    roles_by_id[step].name if step in roles_by_id else step
                    for step in grant.role_path
                ),
            )
            for grant in identity.assignments
        )
        filtered_assignments = (
            all_assignments
            if source_filter == "all"
            else tuple(item for item in all_assignments if item.source == source_filter)
        )
        if source_filter != "all" and not filtered_assignments:
            continue

        if needle:
            haystack = " ".join(
                [
                    identity.username,
                    identity.id,
                    *group_names,
                    *group_paths,
                    *effective_role_names,
                    *(step for grant in filtered_assignments for step in grant.role_path_names),
                ]
            ).lower()
            if needle not in haystack:
                continue

        views.append(
            IdentityView(
                id=identity.id,
                username=identity.username,
                enabled=identity.enabled,
                group_names=group_names,
                group_paths=group_paths,
                direct_role_names=direct_role_names,
                effective_role_names=effective_role_names,
                assignments=filtered_assignments,
                direct_count=sum(item.source == "direct" for item in all_assignments),
                group_count=sum(item.source == "group" for item in all_assignments),
                composite_count=sum(item.source == "composite" for item in all_assignments),
            )
        )
    return tuple(views)


def _build_roles(
    inventory: Inventory,
    roles_by_id: dict[str, Role],
    needle: str,
) -> tuple[RoleView, ...]:
    included_by: dict[str, list[str]] = {}
    for role in inventory.roles:
        for child_id in role.composite_role_ids:
            included_by.setdefault(child_id, []).append(role.name)

    assigned_groups: dict[str, list[str]] = {}
    for group in inventory.groups:
        for role_id in group.direct_role_ids:
            assigned_groups.setdefault(role_id, []).append(group.name)

    direct_users: dict[str, list[str]] = {}
    effective_users: dict[str, set[str]] = {}
    for identity in inventory.identities:
        for role_id in identity.direct_role_ids:
            direct_users.setdefault(role_id, []).append(identity.username)
        for role_id in identity.effective_role_ids:
            effective_users.setdefault(role_id, set()).add(identity.username)

    views: list[RoleView] = []
    # Display custom business roles first, then built-in realm roles, each sorted by name.
    ordered_roles = sorted(
        inventory.roles, key=lambda item: (is_builtin_role_name(item.name), item.name, item.id)
    )
    for role in ordered_roles:
        children = tuple(
            sorted(roles_by_id[cid].name for cid in role.composite_role_ids if cid in roles_by_id)
        )
        parents = tuple(sorted(included_by.get(role.id, ())))
        groups = tuple(sorted(assigned_groups.get(role.id, ())))
        direct = tuple(sorted(direct_users.get(role.id, ())))
        effective = tuple(sorted(effective_users.get(role.id, ())))

        if needle:
            haystack = " ".join(
                [role.name, role.id, *children, *parents, *groups, *direct, *effective]
            ).lower()
            if needle not in haystack:
                continue

        views.append(
            RoleView(
                id=role.id,
                name=role.name,
                is_builtin=is_builtin_role_name(role.name),
                composite_child_names=children,
                included_by_names=parents,
                assigned_group_names=groups,
                direct_usernames=direct,
                effective_usernames=effective,
            )
        )
    return tuple(views)


def _group_depth(group: Group, groups_by_id: dict[str, Group]) -> int:
    depth = 0
    seen: set[str] = {group.id}
    parent_id = group.parent_id
    while parent_id is not None and parent_id in groups_by_id and parent_id not in seen:
        seen.add(parent_id)
        depth += 1
        parent_id = groups_by_id[parent_id].parent_id
    return depth


def _build_groups(
    inventory: Inventory,
    roles_by_id: dict[str, Role],
    groups_by_id: dict[str, Group],
    needle: str,
) -> tuple[GroupView, ...]:
    members_by_group: dict[str, list[str]] = {}
    for identity in inventory.identities:
        for group_id in identity.group_ids:
            members_by_group.setdefault(group_id, []).append(identity.username)

    views: list[GroupView] = []
    for group in sorted(inventory.groups, key=lambda item: (item.path, item.name, item.id)):
        parent_name = (
            groups_by_id[group.parent_id].name
            if group.parent_id and group.parent_id in groups_by_id
            else None
        )
        direct_roles = tuple(
            sorted(roles_by_id[rid].name for rid in group.direct_role_ids if rid in roles_by_id)
        )
        members = tuple(sorted(members_by_group.get(group.id, ())))

        if needle:
            haystack = " ".join(
                [group.name, group.path, group.id, parent_name or "", *direct_roles, *members]
            ).lower()
            if needle not in haystack:
                continue

        views.append(
            GroupView(
                id=group.id,
                name=group.name,
                path=group.path,
                parent_name=parent_name,
                depth=_group_depth(group, groups_by_id),
                direct_role_names=direct_roles,
                member_usernames=members,
            )
        )
    return tuple(views)


def _compute_counts(inventory: Inventory) -> InventoryCounts:
    all_assignments = [grant for identity in inventory.identities for grant in identity.assignments]
    builtin_count = sum(is_builtin_role_name(role.name) for role in inventory.roles)
    return InventoryCounts(
        identities=len(inventory.identities),
        enabled_identities=sum(identity.enabled for identity in inventory.identities),
        roles=len(inventory.roles),
        business_roles=len(inventory.roles) - builtin_count,
        builtin_roles=builtin_count,
        groups=len(inventory.groups),
        memberships=sum(len(identity.group_ids) for identity in inventory.identities),
        assignments=len(all_assignments),
        direct_assignments=sum(grant.source == "direct" for grant in all_assignments),
        group_assignments=sum(grant.source == "group" for grant in all_assignments),
        composite_assignments=sum(grant.source == "composite" for grant in all_assignments),
    )


def load_inventory_view(
    database_path: Path,
    *,
    snapshot_id: str | None = None,
    tab: str | None = None,
    source_filter: str | None = None,
    query: str | None = None,
) -> InventoryViewModel:
    """Load read-only identity, role and group views from persisted complete SQLite snapshots."""
    resolved_tab = normalize_tab(tab)
    resolved_source = normalize_source(source_filter)
    resolved_query = normalize_query(query)
    requested_id = _normalize_snapshot_id(snapshot_id)

    if not database_path.exists():
        return InventoryViewModel(
            state="empty",
            tab=resolved_tab,
            source_filter=resolved_source,
            query=resolved_query,
        )
    if database_path.is_dir():
        return InventoryViewModel(
            state="error",
            tab=resolved_tab,
            source_filter=resolved_source,
            query=resolved_query,
            error_message=_SAFE_ERROR_MESSAGE,
        )

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return InventoryViewModel(
                    state="error",
                    tab=resolved_tab,
                    source_filter=resolved_source,
                    query=resolved_query,
                    error_message=_SAFE_ERROR_MESSAGE,
                )
            incomplete_count = int(
                session.scalar(
                    select(func.count(IdentitySnapshotRow.id)).where(
                        IdentitySnapshotRow.status == "incomplete"
                    )
                )
                or 0
            )
            latest_incomplete = session.scalar(
                select(IdentitySnapshotRow)
                .where(IdentitySnapshotRow.status == "incomplete")
                .order_by(IdentitySnapshotRow.captured_at.desc())
                .limit(1)
            )
            latest_incomplete_error = (
                latest_incomplete.error_category if latest_incomplete is not None else None
            )

        repo = AuditRepository(engine)
        complete_snapshots = repo.list_snapshots(complete_only=True, limit=25)
        if not complete_snapshots:
            if incomplete_count > 0:
                return InventoryViewModel(
                    state="incomplete_only",
                    tab=resolved_tab,
                    source_filter=resolved_source,
                    query=resolved_query,
                    incomplete_snapshot_count=incomplete_count,
                    latest_incomplete_error=latest_incomplete_error,
                )
            return InventoryViewModel(
                state="empty",
                tab=resolved_tab,
                source_filter=resolved_source,
                query=resolved_query,
            )

        target_id = requested_id or complete_snapshots[0].snapshot_id
        stored = repo.get_snapshot(target_id)
        if stored is None or stored.status != "complete" or stored.inventory is None:
            return InventoryViewModel(
                state="not_found",
                tab=resolved_tab,
                source_filter=resolved_source,
                query=resolved_query,
                available_snapshots=complete_snapshots,
                incomplete_snapshot_count=incomplete_count,
                latest_incomplete_error=latest_incomplete_error,
            )

        inventory = stored.inventory
        roles_by_id = {role.id: role for role in inventory.roles}
        groups_by_id = {group.id: group for group in inventory.groups}
        needle = resolved_query.lower()

        selected_summary = SnapshotSummary(
            snapshot_id=stored.snapshot_id,
            provider=stored.provider,
            realm=stored.realm,
            captured_at=stored.captured_at,
            status=stored.status,
            error_category=stored.error_category,
            identity_count=stored.identity_count,
            role_count=stored.role_count,
            group_count=stored.group_count,
            assignment_count=stored.assignment_count,
        )

        return InventoryViewModel(
            state="populated",
            tab=resolved_tab,
            source_filter=resolved_source,
            query=resolved_query,
            selected_snapshot=selected_summary,
            available_snapshots=complete_snapshots,
            incomplete_snapshot_count=incomplete_count,
            latest_incomplete_error=latest_incomplete_error,
            counts=_compute_counts(inventory),
            identities=_build_identities(
                inventory, roles_by_id, groups_by_id, resolved_source, needle
            ),
            roles=_build_roles(inventory, roles_by_id, needle),
            groups=_build_groups(inventory, roles_by_id, groups_by_id, needle),
        )
    except (PersistenceError, SQLAlchemyError, OSError, ValueError):
        return InventoryViewModel(
            state="error",
            tab=resolved_tab,
            source_filter=resolved_source,
            query=resolved_query,
            error_message=_SAFE_ERROR_MESSAGE,
        )
    finally:
        if engine is not None:
            engine.dispose()
