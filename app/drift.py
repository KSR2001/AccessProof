"""Permission snapshot capture and deterministic drift detection engine (Phase 13)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from app.inventory import Group, Identity, Inventory, InventoryError, InventoryProvider, Role
from app.persistence import (
    AuditRepository,
    DriftEventInput,
    StoredDriftEvent,
    StoredSnapshot,
)


class DriftError(ValueError):
    """Raised when snapshots cannot be safely or validly compared for permission drift."""


@dataclass(frozen=True)
class DriftReport:
    """Deterministic diff between two distinct, complete identity snapshots."""

    baseline_snapshot_id: str
    current_snapshot_id: str
    provider: str
    realm: str
    detected_at: datetime
    events: tuple[DriftEventInput, ...]

    @property
    def has_drift(self) -> bool:
        return bool(self.events)

    @property
    def assignment_added_count(self) -> int:
        return sum(event.change_type == "assignment_added" for event in self.events)

    @property
    def assignment_removed_count(self) -> int:
        return sum(event.change_type == "assignment_removed" for event in self.events)

    @property
    def added_count(self) -> int:
        return sum(event.change_type.endswith("_added") for event in self.events)

    @property
    def removed_count(self) -> int:
        return sum(event.change_type.endswith("_removed") for event in self.events)

    @property
    def changed_count(self) -> int:
        return sum(event.change_type.endswith("_changed") for event in self.events)


def _assignment_key(
    identity_id: str,
    role_id: str,
    source: str,
    membership_group_id: str | None,
    source_group_id: str | None,
    role_path: tuple[str, ...],
) -> tuple[str, str, str, str, str, tuple[str, ...]]:
    return (
        identity_id,
        role_id,
        source,
        membership_group_id or "",
        source_group_id or "",
        role_path,
    )


def _validate_comparable_snapshots(
    baseline: StoredSnapshot, current: StoredSnapshot
) -> tuple[Inventory, Inventory]:
    if baseline.snapshot_id == current.snapshot_id:
        raise DriftError("Cannot compute drift by comparing a snapshot with itself")
    # Never treat an incomplete snapshot as evidence of removed permissions.
    if baseline.status != "complete" or baseline.inventory is None:
        raise DriftError("Baseline snapshot is incomplete and cannot be used for drift detection")
    if current.status != "complete" or current.inventory is None:
        raise DriftError("Current snapshot is incomplete and cannot be used for drift detection")
    if baseline.provider != current.provider or baseline.realm != current.realm:
        raise DriftError("Snapshots from different providers or realms cannot be compared")
    return baseline.inventory, current.inventory


def compute_drift(
    baseline: StoredSnapshot,
    current: StoredSnapshot,
    *,
    detected_at: datetime | None = None,
) -> DriftReport:
    """Compare two complete snapshots and return deterministic, provenance-preserving diffs."""
    base_inv, curr_inv = _validate_comparable_snapshots(baseline, current)
    if detected_at is not None:
        if detected_at.tzinfo is None or detected_at.utcoffset() is None:
            raise DriftError("Drift detection timestamp must be timezone-aware UTC")
        timestamp = detected_at.astimezone(UTC)
    else:
        timestamp = datetime.now(UTC)

    base_roles: dict[str, Role] = {r.id: r for r in base_inv.roles}
    curr_roles: dict[str, Role] = {r.id: r for r in curr_inv.roles}
    all_roles = {**base_roles, **curr_roles}

    base_groups: dict[str, Group] = {g.id: g for g in base_inv.groups}
    curr_groups: dict[str, Group] = {g.id: g for g in curr_inv.groups}
    all_groups = {**base_groups, **curr_groups}

    base_users: dict[str, Identity] = {u.id: u for u in base_inv.identities}
    curr_users: dict[str, Identity] = {u.id: u for u in curr_inv.identities}
    all_users = {**base_users, **curr_users}

    events: list[DriftEventInput] = []

    # 1. Roles added / removed
    for role_id in sorted(curr_roles.keys() - base_roles.keys()):
        events.append(
            DriftEventInput(
                change_type="role_added",
                provider_role_id=role_id,
                role_name=curr_roles[role_id].name,
                detected_at=timestamp,
            )
        )
    for role_id in sorted(base_roles.keys() - curr_roles.keys()):
        events.append(
            DriftEventInput(
                change_type="role_removed",
                provider_role_id=role_id,
                role_name=base_roles[role_id].name,
                detected_at=timestamp,
            )
        )

    # 2. Groups added / removed
    for group_id in sorted(curr_groups.keys() - base_groups.keys()):
        events.append(
            DriftEventInput(
                change_type="group_added",
                provider_group_id=group_id,
                group_name=curr_groups[group_id].name,
                detected_at=timestamp,
            )
        )
    for group_id in sorted(base_groups.keys() - curr_groups.keys()):
        events.append(
            DriftEventInput(
                change_type="group_removed",
                provider_group_id=group_id,
                group_name=base_groups[group_id].name,
                detected_at=timestamp,
            )
        )

    # 3. Identities added / removed / enabled-state changed
    for user_id in sorted(curr_users.keys() - base_users.keys()):
        events.append(
            DriftEventInput(
                change_type="identity_added",
                provider_identity_id=user_id,
                username=curr_users[user_id].username,
                detected_at=timestamp,
            )
        )
    for user_id in sorted(base_users.keys() - curr_users.keys()):
        events.append(
            DriftEventInput(
                change_type="identity_removed",
                provider_identity_id=user_id,
                username=base_users[user_id].username,
                detected_at=timestamp,
            )
        )
    for user_id in sorted(base_users.keys() & curr_users.keys()):
        if base_users[user_id].enabled != curr_users[user_id].enabled:
            events.append(
                DriftEventInput(
                    change_type="identity_enabled_changed",
                    provider_identity_id=user_id,
                    username=curr_users[user_id].username,
                    detected_at=timestamp,
                )
            )

    # 4. Direct group memberships added / removed
    base_memberships = {
        (user.id, group_id) for user in base_inv.identities for group_id in user.group_ids
    }
    curr_memberships = {
        (user.id, group_id) for user in curr_inv.identities for group_id in user.group_ids
    }
    for user_id, group_id in sorted(curr_memberships - base_memberships):
        events.append(
            DriftEventInput(
                change_type="membership_added",
                provider_identity_id=user_id,
                username=all_users[user_id].username,
                provider_group_id=group_id,
                group_name=all_groups[group_id].name if group_id in all_groups else group_id,
                detected_at=timestamp,
            )
        )
    for user_id, group_id in sorted(base_memberships - curr_memberships):
        events.append(
            DriftEventInput(
                change_type="membership_removed",
                provider_identity_id=user_id,
                username=all_users[user_id].username,
                provider_group_id=group_id,
                group_name=all_groups[group_id].name if group_id in all_groups else group_id,
                detected_at=timestamp,
            )
        )

    # 5. Direct, group and composite role assignment paths added / removed
    base_assignments = {
        _assignment_key(
            user.id,
            grant.role_id,
            grant.source,
            grant.membership_group_id,
            grant.source_group_id,
            grant.role_path,
        ): (user, grant)
        for user in base_inv.identities
        for grant in user.assignments
    }
    curr_assignments = {
        _assignment_key(
            user.id,
            grant.role_id,
            grant.source,
            grant.membership_group_id,
            grant.source_group_id,
            grant.role_path,
        ): (user, grant)
        for user in curr_inv.identities
        for grant in user.assignments
    }

    for key in sorted(curr_assignments.keys() - base_assignments.keys()):
        user, grant = curr_assignments[key]
        origin_gid = grant.source_group_id or grant.membership_group_id
        events.append(
            DriftEventInput(
                change_type="assignment_added",
                provider_identity_id=user.id,
                username=user.username,
                provider_role_id=grant.role_id,
                role_name=all_roles[grant.role_id].name
                if grant.role_id in all_roles
                else grant.role_id,
                provider_group_id=origin_gid,
                group_name=(
                    all_groups[origin_gid].name
                    if origin_gid and origin_gid in all_groups
                    else origin_gid
                ),
                assignment_source=grant.source,
                role_path=grant.role_path,
                detected_at=timestamp,
            )
        )
    for key in sorted(base_assignments.keys() - curr_assignments.keys()):
        user, grant = base_assignments[key]
        origin_gid = grant.source_group_id or grant.membership_group_id
        events.append(
            DriftEventInput(
                change_type="assignment_removed",
                provider_identity_id=user.id,
                username=user.username,
                provider_role_id=grant.role_id,
                role_name=all_roles[grant.role_id].name
                if grant.role_id in all_roles
                else grant.role_id,
                provider_group_id=origin_gid,
                group_name=(
                    all_groups[origin_gid].name
                    if origin_gid and origin_gid in all_groups
                    else origin_gid
                ),
                assignment_source=grant.source,
                role_path=grant.role_path,
                detected_at=timestamp,
            )
        )

    return DriftReport(
        baseline_snapshot_id=baseline.snapshot_id,
        current_snapshot_id=current.snapshot_id,
        provider=baseline.provider,
        realm=baseline.realm,
        detected_at=timestamp,
        events=tuple(events),
    )


def capture_snapshot(
    repo: AuditRepository,
    provider: InventoryProvider,
    *,
    provider_name: str,
    realm: str,
    captured_at: datetime | None = None,
) -> StoredSnapshot:
    """Collect a normalized snapshot; record an explicit incomplete snapshot on provider failure."""
    try:
        inventory = provider.collect()
    except InventoryError as error:
        return repo.record_incomplete_snapshot(
            provider=provider_name,
            realm=realm,
            error_category=error.kind,
            captured_at=captured_at,
        )
    return repo.save_inventory_snapshot(inventory, captured_at=captured_at)


def compare_and_record_drift(
    repo: AuditRepository,
    baseline_snapshot_id: str,
    current_snapshot_id: str,
    *,
    persist: bool = True,
    detected_at: datetime | None = None,
) -> tuple[DriftReport, tuple[StoredDriftEvent, ...]]:
    """Compute drift between two stored snapshots and optionally persist events idempotently."""
    baseline = repo.get_snapshot(baseline_snapshot_id)
    current = repo.get_snapshot(current_snapshot_id)
    if baseline is None or current is None:
        raise DriftError("Both baseline and current snapshots must exist in local storage")

    report = compute_drift(baseline, current, detected_at=detected_at)
    if not persist or not report.events:
        return report, ()

    existing = repo.list_drift_events(
        baseline_snapshot_id=baseline_snapshot_id, current_snapshot_id=current_snapshot_id
    )
    if existing:
        return report, existing

    saved = repo.save_drift_events(baseline_snapshot_id, current_snapshot_id, report.events)
    return report, saved


def compare_with_previous(
    repo: AuditRepository,
    current_snapshot_id: str,
    *,
    persist: bool = True,
    detected_at: datetime | None = None,
) -> tuple[DriftReport, tuple[StoredDriftEvent, ...]] | None:
    """Compare a complete snapshot against the immediately preceding complete snapshot.

    Intervening incomplete snapshots are intentionally skipped so provider outages never
    fabricate permission removals.
    """
    current = repo.get_snapshot(current_snapshot_id)
    if current is None:
        raise DriftError("Current snapshot does not exist in local storage")
    if current.status != "complete":
        raise DriftError("Incomplete snapshot cannot be compared for permission drift")

    complete_history = repo.list_snapshots(
        provider=current.provider,
        realm=current.realm,
        complete_only=True,
        limit=100,
    )
    preceding = next(
        (
            item
            for item in complete_history
            if item.snapshot_id != current.snapshot_id and item.captured_at <= current.captured_at
        ),
        None,
    )
    if preceding is None:
        return None
    return compare_and_record_drift(
        repo,
        preceding.snapshot_id,
        current.snapshot_id,
        persist=persist,
        detected_at=detected_at,
    )
