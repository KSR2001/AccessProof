"""Read-only permission drift and snapshot history view loader (Phase 13)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.drift import DriftError, DriftReport, compute_drift
from app.persistence import (
    SCHEMA_VERSION,
    AuditRepository,
    DriftEventInput,
    PersistenceError,
    SchemaMetadataRow,
    SnapshotSummary,
    StoredDriftEvent,
    StoredSnapshot,
    create_sqlite_engine,
)

DriftViewState = Literal[
    "populated", "empty", "incomplete_only", "single_snapshot", "not_found", "error"
]
ChangeFilter = Literal["all", "added", "removed", "assignments"]

_SAFE_ERROR_MESSAGE = "Unable to read persisted snapshots or drift history from the local database."

_CHANGE_LABELS: dict[str, tuple[str, str]] = {
    "assignment_added": ("+ Assignment Added", "pill-error"),
    "assignment_removed": ("- Assignment Removed", "pill-warn"),
    "membership_added": ("+ Group Membership", "pill-warn"),
    "membership_removed": ("- Group Membership", "pill-warn"),
    "identity_added": ("+ Identity Added", "pill-info"),
    "identity_removed": ("- Identity Removed", "pill-warn"),
    "identity_enabled_changed": ("~ Enabled Changed", "pill-warn"),
    "role_added": ("+ Role Added", "pill-info"),
    "role_removed": ("- Role Removed", "pill-warn"),
    "group_added": ("+ Group Added", "pill-info"),
    "group_removed": ("- Group Removed", "pill-warn"),
}


def normalize_change_filter(value: str | None) -> ChangeFilter:
    if value in {"all", "added", "removed", "assignments"}:
        return value
    return "all"


def _clean_id(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.replace("\x00", "").strip()
    return cleaned[:64] if cleaned else None


@dataclass(frozen=True)
class DriftEventView:
    change_type: str
    change_label: str
    badge_class: str
    username: str | None
    role_name: str | None
    group_name: str | None
    assignment_source: str | None
    role_path_names: tuple[str, ...]


@dataclass(frozen=True)
class DriftViewModel:
    state: DriftViewState
    change_filter: ChangeFilter = "all"
    error_message: str | None = None
    baseline_snapshot: SnapshotSummary | None = None
    current_snapshot: SnapshotSummary | None = None
    complete_snapshots: tuple[SnapshotSummary, ...] = ()
    all_snapshots: tuple[SnapshotSummary, ...] = ()
    incomplete_snapshot_count: int = 0
    report: DriftReport | None = None
    events: tuple[DriftEventView, ...] = ()
    persisted_event_count: int = 0
    persisted_events: tuple[StoredDriftEvent, ...] = ()


def _role_name_map(baseline: StoredSnapshot, current: StoredSnapshot) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for snap in (baseline, current):
        if snap.inventory is not None:
            for role in snap.inventory.roles:
                mapping[role.id] = role.name
    return mapping


def _format_event(event: DriftEventInput, role_names: dict[str, str]) -> DriftEventView:
    label, badge_class = _CHANGE_LABELS.get(event.change_type, (event.change_type, "pill-neutral"))
    readable_path = tuple(role_names.get(step, step) for step in (event.role_path or ()))
    return DriftEventView(
        change_type=event.change_type,
        change_label=label,
        badge_class=badge_class,
        username=event.username,
        role_name=event.role_name,
        group_name=event.group_name,
        assignment_source=event.assignment_source,
        role_path_names=readable_path,
    )


def _matches_change_filter(change_type: str, change_filter: ChangeFilter) -> bool:
    if change_filter == "all":
        return True
    if change_filter == "added":
        return change_type.endswith("_added")
    if change_filter == "removed":
        return change_type.endswith("_removed")
    return change_type in {"assignment_added", "assignment_removed"}


def _to_summary(snapshot: StoredSnapshot) -> SnapshotSummary:
    return SnapshotSummary(
        snapshot_id=snapshot.snapshot_id,
        provider=snapshot.provider,
        realm=snapshot.realm,
        captured_at=snapshot.captured_at,
        status=snapshot.status,
        error_category=snapshot.error_category,
        identity_count=snapshot.identity_count,
        role_count=snapshot.role_count,
        group_count=snapshot.group_count,
        assignment_count=snapshot.assignment_count,
    )


def load_drift_view(
    database_path: Path,
    *,
    baseline_id: str | None = None,
    current_id: str | None = None,
    change_filter: str | None = None,
) -> DriftViewModel:
    """Load read-only permission drift comparison and snapshot history from SQLite."""
    resolved_filter = normalize_change_filter(change_filter)
    req_baseline = _clean_id(baseline_id)
    req_current = _clean_id(current_id)

    if not database_path.exists():
        return DriftViewModel(state="empty", change_filter=resolved_filter)
    if database_path.is_dir():
        return DriftViewModel(
            state="error",
            change_filter=resolved_filter,
            error_message=_SAFE_ERROR_MESSAGE,
        )

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return DriftViewModel(
                    state="error",
                    change_filter=resolved_filter,
                    error_message=_SAFE_ERROR_MESSAGE,
                )

        repo = AuditRepository(engine)
        all_snapshots = repo.list_snapshots(limit=30)
        complete_snapshots = tuple(item for item in all_snapshots if item.status == "complete")
        incomplete_count = sum(item.status != "complete" for item in all_snapshots)

        if not all_snapshots:
            return DriftViewModel(state="empty", change_filter=resolved_filter)
        if not complete_snapshots:
            return DriftViewModel(
                state="incomplete_only",
                change_filter=resolved_filter,
                all_snapshots=all_snapshots,
                incomplete_snapshot_count=incomplete_count,
            )
        if len(complete_snapshots) < 2 and not (req_baseline or req_current):
            return DriftViewModel(
                state="single_snapshot",
                change_filter=resolved_filter,
                current_snapshot=complete_snapshots[0],
                complete_snapshots=complete_snapshots,
                all_snapshots=all_snapshots,
                incomplete_snapshot_count=incomplete_count,
            )

        # Default pair: latest complete snapshot vs immediately preceding complete snapshot
        # for the same provider/realm.
        if req_current is None and req_baseline is None:
            curr_summary = complete_snapshots[0]
            base_summary = next(
                (
                    item
                    for item in complete_snapshots[1:]
                    if item.provider == curr_summary.provider and item.realm == curr_summary.realm
                ),
                None,
            )
            if base_summary is None:
                return DriftViewModel(
                    state="single_snapshot",
                    change_filter=resolved_filter,
                    current_snapshot=curr_summary,
                    complete_snapshots=complete_snapshots,
                    all_snapshots=all_snapshots,
                    incomplete_snapshot_count=incomplete_count,
                )
            target_baseline_id = base_summary.snapshot_id
            target_current_id = curr_summary.snapshot_id
        else:
            target_current_id = req_current or complete_snapshots[0].snapshot_id
            target_baseline_id = req_baseline or (
                complete_snapshots[1].snapshot_id
                if len(complete_snapshots) > 1
                else complete_snapshots[0].snapshot_id
            )

        baseline = repo.get_snapshot(target_baseline_id)
        current = repo.get_snapshot(target_current_id)
        if baseline is None or current is None:
            return DriftViewModel(
                state="not_found",
                change_filter=resolved_filter,
                complete_snapshots=complete_snapshots,
                all_snapshots=all_snapshots,
                incomplete_snapshot_count=incomplete_count,
                error_message="One or both selected snapshots do not exist.",
            )

        try:
            report = compute_drift(baseline, current)
        except DriftError as err:
            return DriftViewModel(
                state="not_found",
                change_filter=resolved_filter,
                complete_snapshots=complete_snapshots,
                all_snapshots=all_snapshots,
                incomplete_snapshot_count=incomplete_count,
                error_message=str(err),
            )

        role_names = _role_name_map(baseline, current)
        formatted = tuple(
            _format_event(event, role_names)
            for event in report.events
            if _matches_change_filter(event.change_type, resolved_filter)
        )
        persisted = repo.list_drift_events(
            baseline_snapshot_id=baseline.snapshot_id, current_snapshot_id=current.snapshot_id
        )

        return DriftViewModel(
            state="populated",
            change_filter=resolved_filter,
            baseline_snapshot=_to_summary(baseline),
            current_snapshot=_to_summary(current),
            complete_snapshots=complete_snapshots,
            all_snapshots=all_snapshots,
            incomplete_snapshot_count=incomplete_count,
            report=report,
            events=formatted,
            persisted_event_count=len(persisted),
            persisted_events=persisted,
        )
    except (PersistenceError, SQLAlchemyError, OSError, ValueError):
        return DriftViewModel(
            state="error",
            change_filter=resolved_filter,
            error_message=_SAFE_ERROR_MESSAGE,
        )
    finally:
        if engine is not None:
            engine.dispose()
