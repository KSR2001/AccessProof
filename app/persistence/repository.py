"""Transactional SQLite repository and sanitized boundary models for AccessProof.

This module intentionally avoids importing Playwright-backed authentication modules so it
runs inside the browser-free application container while directly accepting native Phase 7
AuthorizationRun objects and Phase 4 Inventory models.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Literal
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)
from sqlalchemy import Engine, desc, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload

from app.inventory import ErrorKind as InventoryErrorKind
from app.inventory import Group, Identity, Inventory, Role, RoleAssignment
from app.persistence.engine import (
    PersistenceError,
    create_session_factory,
    initialize_database,
    session_scope,
)
from app.persistence.models import (
    AuditRunIssueRow,
    AuditRunRow,
    AuthorizationResultRow,
    DriftEventRow,
    FindingRow,
    IdentitySnapshotRow,
    SnapshotAssignmentRow,
    SnapshotGroupRow,
    SnapshotIdentityRow,
    SnapshotMembershipRow,
    SnapshotRoleRow,
)
from app.policy import Decision, ExpectedCase, Identifier, Operation, resolve_operation

if TYPE_CHECKING:
    from app.authorization import AuthorizationRun, CaseResult, RunIssue

# Allowlisted vocabularies mirror app.authorization without importing Playwright.
Observed = Literal[
    "allowed",
    "denied",
    "anonymous_rejected",
    "authentication_failed",
    "infrastructure_error",
    "unexpected_response",
    "not_executed",
]
Verdict = Literal["match", "unexpected_allow", "unexpected_deny", "error"]
Evidence = Literal[
    "success_contract",
    "authorization_denial",
    "anonymous_rejection",
    "api_authentication_failed",
    "timeout",
    "transport_error",
    "server_error",
    "unexpected_status",
    "invalid_response",
    "response_too_large",
    "credential_missing",
    "authentication_failed",
    "identity_mismatch",
]
RunIssueKind = Literal["session_failed", "cleanup_failed"]
RunStatus = Literal["in_progress", "completed", "incomplete", "failed"]
SnapshotStatus = Literal["complete", "incomplete"]
FindingType = Literal[
    "unexpected_allow",
    "unexpected_deny",
    "authentication_error",
    "infrastructure_error",
    "unexpected_response",
    "not_executed",
    "session_issue",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
DriftChangeType = Literal[
    "assignment_added",
    "assignment_removed",
    "membership_added",
    "membership_removed",
    "identity_added",
    "identity_removed",
    "identity_enabled_changed",
    "role_added",
    "role_removed",
    "group_added",
    "group_removed",
]

EXPECTED_BASELINE_CASE_COUNT = 48
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=128)]
DigestHex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_FORBIDDEN_TEXT_PATTERNS = (
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE),
    re.compile(
        r"\b(?:access_token|refresh_token|id_token|client_secret|set-cookie)\b", re.IGNORECASE
    ),
    re.compile(r"(?:authorization|cookie)\s*:", re.IGNORECASE),
    re.compile(r"\bpassword\s*[:=]", re.IGNORECASE),
)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _validate_loopback_resource_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        if (
            parts.scheme != "http"
            or parts.hostname != "127.0.0.1"
            or parts.username is not None
            or parts.password is not None
            or parts.path
            or parts.query
            or parts.fragment
            or parts.port is None
            or not 1 <= parts.port <= 65535
            or value != f"http://127.0.0.1:{parts.port}"
        ):
            raise ValueError
    except ValueError:
        raise ValueError("Expected an explicit HTTP IPv4 loopback origin and port") from None
    return value


def _reject_sensitive_text(value: str) -> str:
    if "\x00" in value or _JWT_PATTERN.search(value):
        raise ValueError("Text contains prohibited authentication material")
    for pattern in _FORBIDDEN_TEXT_PATTERNS:
        if pattern.search(value):
            raise ValueError("Text contains prohibited authentication material")
    return value


def _provenance_key(assignment: RoleAssignment) -> str:
    payload = json.dumps(
        [
            assignment.role_id,
            assignment.source,
            assignment.membership_group_id or "",
            assignment.source_group_id or "",
            list(assignment.role_path),
        ],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _order_groups_parents_first(groups: tuple[Group, ...]) -> list[Group]:
    by_id = {group.id: group for group in groups}
    if len(by_id) != len(groups):
        raise PersistenceError("Snapshot contains duplicate group identifiers")
    ordered: list[Group] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(group_id: str) -> None:
        if group_id in visited:
            return
        if group_id in visiting:
            raise PersistenceError("Snapshot contains a cyclic group hierarchy")
        visiting.add(group_id)
        group = by_id[group_id]
        if group.parent_id is not None:
            if group.parent_id not in by_id:
                raise PersistenceError("Snapshot references an unknown parent group")
            visit(group.parent_id)
        visiting.remove(group_id)
        visited.add(group_id)
        ordered.append(group)

    for group in groups:
        visit(group.id)
    return ordered


def _classify_run_completion(
    *,
    recorded_count: int,
    expected_count: int,
    all_attempted: bool,
    has_issues: bool,
    has_errors: bool,
    all_match: bool,
) -> tuple[RunStatus, bool]:
    """Derive durable run status and pass flag without trusting caller-supplied booleans."""
    if recorded_count < expected_count or not all_attempted:
        return "incomplete", False
    if has_issues or has_errors:
        return "failed", False
    return "completed", all_match


class PersistenceModel(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)


class StoredCaseResult(PersistenceModel):
    id: int
    sequence_index: int
    case: ExpectedCase
    observed: Observed
    verdict: Verdict
    evidence: Evidence
    http_status: int | None
    attempted: bool
    measured_at: datetime
    duration_ms: float


class StoredRunIssue(PersistenceModel):
    identity: Identifier
    kind: RunIssueKind


class AuditRunSummary(PersistenceModel):
    run_id: str
    snapshot_id: str | None
    started_at: datetime
    finished_at: datetime | None
    resource_url: str
    policy_version: Identifier
    policy_digest: DigestHex
    status: RunStatus
    passed: bool
    all_cases_attempted: bool
    expected_case_count: int
    recorded_case_count: int


class StoredAuditRun(AuditRunSummary):
    results: tuple[StoredCaseResult, ...]
    issues: tuple[StoredRunIssue, ...]


class SnapshotSummary(PersistenceModel):
    snapshot_id: str
    provider: NonEmpty
    realm: NonEmpty
    captured_at: datetime
    status: SnapshotStatus
    error_category: InventoryErrorKind | None
    identity_count: int
    role_count: int
    group_count: int
    assignment_count: int


class StoredSnapshot(SnapshotSummary):
    inventory: Inventory | None


class FindingInput(PersistenceModel):
    finding_id: NonEmpty | None = None
    authorization_result_id: int | None = None
    snapshot_id: NonEmpty | None = None
    finding_type: FindingType
    severity: Severity
    identity: Identifier
    provider_identity_id: NonEmpty | None = None
    operation_id: Identifier | None = None
    summary: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    explanation: Annotated[str, StringConstraints(min_length=1, max_length=4000)]
    evidence_reference: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    created_at: datetime | None = None

    @field_validator("summary", "explanation", "evidence_reference")
    @classmethod
    def sanitize_text(cls, value: str) -> str:
        return _reject_sensitive_text(value)

    @field_validator("created_at")
    @classmethod
    def check_created_at(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _ensure_utc(value)


class StoredFinding(PersistenceModel):
    finding_id: str
    run_id: str
    authorization_result_id: int | None
    snapshot_id: str | None
    finding_type: FindingType
    severity: Severity
    identity: Identifier
    provider_identity_id: str | None
    operation_id: Identifier | None
    summary: str
    explanation: str
    evidence_reference: str
    created_at: datetime


class DriftEventInput(PersistenceModel):
    event_id: NonEmpty | None = None
    change_type: DriftChangeType
    provider_identity_id: NonEmpty | None = None
    username: NonEmpty | None = None
    provider_role_id: NonEmpty | None = None
    role_name: NonEmpty | None = None
    provider_group_id: NonEmpty | None = None
    group_name: NonEmpty | None = None
    assignment_source: Literal["direct", "group", "composite"] | None = None
    role_path: tuple[NonEmpty, ...] | None = None
    detected_at: datetime | None = None

    @field_validator("detected_at")
    @classmethod
    def check_detected_at(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _ensure_utc(value)


class StoredDriftEvent(PersistenceModel):
    event_id: str
    baseline_snapshot_id: str
    current_snapshot_id: str
    change_type: DriftChangeType
    provider_identity_id: str | None
    username: str | None
    provider_role_id: str | None
    role_name: str | None
    provider_group_id: str | None
    group_name: str | None
    assignment_source: Literal["direct", "group", "composite"] | None
    role_path: tuple[str, ...] | None
    detected_at: datetime


class _ValidatedCaseInput(PersistenceModel):
    identity: Identifier
    identity_id: NonEmpty | None
    operation_id: Identifier
    method: Literal["GET", "POST"]
    path: NonEmpty
    policy_version: Identifier
    expected: Decision
    observed: Observed
    verdict: Verdict
    evidence: Evidence
    http_status: int | None = Field(default=None, ge=100, le=599)
    attempted: bool
    measured_at: datetime
    duration_ms: float = Field(ge=0.0, allow_inf_nan=False)

    @field_validator("measured_at")
    @classmethod
    def check_measured_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class _ValidatedIssueInput(PersistenceModel):
    identity: Identifier
    kind: RunIssueKind


def _extract_case_input(result: CaseResult) -> _ValidatedCaseInput:
    try:
        operation = resolve_operation(result.case.operation.id)
        if (
            result.case.operation.method != operation.method
            or result.case.operation.path != operation.path
        ):
            raise PersistenceError("Case result operation does not match reviewed catalog")
        return _ValidatedCaseInput(
            identity=result.case.identity,
            identity_id=result.case.identity_id,
            operation_id=result.case.operation.id,
            method=result.case.operation.method,
            path=result.case.operation.path,
            policy_version=result.case.policy_version,
            expected=result.case.expected,
            observed=result.observed,
            verdict=result.verdict,
            evidence=result.evidence,
            http_status=result.http_status,
            attempted=result.attempted,
            measured_at=result.measured_at,
            duration_ms=result.duration_ms,
        )
    except PersistenceError:
        raise
    except (AttributeError, ValidationError, ValueError):
        raise PersistenceError("Invalid authorization case result payload") from None


def _extract_issue_input(issue: RunIssue) -> _ValidatedIssueInput:
    try:
        return _ValidatedIssueInput(identity=issue.identity, kind=issue.kind)
    except (AttributeError, ValidationError, ValueError):
        raise PersistenceError("Invalid audit run issue payload") from None


def _case_row_to_model(row: AuthorizationResultRow) -> StoredCaseResult:
    return StoredCaseResult(
        id=row.id,
        sequence_index=row.sequence_index,
        case=ExpectedCase(
            identity=row.identity,
            identity_id=row.provider_identity_id,
            operation=Operation(
                id=row.operation_id, method=row.http_method, path=row.resource_path
            ),
            expected=row.expected,
            policy_version=row.policy_version,
        ),
        observed=row.observed,
        verdict=row.verdict,
        evidence=row.evidence,
        http_status=row.http_status,
        attempted=row.attempted,
        measured_at=row.measured_at,
        duration_ms=row.duration_ms,
    )


def _run_row_to_summary(row: AuditRunRow) -> AuditRunSummary:
    return AuditRunSummary(
        run_id=row.run_id,
        snapshot_id=row.snapshot_id,
        started_at=row.started_at,
        finished_at=row.finished_at,
        resource_url=row.resource_url,
        policy_version=row.policy_version,
        policy_digest=row.policy_digest,
        status=row.status,
        passed=row.passed,
        all_cases_attempted=row.all_cases_attempted,
        expected_case_count=row.expected_case_count,
        recorded_case_count=row.recorded_case_count,
    )


def _run_row_to_model(row: AuditRunRow) -> StoredAuditRun:
    ordered_results = sorted(row.results, key=lambda item: item.sequence_index)
    ordered_issues = sorted(row.issues, key=lambda item: (item.identity, item.kind))
    return StoredAuditRun(
        run_id=row.run_id,
        snapshot_id=row.snapshot_id,
        started_at=row.started_at,
        finished_at=row.finished_at,
        resource_url=row.resource_url,
        policy_version=row.policy_version,
        policy_digest=row.policy_digest,
        status=row.status,
        passed=row.passed,
        all_cases_attempted=row.all_cases_attempted,
        expected_case_count=row.expected_case_count,
        recorded_case_count=row.recorded_case_count,
        results=tuple(_case_row_to_model(item) for item in ordered_results),
        issues=tuple(
            StoredRunIssue(identity=item.identity, kind=item.kind) for item in ordered_issues
        ),
    )


def _snapshot_row_to_summary(row: IdentitySnapshotRow) -> SnapshotSummary:
    return SnapshotSummary(
        snapshot_id=row.id,
        provider=row.provider,
        realm=row.realm,
        captured_at=row.captured_at,
        status=row.status,
        error_category=row.error_category,
        identity_count=row.identity_count,
        role_count=row.role_count,
        group_count=row.group_count,
        assignment_count=row.assignment_count,
    )


def _snapshot_row_to_model(row: IdentitySnapshotRow) -> StoredSnapshot:
    summary = _snapshot_row_to_summary(row)
    if row.status != "complete":
        return StoredSnapshot(**summary.model_dump(), inventory=None)

    memberships_by_identity: dict[str, list[str]] = {}
    for membership in row.memberships:
        memberships_by_identity.setdefault(membership.provider_identity_id, []).append(
            membership.provider_group_id
        )

    assignments_by_identity: dict[str, list[RoleAssignment]] = {}
    for assignment in row.assignments:
        assignments_by_identity.setdefault(assignment.provider_identity_id, []).append(
            RoleAssignment(
                role_id=assignment.provider_role_id,
                source=assignment.source,
                membership_group_id=assignment.membership_group_id,
                source_group_id=assignment.source_group_id,
                role_path=tuple(json.loads(assignment.role_path_json)),
            )
        )

    identities = tuple(
        Identity(
            id=item.provider_identity_id,
            username=item.username,
            enabled=item.enabled,
            group_ids=tuple(sorted(memberships_by_identity.get(item.provider_identity_id, ()))),
            direct_role_ids=tuple(json.loads(item.direct_role_ids_json)),
            assignments=tuple(
                sorted(
                    assignments_by_identity.get(item.provider_identity_id, ()),
                    key=lambda grant: (
                        grant.role_id,
                        grant.source,
                        grant.membership_group_id or "",
                        grant.source_group_id or "",
                        grant.role_path,
                    ),
                )
            ),
        )
        for item in sorted(
            row.identities, key=lambda entry: (entry.username, entry.provider_identity_id)
        )
    )
    roles = tuple(
        Role(
            id=item.provider_role_id,
            name=item.name,
            composite_role_ids=tuple(json.loads(item.composite_role_ids_json)),
        )
        for item in sorted(row.roles, key=lambda entry: (entry.name, entry.provider_role_id))
    )
    groups = tuple(
        Group(
            id=item.provider_group_id,
            name=item.name,
            path=item.path,
            parent_id=item.parent_group_id,
            direct_role_ids=tuple(json.loads(item.direct_role_ids_json)),
        )
        for item in sorted(row.groups, key=lambda entry: (entry.path, entry.provider_group_id))
    )
    inventory = Inventory(
        provider=row.provider,
        realm=row.realm,
        identities=identities,
        roles=roles,
        groups=groups,
    )
    return StoredSnapshot(**summary.model_dump(), inventory=inventory)


def _finding_row_to_model(row: FindingRow) -> StoredFinding:
    return StoredFinding(
        finding_id=row.id,
        run_id=row.run_id,
        authorization_result_id=row.authorization_result_id,
        snapshot_id=row.snapshot_id,
        finding_type=row.finding_type,
        severity=row.severity,
        identity=row.identity,
        provider_identity_id=row.provider_identity_id,
        operation_id=row.operation_id,
        summary=row.summary,
        explanation=row.explanation,
        evidence_reference=row.evidence_reference,
        created_at=row.created_at,
    )


def _drift_row_to_model(row: DriftEventRow) -> StoredDriftEvent:
    role_path = tuple(json.loads(row.role_path_json)) if row.role_path_json is not None else None
    return StoredDriftEvent(
        event_id=row.id,
        baseline_snapshot_id=row.baseline_snapshot_id,
        current_snapshot_id=row.current_snapshot_id,
        change_type=row.change_type,
        provider_identity_id=row.provider_identity_id,
        username=row.username,
        provider_role_id=row.provider_role_id,
        role_name=row.role_name,
        provider_group_id=row.provider_group_id,
        group_name=row.group_name,
        assignment_source=row.assignment_source,
        role_path=role_path,
        detected_at=row.detected_at,
    )


class AuditRepository:
    """Transactional persistence interface over a local AccessProof SQLite database."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._session_factory = create_session_factory(engine)

    def initialize(self) -> int:
        """Create schema tables idempotently and verify schema version."""
        db_name = self.engine.url.database
        db_path = db_name if db_name and db_name != ":memory:" else None
        return initialize_database(self.engine, database_path=db_path)

    # ------------------------------------------------------------------
    # Identity snapshots
    # ------------------------------------------------------------------

    def save_inventory_snapshot(
        self,
        inventory: Inventory,
        *,
        captured_at: datetime | None = None,
        snapshot_id: str | None = None,
    ) -> StoredSnapshot:
        """Atomically persist a complete normalized inventory snapshot with provenance."""
        if not isinstance(inventory, Inventory):
            raise PersistenceError("Snapshot persistence requires a normalized Inventory model")
        resolved_id = snapshot_id or str(uuid4())
        try:
            timestamp = _ensure_utc(captured_at) if captured_at is not None else datetime.now(UTC)
        except ValueError:
            raise PersistenceError("Snapshot timestamp must be timezone-aware UTC") from None

        ordered_groups = _order_groups_parents_first(inventory.groups)
        role_ids = {role.id for role in inventory.roles}
        for role in inventory.roles:
            if any(child_id not in role_ids for child_id in role.composite_role_ids):
                raise PersistenceError("Snapshot role references an unknown composite child role")
        for group in ordered_groups:
            if any(role_id not in role_ids for role_id in group.direct_role_ids):
                raise PersistenceError("Snapshot group references an unknown direct role")
        for identity in inventory.identities:
            if any(role_id not in role_ids for role_id in identity.direct_role_ids):
                raise PersistenceError("Snapshot identity references an unknown direct role")
            for assignment in identity.assignments:
                if not assignment.role_path or any(
                    step not in role_ids for step in assignment.role_path
                ):
                    raise PersistenceError("Snapshot assignment references an unknown role path")
        assignment_count = sum(len(identity.assignments) for identity in inventory.identities)
        try:
            with session_scope(self._session_factory) as session:
                snapshot_row = IdentitySnapshotRow(
                    id=resolved_id,
                    provider=inventory.provider,
                    realm=inventory.realm,
                    captured_at=timestamp,
                    status="complete",
                    error_category=None,
                    identity_count=len(inventory.identities),
                    role_count=len(inventory.roles),
                    group_count=len(inventory.groups),
                    assignment_count=assignment_count,
                )
                session.add(snapshot_row)
                session.flush()

                for role in inventory.roles:
                    session.add(
                        SnapshotRoleRow(
                            snapshot_id=resolved_id,
                            provider_role_id=role.id,
                            name=role.name,
                            composite_role_ids_json=json.dumps(list(role.composite_role_ids)),
                        )
                    )
                session.flush()

                for group in ordered_groups:
                    session.add(
                        SnapshotGroupRow(
                            snapshot_id=resolved_id,
                            provider_group_id=group.id,
                            name=group.name,
                            path=group.path,
                            parent_group_id=group.parent_id,
                            direct_role_ids_json=json.dumps(list(group.direct_role_ids)),
                        )
                    )
                    session.flush()

                for identity in inventory.identities:
                    session.add(
                        SnapshotIdentityRow(
                            snapshot_id=resolved_id,
                            provider_identity_id=identity.id,
                            username=identity.username,
                            enabled=identity.enabled,
                            direct_role_ids_json=json.dumps(list(identity.direct_role_ids)),
                        )
                    )
                session.flush()

                for identity in inventory.identities:
                    for group_id in identity.group_ids:
                        session.add(
                            SnapshotMembershipRow(
                                snapshot_id=resolved_id,
                                provider_identity_id=identity.id,
                                provider_group_id=group_id,
                            )
                        )
                    for assignment in identity.assignments:
                        session.add(
                            SnapshotAssignmentRow(
                                snapshot_id=resolved_id,
                                provider_identity_id=identity.id,
                                provider_role_id=assignment.role_id,
                                source=assignment.source,
                                membership_group_id=assignment.membership_group_id,
                                source_group_id=assignment.source_group_id,
                                role_path_json=json.dumps(list(assignment.role_path)),
                                provenance_key=_provenance_key(assignment),
                            )
                        )
                session.flush()
        except PersistenceError:
            raise
        except (SQLAlchemyError, ValueError):
            raise PersistenceError("Failed to persist complete identity snapshot") from None

        stored = self.get_snapshot(resolved_id)
        if stored is None:
            raise PersistenceError("Persisted identity snapshot could not be reloaded")
        return stored

    def record_incomplete_snapshot(
        self,
        *,
        provider: str,
        realm: str,
        error_category: InventoryErrorKind,
        captured_at: datetime | None = None,
        snapshot_id: str | None = None,
    ) -> StoredSnapshot:
        """Persist an explicitly incomplete snapshot without fabricating empty permissions."""
        resolved_id = snapshot_id or str(uuid4())
        try:
            timestamp = _ensure_utc(captured_at) if captured_at is not None else datetime.now(UTC)
            with session_scope(self._session_factory) as session:
                session.add(
                    IdentitySnapshotRow(
                        id=resolved_id,
                        provider=provider,
                        realm=realm,
                        captured_at=timestamp,
                        status="incomplete",
                        error_category=error_category,
                        identity_count=0,
                        role_count=0,
                        group_count=0,
                        assignment_count=0,
                    )
                )
        except (SQLAlchemyError, ValueError):
            raise PersistenceError("Failed to record incomplete identity snapshot") from None

        stored = self.get_snapshot(resolved_id)
        if stored is None:
            raise PersistenceError("Persisted identity snapshot could not be reloaded")
        return stored

    def get_snapshot(self, snapshot_id: str) -> StoredSnapshot | None:
        """Load one identity snapshot and reconstruct its normalized Inventory if complete."""
        with session_scope(self._session_factory) as session:
            statement = (
                select(IdentitySnapshotRow)
                .where(IdentitySnapshotRow.id == snapshot_id)
                .options(
                    selectinload(IdentitySnapshotRow.identities),
                    selectinload(IdentitySnapshotRow.roles),
                    selectinload(IdentitySnapshotRow.groups),
                    selectinload(IdentitySnapshotRow.memberships),
                    selectinload(IdentitySnapshotRow.assignments),
                )
            )
            row = session.scalar(statement)
            return None if row is None else _snapshot_row_to_model(row)

    def list_snapshots(
        self,
        *,
        provider: str | None = None,
        realm: str | None = None,
        complete_only: bool = False,
        limit: int = 50,
    ) -> tuple[SnapshotSummary, ...]:
        """List stored identity snapshots in reverse chronological order."""
        if limit < 1 or limit > 500:
            raise PersistenceError("Snapshot query limit must be between 1 and 500")
        with session_scope(self._session_factory) as session:
            statement = select(IdentitySnapshotRow)
            if provider is not None:
                statement = statement.where(IdentitySnapshotRow.provider == provider)
            if realm is not None:
                statement = statement.where(IdentitySnapshotRow.realm == realm)
            if complete_only:
                statement = statement.where(IdentitySnapshotRow.status == "complete")
            statement = statement.order_by(
                desc(IdentitySnapshotRow.captured_at), IdentitySnapshotRow.id
            ).limit(limit)
            rows = session.scalars(statement).all()
            return tuple(_snapshot_row_to_summary(row) for row in rows)

    # ------------------------------------------------------------------
    # Audit runs and authorization results
    # ------------------------------------------------------------------

    def save_audit_run(
        self,
        run: AuthorizationRun,
        *,
        snapshot_id: str | None = None,
        expected_case_count: int = EXPECTED_BASELINE_CASE_COUNT,
    ) -> StoredAuditRun:
        """Atomically persist a completed or partial AuthorizationRun with its results/issues."""
        if expected_case_count < 1 or expected_case_count > EXPECTED_BASELINE_CASE_COUNT:
            raise PersistenceError("Expected case count is outside V1 baseline bounds")
        try:
            run_id = str(run.run_id)
            started_at = _ensure_utc(run.started_at)
            finished_at = _ensure_utc(run.finished_at)
            resource_url = _validate_loopback_resource_url(run.resource_url)
            policy_version = str(run.policy_version)
            policy_digest = str(run.policy_digest)
            if not re.fullmatch(r"[0-9a-f]{64}", policy_digest):
                raise PersistenceError("Audit run policy digest must be a 64-character hex SHA-256")
            validated_results = tuple(_extract_case_input(item) for item in run.results)
            validated_issues = tuple(_extract_issue_input(item) for item in run.issues)
        except PersistenceError:
            raise
        except (AttributeError, ValueError, TypeError):
            raise PersistenceError("Invalid authorization run payload") from None

        if len(validated_results) > expected_case_count:
            raise PersistenceError("Audit run contains more results than expected cases")

        all_attempted = len(validated_results) == expected_case_count and all(
            item.attempted for item in validated_results
        )
        has_errors = any(item.verdict == "error" for item in validated_results)
        all_match = len(validated_results) == expected_case_count and all(
            item.verdict == "match" for item in validated_results
        )
        status, passed = _classify_run_completion(
            recorded_count=len(validated_results),
            expected_count=expected_case_count,
            all_attempted=all_attempted,
            has_issues=bool(validated_issues),
            has_errors=has_errors,
            all_match=all_match,
        )

        try:
            with session_scope(self._session_factory) as session:
                if snapshot_id is not None:
                    snapshot = session.get(IdentitySnapshotRow, snapshot_id)
                    if snapshot is None or snapshot.status != "complete":
                        raise PersistenceError(
                            "Audit run must reference an existing complete identity snapshot"
                        )
                run_row = AuditRunRow(
                    run_id=run_id,
                    snapshot_id=snapshot_id,
                    started_at=started_at,
                    finished_at=finished_at,
                    resource_url=resource_url,
                    policy_version=policy_version,
                    policy_digest=policy_digest,
                    status=status,
                    passed=passed,
                    all_cases_attempted=all_attempted,
                    expected_case_count=expected_case_count,
                    recorded_case_count=len(validated_results),
                )
                session.add(run_row)
                session.flush()

                for index, item in enumerate(validated_results):
                    session.add(
                        AuthorizationResultRow(
                            run_id=run_id,
                            sequence_index=index,
                            identity=item.identity,
                            provider_identity_id=item.identity_id,
                            operation_id=item.operation_id,
                            http_method=item.method,
                            resource_path=item.path,
                            policy_version=item.policy_version,
                            expected=item.expected,
                            observed=item.observed,
                            verdict=item.verdict,
                            evidence=item.evidence,
                            http_status=item.http_status,
                            attempted=item.attempted,
                            measured_at=item.measured_at,
                            duration_ms=item.duration_ms,
                        )
                    )
                for issue in validated_issues:
                    session.add(
                        AuditRunIssueRow(
                            run_id=run_id,
                            identity=issue.identity,
                            kind=issue.kind,
                        )
                    )
                session.flush()
        except SQLAlchemyError:
            raise PersistenceError("Failed to persist authorization audit run") from None

        stored = self.get_audit_run(run_id)
        if stored is None:
            raise PersistenceError("Persisted audit run could not be reloaded")
        return stored

    def start_audit_run(
        self,
        *,
        resource_url: str,
        policy_version: str,
        policy_digest: str,
        snapshot_id: str | None = None,
        run_id: str | None = None,
        started_at: datetime | None = None,
        expected_case_count: int = EXPECTED_BASELINE_CASE_COUNT,
    ) -> StoredAuditRun:
        """Open a durable in-progress audit run so mid-run crashes preserve partial state."""
        resolved_id = run_id or str(uuid4())
        try:
            validated_url = _validate_loopback_resource_url(resource_url)
            timestamp = _ensure_utc(started_at) if started_at is not None else datetime.now(UTC)
            if not re.fullmatch(r"[0-9a-f]{64}", policy_digest):
                raise PersistenceError("Audit run policy digest must be a 64-character hex SHA-256")
            if expected_case_count < 1 or expected_case_count > EXPECTED_BASELINE_CASE_COUNT:
                raise PersistenceError("Expected case count is outside V1 baseline bounds")
            with session_scope(self._session_factory) as session:
                if snapshot_id is not None:
                    snapshot = session.get(IdentitySnapshotRow, snapshot_id)
                    if snapshot is None or snapshot.status != "complete":
                        raise PersistenceError(
                            "Audit run must reference an existing complete identity snapshot"
                        )
                session.add(
                    AuditRunRow(
                        run_id=resolved_id,
                        snapshot_id=snapshot_id,
                        started_at=timestamp,
                        finished_at=None,
                        resource_url=validated_url,
                        policy_version=policy_version,
                        policy_digest=policy_digest,
                        status="in_progress",
                        passed=False,
                        all_cases_attempted=False,
                        expected_case_count=expected_case_count,
                        recorded_case_count=0,
                    )
                )
        except PersistenceError:
            raise
        except (SQLAlchemyError, ValueError):
            raise PersistenceError("Failed to start durable audit run") from None

        stored = self.get_audit_run(resolved_id)
        if stored is None:
            raise PersistenceError("Started audit run could not be reloaded")
        return stored

    def record_case_result(
        self, run_id: str, sequence_index: int, result: CaseResult
    ) -> StoredCaseResult:
        """Atomically append one case result to an in-progress audit run."""
        validated = _extract_case_input(result)
        try:
            with session_scope(self._session_factory) as session:
                run_row = session.get(AuditRunRow, run_id)
                if run_row is None:
                    raise PersistenceError("Cannot record result for unknown audit run")
                if run_row.status != "in_progress":
                    raise PersistenceError("Cannot modify a finalized audit run")
                if sequence_index < 0 or sequence_index >= run_row.expected_case_count:
                    raise PersistenceError("Case sequence index is out of bounds")
                row = AuthorizationResultRow(
                    run_id=run_id,
                    sequence_index=sequence_index,
                    identity=validated.identity,
                    provider_identity_id=validated.identity_id,
                    operation_id=validated.operation_id,
                    http_method=validated.method,
                    resource_path=validated.path,
                    policy_version=validated.policy_version,
                    expected=validated.expected,
                    observed=validated.observed,
                    verdict=validated.verdict,
                    evidence=validated.evidence,
                    http_status=validated.http_status,
                    attempted=validated.attempted,
                    measured_at=validated.measured_at,
                    duration_ms=validated.duration_ms,
                )
                session.add(row)
                run_row.recorded_case_count += 1
                session.flush()
                return _case_row_to_model(row)
        except PersistenceError:
            raise
        except SQLAlchemyError:
            raise PersistenceError("Failed to record authorization case result") from None

    def record_run_issue(self, run_id: str, issue: RunIssue) -> StoredRunIssue:
        """Atomically attach one sanitized session/cleanup issue to an in-progress run."""
        validated = _extract_issue_input(issue)
        try:
            with session_scope(self._session_factory) as session:
                run_row = session.get(AuditRunRow, run_id)
                if run_row is None:
                    raise PersistenceError("Cannot record issue for unknown audit run")
                if run_row.status != "in_progress":
                    raise PersistenceError("Cannot modify a finalized audit run")
                session.add(
                    AuditRunIssueRow(
                        run_id=run_id,
                        identity=validated.identity,
                        kind=validated.kind,
                    )
                )
                session.flush()
                return StoredRunIssue(identity=validated.identity, kind=validated.kind)
        except PersistenceError:
            raise
        except SQLAlchemyError:
            raise PersistenceError("Failed to record audit run issue") from None

    def finalize_audit_run(
        self, run_id: str, *, finished_at: datetime | None = None
    ) -> StoredAuditRun:
        """Finalize an in-progress run and derive immutable completion and pass state."""
        try:
            timestamp = _ensure_utc(finished_at) if finished_at is not None else datetime.now(UTC)
            with session_scope(self._session_factory) as session:
                statement = (
                    select(AuditRunRow)
                    .where(AuditRunRow.run_id == run_id)
                    .options(
                        selectinload(AuditRunRow.results),
                        selectinload(AuditRunRow.issues),
                    )
                )
                run_row = session.scalar(statement)
                if run_row is None:
                    raise PersistenceError("Cannot finalize unknown audit run")
                if run_row.status != "in_progress":
                    raise PersistenceError("Audit run is already finalized")

                recorded = len(run_row.results)
                all_attempted = recorded == run_row.expected_case_count and all(
                    item.attempted for item in run_row.results
                )
                has_errors = any(item.verdict == "error" for item in run_row.results)
                all_match = recorded == run_row.expected_case_count and all(
                    item.verdict == "match" for item in run_row.results
                )
                status, passed = _classify_run_completion(
                    recorded_count=recorded,
                    expected_count=run_row.expected_case_count,
                    all_attempted=all_attempted,
                    has_issues=bool(run_row.issues),
                    has_errors=has_errors,
                    all_match=all_match,
                )
                run_row.recorded_case_count = recorded
                run_row.all_cases_attempted = all_attempted
                run_row.status = status
                run_row.passed = passed
                run_row.finished_at = timestamp
                session.flush()
        except PersistenceError:
            raise
        except (SQLAlchemyError, ValueError):
            raise PersistenceError("Failed to finalize audit run") from None

        stored = self.get_audit_run(run_id)
        if stored is None:
            raise PersistenceError("Persisted audit run could not be reloaded")
        return stored

    def get_audit_run(self, run_id: str) -> StoredAuditRun | None:
        """Load one audit run with ordered authorization results and session issues."""
        with session_scope(self._session_factory) as session:
            statement = (
                select(AuditRunRow)
                .where(AuditRunRow.run_id == run_id)
                .options(
                    selectinload(AuditRunRow.results),
                    selectinload(AuditRunRow.issues),
                )
            )
            row = session.scalar(statement)
            return None if row is None else _run_row_to_model(row)

    def list_audit_runs(self, *, limit: int = 50) -> tuple[AuditRunSummary, ...]:
        """List stored audit run summaries in reverse chronological order."""
        if limit < 1 or limit > 500:
            raise PersistenceError("Audit run query limit must be between 1 and 500")
        with session_scope(self._session_factory) as session:
            statement = (
                select(AuditRunRow)
                .order_by(desc(AuditRunRow.started_at), AuditRunRow.run_id)
                .limit(limit)
            )
            rows = session.scalars(statement).all()
            return tuple(_run_row_to_summary(row) for row in rows)

    # ------------------------------------------------------------------
    # Findings and drift event relationship persistence
    # ------------------------------------------------------------------

    def save_findings(
        self, run_id: str, findings: Sequence[FindingInput]
    ) -> tuple[StoredFinding, ...]:
        """Atomically persist validated findings linked to an audit run and optional result row."""
        if not findings:
            return ()
        now = datetime.now(UTC)
        try:
            with session_scope(self._session_factory) as session:
                run_row = session.get(AuditRunRow, run_id)
                if run_row is None:
                    raise PersistenceError("Cannot save findings for unknown audit run")
                rows: list[FindingRow] = []
                for item in findings:
                    if not isinstance(item, FindingInput):
                        raise PersistenceError("Invalid finding payload")
                    if item.authorization_result_id is not None:
                        result_row = session.get(
                            AuthorizationResultRow, item.authorization_result_id
                        )
                        if result_row is None or result_row.run_id != run_id:
                            raise PersistenceError(
                                "Finding references an authorization result outside this audit run"
                            )
                    row = FindingRow(
                        id=item.finding_id or str(uuid4()),
                        run_id=run_id,
                        authorization_result_id=item.authorization_result_id,
                        snapshot_id=item.snapshot_id,
                        finding_type=item.finding_type,
                        severity=item.severity,
                        identity=item.identity,
                        provider_identity_id=item.provider_identity_id,
                        operation_id=item.operation_id,
                        summary=item.summary,
                        explanation=item.explanation,
                        evidence_reference=item.evidence_reference,
                        created_at=item.created_at or now,
                    )
                    session.add(row)
                    rows.append(row)
                session.flush()
                return tuple(_finding_row_to_model(row) for row in rows)
        except PersistenceError:
            raise
        except SQLAlchemyError:
            raise PersistenceError("Failed to persist audit findings") from None

    def list_findings(self, run_id: str) -> tuple[StoredFinding, ...]:
        """Return all stored findings associated with an audit run."""
        with session_scope(self._session_factory) as session:
            statement = (
                select(FindingRow)
                .where(FindingRow.run_id == run_id)
                .order_by(FindingRow.created_at, FindingRow.id)
            )
            rows = session.scalars(statement).all()
            return tuple(_finding_row_to_model(row) for row in rows)

    def save_drift_events(
        self,
        baseline_snapshot_id: str,
        current_snapshot_id: str,
        events: Sequence[DriftEventInput],
    ) -> tuple[StoredDriftEvent, ...]:
        """Atomically persist drift events between two distinct, complete snapshots."""
        if baseline_snapshot_id == current_snapshot_id:
            raise PersistenceError("Drift events require two distinct snapshots")
        if not events:
            return ()
        now = datetime.now(UTC)
        try:
            with session_scope(self._session_factory) as session:
                baseline = session.get(IdentitySnapshotRow, baseline_snapshot_id)
                current = session.get(IdentitySnapshotRow, current_snapshot_id)
                if baseline is None or current is None:
                    raise PersistenceError("Drift events require existing snapshots")
                # Never treat an incomplete snapshot as evidence of removed permissions.
                if baseline.status != "complete" or current.status != "complete":
                    raise PersistenceError(
                        "Cannot persist drift events using an incomplete identity snapshot"
                    )
                rows: list[DriftEventRow] = []
                for item in events:
                    if not isinstance(item, DriftEventInput):
                        raise PersistenceError("Invalid drift event payload")
                    row = DriftEventRow(
                        id=item.event_id or str(uuid4()),
                        baseline_snapshot_id=baseline_snapshot_id,
                        current_snapshot_id=current_snapshot_id,
                        change_type=item.change_type,
                        provider_identity_id=item.provider_identity_id,
                        username=item.username,
                        provider_role_id=item.provider_role_id,
                        role_name=item.role_name,
                        provider_group_id=item.provider_group_id,
                        group_name=item.group_name,
                        assignment_source=item.assignment_source,
                        role_path_json=(
                            json.dumps(list(item.role_path)) if item.role_path is not None else None
                        ),
                        detected_at=item.detected_at or now,
                    )
                    session.add(row)
                    rows.append(row)
                session.flush()
                return tuple(_drift_row_to_model(row) for row in rows)
        except PersistenceError:
            raise
        except SQLAlchemyError:
            raise PersistenceError("Failed to persist drift events") from None

    def list_drift_events(
        self,
        *,
        baseline_snapshot_id: str | None = None,
        current_snapshot_id: str | None = None,
    ) -> tuple[StoredDriftEvent, ...]:
        """Return stored drift events optionally filtered by baseline or current snapshot."""
        with session_scope(self._session_factory) as session:
            statement = select(DriftEventRow)
            if baseline_snapshot_id is not None:
                statement = statement.where(
                    DriftEventRow.baseline_snapshot_id == baseline_snapshot_id
                )
            if current_snapshot_id is not None:
                statement = statement.where(
                    DriftEventRow.current_snapshot_id == current_snapshot_id
                )
            statement = statement.order_by(DriftEventRow.detected_at, DriftEventRow.id)
            rows = session.scalars(statement).all()
            return tuple(_drift_row_to_model(row) for row in rows)
