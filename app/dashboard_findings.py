"""Read-only security findings dashboard and report export view loaders (Phase 14)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.persistence import (
    SCHEMA_VERSION,
    AuditRepository,
    AuditRunSummary,
    PersistenceError,
    SchemaMetadataRow,
    StoredAuditRun,
    StoredCaseResult,
    StoredFinding,
    create_sqlite_engine,
)
from app.reporting import (
    ReportExportError,
    export_audit_report_json,
    export_findings_csv,
    export_results_csv,
    resolve_run_findings,
    safe_export_filename,
)

FindingsViewState = Literal["populated", "empty", "not_found", "error"]
SeverityFilter = Literal["all", "critical", "high", "medium", "low", "info"]
FindingTypeFilter = Literal[
    "all",
    "unexpected_allow",
    "unexpected_deny",
    "authentication_error",
    "infrastructure_error",
    "unexpected_response",
    "not_executed",
    "session_issue",
]
ExportKind = Literal["audit_json", "findings_csv", "results_csv"]

_SAFE_ERROR_MESSAGE = "Unable to read persisted audit findings from the local database."

_TYPE_LABELS: dict[str, tuple[str, str]] = {
    "unexpected_allow": ("Excessive Access", "pill-error"),
    "unexpected_deny": ("Incorrect Denial", "pill-warn"),
    "authentication_error": ("Auth Error", "pill-error"),
    "infrastructure_error": ("Infrastructure Error", "pill-warn"),
    "unexpected_response": ("Unexpected Response", "pill-warn"),
    "not_executed": ("Not Executed", "pill-neutral"),
    "session_issue": ("Session Issue", "pill-info"),
}

_SEVERITY_BADGES: dict[str, str] = {
    "critical": "pill-error",
    "high": "pill-error",
    "medium": "pill-warn",
    "low": "pill-info",
    "info": "pill-neutral",
}


def normalize_severity_filter(value: str | None) -> SeverityFilter:
    if value in {"all", "critical", "high", "medium", "low", "info"}:
        return value
    return "all"


def normalize_type_filter(value: str | None) -> FindingTypeFilter:
    if value in {
        "all",
        "unexpected_allow",
        "unexpected_deny",
        "authentication_error",
        "infrastructure_error",
        "unexpected_response",
        "not_executed",
        "session_issue",
    }:
        return value
    return "all"


def _clean_id(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.replace("\x00", "").strip()
    return cleaned[:64] if cleaned else None


@dataclass(frozen=True)
class FindingItemView:
    finding_id: str
    finding_type: str
    type_label: str
    type_badge: str
    severity: str
    severity_badge: str
    identity: str
    provider_identity_id: str | None
    operation_id: str | None
    http_method: str | None
    resource_path: str | None
    expected: str | None
    observed: str | None
    http_status: int | None
    evidence: str | None
    summary: str
    explanation: str
    evidence_reference: str
    snapshot_id: str | None
    matrix_href: str | None
    snapshot_href: str | None


@dataclass(frozen=True)
class FindingsSummaryCounts:
    total: int = 0
    critical_or_high: int = 0
    unexpected_allow: int = 0
    unexpected_deny: int = 0
    errors_or_issues: int = 0


@dataclass(frozen=True)
class FindingsViewModel:
    state: FindingsViewState
    severity_filter: SeverityFilter = "all"
    type_filter: FindingTypeFilter = "all"
    error_message: str | None = None
    selected_run: StoredAuditRun | None = None
    available_runs: tuple[AuditRunSummary, ...] = ()
    counts: FindingsSummaryCounts = FindingsSummaryCounts()
    findings: tuple[FindingItemView, ...] = ()
    persisted_count: int = 0
    linked_drift_count: int = 0


@dataclass(frozen=True)
class ExportPayload:
    state: Literal["ok", "not_found", "error"]
    filename: str = ""
    media_type: str = "text/plain; charset=utf-8"
    content: str = ""
    error_message: str | None = None


def _format_finding(
    finding: StoredFinding,
    cases_by_id: dict[int, StoredCaseResult],
) -> FindingItemView:
    type_label, type_badge = _TYPE_LABELS.get(
        finding.finding_type, (finding.finding_type, "pill-neutral")
    )
    severity_badge = _SEVERITY_BADGES.get(finding.severity, "pill-neutral")
    linked = (
        cases_by_id.get(finding.authorization_result_id)
        if finding.authorization_result_id is not None
        else None
    )
    matrix_href: str | None = None
    if finding.operation_id is not None:
        matrix_query = urlencode(
            {
                "run_id": finding.run_id,
                "identity": finding.identity,
                "operation_id": finding.operation_id,
            }
        )
        matrix_href = f"/dashboard/matrix?{matrix_query}"
    snapshot_href = (
        f"/dashboard/inventory?{urlencode({'snapshot_id': finding.snapshot_id})}"
        if finding.snapshot_id is not None
        else None
    )
    return FindingItemView(
        finding_id=finding.finding_id,
        finding_type=finding.finding_type,
        type_label=type_label,
        type_badge=type_badge,
        severity=finding.severity,
        severity_badge=severity_badge,
        identity=finding.identity,
        provider_identity_id=finding.provider_identity_id,
        operation_id=finding.operation_id,
        http_method=linked.case.operation.method if linked else None,
        resource_path=linked.case.operation.path if linked else None,
        expected=linked.case.expected if linked else None,
        observed=linked.observed if linked else None,
        http_status=linked.http_status if linked else None,
        evidence=linked.evidence if linked else None,
        summary=finding.summary,
        explanation=finding.explanation,
        evidence_reference=finding.evidence_reference,
        snapshot_id=finding.snapshot_id,
        matrix_href=matrix_href,
        snapshot_href=snapshot_href,
    )


def load_findings_view(
    database_path: Path,
    *,
    run_id: str | None = None,
    severity_filter: str | None = None,
    type_filter: str | None = None,
) -> FindingsViewModel:
    """Load read-only security findings and export context from local SQLite."""
    resolved_sev = normalize_severity_filter(severity_filter)
    resolved_type = normalize_type_filter(type_filter)
    requested_run = _clean_id(run_id)

    if not database_path.exists():
        return FindingsViewModel(
            state="empty", severity_filter=resolved_sev, type_filter=resolved_type
        )
    if database_path.is_dir():
        return FindingsViewModel(
            state="error",
            severity_filter=resolved_sev,
            type_filter=resolved_type,
            error_message=_SAFE_ERROR_MESSAGE,
        )

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return FindingsViewModel(
                    state="error",
                    severity_filter=resolved_sev,
                    type_filter=resolved_type,
                    error_message=_SAFE_ERROR_MESSAGE,
                )

        repo = AuditRepository(engine)
        available_runs = repo.list_audit_runs(limit=25)
        if not available_runs:
            return FindingsViewModel(
                state="empty", severity_filter=resolved_sev, type_filter=resolved_type
            )

        target_run_id = requested_run or available_runs[0].run_id
        selected_run = repo.get_audit_run(target_run_id)
        if selected_run is None:
            return FindingsViewModel(
                state="not_found",
                severity_filter=resolved_sev,
                type_filter=resolved_type,
                available_runs=available_runs,
                error_message="The requested audit run does not exist in local storage.",
            )

        snapshot = (
            repo.get_snapshot(selected_run.snapshot_id)
            if selected_run.snapshot_id is not None
            else None
        )
        persisted = repo.list_findings(selected_run.run_id)
        all_findings = resolve_run_findings(repo, selected_run, snapshot)
        cases_by_id = {item.id: item for item in selected_run.results}

        counts = FindingsSummaryCounts(
            total=len(all_findings),
            critical_or_high=sum(f.severity in {"critical", "high"} for f in all_findings),
            unexpected_allow=sum(f.finding_type == "unexpected_allow" for f in all_findings),
            unexpected_deny=sum(f.finding_type == "unexpected_deny" for f in all_findings),
            errors_or_issues=sum(
                f.finding_type
                in {
                    "authentication_error",
                    "infrastructure_error",
                    "unexpected_response",
                    "not_executed",
                    "session_issue",
                }
                for f in all_findings
            ),
        )

        filtered = tuple(
            _format_finding(item, cases_by_id)
            for item in all_findings
            if (resolved_sev == "all" or item.severity == resolved_sev)
            and (resolved_type == "all" or item.finding_type == resolved_type)
        )

        drift_count = (
            len(repo.list_drift_events(current_snapshot_id=selected_run.snapshot_id))
            if selected_run.snapshot_id is not None
            else 0
        )

        return FindingsViewModel(
            state="populated",
            severity_filter=resolved_sev,
            type_filter=resolved_type,
            selected_run=selected_run,
            available_runs=available_runs,
            counts=counts,
            findings=filtered,
            persisted_count=len(persisted),
            linked_drift_count=drift_count,
        )
    except (PersistenceError, SQLAlchemyError, OSError, ValueError):
        return FindingsViewModel(
            state="error",
            severity_filter=resolved_sev,
            type_filter=resolved_type,
            error_message=_SAFE_ERROR_MESSAGE,
        )
    finally:
        if engine is not None:
            engine.dispose()


def load_export_artifact(
    database_path: Path,
    *,
    kind: ExportKind,
    run_id: str | None = None,
) -> ExportPayload:
    """Generate a sanitized, read-only JSON or CSV download payload for one stored run."""
    requested_run = _clean_id(run_id)
    if not database_path.exists():
        return ExportPayload(state="not_found", error_message="No persisted audit runs exist yet.")
    if database_path.is_dir():
        return ExportPayload(state="error", error_message=_SAFE_ERROR_MESSAGE)

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return ExportPayload(state="error", error_message=_SAFE_ERROR_MESSAGE)

        repo = AuditRepository(engine)
        target_run_id = requested_run
        if target_run_id is None:
            runs = repo.list_audit_runs(limit=1)
            if not runs:
                return ExportPayload(
                    state="not_found", error_message="No persisted audit runs exist yet."
                )
            target_run_id = runs[0].run_id

        if repo.get_audit_run(target_run_id) is None:
            return ExportPayload(
                state="not_found", error_message="Requested audit run was not found."
            )

        if kind == "audit_json":
            content = export_audit_report_json(repo, target_run_id)
            return ExportPayload(
                state="ok",
                filename=safe_export_filename("audit", target_run_id, "json"),
                media_type="application/json; charset=utf-8",
                content=content,
            )
        if kind == "findings_csv":
            content = export_findings_csv(repo, target_run_id)
            return ExportPayload(
                state="ok",
                filename=safe_export_filename("findings", target_run_id, "csv"),
                media_type="text/csv; charset=utf-8",
                content=content,
            )
        content = export_results_csv(repo, target_run_id)
        return ExportPayload(
            state="ok",
            filename=safe_export_filename("results", target_run_id, "csv"),
            media_type="text/csv; charset=utf-8",
            content=content,
        )
    except (ReportExportError, PersistenceError, SQLAlchemyError, OSError, ValueError):
        return ExportPayload(state="error", error_message=_SAFE_ERROR_MESSAGE)
    finally:
        if engine is not None:
            engine.dispose()
