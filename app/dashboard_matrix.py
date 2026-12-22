"""Read-only 48-cell access matrix, evidence inspection and audit history loader (Phase 12)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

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
    create_sqlite_engine,
)
from app.policy import BASELINE_IDENTITIES, OPERATIONS, Operation

MatrixViewState = Literal["populated", "empty", "not_found", "error"]
VerdictFilter = Literal["all", "discrepancies", "errors", "matches"]

_SAFE_ERROR_MESSAGE = "Unable to read persisted audit history from the local database."

_EVIDENCE_EXPLANATIONS: dict[str, str] = {
    "success_contract": "API returned HTTP 200 with a valid JSON operation response.",
    "authorization_denial": (
        "API accepted the verified identity token and denied access with HTTP 403."
    ),
    "anonymous_rejection": (
        "API rejected the unauthenticated request with HTTP 401 and a Bearer challenge."
    ),
    "api_authentication_failed": (
        "API rejected an authenticated employee's bearer token with HTTP 401 — treated as an "
        "authentication failure, never as a valid authorization denial."
    ),
    "timeout": "HTTP request timed out before completion — inconclusive infrastructure error.",
    "transport_error": "Network or connection failure reaching the local resource API.",
    "server_error": "Resource API returned HTTP 5xx — inconclusive infrastructure error.",
    "unexpected_status": "Resource API returned an undocumented HTTP status or redirect.",
    "invalid_response": "Response content type or JSON body violated the resource API contract.",
    "response_too_large": "Response exceeded the bounded safety limit and was aborted.",
    "credential_missing": "Synthetic employee credential was missing or invalid before login.",
    "authentication_failed": (
        "OIDC login failed or the transient access token expired before this operation ran."
    ),
    "identity_mismatch": (
        "Authenticated token subject did not match the normalized inventory identity ID."
    ),
}


def normalize_verdict_filter(value: str | None) -> VerdictFilter:
    if value in {"all", "discrepancies", "errors", "matches"}:
        return value
    return "all"


def _clean_token(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.replace("\x00", "").strip()
    return cleaned[:64] if cleaned else None


@dataclass(frozen=True)
class MatrixCellView:
    identity: str
    is_anonymous: bool
    operation_id: str
    http_method: str
    resource_path: str
    recorded: bool
    case_id: int | None
    provider_identity_id: str | None
    expected: str | None
    observed: str | None
    verdict: str | None
    evidence: str | None
    http_status: int | None
    attempted: bool
    measured_at: datetime | None
    duration_ms: float | None
    short_label: str
    css_class: str
    explanation: str
    highlighted: bool


@dataclass(frozen=True)
class MatrixRowView:
    identity: str
    is_anonymous: bool
    provider_identity_id: str | None
    cells: tuple[MatrixCellView, ...]


@dataclass(frozen=True)
class MatrixCounts:
    total_recorded: int = 0
    total_expected: int = 48
    matches: int = 0
    allowed_matches: int = 0
    denied_matches: int = 0
    anonymous_matches: int = 0
    unexpected_allows: int = 0
    unexpected_denies: int = 0
    errors: int = 0
    missing_cells: int = 0


@dataclass(frozen=True)
class MatrixViewModel:
    state: MatrixViewState
    verdict_filter: VerdictFilter = "all"
    error_message: str | None = None
    selected_run: StoredAuditRun | None = None
    available_runs: tuple[AuditRunSummary, ...] = ()
    operations: tuple[Operation, ...] = OPERATIONS
    rows: tuple[MatrixRowView, ...] = ()
    counts: MatrixCounts = MatrixCounts()
    selected_cell: MatrixCellView | None = None


def _cell_presentation(item: StoredCaseResult) -> tuple[str, str, str]:
    status_suffix = f" · {item.http_status}" if item.http_status is not None else ""
    explanation = _EVIDENCE_EXPLANATIONS.get(
        item.evidence, "Sanitized allowlisted authorization outcome."
    )
    if item.verdict == "match":
        if item.observed == "allowed":
            return f"ALLOW{status_suffix}", "cell-allow", explanation
        if item.observed == "anonymous_rejected":
            return f"ANON{status_suffix}", "cell-anon", explanation
        return f"DENY{status_suffix}", "cell-deny", explanation
    if item.verdict == "unexpected_allow":
        return (
            f"LEAK{status_suffix}",
            "cell-unexpected-allow",
            "Discrepancy: policy expected deny, but the resource API allowed access. "
            + explanation,
        )
    if item.verdict == "unexpected_deny":
        return (
            f"BLOCKED{status_suffix}",
            "cell-unexpected-deny",
            "Discrepancy: policy expected allow, but the resource API denied access. "
            + explanation,
        )
    if item.observed == "authentication_failed":
        return f"AUTH ERR{status_suffix}", "cell-error", explanation
    if item.observed == "infrastructure_error":
        return f"INFRA ERR{status_suffix}", "cell-error", explanation
    if item.observed == "unexpected_response":
        return f"BAD RESP{status_suffix}", "cell-error", explanation
    return "NOT RUN", "cell-missing", explanation


def _matches_filter(cell: MatrixCellView, verdict_filter: VerdictFilter) -> bool:
    if verdict_filter == "all":
        return True
    if verdict_filter == "discrepancies":
        return cell.verdict in {"unexpected_allow", "unexpected_deny"}
    if verdict_filter == "errors":
        return (not cell.recorded) or cell.verdict == "error"
    return cell.verdict == "match"


def _build_matrix(
    run: StoredAuditRun,
    verdict_filter: VerdictFilter,
    selected_identity: str | None,
    selected_operation: str | None,
) -> tuple[tuple[MatrixRowView, ...], MatrixCounts, MatrixCellView | None]:
    by_pair: dict[tuple[str, str], StoredCaseResult] = {
        (item.case.identity, item.case.operation.id): item for item in run.results
    }
    rows: list[MatrixRowView] = []
    selected_cell: MatrixCellView | None = None

    matches = allowed_matches = denied_matches = anonymous_matches = 0
    unexpected_allows = unexpected_denies = errors = missing_cells = 0

    for identity in BASELINE_IDENTITIES:
        is_anon = identity == "anonymous"
        row_provider_id: str | None = None
        cells: list[MatrixCellView] = []
        for operation in OPERATIONS:
            stored = by_pair.get((identity, operation.id))
            if stored is not None:
                if stored.case.identity_id is not None:
                    row_provider_id = stored.case.identity_id
                label, css_class, explanation = _cell_presentation(stored)
                if stored.verdict == "match":
                    matches += 1
                    if stored.observed == "allowed":
                        allowed_matches += 1
                    elif stored.observed == "anonymous_rejected":
                        anonymous_matches += 1
                    else:
                        denied_matches += 1
                elif stored.verdict == "unexpected_allow":
                    unexpected_allows += 1
                elif stored.verdict == "unexpected_deny":
                    unexpected_denies += 1
                else:
                    errors += 1
                cell = MatrixCellView(
                    identity=identity,
                    is_anonymous=is_anon,
                    operation_id=operation.id,
                    http_method=stored.case.operation.method,
                    resource_path=stored.case.operation.path,
                    recorded=True,
                    case_id=stored.id,
                    provider_identity_id=stored.case.identity_id,
                    expected=stored.case.expected,
                    observed=stored.observed,
                    verdict=stored.verdict,
                    evidence=stored.evidence,
                    http_status=stored.http_status,
                    attempted=stored.attempted,
                    measured_at=stored.measured_at,
                    duration_ms=stored.duration_ms,
                    short_label=label,
                    css_class=css_class,
                    explanation=explanation,
                    highlighted=True,
                )
            else:
                missing_cells += 1
                cell = MatrixCellView(
                    identity=identity,
                    is_anonymous=is_anon,
                    operation_id=operation.id,
                    http_method=operation.method,
                    resource_path=operation.path,
                    recorded=False,
                    case_id=None,
                    provider_identity_id=None,
                    expected=None,
                    observed=None,
                    verdict=None,
                    evidence=None,
                    http_status=None,
                    attempted=False,
                    measured_at=None,
                    duration_ms=None,
                    short_label="MISSING",
                    css_class="cell-missing",
                    explanation=(
                        "No result was recorded for this cell — the run was interrupted or "
                        "finalized incomplete."
                    ),
                    highlighted=True,
                )

            highlighted = _matches_filter(cell, verdict_filter)
            if not highlighted:
                cell = MatrixCellView(**{**cell.__dict__, "highlighted": False})
            cells.append(cell)

            if selected_identity == identity and selected_operation == operation.id:
                selected_cell = cell

        rows.append(
            MatrixRowView(
                identity=identity,
                is_anonymous=is_anon,
                provider_identity_id=row_provider_id,
                cells=tuple(cells),
            )
        )

    counts = MatrixCounts(
        total_recorded=len(run.results),
        total_expected=run.expected_case_count,
        matches=matches,
        allowed_matches=allowed_matches,
        denied_matches=denied_matches,
        anonymous_matches=anonymous_matches,
        unexpected_allows=unexpected_allows,
        unexpected_denies=unexpected_denies,
        errors=errors,
        missing_cells=missing_cells,
    )
    return tuple(rows), counts, selected_cell


def load_matrix_view(
    database_path: Path,
    *,
    run_id: str | None = None,
    verdict_filter: str | None = None,
    selected_identity: str | None = None,
    selected_operation: str | None = None,
) -> MatrixViewModel:
    """Load read-only 48-cell matrix, audit history and optional cell evidence from SQLite."""
    resolved_filter = normalize_verdict_filter(verdict_filter)
    requested_run_id = _clean_token(run_id)
    sel_id = _clean_token(selected_identity)
    sel_op = _clean_token(selected_operation)

    if not database_path.exists():
        return MatrixViewModel(state="empty", verdict_filter=resolved_filter)
    if database_path.is_dir():
        return MatrixViewModel(
            state="error",
            verdict_filter=resolved_filter,
            error_message=_SAFE_ERROR_MESSAGE,
        )

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return MatrixViewModel(
                    state="error",
                    verdict_filter=resolved_filter,
                    error_message=_SAFE_ERROR_MESSAGE,
                )

        repo = AuditRepository(engine)
        available_runs = repo.list_audit_runs(limit=25)
        if not available_runs:
            return MatrixViewModel(state="empty", verdict_filter=resolved_filter)

        target_id = requested_run_id or available_runs[0].run_id
        selected_run = repo.get_audit_run(target_id)
        if selected_run is None:
            return MatrixViewModel(
                state="not_found",
                verdict_filter=resolved_filter,
                available_runs=available_runs,
            )

        rows, counts, selected_cell = _build_matrix(selected_run, resolved_filter, sel_id, sel_op)
        return MatrixViewModel(
            state="populated",
            verdict_filter=resolved_filter,
            selected_run=selected_run,
            available_runs=available_runs,
            rows=rows,
            counts=counts,
            selected_cell=selected_cell,
        )
    except (PersistenceError, SQLAlchemyError, OSError, ValueError):
        return MatrixViewModel(
            state="error",
            verdict_filter=resolved_filter,
            error_message=_SAFE_ERROR_MESSAGE,
        )
    finally:
        if engine is not None:
            engine.dispose()


def load_case_detail(
    database_path: Path, *, run_id: str | None, identity: str | None, operation_id: str | None
) -> tuple[MatrixViewState, StoredAuditRun | None, MatrixCellView | None, str | None]:
    """Load one specific cell's sanitized evidence for HTMX inspection."""
    clean_run = _clean_token(run_id)
    clean_id = _clean_token(identity)
    clean_op = _clean_token(operation_id)
    if not clean_run or not clean_id or not clean_op:
        return "not_found", None, None, None
    if clean_id not in BASELINE_IDENTITIES or clean_op not in {op.id for op in OPERATIONS}:
        return "not_found", None, None, None

    view = load_matrix_view(
        database_path,
        run_id=clean_run,
        selected_identity=clean_id,
        selected_operation=clean_op,
    )
    if view.state == "error":
        return "error", None, None, view.error_message
    if view.state != "populated" or view.selected_cell is None:
        return "not_found", None, None, None
    return "populated", view.selected_run, view.selected_cell, None
