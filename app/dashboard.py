"""Local read-only security dashboard foundation (Phase 10).

Reads persisted SQLite audit runs and identity snapshots via AuditRepository without
mutating laboratory state or exposing credentials, tokens or raw error internals.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import __version__
from app.dashboard_drift import load_drift_view
from app.dashboard_findings import ExportKind, load_export_artifact, load_findings_view
from app.dashboard_inventory import load_inventory_view
from app.dashboard_matrix import load_case_detail, load_matrix_view
from app.persistence import (
    SCHEMA_VERSION,
    AuditRepository,
    AuditRunRow,
    AuditRunSummary,
    IdentitySnapshotRow,
    PersistenceError,
    SchemaMetadataRow,
    SnapshotSummary,
    StoredAuditRun,
    create_sqlite_engine,
)

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"

DASHBOARD_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_SAFE_ERROR_MESSAGE = "Unable to read persisted audit records from the local database."

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
)
templates = Jinja2Templates(env=_jinja_env)

DashboardState = Literal["empty", "populated", "error"]


@dataclass(frozen=True)
class OutcomeBreakdown:
    allowed_match: int = 0
    denied_match: int = 0
    anonymous_match: int = 0
    unexpected_allow: int = 0
    unexpected_deny: int = 0
    errors: int = 0

    @property
    def total_matches(self) -> int:
        return self.allowed_match + self.denied_match + self.anonymous_match

    @property
    def total_discrepancies(self) -> int:
        return self.unexpected_allow + self.unexpected_deny


@dataclass(frozen=True)
class DashboardSummary:
    state: DashboardState
    error_message: str | None = None
    total_runs: int = 0
    total_snapshots: int = 0
    complete_snapshots: int = 0
    incomplete_snapshots: int = 0
    latest_run: StoredAuditRun | None = None
    latest_breakdown: OutcomeBreakdown = OutcomeBreakdown()
    recent_runs: tuple[AuditRunSummary, ...] = ()
    recent_snapshots: tuple[SnapshotSummary, ...] = ()


def safe_json_for_script(payload: dict[str, Any]) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>."""
    encoded = json.dumps(payload, separators=(",", ":"))
    return (
        encoded.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def apply_security_headers(response: Response) -> Response:
    """Apply strict local-only security headers to every dashboard HTML response."""
    response.headers["Content-Security-Policy"] = DASHBOARD_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def _compute_breakdown(run: StoredAuditRun | None) -> OutcomeBreakdown:
    if run is None:
        return OutcomeBreakdown()
    allowed_match = 0
    denied_match = 0
    anonymous_match = 0
    unexpected_allow = 0
    unexpected_deny = 0
    errors = 0
    for item in run.results:
        if item.verdict == "match":
            if item.observed == "allowed":
                allowed_match += 1
            elif item.observed == "denied":
                denied_match += 1
            elif item.observed == "anonymous_rejected":
                anonymous_match += 1
        elif item.verdict == "unexpected_allow":
            unexpected_allow += 1
        elif item.verdict == "unexpected_deny":
            unexpected_deny += 1
        else:
            errors += 1
    return OutcomeBreakdown(
        allowed_match=allowed_match,
        denied_match=denied_match,
        anonymous_match=anonymous_match,
        unexpected_allow=unexpected_allow,
        unexpected_deny=unexpected_deny,
        errors=errors,
    )


def load_dashboard_summary(database_path: Path) -> DashboardSummary:
    """Read actual stored audit state from SQLite without creating or mutating DB files."""
    if not database_path.exists():
        return DashboardSummary(state="empty")
    if database_path.is_dir():
        return DashboardSummary(state="error", error_message=_SAFE_ERROR_MESSAGE)

    engine = None
    try:
        engine = create_sqlite_engine(database_path)
        with Session(engine) as session:
            schema_row = session.get(SchemaMetadataRow, "schema_version")
            if schema_row is None or schema_row.value != str(SCHEMA_VERSION):
                return DashboardSummary(state="error", error_message=_SAFE_ERROR_MESSAGE)
            total_runs = int(session.scalar(select(func.count(AuditRunRow.run_id))) or 0)
            total_snapshots = int(session.scalar(select(func.count(IdentitySnapshotRow.id))) or 0)
            complete_snapshots = int(
                session.scalar(
                    select(func.count(IdentitySnapshotRow.id)).where(
                        IdentitySnapshotRow.status == "complete"
                    )
                )
                or 0
            )
            incomplete_snapshots = total_snapshots - complete_snapshots

        repo = AuditRepository(engine)
        recent_runs = repo.list_audit_runs(limit=10)
        recent_snapshots = repo.list_snapshots(limit=5)
        latest_run = repo.get_audit_run(recent_runs[0].run_id) if recent_runs else None

        if total_runs == 0 and total_snapshots == 0:
            return DashboardSummary(state="empty")

        return DashboardSummary(
            state="populated",
            total_runs=total_runs,
            total_snapshots=total_snapshots,
            complete_snapshots=complete_snapshots,
            incomplete_snapshots=incomplete_snapshots,
            latest_run=latest_run,
            latest_breakdown=_compute_breakdown(latest_run),
            recent_runs=recent_runs,
            recent_snapshots=recent_snapshots,
        )
    except (PersistenceError, SQLAlchemyError, OSError, ValueError):
        return DashboardSummary(state="error", error_message=_SAFE_ERROR_MESSAGE)
    finally:
        if engine is not None:
            engine.dispose()


def _chart_payload_json(summary: DashboardSummary) -> str:
    b = summary.latest_breakdown
    return safe_json_for_script(
        {
            "labels": [
                "Allowed (Match)",
                "Denied 403 (Match)",
                "Anonymous 401 (Match)",
                "Unexpected Allow",
                "Unexpected Deny",
                "Errors / Not Executed",
            ],
            "values": [
                b.allowed_match,
                b.denied_match,
                b.anonymous_match,
                b.unexpected_allow,
                b.unexpected_deny,
                b.errors,
            ],
        }
    )


def _base_context(request: Request, *, active_nav: str, page_title: str) -> dict[str, Any]:
    return {
        "request": request,
        "version": __version__,
        "active_nav": active_nav,
        "page_title": page_title,
        "environment": request.app.state.settings.environment,
    }


def register_dashboard_routes(application: FastAPI) -> None:
    """Register all documented Phase 10 dashboard and planned navigation routes."""

    @application.get("/dashboard", response_class=HTMLResponse)
    def dashboard_home(request: Request) -> HTMLResponse:
        """Render the main local security dashboard shell and actual audit summary."""
        summary = load_dashboard_summary(request.app.state.settings.database_path)
        status_code = 503 if summary.state == "error" else 200
        response = templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                **_base_context(request, active_nav="overview", page_title="Security Overview"),
                "summary": summary,
                "chart_payload_json": _chart_payload_json(summary),
            },
            status_code=status_code,
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/summary", response_class=HTMLResponse)
    def dashboard_summary_partial(request: Request) -> HTMLResponse:
        """HTMX fragment returning the refreshed audit summary panel."""
        summary = load_dashboard_summary(request.app.state.settings.database_path)
        status_code = 503 if summary.state == "error" else 200
        response = templates.TemplateResponse(
            request=request,
            name="partials/summary.html",
            context={
                **_base_context(request, active_nav="overview", page_title="Security Overview"),
                "summary": summary,
                "chart_payload_json": _chart_payload_json(summary),
            },
            status_code=status_code,
        )
        return apply_security_headers(response)

    def _inventory_status_code(state: str) -> int:
        if state == "error":
            return 503
        if state == "not_found":
            return 404
        return 200

    @application.get("/dashboard/inventory", response_class=HTMLResponse)
    def dashboard_inventory(
        request: Request,
        snapshot_id: str | None = None,
        tab: str | None = None,
        source: str | None = None,
        q: str | None = None,
    ) -> HTMLResponse:
        """Render searchable identity, role, group and provenance views (Phase 11)."""
        view = load_inventory_view(
            request.app.state.settings.database_path,
            snapshot_id=snapshot_id,
            tab=tab,
            source_filter=source,
            query=q,
        )
        response = templates.TemplateResponse(
            request=request,
            name="inventory.html",
            context={
                **_base_context(
                    request, active_nav="inventory", page_title="Identities, Roles & Groups"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/inventory", response_class=HTMLResponse)
    def dashboard_inventory_partial(
        request: Request,
        snapshot_id: str | None = None,
        tab: str | None = None,
        source: str | None = None,
        q: str | None = None,
    ) -> HTMLResponse:
        """HTMX fragment returning filtered identity, role and group views."""
        view = load_inventory_view(
            request.app.state.settings.database_path,
            snapshot_id=snapshot_id,
            tab=tab,
            source_filter=source,
            query=q,
        )
        response = templates.TemplateResponse(
            request=request,
            name="partials/inventory_panel.html",
            context={
                **_base_context(
                    request, active_nav="inventory", page_title="Identities, Roles & Groups"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/matrix", response_class=HTMLResponse)
    def dashboard_matrix(
        request: Request,
        run_id: str | None = None,
        verdict: str | None = None,
        identity: str | None = None,
        operation_id: str | None = None,
    ) -> HTMLResponse:
        """Render the interactive 48-cell access matrix and audit history (Phase 12)."""
        view = load_matrix_view(
            request.app.state.settings.database_path,
            run_id=run_id,
            verdict_filter=verdict,
            selected_identity=identity,
            selected_operation=operation_id,
        )
        response = templates.TemplateResponse(
            request=request,
            name="matrix.html",
            context={
                **_base_context(
                    request, active_nav="matrix", page_title="Access Matrix & Audit History"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/matrix", response_class=HTMLResponse)
    def dashboard_matrix_partial(
        request: Request,
        run_id: str | None = None,
        verdict: str | None = None,
        identity: str | None = None,
        operation_id: str | None = None,
    ) -> HTMLResponse:
        """HTMX fragment returning the refreshed 48-cell matrix and run history."""
        view = load_matrix_view(
            request.app.state.settings.database_path,
            run_id=run_id,
            verdict_filter=verdict,
            selected_identity=identity,
            selected_operation=operation_id,
        )
        response = templates.TemplateResponse(
            request=request,
            name="partials/matrix_panel.html",
            context={
                **_base_context(
                    request, active_nav="matrix", page_title="Access Matrix & Audit History"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/matrix/cell", response_class=HTMLResponse)
    def dashboard_matrix_cell_partial(
        request: Request,
        run_id: str | None = None,
        identity: str | None = None,
        operation_id: str | None = None,
    ) -> HTMLResponse:
        """HTMX fragment returning sanitized reproducible evidence for one matrix cell."""
        state, selected_run, cell, error_message = load_case_detail(
            request.app.state.settings.database_path,
            run_id=run_id,
            identity=identity,
            operation_id=operation_id,
        )
        response = templates.TemplateResponse(
            request=request,
            name="partials/case_detail.html",
            context={
                **_base_context(
                    request, active_nav="matrix", page_title="Access Matrix & Audit History"
                ),
                "detail_state": state,
                "selected_run": selected_run,
                "cell": cell,
                "error_message": error_message,
            },
            status_code=_inventory_status_code(state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/drift", response_class=HTMLResponse)
    def dashboard_drift(
        request: Request,
        baseline_id: str | None = None,
        current_id: str | None = None,
        change: str | None = None,
    ) -> HTMLResponse:
        """Render permission snapshot history and drift comparison (Phase 13)."""
        view = load_drift_view(
            request.app.state.settings.database_path,
            baseline_id=baseline_id,
            current_id=current_id,
            change_filter=change,
        )
        response = templates.TemplateResponse(
            request=request,
            name="drift.html",
            context={
                **_base_context(
                    request, active_nav="drift", page_title="Permission Snapshots & Drift"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/drift", response_class=HTMLResponse)
    def dashboard_drift_partial(
        request: Request,
        baseline_id: str | None = None,
        current_id: str | None = None,
        change: str | None = None,
    ) -> HTMLResponse:
        """HTMX fragment returning the refreshed permission drift comparison."""
        view = load_drift_view(
            request.app.state.settings.database_path,
            baseline_id=baseline_id,
            current_id=current_id,
            change_filter=change,
        )
        response = templates.TemplateResponse(
            request=request,
            name="partials/drift_panel.html",
            context={
                **_base_context(
                    request, active_nav="drift", page_title="Permission Snapshots & Drift"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/findings", response_class=HTMLResponse)
    def dashboard_findings(
        request: Request,
        run_id: str | None = None,
        severity: str | None = None,
        finding_type: str | None = None,
    ) -> HTMLResponse:
        """Render categorized security findings and report export controls (Phase 14)."""
        view = load_findings_view(
            request.app.state.settings.database_path,
            run_id=run_id,
            severity_filter=severity,
            type_filter=finding_type,
        )
        response = templates.TemplateResponse(
            request=request,
            name="findings.html",
            context={
                **_base_context(
                    request, active_nav="findings", page_title="Security Findings & Report Exports"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    @application.get("/dashboard/partials/findings", response_class=HTMLResponse)
    def dashboard_findings_partial(
        request: Request,
        run_id: str | None = None,
        severity: str | None = None,
        finding_type: str | None = None,
    ) -> HTMLResponse:
        """HTMX fragment returning filtered security findings for one audit run."""
        view = load_findings_view(
            request.app.state.settings.database_path,
            run_id=run_id,
            severity_filter=severity,
            type_filter=finding_type,
        )
        response = templates.TemplateResponse(
            request=request,
            name="partials/findings_panel.html",
            context={
                **_base_context(
                    request, active_nav="findings", page_title="Security Findings & Report Exports"
                ),
                "view": view,
            },
            status_code=_inventory_status_code(view.state),
        )
        return apply_security_headers(response)

    def _serve_export(request: Request, kind: ExportKind, run_id: str | None) -> Response:
        artifact = load_export_artifact(
            request.app.state.settings.database_path,
            kind=kind,
            run_id=run_id,
        )
        if artifact.state == "not_found":
            resp = Response(
                content=artifact.error_message or "Requested audit run was not found.",
                media_type="text/plain; charset=utf-8",
                status_code=404,
            )
            resp.headers["Content-Security-Policy"] = "default-src 'none'"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Referrer-Policy"] = "no-referrer"
            resp.headers["Cache-Control"] = "no-store"
            return resp
        if artifact.state == "error":
            resp = Response(
                content=artifact.error_message or _SAFE_ERROR_MESSAGE,
                media_type="text/plain; charset=utf-8",
                status_code=503,
            )
            resp.headers["Content-Security-Policy"] = "default-src 'none'"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Referrer-Policy"] = "no-referrer"
            resp.headers["Cache-Control"] = "no-store"
            return resp

        resp = Response(
            content=artifact.content,
            media_type=artifact.media_type,
            status_code=200,
        )
        resp.headers["Content-Disposition"] = f'attachment; filename="{artifact.filename}"'
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @application.get("/dashboard/exports/audit.json")
    def dashboard_export_audit_json(request: Request, run_id: str | None = None) -> Response:
        """Download a sanitized JSON audit report for the selected or latest run."""
        return _serve_export(request, "audit_json", run_id)

    @application.get("/dashboard/exports/findings.csv")
    def dashboard_export_findings_csv(request: Request, run_id: str | None = None) -> Response:
        """Download formula-safe CSV findings for the selected or latest run."""
        return _serve_export(request, "findings_csv", run_id)

    @application.get("/dashboard/exports/results.csv")
    def dashboard_export_results_csv(request: Request, run_id: str | None = None) -> Response:
        """Download formula-safe CSV authorization case results for the selected or latest run."""
        return _serve_export(request, "results_csv", run_id)
