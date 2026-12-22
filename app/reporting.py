"""Sanitized JSON and formula-safe CSV audit report exports (Phase 14).

All exports are strictly derived from persisted SQLite audit runs, findings, snapshots
and drift records. Authentication secrets, tokens, cookies and raw HTTP payloads are
never stored or emitted, and every serialized report passes a final secret-pattern guard.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime
from typing import Any

from app import __version__
from app.findings import SEVERITY_ORDER, generate_findings
from app.persistence import (
    AuditRepository,
    StoredAuditRun,
    StoredCaseResult,
    StoredDriftEvent,
    StoredFinding,
    StoredSnapshot,
)

REPORT_SCHEMA_VERSION = "1.0"

# Defense-in-depth secret patterns mirroring app.persistence.repository.
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_FORBIDDEN_EXPORT_PATTERNS = (
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE),
    re.compile(
        r"\b(?:access_token|refresh_token|id_token|client_secret|set-cookie)\b", re.IGNORECASE
    ),
    re.compile(r"(?:authorization|cookie)\s*:", re.IGNORECASE),
    re.compile(r"\bpassword\s*[:=]", re.IGNORECASE),
)

# Characters that trigger formula evaluation in Excel, LibreOffice Calc and Google Sheets.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")
_CSV_LEADING_CONTROL = ("\t", "\r", "\n")

FINDINGS_CSV_COLUMNS: tuple[str, ...] = (
    "run_id",
    "finding_id",
    "severity",
    "finding_type",
    "identity",
    "provider_identity_id",
    "operation_id",
    "http_method",
    "resource_path",
    "expected",
    "observed",
    "verdict",
    "evidence",
    "http_status",
    "summary",
    "explanation",
    "evidence_reference",
    "snapshot_id",
    "created_at",
)

RESULTS_CSV_COLUMNS: tuple[str, ...] = (
    "run_id",
    "sequence_index",
    "identity",
    "provider_identity_id",
    "operation_id",
    "http_method",
    "resource_path",
    "policy_version",
    "expected",
    "observed",
    "verdict",
    "evidence",
    "http_status",
    "attempted",
    "measured_at",
    "duration_ms",
)


class ReportExportError(ValueError):
    """Raised when a report cannot be generated safely or its target run is missing."""


def _iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def assert_secret_free_export(payload: str) -> None:
    """Defense-in-depth check ensuring no authentication secret pattern reaches exported output."""
    if "\x00" in payload or _JWT_PATTERN.search(payload):
        raise ReportExportError("Export rejected: prohibited authentication material detected")
    for pattern in _FORBIDDEN_EXPORT_PATTERNS:
        if pattern.search(payload):
            raise ReportExportError("Export rejected: prohibited authentication material detected")


def sanitize_csv_cell(value: object) -> str:
    """Escape text safely for CSV spreadsheets, mitigating formula injection (OWASP CSV defense).

    Any string starting with '=', '+', '-', '@', or leading control/whitespace characters
    followed by a formula trigger is prefixed with a single apostrophe so spreadsheet
    applications treat it strictly as literal text.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        text = str(value)
        if text.startswith(_CSV_FORMULA_PREFIXES):
            return "'" + text
        return text

    text = str(value).replace("\x00", "")
    if not text:
        return ""
    stripped = text.lstrip(" \t\r\n")
    if (
        text[0] in _CSV_FORMULA_PREFIXES
        or text[0] in _CSV_LEADING_CONTROL
        or (stripped and stripped[0] in _CSV_FORMULA_PREFIXES)
    ):
        return "'" + text
    return text


def safe_export_filename(kind: str, run_id: str, extension: str) -> str:
    """Build a header-safe ASCII attachment filename without trusting raw identifier text."""
    safe_kind = re.sub(r"[^a-z0-9_-]", "", kind.lower()) or "report"
    safe_ext = re.sub(r"[^a-z0-9]", "", extension.lower()) or "txt"
    cleaned_id = re.sub(r"[^A-Za-z0-9_-]", "", run_id)[:12] or "audit"
    return f"accessproof-{safe_kind}-{cleaned_id}.{safe_ext}"


def resolve_run_findings(
    repo: AuditRepository,
    run: StoredAuditRun,
    snapshot: StoredSnapshot | None,
) -> tuple[StoredFinding, ...]:
    """Return persisted findings for a run, or derive them read-only for older historical runs."""
    stored = repo.list_findings(run.run_id)
    if stored:
        return tuple(
            sorted(
                stored,
                key=lambda f: (
                    SEVERITY_ORDER.get(f.severity, 99),
                    f.finding_type,
                    f.identity,
                    f.operation_id or "",
                    f.finding_id,
                ),
            )
        )

    derived_inputs = generate_findings(run, snapshot)
    fallback_time = run.finished_at or run.started_at
    derived_models = tuple(
        StoredFinding(
            finding_id=item.finding_id or f"derived-{idx:03d}",
            run_id=run.run_id,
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
            created_at=item.created_at or fallback_time,
        )
        for idx, item in enumerate(derived_inputs, start=1)
    )
    return tuple(
        sorted(
            derived_models,
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity, 99),
                f.finding_type,
                f.identity,
                f.operation_id or "",
                f.finding_id,
            ),
        )
    )


def _load_run_bundle(
    repo: AuditRepository, run_id: str
) -> tuple[
    StoredAuditRun,
    StoredSnapshot | None,
    tuple[StoredFinding, ...],
    tuple[StoredDriftEvent, ...],
]:
    run = repo.get_audit_run(run_id)
    if run is None:
        raise ReportExportError("Requested audit run was not found")
    snapshot = repo.get_snapshot(run.snapshot_id) if run.snapshot_id is not None else None
    findings = resolve_run_findings(repo, run, snapshot)
    drift_events = (
        repo.list_drift_events(current_snapshot_id=run.snapshot_id)
        if run.snapshot_id is not None
        else ()
    )
    return run, snapshot, findings, drift_events


def _case_lookup(run: StoredAuditRun) -> dict[int, StoredCaseResult]:
    return {item.id: item for item in run.results}


def build_audit_report_dict(
    repo: AuditRepository,
    run_id: str,
    *,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Construct a structured, versioned, secret-free audit report dictionary."""
    run, snapshot, findings, drift_events = _load_run_bundle(repo, run_id)
    if generated_at is not None:
        if generated_at.tzinfo is None or generated_at.utcoffset() is None:
            raise ReportExportError("Export timestamp must be timezone-aware UTC")
        export_time = generated_at.astimezone(UTC)
    else:
        export_time = datetime.now(UTC)

    cases_by_id = _case_lookup(run)

    allowed_matches = sum(
        1 for r in run.results if r.verdict == "match" and r.observed == "allowed"
    )
    denied_matches = sum(
        1 for r in run.results if r.verdict == "match" and r.observed == "denied"
    )
    anonymous_matches = sum(
        1 for r in run.results if r.verdict == "match" and r.observed == "anonymous_rejected"
    )
    unexpected_allow = sum(1 for r in run.results if r.verdict == "unexpected_allow")
    unexpected_deny = sum(1 for r in run.results if r.verdict == "unexpected_deny")
    error_count = sum(1 for r in run.results if r.verdict == "error")

    findings_by_severity: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    findings_by_type: dict[str, int] = {}
    for finding in findings:
        findings_by_severity[finding.severity] = findings_by_severity.get(finding.severity, 0) + 1
        findings_by_type[finding.finding_type] = findings_by_type.get(finding.finding_type, 0) + 1

    snapshot_block: dict[str, Any] | None = None
    if snapshot is not None:
        snapshot_block = {
            "snapshot_id": snapshot.snapshot_id,
            "provider": snapshot.provider,
            "realm": snapshot.realm,
            "captured_at": _iso_utc(snapshot.captured_at),
            "status": snapshot.status,
            "identity_count": snapshot.identity_count,
            "role_count": snapshot.role_count,
            "group_count": snapshot.group_count,
            "assignment_count": snapshot.assignment_count,
        }

    findings_list: list[dict[str, Any]] = []
    for finding in findings:
        linked_case = (
            cases_by_id.get(finding.authorization_result_id)
            if finding.authorization_result_id is not None
            else None
        )
        reproduction: dict[str, Any] | None = None
        if linked_case is not None:
            reproduction = {
                "sequence_index": linked_case.sequence_index,
                "http_method": linked_case.case.operation.method,
                "resource_path": linked_case.case.operation.path,
                "expected": linked_case.case.expected,
                "observed": linked_case.observed,
                "verdict": linked_case.verdict,
                "evidence": linked_case.evidence,
                "http_status": linked_case.http_status,
                "attempted": linked_case.attempted,
                "measured_at": _iso_utc(linked_case.measured_at),
            }
        findings_list.append(
            {
                "finding_id": finding.finding_id,
                "run_id": finding.run_id,
                "authorization_result_id": finding.authorization_result_id,
                "snapshot_id": finding.snapshot_id,
                "finding_type": finding.finding_type,
                "severity": finding.severity,
                "identity": finding.identity,
                "provider_identity_id": finding.provider_identity_id,
                "operation_id": finding.operation_id,
                "summary": finding.summary,
                "explanation": finding.explanation,
                "evidence_reference": finding.evidence_reference,
                "created_at": _iso_utc(finding.created_at),
                "reproduction": reproduction,
            }
        )

    results_list = [
        {
            "sequence_index": item.sequence_index,
            "identity": item.case.identity,
            "provider_identity_id": item.case.identity_id,
            "operation_id": item.case.operation.id,
            "http_method": item.case.operation.method,
            "resource_path": item.case.operation.path,
            "policy_version": item.case.policy_version,
            "expected": item.case.expected,
            "observed": item.observed,
            "verdict": item.verdict,
            "evidence": item.evidence,
            "http_status": item.http_status,
            "attempted": item.attempted,
            "measured_at": _iso_utc(item.measured_at),
            "duration_ms": item.duration_ms,
        }
        for item in run.results
    ]

    drift_list = [
        {
            "event_id": ev.event_id,
            "baseline_snapshot_id": ev.baseline_snapshot_id,
            "current_snapshot_id": ev.current_snapshot_id,
            "change_type": ev.change_type,
            "provider_identity_id": ev.provider_identity_id,
            "username": ev.username,
            "provider_role_id": ev.provider_role_id,
            "role_name": ev.role_name,
            "provider_group_id": ev.provider_group_id,
            "group_name": ev.group_name,
            "assignment_source": ev.assignment_source,
            "role_path": list(ev.role_path) if ev.role_path is not None else None,
            "detected_at": _iso_utc(ev.detected_at),
        }
        for ev in drift_events
    ]

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": _iso_utc(export_time),
        "project": {
            "name": "AccessProof",
            "version": __version__,
            "sanitized": True,
        },
        "run": {
            "run_id": run.run_id,
            "snapshot_id": run.snapshot_id,
            "started_at": _iso_utc(run.started_at),
            "finished_at": _iso_utc(run.finished_at),
            "resource_url": run.resource_url,
            "policy_version": run.policy_version,
            "policy_digest": run.policy_digest,
            "status": run.status,
            "passed": run.passed,
            "all_cases_attempted": run.all_cases_attempted,
            "expected_case_count": run.expected_case_count,
            "recorded_case_count": run.recorded_case_count,
            "issues": [
                {"identity": issue.identity, "kind": issue.kind} for issue in run.issues
            ],
        },
        "summary": {
            "total_results": len(run.results),
            "matches": allowed_matches + denied_matches + anonymous_matches,
            "allowed_matches": allowed_matches,
            "denied_matches": denied_matches,
            "anonymous_matches": anonymous_matches,
            "unexpected_allow": unexpected_allow,
            "unexpected_deny": unexpected_deny,
            "errors": error_count,
            "finding_count": len(findings),
            "findings_by_severity": findings_by_severity,
            "findings_by_type": findings_by_type,
            "drift_event_count": len(drift_events),
        },
        "snapshot": snapshot_block,
        "findings": findings_list,
        "results": results_list,
        "drift_events": drift_list,
    }


def export_audit_report_json(
    repo: AuditRepository,
    run_id: str,
    *,
    generated_at: datetime | None = None,
) -> str:
    """Serialize one audit run, its findings, results and drift events as sanitized JSON."""
    document = build_audit_report_dict(repo, run_id, generated_at=generated_at)
    serialized = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    assert_secret_free_export(serialized)
    return serialized


def export_findings_csv(repo: AuditRepository, run_id: str) -> str:
    """Serialize findings for one audit run as RFC 4180 formula-safe CSV."""
    run, _snapshot, findings, _drift = _load_run_bundle(repo, run_id)
    cases_by_id = _case_lookup(run)

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(FINDINGS_CSV_COLUMNS)

    for finding in findings:
        linked_case = (
            cases_by_id.get(finding.authorization_result_id)
            if finding.authorization_result_id is not None
            else None
        )
        row_values = (
            finding.run_id,
            finding.finding_id,
            finding.severity,
            finding.finding_type,
            finding.identity,
            finding.provider_identity_id,
            finding.operation_id,
            linked_case.case.operation.method if linked_case else None,
            linked_case.case.operation.path if linked_case else None,
            linked_case.case.expected if linked_case else None,
            linked_case.observed if linked_case else None,
            linked_case.verdict if linked_case else None,
            linked_case.evidence if linked_case else None,
            linked_case.http_status if linked_case else None,
            finding.summary,
            finding.explanation,
            finding.evidence_reference,
            finding.snapshot_id,
            _iso_utc(finding.created_at),
        )
        writer.writerow([sanitize_csv_cell(value) for value in row_values])

    output = buffer.getvalue()
    assert_secret_free_export(output)
    return output


def export_results_csv(repo: AuditRepository, run_id: str) -> str:
    """Serialize all recorded authorization case results for one run as formula-safe CSV."""
    run, _snapshot, _findings, _drift = _load_run_bundle(repo, run_id)

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(RESULTS_CSV_COLUMNS)

    for item in run.results:
        row_values = (
            run.run_id,
            item.sequence_index,
            item.case.identity,
            item.case.identity_id,
            item.case.operation.id,
            item.case.operation.method,
            item.case.operation.path,
            item.case.policy_version,
            item.case.expected,
            item.observed,
            item.verdict,
            item.evidence,
            item.http_status,
            item.attempted,
            _iso_utc(item.measured_at),
            item.duration_ms,
        )
        writer.writerow([sanitize_csv_cell(value) for value in row_values])

    output = buffer.getvalue()
    assert_secret_free_export(output)
    return output
