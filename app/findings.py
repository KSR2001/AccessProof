"""Security findings classification engine with reproducible evidence links (Phase 14).

This module is intentionally browser-free so it runs inside the accessproof-app container
without Playwright while turning persisted authorization outcomes and identity snapshots
into clear, deterministic, secret-free security findings.
"""

from __future__ import annotations

from datetime import UTC, datetime

from app.inventory import Inventory
from app.persistence import (
    AuditRepository,
    FindingInput,
    FindingType,
    Severity,
    StoredAuditRun,
    StoredCaseResult,
    StoredFinding,
    StoredRunIssue,
    StoredSnapshot,
)

# Operations where unauthorized access exposes admin settings or state-changing actions.
_CRITICAL_OPERATIONS = frozenset({"admin.read", "hr.write", "finance.write", "it.deploy"})

SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


class FindingsError(ValueError):
    """Raised when security findings cannot be generated or persisted safely."""


def _ensure_utc(value: datetime | None, fallback: datetime | None) -> datetime:
    candidate = value if value is not None else (fallback or datetime.now(UTC))
    if candidate.tzinfo is None or candidate.utcoffset() is None:
        raise FindingsError("Findings timestamp must be timezone-aware UTC")
    return candidate.astimezone(UTC)


def _format_identity_provenance(
    inventory: Inventory, provider_identity_id: str | None, snapshot_id: str
) -> str:
    """Summarize factual role assignments from the linked snapshot without inferring policy."""
    if provider_identity_id is None:
        return ""
    identity = next((u for u in inventory.identities if u.id == provider_identity_id), None)
    if identity is None:
        return (
            f" Snapshot {snapshot_id[:8]} does not contain provider identity "
            f"{provider_identity_id}."
        )
    role_names = {r.id: r.name for r in inventory.roles}
    group_names = {g.id: g.name for g in inventory.groups}
    if not identity.assignments:
        return (
            f" In linked snapshot {snapshot_id[:8]}, {identity.username} has no configured "
            "realm role assignments."
        )

    parts: list[str] = []
    for grant in identity.assignments:
        role_name = role_names.get(grant.role_id, grant.role_id)
        if grant.source == "direct":
            parts.append(f"{role_name} (direct)")
        elif grant.source == "group":
            grp_id = grant.source_group_id or grant.membership_group_id
            grp_name = group_names.get(grp_id, grp_id) if grp_id else "group"
            parts.append(f"{role_name} (group: {grp_name})")
        else:
            chain = " -> ".join(role_names.get(step, step) for step in grant.role_path)
            parts.append(f"{role_name} (composite: {chain})")

    summary = ", ".join(parts)
    if len(summary) > 800:
        summary = summary[:797] + "..."
    return f" Configured assignments in snapshot {snapshot_id[:8]}: {summary}."


def _case_evidence_reference(run_id: str, result: StoredCaseResult) -> str:
    ref = (
        f"run:{run_id}/case:{result.sequence_index:02d}:"
        f"{result.case.identity}:{result.case.operation.id}"
    )
    return ref[:128]


def _issue_evidence_reference(run_id: str, issue: StoredRunIssue) -> str:
    ref = f"run:{run_id}/issue:{issue.identity}:{issue.kind}"
    return ref[:128]


def _classify_case_finding(
    run: StoredAuditRun,
    result: StoredCaseResult,
    *,
    snapshot: StoredSnapshot | None,
    timestamp: datetime,
) -> FindingInput | None:
    if result.verdict == "match":
        return None

    identity = result.case.identity
    op = result.case.operation
    status_label = (
        f"HTTP {result.http_status}" if result.http_status is not None else "no HTTP status"
    )
    linked_snapshot_id = (
        snapshot.snapshot_id
        if snapshot is not None and snapshot.status == "complete"
        else None
    )
    provenance_note = (
        _format_identity_provenance(
            snapshot.inventory, result.case.identity_id, snapshot.snapshot_id
        )
        if snapshot is not None
        and snapshot.status == "complete"
        and snapshot.inventory is not None
        and identity != "anonymous"
        else ""
    )

    finding_type: FindingType
    severity: Severity
    summary: str
    explanation: str

    if result.verdict == "unexpected_allow":
        finding_type = "unexpected_allow"
        if identity == "anonymous" or op.id in _CRITICAL_OPERATIONS:
            severity = "critical"
        else:
            severity = "high"

        if identity == "anonymous":
            summary = f"Unauthenticated access permitted for {op.id} ({op.method} {op.path})"
            explanation = (
                f"Expected policy requires deny for anonymous requests to {op.id} "
                f"({op.method} {op.path}), but the resource API returned {status_label} "
                f"(observed: {result.observed}, evidence: {result.evidence}) without any "
                "authenticated identity or token. This indicates missing or misconfigured "
                "authentication enforcement on the protected endpoint."
            )
        else:
            summary = f"Excessive access: {identity} permitted for {op.id} ({op.method} {op.path})"
            explanation = (
                f"Expected policy requires deny for {identity} on {op.id} "
                f"({op.method} {op.path}), but the resource API permitted the request "
                f"with {status_label} (observed: {result.observed}, evidence: {result.evidence})."
                f"{provenance_note} This discrepancy indicates either an excessive IAM role "
                "assignment in the identity provider or an overly permissive authorization rule "
                "in the resource API."
            )

    elif result.verdict == "unexpected_deny":
        finding_type = "unexpected_deny"
        severity = "medium"
        summary = f"Incorrect denial: {identity} denied for {op.id} ({op.method} {op.path})"
        explanation = (
            f"Expected policy requires allow for {identity} on {op.id} "
            f"({op.method} {op.path}), but the resource API denied the request with "
            f"{status_label} (observed: {result.observed}, evidence: {result.evidence})."
            f"{provenance_note} This indicates a missing required role assignment or an "
            "overly restrictive authorization check in the resource API."
        )

    elif result.observed == "authentication_failed":
        finding_type = "authentication_error"
        severity = "high"
        summary = f"Authentication error: {identity} rejected on {op.id} ({op.method} {op.path})"
        explanation = (
            f"Test case for {identity} on {op.id} ({op.method} {op.path}, expected: "
            f"{result.case.expected}) failed authentication with {status_label} "
            f"(evidence: {result.evidence}). Authentication failures are kept distinct "
            "and are never counted as valid authorization denials."
        )

    elif result.observed == "infrastructure_error":
        finding_type = "infrastructure_error"
        severity = "high"
        summary = f"Infrastructure error testing {identity} on {op.id} ({result.evidence})"
        explanation = (
            f"Test case for {identity} on {op.id} ({op.method} {op.path}, expected: "
            f"{result.case.expected}) was inconclusive due to an infrastructure failure "
            f"({status_label}, evidence: {result.evidence}). Timeouts, transport failures "
            "and 5xx server errors are never treated as successful access denials."
        )

    elif result.observed == "unexpected_response":
        finding_type = "unexpected_response"
        severity = "medium"
        summary = f"Unexpected API response testing {identity} on {op.id} ({result.evidence})"
        explanation = (
            f"Test case for {identity} on {op.id} ({op.method} {op.path}, expected: "
            f"{result.case.expected}) returned a non-conforming response ({status_label}, "
            f"evidence: {result.evidence}). The authorization decision could not be verified."
        )

    else:
        finding_type = "not_executed"
        severity = "medium"
        summary = f"Test case not executed: {identity} on {op.id} ({result.evidence})"
        explanation = (
            f"Test case for {identity} on {op.id} ({op.method} {op.path}, expected: "
            f"{result.case.expected}) was not executed (evidence: {result.evidence}). "
            "Incomplete execution leaves authorization coverage unverified and cannot pass."
        )

    return FindingInput(
        authorization_result_id=result.id,
        snapshot_id=linked_snapshot_id,
        finding_type=finding_type,
        severity=severity,
        identity=identity,
        provider_identity_id=result.case.identity_id,
        operation_id=op.id,
        summary=summary[:256],
        explanation=explanation[:4000],
        evidence_reference=_case_evidence_reference(run.run_id, result),
        created_at=timestamp,
    )


def _classify_issue_finding(
    run: StoredAuditRun,
    issue: StoredRunIssue,
    *,
    snapshot: StoredSnapshot | None,
    timestamp: datetime,
) -> FindingInput:
    linked_snapshot_id = (
        snapshot.snapshot_id
        if snapshot is not None and snapshot.status == "complete"
        else None
    )
    if issue.kind == "session_failed":
        severity: Severity = "high"
        summary = f"Synthetic login session failed for {issue.identity}"
        explanation = (
            f"AccessProof could not establish a verified OIDC PKCE session for synthetic "
            f"identity {issue.identity}. Its protected API cases could not be executed and "
            "the audit run is marked incomplete/failed rather than passing."
        )
    else:
        severity = "low"
        summary = f"Post-audit session logout cleanup failed for {issue.identity}"
        explanation = (
            f"Measured authorization cases for {issue.identity} were recorded, but the "
            "post-test OIDC logout cleanup request failed. The session remains bounded by "
            "Keycloak's short token expiration, and the run is flagged for visibility."
        )

    return FindingInput(
        authorization_result_id=None,
        snapshot_id=linked_snapshot_id,
        finding_type="session_issue",
        severity=severity,
        identity=issue.identity,
        provider_identity_id=None,
        operation_id=None,
        summary=summary[:256],
        explanation=explanation[:4000],
        evidence_reference=_issue_evidence_reference(run.run_id, issue),
        created_at=timestamp,
    )


def generate_findings(
    run: StoredAuditRun,
    snapshot: StoredSnapshot | None = None,
    *,
    created_at: datetime | None = None,
) -> tuple[FindingInput, ...]:
    """Derive deterministic, sanitized security findings from one stored audit run.

    Passing baseline runs (where all expected decisions match and no session issues occurred)
    produce an empty tuple. Discrepancies, authentication failures, infrastructure errors,
    unexecuted cases and session issues each produce explicit findings with reproducible
    evidence references.
    """
    timestamp = _ensure_utc(created_at, run.finished_at or run.started_at)
    findings: list[FindingInput] = []

    for result in sorted(run.results, key=lambda item: item.sequence_index):
        finding = _classify_case_finding(run, result, snapshot=snapshot, timestamp=timestamp)
        if finding is not None:
            findings.append(finding)

    for issue in sorted(run.issues, key=lambda item: (item.identity, item.kind)):
        findings.append(_classify_issue_finding(run, issue, snapshot=snapshot, timestamp=timestamp))

    return tuple(findings)


def _sort_findings(findings: tuple[StoredFinding, ...]) -> tuple[StoredFinding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity, 99),
                f.finding_type,
                f.identity,
                f.operation_id or "",
                f.finding_id,
            ),
        )
    )


def generate_and_save_findings(
    repo: AuditRepository,
    run_id: str,
    *,
    created_at: datetime | None = None,
) -> tuple[StoredFinding, ...]:
    """Generate and idempotently persist findings for one stored audit run."""
    run = repo.get_audit_run(run_id)
    if run is None:
        raise FindingsError("Audit run does not exist in local storage")

    existing = repo.list_findings(run_id)
    if existing:
        return _sort_findings(existing)

    snapshot = repo.get_snapshot(run.snapshot_id) if run.snapshot_id is not None else None
    derived = generate_findings(run, snapshot, created_at=created_at)
    if not derived:
        return ()
    return _sort_findings(repo.save_findings(run_id, derived))
