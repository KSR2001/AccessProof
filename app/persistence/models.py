"""SQLAlchemy 2.0 ORM schema for AccessProof durable audit and snapshot persistence."""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.persistence.engine import UTCDateTime


class Base(DeclarativeBase):
    """Declarative base for all AccessProof persistence tables."""


class SchemaMetadataRow(Base):
    """Key-value metadata tracking local schema initialization version."""

    __tablename__ = "schema_metadata"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(128), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class IdentitySnapshotRow(Base):
    """Timestamped normalized identity provider inventory snapshot."""

    __tablename__ = "identity_snapshots"
    __table_args__ = (
        CheckConstraint("length(id) > 0", name="ck_identity_snapshots_id_nonempty"),
        CheckConstraint("length(provider) > 0", name="ck_identity_snapshots_provider_nonempty"),
        CheckConstraint("length(realm) > 0", name="ck_identity_snapshots_realm_nonempty"),
        CheckConstraint(
            "status IN ('complete', 'incomplete')",
            name="ck_identity_snapshots_status",
        ),
        CheckConstraint(
            "error_category IS NULL OR error_category IN "
            "('authentication', 'forbidden', 'unavailable', 'invalid_response', 'inconsistent')",
            name="ck_identity_snapshots_error_category",
        ),
        CheckConstraint(
            "(status = 'complete' AND error_category IS NULL) OR "
            "(status = 'incomplete' AND error_category IS NOT NULL)",
            name="ck_identity_snapshots_status_error_consistency",
        ),
        CheckConstraint(
            "identity_count >= 0 AND role_count >= 0 "
            "AND group_count >= 0 AND assignment_count >= 0",
            name="ck_identity_snapshots_nonnegative_counts",
        ),
        CheckConstraint(
            "status != 'incomplete' OR "
            "(identity_count = 0 AND role_count = 0 AND group_count = 0 AND assignment_count = 0)",
            name="ck_identity_snapshots_incomplete_zero_counts",
        ),
        Index("ix_identity_snapshots_provider_realm_captured", "provider", "realm", "captured_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    realm: Mapped[str] = mapped_column(String(128), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    identity_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    role_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    group_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    assignment_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    identities: Mapped[list["SnapshotIdentityRow"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", passive_deletes=True
    )
    roles: Mapped[list["SnapshotRoleRow"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", passive_deletes=True
    )
    groups: Mapped[list["SnapshotGroupRow"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", passive_deletes=True
    )
    memberships: Mapped[list["SnapshotMembershipRow"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", passive_deletes=True
    )
    assignments: Mapped[list["SnapshotAssignmentRow"]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", passive_deletes=True
    )
    # Never allow ORM deletion to silently nullify audit_runs.snapshot_id; enforce DB RESTRICT.
    audit_runs: Mapped[list["AuditRunRow"]] = relationship(
        back_populates="snapshot", passive_deletes="all"
    )


class SnapshotIdentityRow(Base):
    """Normalized identity recorded within one snapshot (excludes profile PII and secrets)."""

    __tablename__ = "snapshot_identities"
    __table_args__ = (
        CheckConstraint("length(provider_identity_id) > 0", name="ck_snapshot_identities_pid"),
        CheckConstraint("length(username) > 0", name="ck_snapshot_identities_username"),
        UniqueConstraint(
            "snapshot_id", "provider_identity_id", name="uq_snapshot_identities_provider_id"
        ),
        UniqueConstraint("snapshot_id", "username", name="uq_snapshot_identities_username"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    provider_identity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    direct_role_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    snapshot: Mapped[IdentitySnapshotRow] = relationship(back_populates="identities")


class SnapshotRoleRow(Base):
    """Normalized realm role catalog entry recorded within one snapshot."""

    __tablename__ = "snapshot_roles"
    __table_args__ = (
        CheckConstraint("length(provider_role_id) > 0", name="ck_snapshot_roles_pid"),
        CheckConstraint("length(name) > 0", name="ck_snapshot_roles_name"),
        UniqueConstraint("snapshot_id", "provider_role_id", name="uq_snapshot_roles_provider_id"),
        UniqueConstraint("snapshot_id", "name", name="uq_snapshot_roles_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    provider_role_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    composite_role_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    snapshot: Mapped[IdentitySnapshotRow] = relationship(back_populates="roles")


class SnapshotGroupRow(Base):
    """Normalized group hierarchy entry recorded within one snapshot."""

    __tablename__ = "snapshot_groups"
    __table_args__ = (
        CheckConstraint("length(provider_group_id) > 0", name="ck_snapshot_groups_pid"),
        CheckConstraint("length(name) > 0", name="ck_snapshot_groups_name"),
        CheckConstraint("length(path) > 0", name="ck_snapshot_groups_path"),
        CheckConstraint(
            "parent_group_id IS NULL OR parent_group_id != provider_group_id",
            name="ck_snapshot_groups_no_self_parent",
        ),
        UniqueConstraint("snapshot_id", "provider_group_id", name="uq_snapshot_groups_provider_id"),
        UniqueConstraint("snapshot_id", "path", name="uq_snapshot_groups_path"),
        ForeignKeyConstraint(
            ["snapshot_id", "parent_group_id"],
            ["snapshot_groups.snapshot_id", "snapshot_groups.provider_group_id"],
            ondelete="CASCADE",
            name="fk_snapshot_groups_parent",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    provider_group_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    path: Mapped[str] = mapped_column(String(256), nullable=False)
    parent_group_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    direct_role_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    snapshot: Mapped[IdentitySnapshotRow] = relationship(back_populates="groups")


class SnapshotMembershipRow(Base):
    """Direct user-to-group membership within one snapshot."""

    __tablename__ = "snapshot_memberships"
    __table_args__ = (
        UniqueConstraint(
            "snapshot_id",
            "provider_identity_id",
            "provider_group_id",
            name="uq_snapshot_memberships_pair",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "provider_identity_id"],
            ["snapshot_identities.snapshot_id", "snapshot_identities.provider_identity_id"],
            ondelete="CASCADE",
            name="fk_snapshot_memberships_identity",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "provider_group_id"],
            ["snapshot_groups.snapshot_id", "snapshot_groups.provider_group_id"],
            ondelete="CASCADE",
            name="fk_snapshot_memberships_group",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    provider_identity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_group_id: Mapped[str] = mapped_column(String(128), nullable=False)

    snapshot: Mapped[IdentitySnapshotRow] = relationship(back_populates="memberships")


class SnapshotAssignmentRow(Base):
    """Direct and inherited role assignment provenance recorded within one snapshot."""

    __tablename__ = "snapshot_assignments"
    __table_args__ = (
        CheckConstraint(
            "source IN ('direct', 'group', 'composite')",
            name="ck_snapshot_assignments_source",
        ),
        CheckConstraint(
            "(membership_group_id IS NULL AND source_group_id IS NULL) OR "
            "(membership_group_id IS NOT NULL AND source_group_id IS NOT NULL)",
            name="ck_snapshot_assignments_group_pair",
        ),
        CheckConstraint(
            "source != 'direct' OR (membership_group_id IS NULL AND source_group_id IS NULL)",
            name="ck_snapshot_assignments_direct_no_group",
        ),
        CheckConstraint(
            "source != 'group' OR "
            "(membership_group_id IS NOT NULL AND source_group_id IS NOT NULL)",
            name="ck_snapshot_assignments_group_requires_groups",
        ),
        CheckConstraint("length(provenance_key) = 64", name="ck_snapshot_assignments_key_length"),
        UniqueConstraint(
            "snapshot_id",
            "provider_identity_id",
            "provenance_key",
            name="uq_snapshot_assignments_provenance",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "provider_identity_id"],
            ["snapshot_identities.snapshot_id", "snapshot_identities.provider_identity_id"],
            ondelete="CASCADE",
            name="fk_snapshot_assignments_identity",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "provider_role_id"],
            ["snapshot_roles.snapshot_id", "snapshot_roles.provider_role_id"],
            ondelete="CASCADE",
            name="fk_snapshot_assignments_role",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "membership_group_id"],
            ["snapshot_groups.snapshot_id", "snapshot_groups.provider_group_id"],
            ondelete="CASCADE",
            name="fk_snapshot_assignments_membership_group",
        ),
        ForeignKeyConstraint(
            ["snapshot_id", "source_group_id"],
            ["snapshot_groups.snapshot_id", "snapshot_groups.provider_group_id"],
            ondelete="CASCADE",
            name="fk_snapshot_assignments_source_group",
        ),
        Index(
            "ix_snapshot_assignments_identity_role",
            "snapshot_id",
            "provider_identity_id",
            "provider_role_id",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    provider_identity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_role_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    membership_group_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_group_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    role_path_json: Mapped[str] = mapped_column(Text, nullable=False)
    provenance_key: Mapped[str] = mapped_column(String(64), nullable=False)

    snapshot: Mapped[IdentitySnapshotRow] = relationship(back_populates="assignments")


class AuditRunRow(Base):
    """Durable record of one authorization audit execution and its completion state."""

    __tablename__ = "audit_runs"
    __table_args__ = (
        CheckConstraint("length(run_id) > 0", name="ck_audit_runs_id_nonempty"),
        CheckConstraint("length(policy_version) > 0", name="ck_audit_runs_policy_version"),
        CheckConstraint("length(policy_digest) = 64", name="ck_audit_runs_policy_digest_length"),
        CheckConstraint(
            "status IN ('in_progress', 'completed', 'incomplete', 'failed')",
            name="ck_audit_runs_status",
        ),
        CheckConstraint("expected_case_count > 0", name="ck_audit_runs_expected_positive"),
        CheckConstraint(
            "recorded_case_count >= 0 AND recorded_case_count <= expected_case_count",
            name="ck_audit_runs_recorded_bounds",
        ),
        CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name="ck_audit_runs_chronology",
        ),
        CheckConstraint(
            "status != 'in_progress' OR (finished_at IS NULL AND passed = 0 "
            "AND all_cases_attempted = 0)",
            name="ck_audit_runs_in_progress_invariants",
        ),
        CheckConstraint(
            "status = 'in_progress' OR finished_at IS NOT NULL",
            name="ck_audit_runs_finalized_requires_finish_time",
        ),
        # Incomplete, in-progress and failed runs can never be persisted as passed.
        CheckConstraint(
            "passed = 0 OR (status = 'completed' AND all_cases_attempted = 1 "
            "AND recorded_case_count = expected_case_count)",
            name="ck_audit_runs_passed_requires_complete",
        ),
        CheckConstraint(
            "status != 'completed' OR (all_cases_attempted = 1 "
            "AND recorded_case_count = expected_case_count)",
            name="ck_audit_runs_completed_requires_all_cases",
        ),
        Index("ix_audit_runs_started_at", "started_at"),
        Index("ix_audit_runs_snapshot_id", "snapshot_id"),
    )

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="RESTRICT"), nullable=True
    )
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    resource_url: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    all_cases_attempted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expected_case_count: Mapped[int] = mapped_column(Integer, nullable=False, default=48)
    recorded_case_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    snapshot: Mapped[IdentitySnapshotRow | None] = relationship(back_populates="audit_runs")
    results: Mapped[list["AuthorizationResultRow"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AuthorizationResultRow.sequence_index",
    )
    issues: Mapped[list["AuditRunIssueRow"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", passive_deletes=True
    )
    findings: Mapped[list["FindingRow"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", passive_deletes=True
    )


class AuditRunIssueRow(Base):
    """Sanitized session or logout cleanup issue attached to an audit run."""

    __tablename__ = "audit_run_issues"
    __table_args__ = (
        CheckConstraint("length(identity) > 0", name="ck_audit_run_issues_identity"),
        CheckConstraint(
            "kind IN ('session_failed', 'cleanup_failed')",
            name="ck_audit_run_issues_kind",
        ),
        UniqueConstraint("run_id", "identity", "kind", name="uq_audit_run_issues_identity_kind"),
        Index("ix_audit_run_issues_run_id", "run_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.run_id", ondelete="CASCADE"), nullable=False
    )
    identity: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)

    run: Mapped[AuditRunRow] = relationship(back_populates="issues")


class AuthorizationResultRow(Base):
    """One measured or explicitly unexecuted authorization test case with allowlisted evidence."""

    __tablename__ = "authorization_results"
    __table_args__ = (
        CheckConstraint("sequence_index >= 0 AND sequence_index < 48", name="ck_auth_res_seq"),
        CheckConstraint("length(identity) > 0", name="ck_auth_res_identity"),
        CheckConstraint(
            "(identity = 'anonymous' AND provider_identity_id IS NULL) OR "
            "(identity != 'anonymous' AND provider_identity_id IS NOT NULL "
            "AND length(provider_identity_id) > 0)",
            name="ck_auth_res_identity_id_consistency",
        ),
        CheckConstraint("http_method IN ('GET', 'POST')", name="ck_auth_res_method"),
        CheckConstraint("expected IN ('allow', 'deny')", name="ck_auth_res_expected"),
        CheckConstraint(
            "observed IN ('allowed', 'denied', 'anonymous_rejected', 'authentication_failed', "
            "'infrastructure_error', 'unexpected_response', 'not_executed')",
            name="ck_auth_res_observed",
        ),
        CheckConstraint(
            "verdict IN ('match', 'unexpected_allow', 'unexpected_deny', 'error')",
            name="ck_auth_res_verdict",
        ),
        CheckConstraint(
            "evidence IN ('success_contract', 'authorization_denial', 'anonymous_rejection', "
            "'api_authentication_failed', 'timeout', 'transport_error', 'server_error', "
            "'unexpected_status', 'invalid_response', 'response_too_large', "
            "'credential_missing', 'authentication_failed', 'identity_mismatch')",
            name="ck_auth_res_evidence",
        ),
        CheckConstraint(
            "http_status IS NULL OR (http_status >= 100 AND http_status <= 599)",
            name="ck_auth_res_http_status",
        ),
        CheckConstraint("duration_ms >= 0.0", name="ck_auth_res_duration_nonnegative"),
        # Database-level security invariant: unexecuted, auth failure and infrastructure errors
        # can never be recorded as matching denials or allows.
        CheckConstraint(
            "observed != 'not_executed' OR "
            "(attempted = 0 AND http_status IS NULL AND verdict = 'error')",
            name="ck_auth_res_not_executed_invariants",
        ),
        CheckConstraint(
            "observed NOT IN "
            "('authentication_failed', 'infrastructure_error', 'unexpected_response') "
            "OR verdict = 'error'",
            name="ck_auth_res_errors_cannot_match",
        ),
        UniqueConstraint("run_id", "identity", "operation_id", name="uq_auth_res_case"),
        UniqueConstraint("run_id", "sequence_index", name="uq_auth_res_sequence"),
        Index("ix_authorization_results_run_verdict", "run_id", "verdict"),
        Index("ix_authorization_results_identity_op", "identity", "operation_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.run_id", ondelete="CASCADE"), nullable=False
    )
    sequence_index: Mapped[int] = mapped_column(Integer, nullable=False)
    identity: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_identity_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    operation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    http_method: Mapped[str] = mapped_column(String(8), nullable=False)
    resource_path: Mapped[str] = mapped_column(String(256), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    expected: Mapped[str] = mapped_column(String(8), nullable=False)
    observed: Mapped[str] = mapped_column(String(32), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence: Mapped[str] = mapped_column(String(32), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attempted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    measured_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)

    run: Mapped[AuditRunRow] = relationship(back_populates="results")
    findings: Mapped[list["FindingRow"]] = relationship(
        back_populates="authorization_result", cascade="all, delete-orphan", passive_deletes=True
    )


class FindingRow(Base):
    """Durable security finding linked to an audit run and optional result/snapshot evidence."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("length(id) > 0", name="ck_findings_id_nonempty"),
        CheckConstraint("length(identity) > 0", name="ck_findings_identity_nonempty"),
        CheckConstraint("length(summary) > 0", name="ck_findings_summary_nonempty"),
        CheckConstraint("length(explanation) > 0", name="ck_findings_explanation_nonempty"),
        CheckConstraint("length(evidence_reference) > 0", name="ck_findings_evidence_ref_nonempty"),
        CheckConstraint(
            "finding_type IN ('unexpected_allow', 'unexpected_deny', 'authentication_error', "
            "'infrastructure_error', 'unexpected_response', 'not_executed', 'session_issue')",
            name="ck_findings_type",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_findings_severity",
        ),
        Index("ix_findings_run_type", "run_id", "finding_type"),
        Index("ix_findings_result_id", "authorization_result_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.run_id", ondelete="CASCADE"), nullable=False
    )
    authorization_result_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("authorization_results.id", ondelete="CASCADE"), nullable=True
    )
    snapshot_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="RESTRICT"), nullable=True
    )
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    identity: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_identity_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(String(256), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)

    run: Mapped[AuditRunRow] = relationship(back_populates="findings")
    authorization_result: Mapped[AuthorizationResultRow | None] = relationship(
        back_populates="findings"
    )


class DriftEventRow(Base):
    """Durable permission or identity drift event comparing two complete snapshots."""

    __tablename__ = "drift_events"
    __table_args__ = (
        CheckConstraint("length(id) > 0", name="ck_drift_events_id_nonempty"),
        CheckConstraint(
            "baseline_snapshot_id != current_snapshot_id",
            name="ck_drift_events_distinct_snapshots",
        ),
        CheckConstraint(
            "change_type IN ('assignment_added', 'assignment_removed', 'membership_added', "
            "'membership_removed', 'identity_added', 'identity_removed', "
            "'identity_enabled_changed', 'role_added', 'role_removed', "
            "'group_added', 'group_removed')",
            name="ck_drift_events_change_type",
        ),
        CheckConstraint(
            "assignment_source IS NULL OR assignment_source IN ('direct', 'group', 'composite')",
            name="ck_drift_events_assignment_source",
        ),
        Index("ix_drift_events_snapshots", "baseline_snapshot_id", "current_snapshot_id"),
        Index("ix_drift_events_detected_at", "detected_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    baseline_snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="RESTRICT"), nullable=False
    )
    current_snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identity_snapshots.id", ondelete="RESTRICT"), nullable=False
    )
    change_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_identity_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider_role_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    role_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider_group_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    group_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    assignment_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    role_path_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
