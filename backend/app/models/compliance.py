"""Persistent database models for NEXAGOV GIGW 3.0 compliance tracking."""

from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from uuid import uuid4

from sqlalchemy import Column, Enum as SAEnum
from sqlmodel import Field, SQLModel


def enum_column(enum_cls, *, default=None, index: bool = False):
    return Column(
        SAEnum(
            enum_cls,
            values_callable=lambda members: [m.value for m in members],
            native_enum=False,
        ),
        nullable=False,
        index=index,
        default=default,
    )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid4())


class CheckClassification(str, Enum):
    """Explicit classification required by GIGW 3.0 audit methodology."""

    AUTOMATED = "automated"
    PARTIALLY_AUTOMATED = "partially_automated"
    MANUAL = "manual"


class IssueSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VerificationStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    NON_COMPLIANT = "non_compliant"
    NEEDS_REVIEW = "needs_review"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class GigwRisk(SQLModel, table=True):
    """Official GIGW 3.0 risk factor defined in Chapter 4 (Q1-Q10, A1-A9, S1-S15)."""

    __tablename__ = "gigw_risks"

    id: str = Field(default_factory=new_id, primary_key=True)
    risk_code: str = Field(index=True, unique=True)
    category: str = Field(index=True)
    description: str
    source_page: Optional[int] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now)


class GigwClause(SQLModel, table=True):
    """Authoritative clause extracted from Chapter 5 & Annexure II of GIGW 3.0."""

    __tablename__ = "gigw_clauses"

    id: str = Field(default_factory=new_id, primary_key=True)
    clause_code: str = Field(index=True, unique=True)
    chapter: str = Field(index=True)
    section_name: str = Field(default="", index=True)
    title: str
    statement: str = Field(default="")
    requirement_text: str
    benefits: str = Field(default="")
    gov_org_action: str = Field(default="")
    developer_action: str = Field(default="")
    evaluator_action: str = Field(default="")
    wcag_reference: Optional[str] = Field(default=None, index=True)
    risks_addressed_json: str = Field(default="[]")
    verification_type: CheckClassification = Field(
        default=CheckClassification.MANUAL,
        sa_column=enum_column(CheckClassification, default=CheckClassification.MANUAL, index=True),
    )
    auto_check_key: Optional[str] = Field(default=None, index=True)
    mandatory_level: str = Field(default="Mandatory")
    source_page: Optional[int] = Field(default=None)
    search_text: str = Field(default="")
    embedding_json: Optional[str] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ScanRun(SQLModel, table=True):
    """Represents a single portal URL or archive assessment."""

    __tablename__ = "scan_runs"

    id: str = Field(default_factory=new_id, primary_key=True)
    target_url: str = Field(index=True)
    final_url: Optional[str] = Field(default=None)
    source_type: str = Field(default="url")
    status: ScanStatus = Field(
        default=ScanStatus.QUEUED,
        sa_column=enum_column(ScanStatus, default=ScanStatus.QUEUED, index=True),
    )
    http_status: Optional[int] = Field(default=None)
    fetch_duration_ms: Optional[int] = Field(default=None)
    automated_score: Optional[float] = Field(default=None)
    automated_checks_passed: int = Field(default=0)
    automated_checks_total: int = Field(default=0)
    partial_checks_count: int = Field(default=0)
    manual_checks_count: int = Field(default=0)
    checks_passed_count: int = Field(default=0)
    checks_failed_count: int = Field(default=0)
    checks_manual_required_count: int = Field(default=0)
    checks_not_tested_count: int = Field(default=0)
    certification_notice: str = Field(
        default=(
            "Automated and partial HTML/HTTP diagnostics cannot certify a website as GIGW 3.0 compliant. "
            "Full compliance requires manual WIM attestation and NIC/STQC/CERT-In audit clearance."
        )
    )
    page_metadata_json: str = Field(default="{}")
    snapshot_html_path: Optional[str] = Field(default=None)
    error_message: Optional[str] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now, index=True)
    completed_at: Optional[datetime] = Field(default=None)


class ScanFinding(SQLModel, table=True):
    """Individual compliance check result linked to a ScanRun and official GIGW 3.0 clause."""

    __tablename__ = "scan_findings"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    gigw_clause_code: Optional[str] = Field(default=None, index=True)
    clause_citation: str = Field(default="")
    wcag_reference: Optional[str] = Field(default=None)
    risks_addressed_json: str = Field(default="[]")
    title: str
    category: str = Field(index=True)
    check_outcome: str = Field(default="manual_verification_required", index=True)
    severity: IssueSeverity = Field(
        default=IssueSeverity.MEDIUM,
        sa_column=enum_column(IssueSeverity, default=IssueSeverity.MEDIUM, index=True),
    )
    priority: str = Field(default="P2")
    check_classification: CheckClassification = Field(
        default=CheckClassification.AUTOMATED,
        sa_column=enum_column(CheckClassification, default=CheckClassification.AUTOMATED, index=True),
    )
    verification_method: str = Field(default="automated_deterministic")
    verification_status: VerificationStatus = Field(
        default=VerificationStatus.NEEDS_REVIEW,
        sa_column=enum_column(VerificationStatus, default=VerificationStatus.NEEDS_REVIEW, index=True),
    )
    issue_description: str = Field(default="")
    selector_or_snippet: Optional[str] = Field(default=None)
    evidence: Optional[str] = Field(default=None)
    impact_summary: Optional[str] = Field(default=None)
    suggested_remediation: str = Field(default="")
    confidence: str = Field(default="high")
    limitations: str = Field(default="")
    created_at: datetime = Field(default_factory=utc_now)


class AutoFixPatch(SQLModel, table=True):
    """Code remediation diff generated, safeguarded, validated, and approved against a ScanFinding."""

    __tablename__ = "autofix_patches"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    finding_id: str = Field(foreign_key="scan_findings.id", index=True)
    gigw_clause_code: Optional[str] = Field(default=None, index=True)
    clause_citation: str = Field(default="")
    model_name: str = Field(default="gemini-4-hydrogen")
    original_snippet: str
    patched_snippet: str
    original_full_html_path: Optional[str] = Field(default=None)
    modified_full_html: Optional[str] = Field(default=None)
    diff_unified: str = Field(default="")
    diff_lines_json: str = Field(default="[]")
    explanation: str = Field(default="")
    expected_improvement: str = Field(default="")
    summary_points_json: str = Field(default="[]")
    safeguard_status: str = Field(default="passed")
    safeguard_warnings_json: str = Field(default="[]")
    validation_status: str = Field(default="validation_not_possible", index=True)
    validation_outcome: Optional[str] = Field(default=None)
    validation_details: str = Field(default="")
    manual_verification_required: bool = Field(default=True)
    approval_status: str = Field(default="pending", index=True)
    applied: bool = Field(default=False)
    verified_after_apply: bool = Field(default=False)
    resolved_issue: bool = Field(default=False)
    approved_at: Optional[datetime] = Field(default=None)
    rejected_at: Optional[datetime] = Field(default=None)
    applied_at: Optional[datetime] = Field(default=None)
    validated_at: Optional[datetime] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ManualAttestation(SQLModel, table=True):
    """Auditor sign-off record for Partially Automated and Manual GIGW 3.0 checks."""

    __tablename__ = "manual_attestations"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    gigw_clause_code: str = Field(index=True)
    check_title: str
    check_classification: CheckClassification = Field(
        default=CheckClassification.MANUAL,
        sa_column=enum_column(CheckClassification, default=CheckClassification.MANUAL, index=True),
    )
    status: VerificationStatus = Field(
        default=VerificationStatus.PENDING,
        sa_column=enum_column(VerificationStatus, default=VerificationStatus.PENDING, index=True),
    )
    reviewer_name: Optional[str] = Field(default=None)
    notes: Optional[str] = Field(default=None)
    updated_at: datetime = Field(default_factory=utc_now)


class LabSimulationRun(SQLModel, table=True):
    """Persisted Citizen Experience Lab simulation metrics for a ScanRun."""

    __tablename__ = "lab_simulation_runs"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    mode_id: str = Field(index=True)
    zoom_level: int = Field(default=100)
    measured_summary_json: str = Field(default="{}")
    exported_to_report: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utc_now)


class AuditReport(SQLModel, table=True):
    """Formal GIGW 3.0 verification report and certificate record."""

    __tablename__ = "audit_reports"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    certificate_id: str = Field(index=True, unique=True)
    before_automated_score: Optional[float] = Field(default=None)
    after_automated_score: Optional[float] = Field(default=None)
    automated_passed: int = Field(default=0)
    automated_total: int = Field(default=0)
    manual_verified_count: int = Field(default=0)
    manual_pending_count: int = Field(default=0)
    verification_status: VerificationStatus = Field(
        default=VerificationStatus.PENDING,
        sa_column=enum_column(VerificationStatus, default=VerificationStatus.PENDING, index=True),
    )
    pdf_path: Optional[str] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now)


class ChatSession(SQLModel, table=True):
    """AI Intelligence conversation thread scoped optionally to a ScanRun."""

    __tablename__ = "chat_sessions"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: Optional[str] = Field(default=None, foreign_key="scan_runs.id", index=True)
    title: str = Field(default="GIGW 3.0 Compliance Session")
    created_at: datetime = Field(default_factory=utc_now)


class ChatMessage(SQLModel, table=True):
    """Individual user or Gemini RAG message with exact GIGW clause citations."""

    __tablename__ = "chat_messages"

    id: str = Field(default_factory=new_id, primary_key=True)
    session_id: str = Field(foreign_key="chat_sessions.id", index=True)
    role: str = Field(index=True)
    content: str
    cited_clauses_json: str = Field(default="[]")
    created_at: datetime = Field(default_factory=utc_now)


class FindingAiAnalysis(SQLModel, table=True):
    """Persisted Gemini + RAG grounded explanation for a deterministic ScanFinding."""

    __tablename__ = "finding_ai_analyses"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    finding_id: str = Field(foreign_key="scan_findings.id", index=True, unique=True)
    gigw_clause_code: Optional[str] = Field(default=None, index=True)
    model_name: str = Field(default="gemini-4-hydrogen")
    is_ai_generated: bool = Field(default=True)
    plain_language_explanation: str = Field(default="")
    why_this_matters: str = Field(default="")
    who_is_affected: str = Field(default="")
    recommended_correction: str = Field(default="")
    relevant_gigw_references_json: str = Field(default="[]")
    rag_provenance_json: str = Field(default="{}")
    manual_verification_required: bool = Field(default=True)
    manual_verification_note: str = Field(default="")
    deterministic_outcome: str = Field(default="manual_verification_required")
    certification_disclaimer: str = Field(
        default=(
            "AI-generated explanation grounded in deterministic audit evidence and GIGW 3.0 clauses. "
            "AI analysis does not alter audit outcomes or certify GIGW 3.0 compliance."
        )
    )
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class CitizenImpactPriority(SQLModel, table=True):
    """Transparent citizen-impact prioritization score and ranking separate from deterministic severity."""

    __tablename__ = "citizen_impact_priorities"

    id: str = Field(default_factory=new_id, primary_key=True)
    scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    finding_id: str = Field(foreign_key="scan_findings.id", index=True, unique=True)
    gigw_clause_code: Optional[str] = Field(default=None, index=True)
    deterministic_severity: str = Field(default="medium")
    priority_score: float = Field(default=0.0, index=True)
    priority_rank: int = Field(default=0, index=True)
    priority_tier: str = Field(default="Medium")
    accessibility_impact_score: float = Field(default=0.0)
    citizen_reach_score: float = Field(default=0.0)
    severity_weight_score: float = Field(default=0.0)
    gigw_importance_score: float = Field(default=0.0)
    service_blocking_score: float = Field(default=0.0)
    blocks_essential_service: bool = Field(default=False)
    affected_citizen_groups_json: str = Field(default="[]")
    priority_explanation: str = Field(default="")
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class VerificationRun(SQLModel, table=True):
    """Auditable before/after verification, regression detection, and report record."""

    __tablename__ = "verification_runs"

    id: str = Field(default_factory=new_id, primary_key=True)
    original_scan_id: str = Field(foreign_key="scan_runs.id", index=True)
    rescan_id: str = Field(foreign_key="scan_runs.id", index=True)
    certificate_id: str = Field(index=True, unique=True)
    target_url: str = Field(index=True)
    patch_ids_json: str = Field(default="[]")
    comparison_scope_note: str = Field(default="")
    before_automated_score: Optional[float] = Field(default=None)
    after_automated_score: Optional[float] = Field(default=None)
    before_passed_count: int = Field(default=0)
    after_passed_count: int = Field(default=0)
    before_failed_count: int = Field(default=0)
    after_failed_count: int = Field(default=0)
    before_manual_count: int = Field(default=0)
    after_manual_count: int = Field(default=0)
    before_not_tested_count: int = Field(default=0)
    after_not_tested_count: int = Field(default=0)
    resolved_count: int = Field(default=0)
    still_failing_count: int = Field(default=0)
    manual_required_count: int = Field(default=0)
    not_tested_count: int = Field(default=0)
    validation_not_possible_count: int = Field(default=0)
    regressions_count: int = Field(default=0)
    verification_status: str = Field(default="manual_verification_pending", index=True)
    resolved_findings_json: str = Field(default="[]")
    unresolved_findings_json: str = Field(default="[]")
    regressions_json: str = Field(default="[]")
    manual_items_json: str = Field(default="[]")
    not_tested_items_json: str = Field(default="[]")
    all_comparisons_json: str = Field(default="[]")
    score_explanation: str = Field(default="")
    certification_disclaimer: str = Field(default="")
    original_snapshot_sha256: Optional[str] = Field(default=None)
    corrected_html_sha256: Optional[str] = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now, index=True)


