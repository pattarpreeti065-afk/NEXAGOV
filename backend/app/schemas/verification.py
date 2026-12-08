"""Pydantic schemas for Milestone 5: Verification, Before/After Comparison, and Dashboard Overview."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class VerificationRunRequest(BaseModel):
    rescan_id: Optional[str] = None
    patch_ids: Optional[List[str]] = None


class VerificationFindingComparison(BaseModel):
    gigw_clause_code: Optional[str] = None
    clause_citation: str = ""
    title: str = ""
    check_classification: str = "manual"
    verification_status: str
    regression_type: Optional[str] = None
    before_outcome: str = ""
    after_outcome: str = ""
    before_evidence: Optional[str] = None
    after_evidence: Optional[str] = None
    selector_or_snippet: Optional[str] = None
    patch_ids: List[str] = Field(default_factory=list)
    reason: str = ""


class VerificationDetailResponse(BaseModel):
    verification_id: str
    original_scan_id: str
    rescan_id: str
    certificate_id: str
    target_url: str
    patch_ids: List[str] = Field(default_factory=list)
    comparison_scope_note: str = ""
    before_automated_score: Optional[float] = None
    after_automated_score: Optional[float] = None
    before_passed_count: int
    after_passed_count: int
    before_failed_count: int
    after_failed_count: int
    before_manual_count: int
    after_manual_count: int
    before_not_tested_count: int
    after_not_tested_count: int
    resolved_count: int
    still_failing_count: int
    manual_required_count: int
    not_tested_count: int
    validation_not_possible_count: int
    regressions_count: int
    verification_status: str
    resolved_findings: List[VerificationFindingComparison] = Field(default_factory=list)
    unresolved_findings: List[VerificationFindingComparison] = Field(default_factory=list)
    regressions: List[VerificationFindingComparison] = Field(default_factory=list)
    manual_items: List[VerificationFindingComparison] = Field(default_factory=list)
    not_tested_items: List[VerificationFindingComparison] = Field(default_factory=list)
    all_comparisons: List[VerificationFindingComparison] = Field(default_factory=list)
    score_explanation: str = ""
    certification_disclaimer: str = ""
    original_snapshot_sha256: Optional[str] = None
    corrected_html_sha256: Optional[str] = None
    created_at: str


class VerificationHistoryResponse(BaseModel):
    total: int
    items: List[VerificationDetailResponse] = Field(default_factory=list)


class ManualAttestationRequest(BaseModel):
    gigw_clause_code: str = Field(..., min_length=3, max_length=32)
    status: str = Field(default="verified", pattern="^(pending|verified|failed|not_applicable)$")
    reviewer_name: str = Field(..., min_length=2, max_length=120)
    notes: str = Field(default="", max_length=2000)


class ManualAttestationResponse(BaseModel):
    id: str
    scan_id: str
    gigw_clause_code: str
    status: str
    reviewer_name: str
    notes: str


class DashboardRecentScanItem(BaseModel):
    scan_id: str
    target_url: str
    source_type: str
    automated_score: Optional[float] = None
    checks_passed_count: int
    checks_failed_count: int
    checks_manual_required_count: int
    created_at: str


class DashboardChapterStat(BaseModel):
    label: str
    passed: int
    failed: int
    manual: int


class DashboardLanguageCheck(BaseModel):
    clause_code: str
    title: str
    outcome: str
    evidence: Optional[str] = None


class DashboardOverviewResponse(BaseModel):
    assessments_count: int
    websites_scanned_count: int = 0
    total_runs_count: int
    average_automated_score: Optional[float] = None
    total_passed_checks: int
    total_failed_checks: int
    critical_findings_count: int = 0
    high_findings_count: int = 0
    total_manual_required: int
    verifications_count: int
    verified_resolved_count: int = 0
    approved_patches_count: int = 0
    ai_analyses_count: int = 0
    chapter_breakdown: List[DashboardChapterStat] = Field(default_factory=list)
    language_checks: List[DashboardLanguageCheck] = Field(default_factory=list)
    latest_verification: Optional[VerificationDetailResponse] = None
    recent_scans: List[DashboardRecentScanItem] = Field(default_factory=list)
    certification_disclaimer: str
