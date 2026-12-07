"""Pydantic schemas for deterministic website assessment endpoints."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AssessmentCreateRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=500, description="Public http/https website URL")
    check_links: bool = Field(
        default=True,
        description="Whether to probe a bounded sample of page links for broken 4xx/5xx status",
    )
    include_manual_clauses: bool = Field(
        default=True,
        description="Include remaining manual GIGW 3.0 clauses marked as manual_verification_required",
    )


class AssessmentFindingItem(BaseModel):
    finding_id: str
    gigw_clause_code: Optional[str] = None
    clause_citation: str
    wcag_reference: Optional[str] = None
    risks_addressed: List[str] = Field(default_factory=list)
    title: str
    category: str
    check_outcome: str  # passed | failed | manual_verification_required | not_tested
    severity: str
    priority: str
    check_classification: str
    verification_method: str
    verification_status: str
    issue_description: str
    selector_or_snippet: Optional[str] = None
    evidence: Optional[str] = None
    impact_summary: Optional[str] = None
    suggested_remediation: str
    confidence: str
    limitations: str


class AssessmentSummaryMetrics(BaseModel):
    automated_score: Optional[float] = None
    checks_passed_count: int
    checks_failed_count: int
    checks_manual_required_count: int
    checks_not_tested_count: int
    automated_checks_total: int
    partial_checks_count: int
    manual_checks_count: int


class AssessmentRunSummary(BaseModel):
    scan_id: str
    target_url: str
    final_url: Optional[str] = None
    status: str
    http_status: Optional[int] = None
    fetch_duration_ms: Optional[int] = None
    error_message: Optional[str] = None
    certification_notice: str
    summary: AssessmentSummaryMetrics
    created_at: str
    completed_at: Optional[str] = None


class AssessmentListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: List[AssessmentRunSummary]


class AssessmentDetailResponse(AssessmentRunSummary):
    page_metadata: Dict[str, Any] = Field(default_factory=dict)
    findings_total: int
    findings: List[AssessmentFindingItem]


class HtmlAssessmentCreateRequest(BaseModel):
    html_content: str = Field(..., min_length=10, max_length=1000000)
    filename_label: str = Field(default="uploaded-portal.html", min_length=1, max_length=200)
    include_manual_clauses: bool = Field(default=True)


class CitizenLabModeEvaluation(BaseModel):
    mode_id: str
    clauses_checked: List[Optional[str]] = Field(default_factory=list)
    passed_count: int
    failed_count: int
    manual_count: int
    status_label: str
    tone: str
    insight: str


class CitizenLabProfileResponse(BaseModel):
    scan_id: str
    target_url: str
    html_kilobytes: float
    profiles: List[CitizenLabModeEvaluation] = Field(default_factory=list)
    certification_disclaimer: str
