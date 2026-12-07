"""Pydantic schemas for Milestone 4: AI Auto-Fix Studio endpoints."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class DiffLineItem(BaseModel):
    type: str  # context | remove | add
    old_line: Optional[int] = None
    new_line: Optional[int] = None
    content: str


class DiffStats(BaseModel):
    lines_added: int
    lines_removed: int
    lines_unchanged: int


class AutoFixGenerateRequest(BaseModel):
    original_html_override: Optional[str] = Field(default=None, max_length=300000)
    target_snippet_override: Optional[str] = Field(default=None, max_length=50000)


class AutoFixDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")


class AutoFixValidateRequest(BaseModel):
    full_html_override: Optional[str] = Field(default=None, max_length=300000)


class AutoFixRescanRequest(BaseModel):
    patch_id: Optional[str] = None


class AutoFixPatchResponse(BaseModel):
    patch_id: str
    scan_id: str
    finding_id: str
    gigw_clause_code: Optional[str] = None
    clause_citation: str
    model_name: str
    original_snippet: str
    patched_snippet: str
    original_full_html_path: Optional[str] = None
    has_full_html_patch: bool = False
    diff_unified: str = ""
    diff_lines: List[DiffLineItem] = Field(default_factory=list)
    diff_stats: DiffStats
    explanation: str
    expected_improvement: str = ""
    summary_points: List[str] = Field(default_factory=list)
    safeguard_status: str
    safeguard_warnings: List[str] = Field(default_factory=list)
    validation_status: str
    validation_outcome: Optional[str] = None
    validation_details: str = ""
    manual_verification_required: bool
    approval_status: str
    applied: bool
    verified_after_apply: bool
    resolved_issue: bool
    approved_at: Optional[str] = None
    rejected_at: Optional[str] = None
    applied_at: Optional[str] = None
    validated_at: Optional[str] = None
    created_at: Optional[str] = None


class AutoFixListResponse(BaseModel):
    scan_id: str
    total: int
    items: List[AutoFixPatchResponse]


class AutoFixRescanResponse(BaseModel):
    original_scan_id: str
    remediated_scan_id: str
    target_url: str
    before_automated_score: Optional[float] = None
    after_automated_score: Optional[float] = None
    before_failed_count: int
    after_failed_count: int
    checks_passed_count: int
    checks_manual_required_count: int
    certification_notice: str
