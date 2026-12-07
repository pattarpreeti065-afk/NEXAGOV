"""Pydantic schemas for Milestone 3: RAG evidence, Gemini analysis, citizen prioritization, and chat."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class VerifiedGigwReference(BaseModel):
    clause_code: str
    title: str
    citation: str
    source_page: Optional[int] = None
    wcag_reference: Optional[str] = None
    requirement_text: str = ""
    gov_org_action: str = ""
    developer_action: str = ""
    evaluator_action: str = ""
    match_kind: str = "exact"  # exact | semantic_related


class PriorityScoreBreakdown(BaseModel):
    accessibility_impact: float
    citizen_reach: float
    severity_weight: float
    gigw_importance: float
    service_blocking: float


class CitizenImpactPriorityItem(BaseModel):
    finding_id: str
    scan_id: str
    gigw_clause_code: Optional[str] = None
    clause_citation: str
    title: str
    category: str
    check_outcome: str
    check_classification: str
    deterministic_severity: str
    deterministic_priority: str
    priority_rank: int
    priority_score: float
    priority_tier: str
    blocks_essential_service: bool
    affected_citizen_groups: List[str] = Field(default_factory=list)
    score_breakdown: PriorityScoreBreakdown
    priority_explanation: str


class AssessmentPrioritizationResponse(BaseModel):
    scan_id: str
    target_url: str
    total_prioritized: int
    certification_notice: str
    priorities: List[CitizenImpactPriorityItem]


class FindingAiAnalysisResponse(BaseModel):
    finding_id: str
    scan_id: str
    gigw_clause_code: Optional[str] = None
    model_name: str
    is_ai_generated: bool = True
    deterministic_outcome: str
    deterministic_severity: str
    check_classification: str
    plain_language_explanation: str
    why_this_matters: str
    who_is_affected: str
    recommended_correction: str
    relevant_gigw_references: List[VerifiedGigwReference] = Field(default_factory=list)
    rag_provenance: Dict[str, Any] = Field(default_factory=dict)
    manual_verification_required: bool
    manual_verification_note: str
    certification_disclaimer: str


class FindingRagEvidenceResponse(BaseModel):
    scan_id: str
    finding_id: str
    gigw_clause_code: Optional[str] = None
    retrieval_mode: str
    explicit_references: Dict[str, List[str]]
    unsupported_clauses: List[str] = Field(default_factory=list)
    exact_matches: List[Dict[str, Any]] = Field(default_factory=list)
    semantic_related: List[Dict[str, Any]] = Field(default_factory=list)


class AiAnalyzeAssessmentRequest(BaseModel):
    finding_ids: Optional[List[str]] = None
    max_findings: int = Field(default=5, ge=1, le=20)
    force: bool = False


class AiAnalyzeAssessmentResponse(BaseModel):
    scan_id: str
    target_url: str
    analyzed_count: int
    prioritized_findings_count: int
    certification_notice: str
    analyses: List[FindingAiAnalysisResponse]
    priorities: List[CitizenImpactPriorityItem]


class AssessmentChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    session_id: Optional[str] = None
    scan_id: Optional[str] = None


class AssessmentChatResponse(BaseModel):
    session_id: str
    scan_id: Optional[str] = None
    message_id: str
    model_name: str
    is_ai_generated: bool = True
    reply: str
    cited_clauses: List[VerifiedGigwReference] = Field(default_factory=list)
    exact_matches: List[Dict[str, Any]] = Field(default_factory=list)
    semantic_related: List[Dict[str, Any]] = Field(default_factory=list)
    unsupported_clauses: List[str] = Field(default_factory=list)
    certification_disclaimer: str


class ChatHistoryMessageItem(BaseModel):
    id: str
    role: str
    content: str
    cited_clauses: List[VerifiedGigwReference] = Field(default_factory=list)
    created_at: str


class AssessmentChatHistoryResponse(BaseModel):
    scan_id: Optional[str] = None
    session_id: Optional[str] = None
    messages: List[ChatHistoryMessageItem] = Field(default_factory=list)
