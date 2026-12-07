"""Pydantic schemas for GIGW 3.0 rules, risk factors, and clause-aware RAG retrieval."""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class GigwRiskResponse(BaseModel):
    risk_code: str
    category: str
    description: str
    source_page: Optional[int] = None


class GigwClauseSummary(BaseModel):
    clause_code: str
    chapter: str
    section_name: str
    title: str
    statement: str
    wcag_reference: Optional[str] = None
    risks_addressed: List[str] = Field(default_factory=list)
    verification_type: str
    auto_check_key: Optional[str] = None
    mandatory_level: str
    source_page: Optional[int] = None
    citation: str


class GigwClauseDetail(GigwClauseSummary):
    requirement_text: str
    benefits: str
    gov_org_action: str
    developer_action: str
    evaluator_action: str
    linked_risks: List[GigwRiskResponse] = Field(default_factory=list)


class GigwRulesListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: List[GigwClauseSummary]


class ManualPdfInfo(BaseModel):
    present: bool
    path: str
    page_count: Optional[int] = None
    file_size_bytes: Optional[int] = None


class GigwRulesSummaryResponse(BaseModel):
    standard: str
    total_clauses: int
    total_risks: int
    clauses_embedded: int
    by_chapter: Dict[str, int]
    by_classification: Dict[str, int]
    risks_by_category: Dict[str, int]
    manual_pdf: ManualPdfInfo


class RagSearchResultItem(BaseModel):
    clause_code: str
    chapter: str
    section_name: str
    title: str
    statement: str
    requirement_text: str
    gov_org_action: str = ""
    developer_action: str
    evaluator_action: str = ""
    wcag_reference: Optional[str] = None
    verification_type: str
    source_page: Optional[int] = None
    citation: str
    score: float
    match_kind: str = "exact"
    match_reasons: List[str]
    risks_addressed: List[GigwRiskResponse]


class RagSearchResponse(BaseModel):
    query: str
    retrieval_mode: str
    explicit_references: Dict[str, List[str]]
    unsupported_clauses: List[str] = Field(default_factory=list)
    exact_matches: List[RagSearchResultItem] = Field(default_factory=list)
    semantic_related: List[RagSearchResultItem] = Field(default_factory=list)
    total_matches: int
    results: List[RagSearchResultItem]


class RagIngestRequest(BaseModel):
    force_refresh: bool = False
    generate_embeddings: bool = True


class RagIngestResponse(BaseModel):
    risks_seeded: int
    clauses_seeded: int
    embeddings_status: str
    embeddings_reason: str
    clauses_total: int
    clauses_embedded: int
