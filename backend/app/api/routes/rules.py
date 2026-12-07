"""FastAPI routes for authoritative GIGW 3.0 rules catalog and clause-aware RAG retrieval."""

from __future__ import annotations

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlmodel import Session, select

from app.core.database import get_session
from app.models.compliance import CheckClassification, GigwClause, GigwRisk
from app.schemas.rules import (
    GigwClauseDetail,
    GigwClauseSummary,
    GigwRiskResponse,
    GigwRulesListResponse,
    GigwRulesSummaryResponse,
    ManualPdfInfo,
    RagIngestRequest,
    RagIngestResponse,
    RagSearchResponse,
)
from app.services.gigw_catalog import inspect_manual_pdf, seed_catalog_sqlmodel
from app.services.rag_service import format_citation, ingest_embeddings, search_clauses

router = APIRouter(prefix="/api/v1", tags=["GIGW 3.0 Rules & RAG"])


def _parse_risks(raw_json: Optional[str]) -> List[str]:
    try:
        parsed = json.loads(raw_json or "[]")
        return [str(item) for item in parsed] if isinstance(parsed, list) else []
    except Exception:
        return []


def _to_clause_summary(clause: GigwClause) -> GigwClauseSummary:
    vtype = (
        clause.verification_type.value
        if hasattr(clause.verification_type, "value")
        else str(clause.verification_type)
    )
    return GigwClauseSummary(
        clause_code=clause.clause_code,
        chapter=clause.chapter,
        section_name=clause.section_name,
        title=clause.title,
        statement=clause.statement,
        wcag_reference=clause.wcag_reference,
        risks_addressed=_parse_risks(clause.risks_addressed_json),
        verification_type=vtype,
        auto_check_key=clause.auto_check_key,
        mandatory_level=clause.mandatory_level,
        source_page=clause.source_page,
        citation=format_citation(clause),
    )


def _clause_sort_key(clause: GigwClause) -> tuple[int, ...]:
    parts = []
    for seg in clause.clause_code.split("."):
        try:
            parts.append(int(seg))
        except ValueError:
            parts.append(0)
    return tuple(parts)


@router.get("/rules/summary", response_model=GigwRulesSummaryResponse)
def get_rules_summary(
    session: Session = Depends(get_session),
) -> GigwRulesSummaryResponse:
    """Return authoritative GIGW 3.0 rule counts, classification breakdown, and manual status."""
    clauses = list(session.exec(select(GigwClause)).all())
    risks = list(session.exec(select(GigwRisk)).all())

    by_chapter: dict[str, int] = {}
    by_classification: dict[str, int] = {
        "automated": 0,
        "partially_automated": 0,
        "manual": 0,
    }
    embedded = 0

    for clause in clauses:
        by_chapter[clause.chapter] = by_chapter.get(clause.chapter, 0) + 1
        vtype = (
            clause.verification_type.value
            if hasattr(clause.verification_type, "value")
            else str(clause.verification_type)
        )
        by_classification[vtype] = by_classification.get(vtype, 0) + 1
        if clause.embedding_json:
            embedded += 1

    risks_by_category: dict[str, int] = {}
    for risk in risks:
        risks_by_category[risk.category] = risks_by_category.get(risk.category, 0) + 1

    manual_info = inspect_manual_pdf()
    return GigwRulesSummaryResponse(
        standard="GIGW 3.0 (NIC / MeitY, Government of India)",
        total_clauses=len(clauses),
        total_risks=len(risks),
        clauses_embedded=embedded,
        by_chapter=dict(sorted(by_chapter.items())),
        by_classification=by_classification,
        risks_by_category=risks_by_category,
        manual_pdf=ManualPdfInfo(**manual_info),
    )


@router.get("/rules/risks", response_model=List[GigwRiskResponse])
def list_risks(
    category: Optional[str] = Query(default=None, description="Quality, Accessibility, or Cybersecurity"),
    session: Session = Depends(get_session),
) -> List[GigwRiskResponse]:
    """List official Chapter 4 GIGW 3.0 risk factors (Q1-Q10, A1-A9, S1-S15)."""
    stmt = select(GigwRisk)
    if category:
        stmt = stmt.where(GigwRisk.category == category)
    rows = list(session.exec(stmt).all())
    rows.sort(key=lambda r: (r.risk_code[0], int(r.risk_code[1:]) if r.risk_code[1:].isdigit() else 0))
    return [
        GigwRiskResponse(
            risk_code=r.risk_code,
            category=r.category,
            description=r.description,
            source_page=r.source_page,
        )
        for r in rows
    ]


@router.get("/rules", response_model=GigwRulesListResponse)
def list_rules(
    chapter: Optional[str] = Query(default=None, description="5.1, 5.2, 5.3, or 5.4"),
    verification_type: Optional[CheckClassification] = Query(default=None),
    wcag_reference: Optional[str] = Query(default=None),
    risk_code: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> GigwRulesListResponse:
    """List and filter all seeded GIGW 3.0 compliance rules."""
    clauses = list(session.exec(select(GigwClause)).all())

    if chapter:
        clauses = [c for c in clauses if c.chapter == chapter.strip()]
    if verification_type:
        clauses = [c for c in clauses if c.verification_type == verification_type]
    if wcag_reference:
        needle = wcag_reference.strip().lower()
        clauses = [
            c
            for c in clauses
            if c.wcag_reference and needle in c.wcag_reference.lower()
        ]
    if risk_code:
        rc = risk_code.strip().upper()
        clauses = [c for c in clauses if rc in _parse_risks(c.risks_addressed_json)]
    if q:
        needle = q.strip().lower()
        clauses = [
            c
            for c in clauses
            if needle in c.clause_code.lower()
            or needle in c.title.lower()
            or needle in c.statement.lower()
            or needle in c.search_text.lower()
        ]

    clauses.sort(key=_clause_sort_key)
    total = len(clauses)
    page_items = clauses[offset : offset + limit]
    return GigwRulesListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[_to_clause_summary(c) for c in page_items],
    )


@router.get("/rules/{clause_code}", response_model=GigwClauseDetail)
def get_rule_detail(
    clause_code: str,
    session: Session = Depends(get_session),
) -> GigwClauseDetail:
    """Return full authoritative details and linked risks for a specific GIGW 3.0 clause."""
    clause = session.exec(
        select(GigwClause).where(GigwClause.clause_code == clause_code.strip())
    ).first()
    if not clause:
        raise HTTPException(
            status_code=404,
            detail=f"GIGW 3.0 clause '{clause_code}' not found.",
        )

    risk_codes = _parse_risks(clause.risks_addressed_json)
    risks_map = {
        r.risk_code: r for r in session.exec(select(GigwRisk)).all() if r.risk_code in risk_codes
    }
    linked_risks = [
        GigwRiskResponse(
            risk_code=rc,
            category=risks_map[rc].category,
            description=risks_map[rc].description,
            source_page=risks_map[rc].source_page,
        )
        for rc in risk_codes
        if rc in risks_map
    ]

    summary = _to_clause_summary(clause)
    return GigwClauseDetail(
        **summary.model_dump(),
        requirement_text=clause.requirement_text,
        benefits=clause.benefits,
        gov_org_action=clause.gov_org_action,
        developer_action=clause.developer_action,
        evaluator_action=clause.evaluator_action,
        linked_risks=linked_risks,
    )


@router.get("/rag/search", response_model=RagSearchResponse)
def rag_search(
    q: str = Query(..., min_length=2, max_length=500, description="Query, clause code, or WCAG reference"),
    top_k: int = Query(default=5, ge=1, le=20),
    chapter: Optional[str] = Query(default=None),
    verification_type: Optional[CheckClassification] = Query(default=None),
    session: Session = Depends(get_session),
) -> RagSearchResponse:
    """Run clause-aware RAG search against the seeded GIGW 3.0 rules database."""
    result = search_clauses(
        session,
        q,
        top_k=top_k,
        chapter=chapter,
        verification_type=verification_type,
    )
    return RagSearchResponse(**result)


@router.post("/rag/ingest", response_model=RagIngestResponse)
def rag_ingest(
    payload: Optional[RagIngestRequest] = None,
    session: Session = Depends(get_session),
) -> RagIngestResponse:
    """Seed or refresh the GIGW 3.0 rules catalog and compute Gemini embeddings when configured."""
    req = payload or RagIngestRequest()
    seeded = seed_catalog_sqlmodel(session, force_refresh=req.force_refresh)

    if req.generate_embeddings:
        emb = ingest_embeddings(session, force=req.force_refresh)
    else:
        total_clauses = len(list(session.exec(select(GigwClause.id)).all()))
        emb = {
            "status": "skipped",
            "reason": "Embedding generation disabled by request.",
            "clauses_total": total_clauses,
            "clauses_embedded": 0,
        }

    return RagIngestResponse(
        risks_seeded=seeded["risks_seeded"],
        clauses_seeded=seeded["clauses_seeded"],
        embeddings_status=emb["status"],
        embeddings_reason=emb["reason"],
        clauses_total=emb["clauses_total"],
        clauses_embedded=emb["clauses_embedded"],
    )
