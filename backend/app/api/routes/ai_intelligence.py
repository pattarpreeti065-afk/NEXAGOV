"""FastAPI routes for Milestone 3: Evidence-based RAG, Gemini analysis, Citizen-Impact Prioritization, and NEXA AI Chat."""

from __future__ import annotations

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlmodel import Session, select

from app.core.database import get_session
from app.models.compliance import (
    ChatMessage,
    ChatSession,
    FindingAiAnalysis,
    ScanFinding,
    ScanRun,
)
from app.schemas.ai_intelligence import (
    AiAnalyzeAssessmentRequest,
    AiAnalyzeAssessmentResponse,
    AssessmentChatHistoryResponse,
    AssessmentChatRequest,
    AssessmentChatResponse,
    AssessmentPrioritizationResponse,
    ChatHistoryMessageItem,
    CitizenImpactPriorityItem,
    FindingAiAnalysisResponse,
    FindingRagEvidenceResponse,
)
from app.services.ai_intelligence_service import (
    GeminiServiceError,
    analyze_assessment_sqlmodel,
    chat_about_assessment_sqlmodel,
)
from app.services.prioritization_service import compute_and_persist_priorities_sqlmodel
from app.services.rag_service import retrieve_evidence_for_finding

router = APIRouter(prefix="/api/v1", tags=["AI Intelligence & RAG"])


def _safe_json_list(raw: Optional[str]) -> list:
    try:
        parsed = json.loads(raw or "[]")
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _safe_json_dict(raw: Optional[str]) -> dict:
    try:
        parsed = json.loads(raw or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


@router.get(
    "/assessments/{scan_id}/prioritization",
    response_model=AssessmentPrioritizationResponse,
)
def get_assessment_prioritization(
    scan_id: str,
    include_manual: bool = Query(
        default=False,
        description="Include pure manual clauses awaiting verification alongside failed and partially automated findings",
    ),
    session: Session = Depends(get_session),
) -> AssessmentPrioritizationResponse:
    """Compute and return transparent citizen-impact priority ranking for an assessment."""
    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{scan_id}' not found.",
        )

    ranked = compute_and_persist_priorities_sqlmodel(
        session, scan_id, include_manual_only=include_manual
    )
    return AssessmentPrioritizationResponse(
        scan_id=scan.id,
        target_url=scan.target_url,
        total_prioritized=len(ranked),
        certification_notice=scan.certification_notice,
        priorities=[CitizenImpactPriorityItem(**item) for item in ranked],
    )


@router.get(
    "/assessments/{scan_id}/findings/{finding_id}/rag",
    response_model=FindingRagEvidenceResponse,
)
def get_finding_rag_evidence(
    scan_id: str,
    finding_id: str,
    top_k: int = Query(default=5, ge=1, le=15),
    session: Session = Depends(get_session),
) -> FindingRagEvidenceResponse:
    """Retrieve exact and semantically related GIGW 3.0 clauses for an audit finding."""
    finding = session.exec(
        select(ScanFinding)
        .where(ScanFinding.id == finding_id)
        .where(ScanFinding.scan_id == scan_id)
    ).first()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found under assessment '{scan_id}'.",
        )

    rag_result = retrieve_evidence_for_finding(session, finding, top_k=top_k)
    return FindingRagEvidenceResponse(
        scan_id=scan_id,
        finding_id=finding_id,
        gigw_clause_code=finding.gigw_clause_code,
        retrieval_mode=rag_result["retrieval_mode"],
        explicit_references=rag_result["explicit_references"],
        unsupported_clauses=rag_result["unsupported_clauses"],
        exact_matches=rag_result["exact_matches"],
        semantic_related=rag_result["semantic_related"],
    )


@router.post(
    "/assessments/{scan_id}/ai-analyze",
    response_model=AiAnalyzeAssessmentResponse,
)
def ai_analyze_assessment(
    scan_id: str,
    payload: Optional[AiAnalyzeAssessmentRequest] = None,
    session: Session = Depends(get_session),
) -> AiAnalyzeAssessmentResponse:
    """Run Gemini + Clause-Aware RAG analysis on top prioritized failed/partial findings."""
    req = payload or AiAnalyzeAssessmentRequest()
    try:
        result = analyze_assessment_sqlmodel(
            session,
            scan_id,
            finding_ids=req.finding_ids,
            max_findings=req.max_findings,
            force=req.force,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except GeminiServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    return AiAnalyzeAssessmentResponse(
        scan_id=result["scan_id"],
        target_url=result["target_url"],
        analyzed_count=result["analyzed_count"],
        prioritized_findings_count=result["prioritized_findings_count"],
        certification_notice=result["certification_notice"],
        analyses=[FindingAiAnalysisResponse(**a) for a in result["analyses"]],
        priorities=[CitizenImpactPriorityItem(**p) for p in result["priorities"]],
    )


@router.get(
    "/assessments/{scan_id}/findings/{finding_id}/ai-analysis",
    response_model=FindingAiAnalysisResponse,
)
def get_finding_ai_analysis(
    scan_id: str,
    finding_id: str,
    generate_if_missing: bool = Query(default=False),
    session: Session = Depends(get_session),
) -> FindingAiAnalysisResponse:
    """Fetch persisted Gemini + RAG explanation for a finding, optionally generating on demand."""
    finding = session.exec(
        select(ScanFinding)
        .where(ScanFinding.id == finding_id)
        .where(ScanFinding.scan_id == scan_id)
    ).first()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found under assessment '{scan_id}'.",
        )

    existing = session.exec(
        select(FindingAiAnalysis).where(FindingAiAnalysis.finding_id == finding_id)
    ).first()

    if existing:
        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        cls_val = (
            finding.check_classification.value
            if hasattr(finding.check_classification, "value")
            else str(finding.check_classification)
        )
        return FindingAiAnalysisResponse(
            finding_id=existing.finding_id,
            scan_id=existing.scan_id,
            gigw_clause_code=existing.gigw_clause_code,
            model_name=existing.model_name,
            is_ai_generated=existing.is_ai_generated,
            deterministic_outcome=finding.check_outcome,
            deterministic_severity=sev,
            check_classification=cls_val,
            plain_language_explanation=existing.plain_language_explanation,
            why_this_matters=existing.why_this_matters,
            who_is_affected=existing.who_is_affected,
            recommended_correction=existing.recommended_correction,
            relevant_gigw_references=_safe_json_list(existing.relevant_gigw_references_json),
            rag_provenance=_safe_json_dict(existing.rag_provenance_json),
            manual_verification_required=existing.manual_verification_required,
            manual_verification_note=existing.manual_verification_note,
            certification_disclaimer=existing.certification_disclaimer,
        )

    if not generate_if_missing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"No AI analysis persisted yet for finding '{finding_id}'. "
                "Call POST /api/v1/assessments/{scan_id}/ai-analyze or pass ?generate_if_missing=true."
            ),
        )

    try:
        res = analyze_assessment_sqlmodel(
            session, scan_id, finding_ids=[finding_id], max_findings=1
        )
    except GeminiServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    if not res["analyses"]:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate AI analysis for finding.",
        )
    return FindingAiAnalysisResponse(**res["analyses"][0])


@router.post(
    "/assessments/{scan_id}/chat",
    response_model=AssessmentChatResponse,
)
def chat_with_assessment(
    scan_id: str,
    payload: AssessmentChatRequest,
    session: Session = Depends(get_session),
) -> AssessmentChatResponse:
    """Assessment-grounded NEXA AI Assistant chat with persisted history & RAG citations."""
    try:
        res = chat_about_assessment_sqlmodel(
            session,
            payload.message.strip(),
            scan_id=scan_id,
            session_id=payload.session_id,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except GeminiServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    return AssessmentChatResponse(**res)


@router.get(
    "/assessments/{scan_id}/chat",
    response_model=AssessmentChatHistoryResponse,
)
def get_assessment_chat_history(
    scan_id: str,
    session_id: Optional[str] = Query(default=None),
    session: Session = Depends(get_session),
) -> AssessmentChatHistoryResponse:
    """Return persisted NEXA AI Assistant chat history for an assessment."""
    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{scan_id}' not found.",
        )

    chat_sess: Optional[ChatSession] = None
    if session_id:
        chat_sess = session.exec(
            select(ChatSession)
            .where(ChatSession.id == session_id)
            .where(ChatSession.scan_id == scan_id)
        ).first()
    else:
        sessions = list(
            session.exec(select(ChatSession).where(ChatSession.scan_id == scan_id)).all()
        )
        if sessions:
            sessions.sort(key=lambda s: s.created_at, reverse=True)
            chat_sess = sessions[0]

    if not chat_sess:
        return AssessmentChatHistoryResponse(scan_id=scan_id, session_id=None, messages=[])

    msgs = list(
        session.exec(
            select(ChatMessage)
            .where(ChatMessage.session_id == chat_sess.id)
            .order_by(ChatMessage.created_at)
        ).all()
    )
    items: List[ChatHistoryMessageItem] = [
        ChatHistoryMessageItem(
            id=m.id,
            role=m.role,
            content=m.content,
            cited_clauses=_safe_json_list(m.cited_clauses_json),
            created_at=m.created_at.isoformat(),
        )
        for m in msgs
    ]
    return AssessmentChatHistoryResponse(
        scan_id=scan_id,
        session_id=chat_sess.id,
        messages=items,
    )


@router.post("/ai/chat", response_model=AssessmentChatResponse)
def general_rag_chat(
    payload: AssessmentChatRequest,
    session: Session = Depends(get_session),
) -> AssessmentChatResponse:
    """General or optional-scan RAG-grounded NEXA AI Assistant endpoint."""
    try:
        res = chat_about_assessment_sqlmodel(
            session,
            payload.message.strip(),
            scan_id=payload.scan_id,
            session_id=payload.session_id,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except GeminiServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    return AssessmentChatResponse(**res)
