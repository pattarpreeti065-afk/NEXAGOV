"""FastAPI routes for starting and retrieving deterministic GIGW 3.0 website assessments."""

from __future__ import annotations

import json
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlmodel import Session, select

from app.core.database import get_session
from app.models.compliance import CheckClassification, IssueSeverity, ScanFinding, ScanRun
from app.schemas.assessments import (
    AssessmentCreateRequest,
    AssessmentDetailResponse,
    AssessmentFindingItem,
    AssessmentListResponse,
    AssessmentRunSummary,
    AssessmentSummaryMetrics,
    CitizenLabProfileResponse,
    HtmlAssessmentCreateRequest,
)
from app.services.audit_engine import (
    execute_and_persist_assessment_sqlmodel,
    execute_and_persist_html_assessment_sqlmodel,
)
from app.services.audit_fetcher import UrlValidationError
from app.services.pdf_report_service import (
    assemble_pdf_report_data_sqlmodel,
    generate_assessment_pdf_bytes,
)
from app.services.verification_service import get_citizen_lab_profile_sqlmodel

router = APIRouter(prefix="/api/v1", tags=["Website Assessments"])


def _safe_json_dict(raw: Optional[str]) -> dict:
    try:
        parsed = json.loads(raw or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _safe_json_list(raw: Optional[str]) -> List[str]:
    try:
        parsed = json.loads(raw or "[]")
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except Exception:
        return []


def _to_run_summary(scan: ScanRun) -> AssessmentRunSummary:
    status_val = scan.status.value if hasattr(scan.status, "value") else str(scan.status)
    return AssessmentRunSummary(
        scan_id=scan.id,
        target_url=scan.target_url,
        final_url=scan.final_url,
        status=status_val,
        http_status=scan.http_status,
        fetch_duration_ms=scan.fetch_duration_ms,
        error_message=scan.error_message,
        certification_notice=scan.certification_notice,
        summary=AssessmentSummaryMetrics(
            automated_score=scan.automated_score,
            checks_passed_count=scan.checks_passed_count,
            checks_failed_count=scan.checks_failed_count,
            checks_manual_required_count=scan.checks_manual_required_count,
            checks_not_tested_count=scan.checks_not_tested_count,
            automated_checks_total=scan.automated_checks_total,
            partial_checks_count=scan.partial_checks_count,
            manual_checks_count=scan.manual_checks_count,
        ),
        created_at=scan.created_at.isoformat(),
        completed_at=scan.completed_at.isoformat() if scan.completed_at else None,
    )


def _to_finding_item(row: ScanFinding) -> AssessmentFindingItem:
    sev_val = row.severity.value if hasattr(row.severity, "value") else str(row.severity)
    cls_val = (
        row.check_classification.value
        if hasattr(row.check_classification, "value")
        else str(row.check_classification)
    )
    v_val = (
        row.verification_status.value
        if hasattr(row.verification_status, "value")
        else str(row.verification_status)
    )
    return AssessmentFindingItem(
        finding_id=row.id,
        gigw_clause_code=row.gigw_clause_code,
        clause_citation=row.clause_citation,
        wcag_reference=row.wcag_reference,
        risks_addressed=_safe_json_list(row.risks_addressed_json),
        title=row.title,
        category=row.category,
        check_outcome=row.check_outcome,
        severity=sev_val,
        priority=row.priority,
        check_classification=cls_val,
        verification_method=row.verification_method,
        verification_status=v_val,
        issue_description=row.issue_description,
        selector_or_snippet=row.selector_or_snippet,
        evidence=row.evidence,
        impact_summary=row.impact_summary,
        suggested_remediation=row.suggested_remediation,
        confidence=row.confidence,
        limitations=row.limitations,
    )


@router.post(
    "/assessments",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def start_assessment(
    payload: AssessmentCreateRequest,
    session: Session = Depends(get_session),
) -> AssessmentDetailResponse:
    """Start a deterministic GIGW 3.0 assessment for a public website URL."""
    try:
        scan, findings = execute_and_persist_assessment_sqlmodel(
            session,
            payload.url,
            check_links=payload.check_links,
            include_manual_clauses=payload.include_manual_clauses,
        )
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{exc}",
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"{exc}",
        ) from exc

    base = _to_run_summary(scan)
    return AssessmentDetailResponse(
        **base.model_dump(),
        page_metadata=_safe_json_dict(scan.page_metadata_json),
        findings_total=len(findings),
        findings=[_to_finding_item(f) for f in findings],
    )


@router.post(
    "/assessments/html",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def start_html_assessment(
    payload: HtmlAssessmentCreateRequest,
    session: Session = Depends(get_session),
) -> AssessmentDetailResponse:
    """Execute deterministic GIGW 3.0 audit on an uploaded HTML document and persist results."""
    scan, findings = execute_and_persist_html_assessment_sqlmodel(
        session,
        payload.html_content,
        payload.filename_label,
        include_manual_clauses=payload.include_manual_clauses,
    )
    base = _to_run_summary(scan)
    return AssessmentDetailResponse(
        **base.model_dump(),
        page_metadata=_safe_json_dict(scan.page_metadata_json),
        findings_total=len(findings),
        findings=[_to_finding_item(f) for f in findings],
    )


@router.get(
    "/assessments/{scan_id}/citizen-lab",
    response_model=CitizenLabProfileResponse,
)
def get_assessment_citizen_lab(
    scan_id: str,
    session: Session = Depends(get_session),
) -> CitizenLabProfileResponse:
    """Return real deterministic Citizen Experience Lab profile mapping for an assessment."""
    try:
        profile = get_citizen_lab_profile_sqlmodel(session, scan_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    return CitizenLabProfileResponse(**profile)


@router.get("/assessments/{scan_id}/pdf")
def download_assessment_pdf_report(
    scan_id: str,
    verification_id: Optional[str] = Query(default=None),
    session: Session = Depends(get_session),
) -> Response:
    """Download the complete 17-section Preliminary GIGW 3.0 Assessment & Verification PDF report."""
    try:
        report_data = assemble_pdf_report_data_sqlmodel(
            session, scan_id, verification_id=verification_id
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    pdf_bytes = generate_assessment_pdf_bytes(report_data)
    safe_ref = re.sub(r"[^A-Za-z0-9._-]", "_", report_data["report_id"])
    filename = f"nexagov-gigw-report-{safe_ref}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/assessments", response_model=AssessmentListResponse)
def list_assessments(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> AssessmentListResponse:
    """List persisted website assessments ordered from newest to oldest."""
    rows = list(session.exec(select(ScanRun)).all())
    rows.sort(key=lambda r: r.created_at, reverse=True)
    total = len(rows)
    page_rows = rows[offset : offset + limit]
    return AssessmentListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[_to_run_summary(r) for r in page_rows],
    )


@router.get("/assessments/{scan_id}", response_model=AssessmentDetailResponse)
def get_assessment_detail(
    scan_id: str,
    outcome: Optional[str] = Query(
        default=None,
        description="Filter: passed, failed, manual_verification_required, or not_tested",
    ),
    severity: Optional[IssueSeverity] = Query(default=None),
    classification: Optional[CheckClassification] = Query(default=None),
    chapter: Optional[str] = Query(default=None, description="5.1, 5.2, 5.3, or 5.4"),
    session: Session = Depends(get_session),
) -> AssessmentDetailResponse:
    """Retrieve detailed deterministic audit results and evidence for an assessment."""
    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{scan_id}' not found.",
        )

    findings = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
    )
    if outcome:
        findings = [f for f in findings if f.check_outcome == outcome.strip()]
    if severity:
        findings = [f for f in findings if f.severity == severity]
    if classification:
        findings = [f for f in findings if f.check_classification == classification]
    if chapter:
        prefix = f"{chapter.strip()}."
        findings = [
            f
            for f in findings
            if f.gigw_clause_code and f.gigw_clause_code.startswith(prefix)
        ]

    base = _to_run_summary(scan)
    return AssessmentDetailResponse(
        **base.model_dump(),
        page_metadata=_safe_json_dict(scan.page_metadata_json),
        findings_total=len(findings),
        findings=[_to_finding_item(f) for f in findings],
    )
