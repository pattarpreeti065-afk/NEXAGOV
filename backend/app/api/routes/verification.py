"""FastAPI routes for Milestone 5: Verification, Before/After Comparison, and Reports."""

from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlmodel import Session

from app.core.database import get_session
from app.schemas.verification import (
    DashboardOverviewResponse,
    ManualAttestationRequest,
    ManualAttestationResponse,
    VerificationDetailResponse,
    VerificationHistoryResponse,
    VerificationRunRequest,
)
from app.services.pdf_report_service import (
    assemble_pdf_report_data_sqlmodel,
    generate_assessment_pdf_bytes,
)
from app.services.verification_service import (
    attest_manual_clause_sqlmodel,
    build_verification_report_html,
    get_dashboard_overview_sqlmodel,
    get_verification_sqlmodel,
    list_verification_history_sqlmodel,
    run_verification_sqlmodel,
)

router = APIRouter(prefix="/api/v1", tags=["Verification & Reports"])


@router.post(
    "/assessments/{scan_id}/verify",
    response_model=VerificationDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def run_verification_for_assessment(
    scan_id: str,
    payload: Optional[VerificationRunRequest] = None,
    session: Session = Depends(get_session),
) -> VerificationDetailResponse:
    """Compare original snapshot against approved patches or linked re-scan and detect regressions."""
    req = payload or VerificationRunRequest()
    try:
        result = run_verification_sqlmodel(
            session,
            scan_id,
            rescan_id=req.rescan_id,
            patch_ids=req.patch_ids,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return VerificationDetailResponse(**result)


@router.get(
    "/assessments/{scan_id}/verifications",
    response_model=VerificationHistoryResponse,
)
def list_assessment_verifications(
    scan_id: str,
    session: Session = Depends(get_session),
) -> VerificationHistoryResponse:
    """List verification history for a specific assessment."""
    items = list_verification_history_sqlmodel(session, original_scan_id=scan_id)
    return VerificationHistoryResponse(
        total=len(items),
        items=[VerificationDetailResponse(**item) for item in items],
    )


@router.get("/verifications", response_model=VerificationHistoryResponse)
def list_all_verifications(
    original_scan_id: Optional[str] = Query(default=None),
    session: Session = Depends(get_session),
) -> VerificationHistoryResponse:
    """List persisted verification runs across assessments."""
    items = list_verification_history_sqlmodel(
        session, original_scan_id=original_scan_id
    )
    return VerificationHistoryResponse(
        total=len(items),
        items=[VerificationDetailResponse(**item) for item in items],
    )


@router.get(
    "/verifications/{verification_id}",
    response_model=VerificationDetailResponse,
)
def get_verification_detail(
    verification_id: str,
    session: Session = Depends(get_session),
) -> VerificationDetailResponse:
    """Retrieve complete before/after comparison, resolved/unresolved items, and regressions."""
    try:
        item = get_verification_sqlmodel(session, verification_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    return VerificationDetailResponse(**item)


@router.get("/verifications/{verification_id}/report")
def export_verification_report(
    verification_id: str,
    session: Session = Depends(get_session),
) -> Response:
    """Export auditable before/after verification HTML report (never claims official certification)."""
    try:
        item = get_verification_sqlmodel(session, verification_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    html_report = build_verification_report_html(item)
    safe_ref = re.sub(r"[^A-Za-z0-9._-]", "_", item["certificate_id"])
    filename = f"nexagov-verification-report-{safe_ref}.html"
    return Response(
        content=html_report,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/verifications/{verification_id}/pdf")
def export_verification_pdf(
    verification_id: str,
    session: Session = Depends(get_session),
) -> Response:
    """Export the 17-section PDF Assessment & Verification report anchored to a VerificationRun."""
    try:
        item = get_verification_sqlmodel(session, verification_id)
        report_data = assemble_pdf_report_data_sqlmodel(
            session, item["original_scan_id"], verification_id=verification_id
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    pdf_bytes = generate_assessment_pdf_bytes(report_data)
    safe_ref = re.sub(r"[^A-Za-z0-9._-]", "_", item["certificate_id"])
    filename = f"nexagov-verification-report-{safe_ref}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(
    "/assessments/{scan_id}/attestations",
    response_model=ManualAttestationResponse,
    status_code=status.HTTP_201_CREATED,
)
def record_manual_attestation(
    scan_id: str,
    payload: ManualAttestationRequest,
    session: Session = Depends(get_session),
) -> ManualAttestationResponse:
    """Record explicit human WIM / evaluator verification attestation for a manual GIGW clause."""
    try:
        att = attest_manual_clause_sqlmodel(
            session,
            scan_id,
            payload.gigw_clause_code,
            status=payload.status,
            reviewer_name=payload.reviewer_name,
            notes=payload.notes,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return ManualAttestationResponse(**att)


@router.get("/dashboard/overview", response_model=DashboardOverviewResponse)
def get_dashboard_overview(
    session: Session = Depends(get_session),
) -> DashboardOverviewResponse:
    """Return real aggregated governance overview metrics from persisted scans & verifications."""
    overview = get_dashboard_overview_sqlmodel(session)
    return DashboardOverviewResponse(**overview)
