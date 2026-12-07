"""FastAPI routes for Milestone 4: AI Auto-Fix Studio."""

from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlmodel import Session

from app.core.database import get_session
from app.schemas.autofix import (
    AutoFixDecisionRequest,
    AutoFixGenerateRequest,
    AutoFixListResponse,
    AutoFixPatchResponse,
    AutoFixRescanRequest,
    AutoFixRescanResponse,
    AutoFixValidateRequest,
)
from app.services.ai_intelligence_service import GeminiServiceError
from app.services.autofix_service import (
    AutoFixSafeguardError,
    build_downloadable_html_sqlmodel,
    decide_patch_approval_sqlmodel,
    generate_autofix_sqlmodel,
    get_patch_sqlmodel,
    list_patches_for_assessment_sqlmodel,
    rescan_corrected_html_sqlmodel,
    revalidate_patch_sqlmodel,
)

router = APIRouter(prefix="/api/v1", tags=["AI Auto-Fix Studio"])


@router.post(
    "/assessments/{scan_id}/findings/{finding_id}/autofix",
    response_model=AutoFixPatchResponse,
    status_code=status.HTTP_201_CREATED,
)
def generate_autofix(
    scan_id: str,
    finding_id: str,
    payload: Optional[AutoFixGenerateRequest] = None,
    session: Session = Depends(get_session),
) -> AutoFixPatchResponse:
    """Generate a targeted, safeguarded, deterministically validated remediation patch."""
    req = payload or AutoFixGenerateRequest()
    try:
        patch = generate_autofix_sqlmodel(
            session,
            scan_id,
            finding_id,
            original_html_override=req.original_html_override,
            target_snippet_override=req.target_snippet_override,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except AutoFixSafeguardError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.message,
        ) from exc
    except GeminiServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code, detail=exc.message
        ) from exc

    return AutoFixPatchResponse(**patch)


@router.get(
    "/assessments/{scan_id}/autofixes",
    response_model=AutoFixListResponse,
)
def list_assessment_autofixes(
    scan_id: str,
    session: Session = Depends(get_session),
) -> AutoFixListResponse:
    """List persisted Auto-Fix patches for an assessment."""
    items = list_patches_for_assessment_sqlmodel(session, scan_id)
    return AutoFixListResponse(
        scan_id=scan_id,
        total=len(items),
        items=[AutoFixPatchResponse(**item) for item in items],
    )


@router.get("/autofixes/{patch_id}", response_model=AutoFixPatchResponse)
def get_autofix_detail(
    patch_id: str,
    session: Session = Depends(get_session),
) -> AutoFixPatchResponse:
    """Retrieve full diff, validation status, approval status, and GIGW details for a patch."""
    try:
        patch = get_patch_sqlmodel(session, patch_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    return AutoFixPatchResponse(**patch)


@router.post("/autofixes/{patch_id}/decision", response_model=AutoFixPatchResponse)
def approve_or_reject_autofix(
    patch_id: str,
    payload: AutoFixDecisionRequest,
    session: Session = Depends(get_session),
) -> AutoFixPatchResponse:
    """Approve (apply to downloadable copy only) or reject a generated Auto-Fix patch."""
    try:
        patch = decide_patch_approval_sqlmodel(session, patch_id, payload.decision)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except AutoFixSafeguardError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=exc.message
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    return AutoFixPatchResponse(**patch)


@router.post("/autofixes/{patch_id}/validate", response_model=AutoFixPatchResponse)
def validate_autofix(
    patch_id: str,
    payload: Optional[AutoFixValidateRequest] = None,
    session: Session = Depends(get_session),
) -> AutoFixPatchResponse:
    """Re-run the original deterministic audit check against the modified HTML."""
    req = payload or AutoFixValidateRequest()
    try:
        patch = revalidate_patch_sqlmodel(
            session, patch_id, full_html_override=req.full_html_override
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    return AutoFixPatchResponse(**patch)


@router.get("/assessments/{scan_id}/autofix-download")
def download_corrected_html(
    scan_id: str,
    patch_id: Optional[str] = Query(default=None),
    session: Session = Depends(get_session),
) -> Response:
    """Download the corrected HTML export built from untouched original source + approved patches."""
    try:
        html_doc, filename = build_downloadable_html_sqlmodel(
            session, scan_id, patch_id=patch_id
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    return Response(
        content=html_doc,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(
    "/assessments/{scan_id}/autofix-rescan",
    response_model=AutoFixRescanResponse,
)
def rescan_corrected_html(
    scan_id: str,
    payload: Optional[AutoFixRescanRequest] = None,
    session: Session = Depends(get_session),
) -> AutoFixRescanResponse:
    """Run deterministic GIGW 3.0 re-scan on the corrected HTML and persist results."""
    req = payload or AutoFixRescanRequest()
    try:
        res = rescan_corrected_html_sqlmodel(session, scan_id, patch_id=req.patch_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    return AutoFixRescanResponse(**res)
