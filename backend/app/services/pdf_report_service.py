"""Milestone 6 Professional PDF Assessment & Verification Report Generator.

Builds structured 17-section GIGW 3.0 Preliminary Assessment & Verification PDFs.
Uses ReportLab when installed, with a pure-Python PDF 1.4 multi-page writer
fallback so valid binary PDFs can always be generated and tested without extra
native dependencies.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape as xml_escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    HAS_REPORTLAB = True
except ImportError:  # pragma: no cover - stdlib PDF 1.4 fallback exercised in minimal env
    HAS_REPORTLAB = False

try:
    from sqlmodel import Session, select
    from app.models.compliance import (
        AutoFixPatch,
        CitizenImpactPriority,
        FindingAiAnalysis,
        GigwClause,
        ManualAttestation,
        ScanFinding,
        ScanRun,
        VerificationRun,
    )

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    HAS_SQLMODEL = False

from app.services.audit_engine import CERTIFICATION_DISCLAIMER
from app.services.verification_service import (
    ensure_milestone5_tables_sqlite,
    _row_to_verification_dict,
)

CHAPTER_GROUPS = [
    ("5.1", "Quality (Chapter 5.1)"),
    ("5.2", "Accessibility (Chapter 5.2)"),
    ("5.3", "Cybersecurity (Chapter 5.3)"),
    ("5.4", "Lifecycle Management (Chapter 5.4)"),
]


def _safe_json(raw: Optional[str], default: Any) -> Any:
    try:
        parsed = json.loads(raw or "")
        return parsed
    except Exception:
        return default


def _group_findings_by_chapter(
    findings: Sequence[Dict[str, Any]],
) -> List[Tuple[str, List[Dict[str, Any]]]]:
    groups: Dict[str, List[Dict[str, Any]]] = {label: [] for _, label in CHAPTER_GROUPS}
    other: List[Dict[str, Any]] = []
    for f in findings:
        code = str(f.get("gigw_clause_code") or "")
        matched = False
        for prefix, label in CHAPTER_GROUPS:
            if code.startswith(f"{prefix}."):
                groups[label].append(f)
                matched = True
                break
        if not matched:
            other.append(f)
    result = [(label, items) for _, label in CHAPTER_GROUPS if (items := groups[label])]
    if other:
        result.append(("Other / Unmapped Checks", other))
    return result


def _assemble_report_payload(
    *,
    scan: Dict[str, Any],
    findings: List[Dict[str, Any]],
    clauses_by_code: Dict[str, Dict[str, Any]],
    priorities_by_finding: Dict[str, Dict[str, Any]],
    analyses_by_finding: Dict[str, Dict[str, Any]],
    patches: List[Dict[str, Any]],
    attestations: List[Dict[str, Any]],
    verification: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    enriched_findings: List[Dict[str, Any]] = []
    for f in findings:
        code = f.get("gigw_clause_code") or ""
        clause_meta = clauses_by_code.get(code, {})
        prio = priorities_by_finding.get(f["id"], {})
        ai = analyses_by_finding.get(f["id"], {})
        enriched_findings.append(
            {
                **f,
                "source_page": clause_meta.get("source_page"),
                "chapter": clause_meta.get("chapter"),
                "section_name": clause_meta.get("section_name"),
                "priority_rank": prio.get("priority_rank"),
                "priority_score": prio.get("priority_score"),
                "priority_tier": prio.get("priority_tier"),
                "priority_explanation": prio.get("priority_explanation"),
                "affected_citizen_groups": prio.get("affected_citizen_groups", []),
                "ai_analysis": ai if ai else None,
            }
        )

    passed_count = scan.get("checks_passed_count", 0)
    failed_count = scan.get("checks_failed_count", 0)
    manual_count = scan.get("checks_manual_required_count", 0)
    not_tested_count = scan.get("checks_not_tested_count", 0)
    auto_score = scan.get("automated_score")
    total_auto_testable = passed_count + failed_count

    approved_patches = [p for p in patches if p.get("approval_status") == "approved"]
    prioritized_list = sorted(
        [x for x in enriched_findings if x.get("priority_rank") is not None],
        key=lambda x: x["priority_rank"],
    )
    ai_list = [x for x in enriched_findings if x.get("ai_analysis")]
    manual_findings = [
        x for x in enriched_findings if x.get("check_outcome") == "manual_verification_required"
    ]
    not_tested_findings = [
        x for x in enriched_findings if x.get("check_outcome") == "not_tested"
    ]

    report_id = (
        verification["certificate_id"]
        if verification
        else f"NX-RPT-{scan['id'][:8].upper()}"
    )

    score_scope_explanation = (
        f"Preliminary automated score = passed / (passed + failed) across deterministically "
        f"testable checks only ({passed_count} / {total_auto_testable} = {auto_score}%). "
        f"Excludes {manual_count} manual verification item(s) and {not_tested_count} "
        f"not-tested / unmeasurable item(s). Single automated fixes or HTML re-scans do not "
        f"certify whole-website GIGW 3.0 compliance."
    )

    exec_summary = (
        f"NEXAGOV performed a preliminary GIGW 3.0 assessment of {scan['target_url']} "
        f"({scan.get('source_type', 'url')} mode) recording {passed_count} deterministic passes, "
        f"{failed_count} deterministic failures, {manual_count} manual verification items, and "
        f"{not_tested_count} not-tested checks. "
        + (
            f"Latest verification ({verification['certificate_id']}, status: "
            f"{verification['verification_status']}) evaluated {len(verification.get('patch_ids', []))} "
            f"approved patch(es): {verification['resolved_count']} resolved, "
            f"{verification['still_failing_count']} still failing, and "
            f"{verification['regressions_count']} new regression(s)."
            if verification
            else "No approved Auto-Fix verification run has been recorded yet for this assessment."
        )
    )

    return {
        "report_id": report_id,
        "generated_at": now_iso,
        "scan": scan,
        "verification": verification,
        "executive_summary": exec_summary,
        "score_scope_explanation": score_scope_explanation,
        "grouped_findings": _group_findings_by_chapter(enriched_findings),
        "prioritized_findings": prioritized_list,
        "ai_recommendations": ai_list,
        "approved_patches": approved_patches,
        "all_patches": patches,
        "attestations": attestations,
        "manual_findings": manual_findings,
        "not_tested_findings": not_tested_findings,
        "certification_disclaimer": scan.get("certification_notice") or CERTIFICATION_DISCLAIMER,
    }


def assemble_pdf_report_data_sqlite(
    db_path: str | Path,
    scan_id: str,
    *,
    verification_id: Optional[str] = None,
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        scan_row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan_row:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        findings_rows = conn.execute(
            "SELECT * FROM scan_findings WHERE scan_id = ? ORDER BY priority ASC, gigw_clause_code ASC",
            (scan_id,),
        ).fetchall()
        clauses_rows = conn.execute(
            "SELECT clause_code, chapter, section_name, source_page FROM gigw_clauses"
        ).fetchall()
        def _tbl(name: str) -> bool:
            return (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
                ).fetchone()
                is not None
            )

        prio_rows = (
            conn.execute(
                "SELECT * FROM citizen_impact_priorities WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            if _tbl("citizen_impact_priorities")
            else []
        )
        ai_rows = (
            conn.execute(
                "SELECT * FROM finding_ai_analyses WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            if _tbl("finding_ai_analyses")
            else []
        )
        patch_rows = (
            conn.execute(
                "SELECT * FROM autofix_patches WHERE scan_id = ? ORDER BY created_at ASC", (scan_id,)
            ).fetchall()
            if _tbl("autofix_patches")
            else []
        )
        att_rows = (
            conn.execute(
                "SELECT * FROM manual_attestations WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            if _tbl("manual_attestations")
            else []
        )

        if verification_id:
            v_row = conn.execute(
                "SELECT * FROM verification_runs WHERE id = ?", (verification_id,)
            ).fetchone()
            if not v_row:
                raise KeyError(f"VerificationRun '{verification_id}' not found.")
        else:
            v_row = conn.execute(
                "SELECT * FROM verification_runs WHERE original_scan_id = ? ORDER BY created_at DESC LIMIT 1",
                (scan_id,),
            ).fetchone()

        clauses_map = {r["clause_code"]: dict(r) for r in clauses_rows}
        prio_map = {
            r["finding_id"]: {
                **dict(r),
                "affected_citizen_groups": _safe_json(r["affected_citizen_groups_json"], []),
            }
            for r in prio_rows
        }
        ai_map = {r["finding_id"]: dict(r) for r in ai_rows}
        return _assemble_report_payload(
            scan=dict(scan_row),
            findings=[dict(r) for r in findings_rows],
            clauses_by_code=clauses_map,
            priorities_by_finding=prio_map,
            analyses_by_finding=ai_map,
            patches=[dict(r) for r in patch_rows],
            attestations=[dict(r) for r in att_rows],
            verification=_row_to_verification_dict(v_row) if v_row else None,
        )
    finally:
        conn.close()


def assemble_pdf_report_data_sqlmodel(
    session: Session,
    scan_id: str,
    *,
    verification_id: Optional[str] = None,
) -> Dict[str, Any]:
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for assemble_pdf_report_data_sqlmodel.")

    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")

    findings_rows = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
    )
    findings_rows.sort(key=lambda r: (r.priority, r.gigw_clause_code or ""))

    clauses_rows = list(session.exec(select(GigwClause)).all())
    clauses_map = {
        c.clause_code: {
            "clause_code": c.clause_code,
            "chapter": c.chapter,
            "section_name": c.section_name,
            "source_page": c.source_page,
        }
        for c in clauses_rows
    }

    prio_rows = list(
        session.exec(
            select(CitizenImpactPriority).where(CitizenImpactPriority.scan_id == scan_id)
        ).all()
    )
    prio_map = {
        p.finding_id: {
            "priority_rank": p.priority_rank,
            "priority_score": p.priority_score,
            "priority_tier": p.priority_tier,
            "priority_explanation": p.priority_explanation,
            "affected_citizen_groups": _safe_json(p.affected_citizen_groups_json, []),
        }
        for p in prio_rows
    }

    ai_rows = list(
        session.exec(select(FindingAiAnalysis).where(FindingAiAnalysis.scan_id == scan_id)).all()
    )
    ai_map = {
        a.finding_id: {
            "model_name": a.model_name,
            "is_ai_generated": a.is_ai_generated,
            "plain_language_explanation": a.plain_language_explanation,
            "why_this_matters": a.why_this_matters,
            "who_is_affected": a.who_is_affected,
            "recommended_correction": a.recommended_correction,
            "manual_verification_required": a.manual_verification_required,
            "manual_verification_note": a.manual_verification_note,
        }
        for a in ai_rows
    }

    patch_rows = list(
        session.exec(select(AutoFixPatch).where(AutoFixPatch.scan_id == scan_id)).all()
    )
    patch_rows.sort(key=lambda p: p.created_at)
    patches = [
        {
            "id": p.id,
            "gigw_clause_code": p.gigw_clause_code,
            "clause_citation": p.clause_citation,
            "approval_status": p.approval_status,
            "validation_status": p.validation_status,
            "explanation": p.explanation,
            "original_snippet": p.original_snippet,
            "patched_snippet": p.patched_snippet,
        }
        for p in patch_rows
    ]

    att_rows = list(
        session.exec(select(ManualAttestation).where(ManualAttestation.scan_id == scan_id)).all()
    )
    attestations = [
        {
            "id": a.id,
            "gigw_clause_code": a.gigw_clause_code,
            "check_title": a.check_title,
            "status": a.status.value if hasattr(a.status, "value") else str(a.status),
            "reviewer_name": a.reviewer_name,
            "notes": a.notes,
        }
        for a in att_rows
    ]

    if verification_id:
        v_row = session.exec(
            select(VerificationRun).where(VerificationRun.id == verification_id)
        ).first()
        if not v_row:
            raise KeyError(f"VerificationRun '{verification_id}' not found.")
    else:
        v_list = list(
            session.exec(
                select(VerificationRun).where(VerificationRun.original_scan_id == scan_id)
            ).all()
        )
        v_list.sort(key=lambda v: v.created_at, reverse=True)
        v_row = v_list[0] if v_list else None

    findings_dicts = [
        {
            "id": r.id,
            "gigw_clause_code": r.gigw_clause_code,
            "clause_citation": r.clause_citation,
            "wcag_reference": r.wcag_reference,
            "title": r.title,
            "category": r.category,
            "check_outcome": r.check_outcome,
            "severity": r.severity.value if hasattr(r.severity, "value") else str(r.severity),
            "priority": r.priority,
            "check_classification": r.check_classification.value
            if hasattr(r.check_classification, "value")
            else str(r.check_classification),
            "verification_method": r.verification_method,
            "verification_status": r.verification_status.value
            if hasattr(r.verification_status, "value")
            else str(r.verification_status),
            "issue_description": r.issue_description,
            "selector_or_snippet": r.selector_or_snippet,
            "evidence": r.evidence,
            "suggested_remediation": r.suggested_remediation,
            "limitations": r.limitations,
        }
        for r in findings_rows
    ]

    scan_dict = {
        "id": scan.id,
        "target_url": scan.target_url,
        "final_url": scan.final_url,
        "source_type": scan.source_type,
        "automated_score": scan.automated_score,
        "checks_passed_count": scan.checks_passed_count,
        "checks_failed_count": scan.checks_failed_count,
        "checks_manual_required_count": scan.checks_manual_required_count,
        "checks_not_tested_count": scan.checks_not_tested_count,
        "certification_notice": scan.certification_notice,
        "created_at": scan.created_at.isoformat(),
    }

    return _assemble_report_payload(
        scan=scan_dict,
        findings=findings_dicts,
        clauses_by_code=clauses_map,
        priorities_by_finding=prio_map,
        analyses_by_finding=ai_map,
        patches=patches,
        attestations=attestations,
        verification=_row_to_verification_dict(v_row) if v_row else None,
    )


def _render_reportlab_pdf(data: Dict[str, Any]) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"NEXAGOV GIGW 3.0 Preliminary Assessment Report - {data['report_id']}",
        author="NEXAGOV Digital Governance Intelligence",
    )
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#07152F")
    blue = colors.HexColor("#002E92")
    cyan_bg = colors.HexColor("#EEF4FF")
    amber_bg = colors.HexColor("#FEF3C7")

    h1 = ParagraphStyle(
        "NexaH1", parent=styles["Heading1"], textColor=navy, fontSize=18, spaceAfter=6
    )
    h2 = ParagraphStyle(
        "NexaH2",
        parent=styles["Heading2"],
        textColor=blue,
        fontSize=12.5,
        spaceBefore=10,
        spaceAfter=4,
    )
    body = ParagraphStyle("NexaBody", parent=styles["Normal"], fontSize=9.2, leading=13)
    small = ParagraphStyle(
        "NexaSmall",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=11,
        textColor=colors.HexColor("#334155"),
    )

    def _p(text: Any, style: ParagraphStyle = body) -> Paragraph:
        return Paragraph(xml_escape(str(text or "")).replace("\n", "<br/>"), style)

    story: List[Any] = []
    scan = data["scan"]
    v = data["verification"]

    # 1. Cover & Identification
    cover = Table(
        [
            [_p("<b>NEXAGOV — Digital Governance Intelligence</b>", h1)],
            [
                _p(
                    f"<b>Preliminary GIGW 3.0 Compliance Assessment &amp; Verification Report</b><br/>"
                    f"Report Reference: {data['report_id']} | Assessment ID: {scan['id']}"
                    + (f" | Verification ID: {v['verification_id']}" if v else ""),
                    body,
                )
            ],
        ],
        colWidths=[178 * mm],
    )
    cover.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), cyan_bg),
                ("BOX", (0, 0), (-1, -1), 1, blue),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    story.extend([cover, Spacer(1, 8)])

    # 2. Website URL & Assessment Date
    story.append(_p("<b>1-2. Target Portal &amp; Assessment Metadata</b>", h2))
    meta_tbl = Table(
        [
            ["Target URL", str(scan["target_url"])],
            ["Final URL / Source", f"{scan.get('final_url') or scan['target_url']} ({scan.get('source_type', 'url')})"],
            ["Assessment Date", str(scan["created_at"])],
            ["Report Generated", str(data["generated_at"])],
        ],
        colWidths=[42 * mm, 136 * mm],
    )
    meta_tbl.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 0), (0, -1), cyan_bg),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([meta_tbl, Spacer(1, 6)])

    # 3. Executive Summary
    story.append(_p("<b>3. Executive Summary</b>", h2))
    story.append(_p(data["executive_summary"]))

    # 4. Preliminary Automated Metrics & Scope
    story.append(_p("<b>4. Preliminary Automated Assessment Metrics &amp; Calculation Scope</b>", h2))
    metrics_tbl = Table(
        [
            ["Automated Score", "Passed", "Failed", "Manual Review", "Not Tested"],
            [
                f"{scan['automated_score']}%" if scan.get("automated_score") is not None else "N/A",
                str(scan["checks_passed_count"]),
                str(scan["checks_failed_count"]),
                str(scan["checks_manual_required_count"]),
                str(scan["checks_not_tested_count"]),
            ],
        ],
        colWidths=[36 * mm, 35 * mm, 35 * mm, 36 * mm, 36 * mm],
    )
    metrics_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([metrics_tbl, Spacer(1, 4), _p(data["score_scope_explanation"], small)])

    # 5-8. Findings Grouped by GIGW Category
    story.append(
        _p(
            "<b>5-8. GIGW 3.0 Findings Grouped by Category (Clauses, Manual Pages, Evidence &amp; Verification Status)</b>",
            h2,
        )
    )
    for group_name, items in data["grouped_findings"]:
        story.append(_p(f"<b>{group_name} ({len(items)} checks)</b>", body))
        rows = [["Clause & Page", "Title & Category", "Outcome / Status", "Evidence"]]
        for f in items:
            pg = f"p. {f['source_page']}" if f.get("source_page") else "Manual Ref"
            clause_lbl = f"{f.get('gigw_clause_code') or 'N/A'}\n({pg})"
            status_lbl = f"{f['check_outcome']}\n[{f['check_classification']}]"
            ev_txt = (f.get("evidence") or f.get("issue_description") or "")[:200]
            rows.append(
                [
                    _p(clause_lbl, small),
                    _p(f"<b>{f['title']}</b>", small),
                    _p(status_lbl, small),
                    _p(ev_txt, small),
                ]
            )
        tbl = Table(rows, colWidths=[26 * mm, 46 * mm, 34 * mm, 72 * mm], repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), blue),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.extend([tbl, Spacer(1, 6)])

    # 9-10. Citizen-Impact Prioritisation & AI-Generated Recommendations
    story.append(_p("<b>9-10. Citizen-Impact Prioritisation &amp; AI-Generated Recommendations</b>", h2))
    if not data["prioritized_findings"] and not data["ai_recommendations"]:
        story.append(_p("No prioritized failures or Gemini analyses persisted for this scan yet.", small))
    for item in data["prioritized_findings"][:12]:
        story.append(
            _p(
                f"<b>#{item['priority_rank']} [{item['priority_tier']} - {item['priority_score']}/100] "
                f"{item.get('gigw_clause_code') or ''} {item['title']}</b>: "
                f"{item.get('priority_explanation') or ''}",
                small,
            )
        )
        ai = item.get("ai_analysis")
        if ai:
            story.append(
                _p(
                    f"<i>[AI-GENERATED RECOMMENDATION via {ai.get('model_name')} — Advisory Only]:</i> "
                    f"{ai.get('plain_language_explanation', '')} | Who is affected: "
                    f"{ai.get('who_is_affected', '')} | Fix: {ai.get('recommended_correction', '')}",
                    small,
                )
            )

    # 11-16. Auto-Fix, Verification, Before/After, Regressions, Manual & Not-Tested
    story.append(PageBreak())
    story.append(_p("<b>11. Approved Auto-Fix Changes</b>", h2))
    if not data["approved_patches"]:
        story.append(_p("No Auto-Fix patches approved for this assessment.", small))
    else:
        for p in data["approved_patches"]:
            story.append(
                _p(
                    f"Patch {p['id'][:8]} ({p.get('gigw_clause_code') or 'N/A'}) — "
                    f"Validation: {p['validation_status']} | {p['explanation']}",
                    small,
                )
            )

    story.append(_p("<b>12-16. Before/After Verification, Resolved/Unresolved, Regressions &amp; Boundaries</b>", h2))
    if v:
        ver_tbl = Table(
            [
                ["Before Score", "After Score", "Resolved", "Still Failing", "Regressions", "Manual Pending"],
                [
                    f"{v.get('before_automated_score')}%",
                    f"{v.get('after_automated_score')}%",
                    str(v["resolved_count"]),
                    str(v["still_failing_count"]),
                    str(v["regressions_count"]),
                    str(v["manual_required_count"]),
                ],
            ],
            colWidths=[30 * mm, 30 * mm, 26 * mm, 30 * mm, 28 * mm, 34 * mm],
        )
        ver_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ]
            )
        )
        story.extend([ver_tbl, Spacer(1, 5), _p(v.get("comparison_scope_note", ""), small)])
        for heading, items in [
            ("13a. Resolved Findings", v.get("resolved_findings", [])),
            ("13b. Unresolved Findings", v.get("unresolved_findings", [])),
            ("14. New Regressions", v.get("regressions", [])),
            ("15. Manual Verification Requirements", v.get("manual_items", [])),
            ("16. Not Tested & Validation Not Possible", v.get("not_tested_items", [])),
        ]:
            story.append(_p(f"<b>{heading} ({len(items)})</b>", body))
            if not items:
                story.append(_p("None.", small))
            for item in items[:15]:
                story.append(
                    _p(
                        f"- {item.get('gigw_clause_code') or 'N/A'} {item.get('title', '')} "
                        f"[{item.get('before_outcome')} -> {item.get('after_outcome')}, "
                        f"status={item.get('verification_status')}]: {item.get('reason', '')}",
                        small,
                    )
                )
    else:
        story.append(_p("12-14. No VerificationRun recorded yet for before/after comparison.", small))
        story.append(
            _p(
                f"15. Manual Verification Requirements ({len(data['manual_findings'])} items) & "
                f"Human Attestations ({len(data['attestations'])} recorded).",
                body,
            )
        )
        for mf in data["manual_findings"][:12]:
            story.append(_p(f"- {mf.get('gigw_clause_code')}: {mf['title']} ({mf.get('evidence', '')})", small))
        story.append(_p(f"16. Not-Tested Items ({len(data['not_tested_findings'])})", body))
        for ntf in data["not_tested_findings"][:12]:
            story.append(_p(f"- {ntf.get('gigw_clause_code')}: {ntf['title']} ({ntf.get('evidence', '')})", small))

    # 17. Final Limitations & Non-Certification Disclaimer
    story.append(Spacer(1, 8))
    disc_tbl = Table(
        [
            [_p("<b>17. Assessment Limitations &amp; Official Non-Certification Disclaimer</b>", body)],
            [_p(data["certification_disclaimer"], small)],
        ],
        colWidths=[178 * mm],
    )
    disc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), amber_bg),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#D97706")),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(disc_tbl)
    doc.build(story)
    return buf.getvalue()


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, width: int = 92) -> List[str]:
    words = text.replace("\n", " ").split()
    if not words:
        return [""]
    lines: List[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


def _render_stdlib_pdf(data: Dict[str, Any]) -> bytes:
    """Pure-Python PDF 1.4 multi-page generator used when reportlab is not installed."""
    scan = data["scan"]
    v = data["verification"]
    lines: List[Tuple[str, bool]] = []

    def add_heading(txt: str) -> None:
        lines.append(("", False))
        for wl in _wrap_line(txt, 86):
            lines.append((wl, True))

    def add_text(txt: str) -> None:
        for wl in _wrap_line(txt, 96):
            lines.append((wl, False))

    add_heading("1. NEXAGOV - Digital Governance Intelligence | Preliminary GIGW 3.0 Report")
    add_text(
        f"Report Reference: {data['report_id']} | Scan ID: {scan['id']}"
        + (f" | Verification ID: {v['verification_id']}" if v else "")
    )
    add_heading("2. Website URL & Assessment Date")
    add_text(f"Target URL: {scan['target_url']} | Source: {scan.get('source_type', 'url')}")
    add_text(f"Assessment Date: {scan['created_at']} | Generated: {data['generated_at']}")

    add_heading("3. Executive Summary")
    add_text(data["executive_summary"])

    add_heading("4. Preliminary Automated Assessment Metrics & Scope")
    add_text(
        f"Automated Score: {scan.get('automated_score')}% | Passed: {scan['checks_passed_count']} | "
        f"Failed: {scan['checks_failed_count']} | Manual: {scan['checks_manual_required_count']} | "
        f"Not Tested: {scan['checks_not_tested_count']}"
    )
    add_text(data["score_scope_explanation"])

    add_heading("5-8. GIGW Findings by Category, Clause References, Pages, Evidence & Status")
    for group_name, items in data["grouped_findings"]:
        add_heading(f"Category: {group_name} ({len(items)} checks)")
        for f in items:
            pg = f"p.{f['source_page']}" if f.get("source_page") else "manual"
            add_text(
                f"[{f.get('gigw_clause_code') or 'N/A'} | {pg}] {f['title']} | "
                f"Outcome={f['check_outcome']} ({f['check_classification']}) | "
                f"Evidence: {(f.get('evidence') or f.get('issue_description') or '')[:180]}"
            )

    add_heading("9-10. Gemini AI Recommendations (AI-Generated) & Citizen-Impact Prioritisation")
    for item in data["prioritized_findings"][:12]:
        add_text(
            f"Priority #{item['priority_rank']} ({item['priority_tier']}, {item['priority_score']}/100): "
            f"{item.get('gigw_clause_code') or ''} {item['title']} - {item.get('priority_explanation') or ''}"
        )
        ai = item.get("ai_analysis")
        if ai:
            add_text(
                f"[AI-GENERATED RECOMMENDATION ({ai.get('model_name')})]: "
                f"{ai.get('plain_language_explanation', '')} Fix: {ai.get('recommended_correction', '')}"
            )

    add_heading("11. Approved Auto-Fix Changes")
    if data["approved_patches"]:
        for p in data["approved_patches"]:
            add_text(
                f"Patch {p['id'][:8]} ({p.get('gigw_clause_code')}) status={p['validation_status']}: {p['explanation']}"
            )
    else:
        add_text("No Auto-Fix patches approved yet.")

    add_heading("12. Before/After Comparison")
    if v:
        add_text(
            f"Before Score: {v.get('before_automated_score')}% -> After Score: {v.get('after_automated_score')}% | "
            f"Passed: {v['before_passed_count']} -> {v['after_passed_count']} | "
            f"Failed: {v['before_failed_count']} -> {v['after_failed_count']} | Status: {v['verification_status']}"
        )
        add_text(v.get("comparison_scope_note", ""))

        add_heading(f"13. Resolved ({v['resolved_count']}) & Unresolved ({v['still_failing_count']}) Findings")
        for r in v.get("resolved_findings", []):
            add_text(f"RESOLVED [{r.get('gigw_clause_code')}] {r.get('title')}: {r.get('reason')}")
        for u in v.get("unresolved_findings", []):
            add_text(f"STILL FAILING [{u.get('gigw_clause_code')}] {u.get('title')}: {u.get('reason')}")

        add_heading(f"14. New Regressions ({v['regressions_count']})")
        if v.get("regressions"):
            for reg in v["regressions"]:
                add_text(
                    f"REGRESSION ({reg.get('regression_type')}) [{reg.get('gigw_clause_code')}] "
                    f"{reg.get('title')}: {reg.get('reason')}"
                )
        else:
            add_text("No new regressions detected.")

        add_heading(f"15. Manual Verification Requirements ({v['manual_required_count']})")
        for m in v.get("manual_items", [])[:20]:
            add_text(f"MANUAL [{m.get('gigw_clause_code')}] {m.get('title')}: {m.get('reason')}")

        add_heading(
            f"16. Not-Tested ({v['not_tested_count']}) & Validation-Not-Possible ({v['validation_not_possible_count']})"
        )
        for nt in v.get("not_tested_items", [])[:20]:
            add_text(
                f"{nt.get('verification_status').upper()} [{nt.get('gigw_clause_code')}] "
                f"{nt.get('title')}: {nt.get('reason')}"
            )
    else:
        add_text("No VerificationRun executed yet.")
        add_heading(f"13. Resolved & Unresolved Findings")
        add_text("Run verification after approving Auto-Fix patches to populate before/after comparisons.")
        add_heading("14. New Regressions")
        add_text("No verification comparison run yet.")
        add_heading(f"15. Manual Verification Requirements ({len(data['manual_findings'])})")
        for mf in data["manual_findings"][:20]:
            add_text(f"MANUAL [{mf.get('gigw_clause_code')}] {mf['title']}")
        add_heading(f"16. Not-Tested Items ({len(data['not_tested_findings'])})")
        for ntf in data["not_tested_findings"][:20]:
            add_text(f"NOT_TESTED [{ntf.get('gigw_clause_code')}] {ntf['title']}")

    add_heading("17. Assessment Limitations & Non-Certification Disclaimer")
    add_text(data["certification_disclaimer"])

    # Paginate lines into PDF 1.4 pages (56 lines per A4 page)
    lines_per_page = 56
    pages: List[List[Tuple[str, bool]]] = [
        lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)
    ] or [[("NEXAGOV Report", True)]]

    objects: List[bytes] = []
    # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold
    page_obj_ids: List[int] = []
    next_id = 5
    page_entries: List[Tuple[int, int, bytes]] = []
    for p_idx, page_lines in enumerate(pages, start=1):
        stream_cmds = ["BT", "/F1 9 Tf", "45 795 Td"]
        for txt, is_bold in page_lines:
            font = "/F2 10.5 Tf" if is_bold else "/F1 9 Tf"
            stream_cmds.append(font)
            stream_cmds.append(f"({_pdf_escape(txt)}) Tj")
            stream_cmds.append("0 -13.2 Td")
        stream_cmds.append("/F1 8 Tf")
        stream_cmds.append(f"(NEXAGOV Preliminary Audit Report {data['report_id']} - Page {p_idx}/{len(pages)}) Tj")
        stream_cmds.append("ET")
        content_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)
        page_entries.append((page_id, content_id, content_bytes))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")

    for page_id, content_id, content_bytes in page_entries:
        objects.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii")
            + content_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def generate_assessment_pdf_bytes(report_data: Dict[str, Any]) -> bytes:
    """Render all 17 GIGW assessment & verification sections into binary PDF bytes."""
    if HAS_REPORTLAB:
        return _render_reportlab_pdf(report_data)
    return _render_stdlib_pdf(report_data)
