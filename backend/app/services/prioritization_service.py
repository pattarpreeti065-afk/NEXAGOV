"""Transparent Citizen Impact Prioritisation Engine for GIGW 3.0 audit findings.

Computes a deterministic, explainable 0-100 citizen-impact priority score strictly
separate from the finding's deterministic severity, factoring:
1. Accessibility impact (0-25)
2. Number and type of citizens potentially affected / reach (0-20)
3. Deterministic severity weight (0-20)
4. GIGW 3.0 requirement importance & risk breadth (0-15)
5. Essential public service blocking potential (0-20)
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

try:
    from sqlmodel import Session, select
    from app.models.compliance import (
        CitizenImpactPriority,
        GigwClause,
        ScanFinding,
        ScanRun,
    )

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    CitizenImpactPriority = Any  # type: ignore[misc,assignment]
    GigwClause = Any  # type: ignore[misc,assignment]
    ScanFinding = Any  # type: ignore[misc,assignment]
    ScanRun = Any  # type: ignore[misc,assignment]
    HAS_SQLMODEL = False

from app.services.rag_service import ClauseData, RiskData, load_catalog_sqlite

SEVERITY_WEIGHT_MAP: Dict[str, float] = {
    "critical": 20.0,
    "high": 15.0,
    "medium": 10.0,
    "low": 5.0,
}

# Clauses whose failure directly interrupts citizen transactions, navigation,
# authentication, language understanding, or assistive technology usage.
SERVICE_BLOCKING_CLAUSES = {
    "5.1.1",   # Domain / authentic gov.in identity
    "5.1.2",   # Page title, language, charset metadata
    "5.1.3",   # Primary/secondary navigation & broken links
    "5.1.7",   # Multilingual / regional language availability
    "5.1.17",  # Mandatory disclaimers / official ownership
    "5.1.18",  # Contact / grievance / feedback access
    "5.1.21",  # Privacy & personal data protection
    "5.2.1",   # Non-text content / alt text
    "5.2.9",   # Info and relationships (headings, landmarks, labels)
    "5.2.12",  # Use of color
    "5.2.14",  # Contrast (minimum)
    "5.2.16",  # Reflow / responsive viewport
    "5.2.21",  # Keyboard accessible
    "5.2.22",  # No keyboard trap
    "5.2.27",  # Bypass blocks (skip to main content)
    "5.2.28",  # Page titled
    "5.2.29",  # Focus order
    "5.2.30",  # Link purpose
    "5.2.33",  # Headings and labels
    "5.2.34",  # Focus visible
    "5.2.38",  # Language of page
    "5.2.42",  # Error identification
    "5.2.43",  # Labels or instructions
    "5.2.45",  # Name, role, value (ARIA/controls)
    "5.3.1",   # HTTPS & transport security
    "5.3.2",   # Security headers (CSP, HSTS, XFO, XCTO)
    "5.3.3",   # Cookie / session security
}


def ensure_milestone3_tables_sqlite(conn: sqlite3.Connection) -> None:
    """Create Milestone 3 tables if running against a raw sqlite3 connection."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS finding_ai_analyses (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL UNIQUE,
            gigw_clause_code TEXT,
            model_name TEXT NOT NULL DEFAULT 'gemini-4-hydrogen',
            is_ai_generated INTEGER NOT NULL DEFAULT 1,
            plain_language_explanation TEXT NOT NULL DEFAULT '',
            why_this_matters TEXT NOT NULL DEFAULT '',
            who_is_affected TEXT NOT NULL DEFAULT '',
            recommended_correction TEXT NOT NULL DEFAULT '',
            relevant_gigw_references_json TEXT NOT NULL DEFAULT '[]',
            rag_provenance_json TEXT NOT NULL DEFAULT '{}',
            manual_verification_required INTEGER NOT NULL DEFAULT 1,
            manual_verification_note TEXT NOT NULL DEFAULT '',
            deterministic_outcome TEXT NOT NULL DEFAULT 'manual_verification_required',
            certification_disclaimer TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS citizen_impact_priorities (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL UNIQUE,
            gigw_clause_code TEXT,
            deterministic_severity TEXT NOT NULL DEFAULT 'medium',
            priority_score REAL NOT NULL DEFAULT 0.0,
            priority_rank INTEGER NOT NULL DEFAULT 0,
            priority_tier TEXT NOT NULL DEFAULT 'Medium',
            accessibility_impact_score REAL NOT NULL DEFAULT 0.0,
            citizen_reach_score REAL NOT NULL DEFAULT 0.0,
            severity_weight_score REAL NOT NULL DEFAULT 0.0,
            gigw_importance_score REAL NOT NULL DEFAULT 0.0,
            service_blocking_score REAL NOT NULL DEFAULT 0.0,
            blocks_essential_service INTEGER NOT NULL DEFAULT 0,
            affected_citizen_groups_json TEXT NOT NULL DEFAULT '[]',
            priority_explanation TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS chat_sessions (
            id TEXT PRIMARY KEY,
            scan_id TEXT,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS chat_messages (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            cited_clauses_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _safe_json_list(raw: Any) -> List[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw or "[]")
            return [str(x) for x in parsed] if isinstance(parsed, list) else []
        except Exception:
            return []
    return []


def _infer_citizen_groups(
    finding: Dict[str, Any], clause: Optional[ClauseData], risk_codes: Sequence[str]
) -> Tuple[List[str], float, float]:
    """Identify affected citizen cohorts and compute (accessibility_score, reach_score)."""
    text = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("category") or ""),
            str(finding.get("issue_description") or ""),
            str(finding.get("wcag_reference") or ""),
            clause.title if clause else "",
            clause.section_name if clause else "",
        ]
    ).lower()

    groups: List[str] = []
    acc_score = 4.0
    reach_score = 6.0

    a_risks = [r for r in risk_codes if r.startswith("A")]
    s_risks = [r for r in risk_codes if r.startswith("S")]
    q_risks = [r for r in risk_codes if r.startswith("Q")]

    if any(k in text for k in ("alt", "screen reader", "aria", "label", "name, role", "heading", "landmark", "table", "caption")):
        groups.append("Blind & screen-reader users")
        acc_score += 9.0
        reach_score += 4.0

    if any(k in text for k in ("contrast", "color", "colour", "focus", "font", "zoom", "resize", "reflow")):
        groups.append("Low-vision, color-blind & elderly citizens")
        acc_score += 8.0
        reach_score += 5.0

    if any(k in text for k in ("keyboard", "tabindex", "skip", "bypass", "focus", "trap", "pointer")):
        groups.append("Keyboard-only & motor-impaired citizens")
        acc_score += 8.0
        reach_score += 3.5

    if any(k in text for k in ("lang", "language", "multilingual", "hindi", "regional", "translate")):
        groups.append("Multilingual & non-English speaking citizens")
        acc_score += 6.0
        reach_score += 7.0

    if any(k in text for k in ("viewport", "mobile", "responsive", "broken link", "404", "bandwidth", "download", "file size")):
        groups.append("Mobile & rural low-bandwidth citizens")
        acc_score += 3.5
        reach_score += 6.5

    if any(k in text for k in ("https", "tls", "hsts", "csp", "security", "cookie", "privacy", "domain", "gov.in")):
        groups.append("All citizens submitting personal data & forms")
        acc_score += 2.0
        reach_score += 8.0

    if clause and clause.chapter == "5.2":
        acc_score += min(6.0, 2.5 + len(a_risks) * 1.2)
    elif a_risks:
        acc_score += min(5.0, len(a_risks) * 1.5)

    if s_risks or q_risks:
        reach_score += min(5.0, (len(s_risks) + len(q_risks)) * 1.0)

    if not groups:
        groups.append("General public portal visitors")

    # Deduplicate preserving order
    seen: set[str] = set()
    unique_groups = [g for g in groups if not (g in seen or seen.add(g))]

    return unique_groups, round(min(25.0, acc_score), 1), round(min(20.0, reach_score), 1)


def score_finding_citizen_impact(
    finding: Dict[str, Any],
    clause: Optional[ClauseData],
    risks_map: Dict[str, RiskData],
) -> Dict[str, Any]:
    """Compute transparent 5-factor citizen-impact priority breakdown for one finding."""
    clause_code = finding.get("gigw_clause_code") or (clause.clause_code if clause else None)
    det_severity = str(finding.get("severity") or "medium").lower()
    outcome = str(finding.get("check_outcome") or "manual_verification_required")
    classification = str(finding.get("check_classification") or "manual")

    risk_codes = _safe_json_list(finding.get("risks_addressed") or (clause.risks_addressed_json if clause else "[]"))
    groups, acc_score, reach_score = _infer_citizen_groups(finding, clause, risk_codes)

    severity_weight = SEVERITY_WEIGHT_MAP.get(det_severity, 10.0)

    # GIGW importance (0-15)
    mandatory_level = (clause.mandatory_level if clause else "Mandatory").lower()
    gigw_importance = 8.0 if "mandatory" in mandatory_level else 4.5
    if clause:
        if clause.chapter in ("5.2", "5.3"):
            gigw_importance += 3.0
        elif clause.chapter == "5.1":
            gigw_importance += 2.0
        else:
            gigw_importance += 1.0
        if clause.wcag_reference:
            gigw_importance += 1.5
    gigw_importance += min(2.5, len(risk_codes) * 0.6)
    gigw_importance = round(min(15.0, gigw_importance), 1)

    # Essential service blocking (0-20)
    text_blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("issue_description") or ""),
            str(finding.get("evidence") or ""),
        ]
    ).lower()
    is_service_blocker = bool(
        (clause_code in SERVICE_BLOCKING_CLAUSES)
        or any(
            kw in text_blob
            for kw in (
                "form",
                "label",
                "keyboard",
                "trap",
                "https",
                "broken link",
                "language",
                "lang",
                "skip",
                "contrast",
                "viewport",
            )
        )
    )
    if is_service_blocker and outcome == "failed":
        service_blocking_score = 18.0 if det_severity in ("critical", "high") else 14.0
    elif is_service_blocker:
        service_blocking_score = 11.0
    elif outcome == "failed":
        service_blocking_score = 8.0
    else:
        service_blocking_score = 4.0

    # Verified deterministic failures take precedence over unverified manual reminders
    # by adjusting effective score modestly without distorting factor transparency.
    raw_total = acc_score + reach_score + severity_weight + gigw_importance + service_blocking_score
    if outcome == "manual_verification_required":
        raw_total = raw_total * 0.82
    elif outcome == "not_tested":
        raw_total = raw_total * 0.65

    priority_score = round(min(100.0, max(0.0, raw_total)), 1)

    if priority_score >= 80.0:
        tier = "Urgent"
    elif priority_score >= 60.0:
        tier = "High"
    elif priority_score >= 40.0:
        tier = "Medium"
    else:
        tier = "Low"

    risk_notes = [
        f"{rc} ({risks_map[rc].category}: {risks_map[rc].description})"
        for rc in risk_codes[:3]
        if rc in risks_map
    ]
    verification_note = (
        "Confirmed via deterministic check"
        if outcome == "failed"
        else f"Pending manual confirmation ({classification.replace('_', ' ')})"
    )

    explanation_parts = [
        f"Ranked {tier} ({priority_score}/100) for citizen impact, kept separate from deterministic severity '{det_severity.upper()}'.",
        f"Verification status: {verification_note}.",
        f"Affected citizen groups: {', '.join(groups)}.",
        (
            "Essential-service impact: Likely blocks citizens from reading, navigating, or completing government services."
            if is_service_blocker
            else "Essential-service impact: Degrades trust or usability without directly blocking form submission."
        ),
        (
            f"Score breakdown — Accessibility: {acc_score}/25, Citizen Reach: {reach_score}/20, "
            f"Severity Weight: {severity_weight}/20, GIGW Importance: {gigw_importance}/15, "
            f"Service Blocking: {service_blocking_score}/20."
        ),
    ]
    if risk_notes:
        explanation_parts.append(f"GIGW Chapter 4 risks addressed: {'; '.join(risk_notes)}.")

    return {
        "finding_id": finding["finding_id"],
        "scan_id": finding["scan_id"],
        "gigw_clause_code": clause_code,
        "clause_citation": finding.get("clause_citation") or (f"GIGW 3.0 Clause {clause_code}" if clause_code else ""),
        "title": finding.get("title") or "",
        "category": finding.get("category") or "",
        "check_outcome": outcome,
        "check_classification": classification,
        "deterministic_severity": det_severity,
        "deterministic_priority": finding.get("priority") or "P2",
        "priority_score": priority_score,
        "priority_tier": tier,
        "blocks_essential_service": is_service_blocker,
        "affected_citizen_groups": groups,
        "score_breakdown": {
            "accessibility_impact": acc_score,
            "citizen_reach": reach_score,
            "severity_weight": severity_weight,
            "gigw_importance": gigw_importance,
            "service_blocking": service_blocking_score,
        },
        "priority_explanation": " ".join(explanation_parts),
    }


def compute_priorities_for_findings(
    findings: Sequence[Dict[str, Any]],
    clauses: Sequence[ClauseData],
    risks_map: Dict[str, RiskData],
    *,
    include_manual_only: bool = False,
) -> List[Dict[str, Any]]:
    """Score and rank actionable findings for citizen impact."""
    clause_map = {c.clause_code: c for c in clauses}
    candidates: List[Dict[str, Any]] = []
    for f in findings:
        outcome = f.get("check_outcome")
        classification = f.get("check_classification")
        if outcome == "passed":
            continue
        if outcome == "failed":
            candidates.append(f)
        elif outcome == "manual_verification_required":
            if include_manual_only or classification == "partially_automated":
                candidates.append(f)
        elif include_manual_only and outcome == "not_tested":
            candidates.append(f)

    scored = [
        score_finding_citizen_impact(
            f,
            clause_map.get(f.get("gigw_clause_code") or ""),
            risks_map,
        )
        for f in candidates
    ]

    # Sort: failed deterministic issues first at same score band, then highest priority_score
    scored.sort(
        key=lambda item: (
            0 if item["check_outcome"] == "failed" else 1,
            -item["priority_score"],
            item["gigw_clause_code"] or "9.9.9",
        )
    )
    for idx, item in enumerate(scored, start=1):
        item["priority_rank"] = idx

    return scored


def compute_and_persist_priorities_sqlmodel(
    session: Session,
    scan_id: str,
    *,
    include_manual_only: bool = False,
) -> List[Dict[str, Any]]:
    """Compute citizen-impact ranking from persisted ScanFinding rows and save to DB."""
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for compute_and_persist_priorities_sqlmodel.")

    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")

    raw_findings = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
    )
    clauses_raw = list(session.exec(select(GigwClause)).all())
    from app.services.rag_service import _load_catalog_from_session

    clauses, risks_map = _load_catalog_from_session(session)

    finding_dicts = [
        {
            "finding_id": f.id,
            "scan_id": f.scan_id,
            "gigw_clause_code": f.gigw_clause_code,
            "clause_citation": f.clause_citation,
            "wcag_reference": f.wcag_reference,
            "risks_addressed": f.risks_addressed_json,
            "title": f.title,
            "category": f.category,
            "check_outcome": f.check_outcome,
            "check_classification": f.check_classification.value
            if hasattr(f.check_classification, "value")
            else str(f.check_classification),
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "priority": f.priority,
            "issue_description": f.issue_description,
            "evidence": f.evidence,
        }
        for f in raw_findings
    ]
    del clauses_raw

    ranked = compute_priorities_for_findings(
        finding_dicts, clauses, risks_map, include_manual_only=include_manual_only
    )

    existing_rows = {
        row.finding_id: row
        for row in session.exec(
            select(CitizenImpactPriority).where(CitizenImpactPriority.scan_id == scan_id)
        ).all()
    }

    now = datetime.now(timezone.utc)
    for item in ranked:
        existing = existing_rows.get(item["finding_id"])
        breakdown = item["score_breakdown"]
        if existing:
            existing.priority_score = item["priority_score"]
            existing.priority_rank = item["priority_rank"]
            existing.priority_tier = item["priority_tier"]
            existing.deterministic_severity = item["deterministic_severity"]
            existing.accessibility_impact_score = breakdown["accessibility_impact"]
            existing.citizen_reach_score = breakdown["citizen_reach"]
            existing.severity_weight_score = breakdown["severity_weight"]
            existing.gigw_importance_score = breakdown["gigw_importance"]
            existing.service_blocking_score = breakdown["service_blocking"]
            existing.blocks_essential_service = item["blocks_essential_service"]
            existing.affected_citizen_groups_json = json.dumps(item["affected_citizen_groups"])
            existing.priority_explanation = item["priority_explanation"]
            existing.updated_at = now
            session.add(existing)
        else:
            session.add(
                CitizenImpactPriority(
                    id=str(uuid4()),
                    scan_id=scan_id,
                    finding_id=item["finding_id"],
                    gigw_clause_code=item["gigw_clause_code"],
                    deterministic_severity=item["deterministic_severity"],
                    priority_score=item["priority_score"],
                    priority_rank=item["priority_rank"],
                    priority_tier=item["priority_tier"],
                    accessibility_impact_score=breakdown["accessibility_impact"],
                    citizen_reach_score=breakdown["citizen_reach"],
                    severity_weight_score=breakdown["severity_weight"],
                    gigw_importance_score=breakdown["gigw_importance"],
                    service_blocking_score=breakdown["service_blocking"],
                    blocks_essential_service=item["blocks_essential_service"],
                    affected_citizen_groups_json=json.dumps(item["affected_citizen_groups"]),
                    priority_explanation=item["priority_explanation"],
                    created_at=now,
                    updated_at=now,
                )
            )
    session.commit()
    return ranked


def compute_and_persist_priorities_sqlite(
    db_path: str | Path,
    scan_id: str,
    *,
    include_manual_only: bool = False,
) -> List[Dict[str, Any]]:
    """Pure-sqlite3 citizen-impact prioritization computation and persistence."""
    clauses, risks_map = load_catalog_sqlite(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone3_tables_sqlite(conn)
        scan = conn.execute("SELECT id FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        rows = conn.execute(
            """
            SELECT id, scan_id, gigw_clause_code, clause_citation, wcag_reference,
                   risks_addressed_json, title, category, check_outcome,
                   check_classification, severity, priority, issue_description, evidence
            FROM scan_findings WHERE scan_id = ?
            """,
            (scan_id,),
        ).fetchall()

        finding_dicts = [
            {
                "finding_id": r["id"],
                "scan_id": r["scan_id"],
                "gigw_clause_code": r["gigw_clause_code"],
                "clause_citation": r["clause_citation"],
                "wcag_reference": r["wcag_reference"],
                "risks_addressed": r["risks_addressed_json"],
                "title": r["title"],
                "category": r["category"],
                "check_outcome": r["check_outcome"],
                "check_classification": r["check_classification"],
                "severity": r["severity"],
                "priority": r["priority"],
                "issue_description": r["issue_description"],
                "evidence": r["evidence"],
            }
            for r in rows
        ]

        ranked = compute_priorities_for_findings(
            finding_dicts, clauses, risks_map, include_manual_only=include_manual_only
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        for item in ranked:
            breakdown = item["score_breakdown"]
            existing = conn.execute(
                "SELECT id FROM citizen_impact_priorities WHERE finding_id = ?",
                (item["finding_id"],),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE citizen_impact_priorities
                    SET deterministic_severity=?, priority_score=?, priority_rank=?,
                        priority_tier=?, accessibility_impact_score=?, citizen_reach_score=?,
                        severity_weight_score=?, gigw_importance_score=?, service_blocking_score=?,
                        blocks_essential_service=?, affected_citizen_groups_json=?,
                        priority_explanation=?, updated_at=?
                    WHERE finding_id=?
                    """,
                    (
                        item["deterministic_severity"],
                        item["priority_score"],
                        item["priority_rank"],
                        item["priority_tier"],
                        breakdown["accessibility_impact"],
                        breakdown["citizen_reach"],
                        breakdown["severity_weight"],
                        breakdown["gigw_importance"],
                        breakdown["service_blocking"],
                        1 if item["blocks_essential_service"] else 0,
                        json.dumps(item["affected_citizen_groups"]),
                        item["priority_explanation"],
                        now_iso,
                        item["finding_id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO citizen_impact_priorities (
                        id, scan_id, finding_id, gigw_clause_code, deterministic_severity,
                        priority_score, priority_rank, priority_tier,
                        accessibility_impact_score, citizen_reach_score, severity_weight_score,
                        gigw_importance_score, service_blocking_score, blocks_essential_service,
                        affected_citizen_groups_json, priority_explanation, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()),
                        scan_id,
                        item["finding_id"],
                        item["gigw_clause_code"],
                        item["deterministic_severity"],
                        item["priority_score"],
                        item["priority_rank"],
                        item["priority_tier"],
                        breakdown["accessibility_impact"],
                        breakdown["citizen_reach"],
                        breakdown["severity_weight"],
                        breakdown["gigw_importance"],
                        breakdown["service_blocking"],
                        1 if item["blocks_essential_service"] else 0,
                        json.dumps(item["affected_citizen_groups"]),
                        item["priority_explanation"],
                        now_iso,
                        now_iso,
                    ),
                )
        conn.commit()
        return ranked
    finally:
        conn.close()
