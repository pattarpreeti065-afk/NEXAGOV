"""Milestone 5 Verification, Before/After Comparison & Regression Detection Engine.

Compares an original ScanRun against corrected HTML (re-scanned deterministically)
or a linked remediated ScanRun, classifies every finding accurately, detects new
regressions, preserves manual & not-tested boundaries, and stores auditable history.
"""

from __future__ import annotations

import hashlib
import html as html_escape
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

try:
    from sqlmodel import Session, select
    from app.models.compliance import (
        AutoFixPatch,
        CheckClassification,
        FindingAiAnalysis,
        IssueSeverity,
        ManualAttestation,
        ScanFinding,
        ScanRun,
        ScanStatus,
        VerificationRun,
        VerificationStatus,
    )

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    AutoFixPatch = Any  # type: ignore[misc,assignment]
    FindingAiAnalysis = Any  # type: ignore[misc,assignment]
    ManualAttestation = Any  # type: ignore[misc,assignment]
    ScanFinding = Any  # type: ignore[misc,assignment]
    ScanRun = Any  # type: ignore[misc,assignment]
    VerificationRun = Any  # type: ignore[misc,assignment]
    HAS_SQLMODEL = False

from app.services.audit_engine import (
    CERTIFICATION_DISCLAIMER,
    ClauseRecord,
    _load_clauses_from_sqlite,
    _load_clauses_from_sqlmodel,
    compute_outcome_summary,
    run_deterministic_audit_on_html,
)
from app.services.autofix_service import (
    _read_snapshot_html,
    ensure_milestone4_tables_sqlite,
    splice_patch_into_html,
)

LIVE_NETWORK_CHECK_KEYS = {
    "security_headers_tls",
    "broken_links_404",
    "gov_domain_check",
}


def ensure_milestone5_tables_sqlite(conn: sqlite3.Connection) -> None:
    """Create Milestone 5 verification_runs & manual_attestations tables if running via sqlite3."""
    ensure_milestone4_tables_sqlite(conn)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS manual_attestations (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            gigw_clause_code TEXT NOT NULL,
            check_title TEXT NOT NULL,
            check_classification TEXT NOT NULL DEFAULT 'manual',
            status TEXT NOT NULL DEFAULT 'pending',
            reviewer_name TEXT,
            notes TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS verification_runs (
            id TEXT PRIMARY KEY,
            original_scan_id TEXT NOT NULL,
            rescan_id TEXT NOT NULL,
            certificate_id TEXT NOT NULL UNIQUE,
            target_url TEXT NOT NULL,
            patch_ids_json TEXT NOT NULL DEFAULT '[]',
            comparison_scope_note TEXT NOT NULL DEFAULT '',
            before_automated_score REAL,
            after_automated_score REAL,
            before_passed_count INTEGER NOT NULL DEFAULT 0,
            after_passed_count INTEGER NOT NULL DEFAULT 0,
            before_failed_count INTEGER NOT NULL DEFAULT 0,
            after_failed_count INTEGER NOT NULL DEFAULT 0,
            before_manual_count INTEGER NOT NULL DEFAULT 0,
            after_manual_count INTEGER NOT NULL DEFAULT 0,
            before_not_tested_count INTEGER NOT NULL DEFAULT 0,
            after_not_tested_count INTEGER NOT NULL DEFAULT 0,
            resolved_count INTEGER NOT NULL DEFAULT 0,
            still_failing_count INTEGER NOT NULL DEFAULT 0,
            manual_required_count INTEGER NOT NULL DEFAULT 0,
            not_tested_count INTEGER NOT NULL DEFAULT 0,
            validation_not_possible_count INTEGER NOT NULL DEFAULT 0,
            regressions_count INTEGER NOT NULL DEFAULT 0,
            verification_status TEXT NOT NULL DEFAULT 'manual_verification_pending',
            resolved_findings_json TEXT NOT NULL DEFAULT '[]',
            unresolved_findings_json TEXT NOT NULL DEFAULT '[]',
            regressions_json TEXT NOT NULL DEFAULT '[]',
            manual_items_json TEXT NOT NULL DEFAULT '[]',
            not_tested_items_json TEXT NOT NULL DEFAULT '[]',
            all_comparisons_json TEXT NOT NULL DEFAULT '[]',
            score_explanation TEXT NOT NULL DEFAULT '',
            certification_disclaimer TEXT NOT NULL DEFAULT '',
            original_snapshot_sha256 TEXT,
            corrected_html_sha256 TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _sha256_text(content: Optional[str]) -> Optional[str]:
    if content is None:
        return None
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _finding_key(finding: Dict[str, Any]) -> str:
    code = (finding.get("gigw_clause_code") or "").strip()
    if code:
        return f"clause:{code}"
    return f"title:{finding.get('title', '').strip().lower()}"


def _compare_and_verify_findings(
    *,
    original_scan: Dict[str, Any],
    rescan_summary: Dict[str, Any],
    rescan_source_type: str,
    orig_findings: Sequence[Dict[str, Any]],
    new_findings: Sequence[Dict[str, Any]],
    clauses_by_code: Dict[str, ClauseRecord],
    approved_patches: Sequence[Dict[str, Any]],
    human_attestations: Dict[str, Dict[str, Any]],
    rescan_id: str,
    orig_snapshot_sha256: Optional[str],
    corrected_html_sha256: Optional[str],
) -> Dict[str, Any]:
    """Core deterministic comparison, verification status classification, and regression detector."""
    orig_map = {_finding_key(f): f for f in orig_findings}
    new_map = {_finding_key(f): f for f in new_findings}

    patches_by_clause: Dict[str, List[str]] = {}
    for p in approved_patches:
        cc = p.get("gigw_clause_code") or ""
        patches_by_clause.setdefault(cc, []).append(p["patch_id"])

    is_static_html_rescan = (
        rescan_source_type == "remediated_html"
        and original_scan.get("source_type", "url") == "url"
    )

    resolved_findings: List[Dict[str, Any]] = []
    unresolved_findings: List[Dict[str, Any]] = []
    regressions: List[Dict[str, Any]] = []
    manual_items: List[Dict[str, Any]] = []
    not_tested_items: List[Dict[str, Any]] = []
    all_comparisons: List[Dict[str, Any]] = []

    all_keys = list(orig_map.keys()) + [k for k in new_map.keys() if k not in orig_map]

    for key in all_keys:
        orig_f = orig_map.get(key)
        new_f = new_map.get(key)
        clause_code = (orig_f or new_f or {}).get("gigw_clause_code")
        clause_obj = clauses_by_code.get(clause_code or "")
        auto_check_key = clause_obj.auto_check_key if clause_obj else None
        classification = (orig_f or new_f or {}).get("check_classification", "manual")
        if hasattr(classification, "value"):
            classification = classification.value

        title = (orig_f or new_f or {}).get("title", "")
        citation = (orig_f or new_f or {}).get("clause_citation", "")
        attest = human_attestations.get(clause_code or "")
        human_verified = bool(attest and attest.get("status") == "verified")
        patch_ids_for_clause = patches_by_clause.get(clause_code or "", [])

        orig_outcome = orig_f.get("check_outcome") if orig_f else "absent"
        new_outcome = new_f.get("check_outcome") if new_f else "not_tested"
        orig_evidence = orig_f.get("evidence") if orig_f else None
        new_evidence = new_f.get("evidence") if new_f else None

        # Live-network / HTTP-header checks cannot be reliably validated in static HTML re-scan
        is_live_only_check = bool(auto_check_key in LIVE_NETWORK_CHECK_KEYS)
        if is_static_html_rescan and is_live_only_check:
            if orig_outcome == "failed":
                v_status = "validation_not_possible"
                reason = (
                    f"Original assessment failed live HTTP/network check ({auto_check_key}), "
                    "which cannot be verified from static corrected HTML alone."
                )
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": v_status,
                    "before_outcome": orig_outcome,
                    "after_outcome": "not_tested",
                    "before_evidence": orig_evidence,
                    "after_evidence": reason,
                    "patch_ids": patch_ids_for_clause,
                    "reason": reason,
                }
                not_tested_items.append(entry)
                all_comparisons.append(entry)
            else:
                v_status = "not_tested"
                reason = (
                    f"Live HTTP/network check ({auto_check_key}) skipped in static HTML re-scan "
                    "to prevent false passes or regressions."
                )
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": v_status,
                    "before_outcome": orig_outcome,
                    "after_outcome": "not_tested",
                    "before_evidence": orig_evidence,
                    "after_evidence": reason,
                    "patch_ids": patch_ids_for_clause,
                    "reason": reason,
                }
                not_tested_items.append(entry)
                all_comparisons.append(entry)
            continue

        # Case 1: New clause or previously passing/manual/not_tested check that NOW fails -> REGRESSION
        if orig_outcome in ("passed", "manual_verification_required", "not_tested", "absent") and new_outcome == "failed":
            reg_type = (
                "previously_passed_now_failed"
                if orig_outcome == "passed"
                else ("new_issue_introduced" if orig_outcome == "absent" else "new_failure_introduced")
            )
            reason = (
                f"Regression ({reg_type}): originally '{orig_outcome}', now failed deterministic check: "
                f"{new_evidence or 'Check failed after remediation.'}"
            )
            reg_entry = {
                "gigw_clause_code": clause_code,
                "clause_citation": citation,
                "title": title,
                "check_classification": classification,
                "verification_status": "still_failing",
                "regression_type": reg_type,
                "before_outcome": orig_outcome,
                "after_outcome": new_outcome,
                "before_evidence": orig_evidence,
                "after_evidence": new_evidence,
                "selector_or_snippet": new_f.get("selector_or_snippet") if new_f else None,
                "patch_ids": patch_ids_for_clause,
                "reason": reason,
            }
            regressions.append(reg_entry)
            unresolved_findings.append(reg_entry)
            all_comparisons.append(reg_entry)
            continue

        # Case 2: Originally FAILED
        if orig_outcome == "failed":
            if new_outcome == "passed":
                if classification == "automated" or human_verified:
                    v_status = "resolved"
                    reason = (
                        f"Deterministic check passed with supporting evidence: {new_evidence}"
                        if classification == "automated"
                        else f"Deterministic check passed and authorized human attestation recorded by {attest.get('reviewer_name')}."
                    )
                    entry = {
                        "gigw_clause_code": clause_code,
                        "clause_citation": citation,
                        "title": title,
                        "check_classification": classification,
                        "verification_status": v_status,
                        "before_outcome": orig_outcome,
                        "after_outcome": new_outcome,
                        "before_evidence": orig_evidence,
                        "after_evidence": new_evidence,
                        "patch_ids": patch_ids_for_clause,
                        "reason": reason,
                    }
                    resolved_findings.append(entry)
                    all_comparisons.append(entry)
                else:
                    v_status = "manual_verification_required"
                    reason = (
                        f"Deterministic HTML check passed ({new_evidence}), but clause is '{classification}' "
                        "and requires human verification attestation before marking resolved."
                    )
                    entry = {
                        "gigw_clause_code": clause_code,
                        "clause_citation": citation,
                        "title": title,
                        "check_classification": classification,
                        "verification_status": v_status,
                        "before_outcome": orig_outcome,
                        "after_outcome": new_outcome,
                        "before_evidence": orig_evidence,
                        "after_evidence": new_evidence,
                        "patch_ids": patch_ids_for_clause,
                        "reason": reason,
                    }
                    manual_items.append(entry)
                    all_comparisons.append(entry)
            elif new_outcome == "manual_verification_required":
                if human_verified:
                    entry = {
                        "gigw_clause_code": clause_code,
                        "clause_citation": citation,
                        "title": title,
                        "check_classification": classification,
                        "verification_status": "resolved",
                        "before_outcome": orig_outcome,
                        "after_outcome": "manual_verified_by_reviewer",
                        "before_evidence": orig_evidence,
                        "after_evidence": f"{new_evidence} | Human reviewer: {attest.get('reviewer_name')}",
                        "patch_ids": patch_ids_for_clause,
                        "reason": "Cleared deterministic failure and verified via authorized human attestation.",
                    }
                    resolved_findings.append(entry)
                    all_comparisons.append(entry)
                else:
                    entry = {
                        "gigw_clause_code": clause_code,
                        "clause_citation": citation,
                        "title": title,
                        "check_classification": classification,
                        "verification_status": "manual_verification_required",
                        "before_outcome": orig_outcome,
                        "after_outcome": new_outcome,
                        "before_evidence": orig_evidence,
                        "after_evidence": new_evidence,
                        "patch_ids": patch_ids_for_clause,
                        "reason": (
                            "Deterministic failure cleared, but human WIM / evaluator verification "
                            "is still required for this partially automated check."
                        ),
                    }
                    manual_items.append(entry)
                    all_comparisons.append(entry)
            elif new_outcome == "not_tested":
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": "validation_not_possible",
                    "before_outcome": orig_outcome,
                    "after_outcome": new_outcome,
                    "before_evidence": orig_evidence,
                    "after_evidence": new_evidence,
                    "patch_ids": patch_ids_for_clause,
                    "reason": "Validation not possible under static HTML re-scan.",
                }
                not_tested_items.append(entry)
                all_comparisons.append(entry)
            else:
                # Remains failed
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": "still_failing",
                    "before_outcome": orig_outcome,
                    "after_outcome": new_outcome,
                    "before_evidence": orig_evidence,
                    "after_evidence": new_evidence,
                    "patch_ids": patch_ids_for_clause,
                    "reason": f"Finding remains unresolved: {new_evidence or 'Deterministic check still failed.'}",
                }
                unresolved_findings.append(entry)
                all_comparisons.append(entry)
            continue

        # Case 3: Originally MANUAL_VERIFICATION_REQUIRED
        if orig_outcome == "manual_verification_required":
            if human_verified:
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": "resolved",
                    "before_outcome": orig_outcome,
                    "after_outcome": "manual_verified_by_reviewer",
                    "before_evidence": orig_evidence,
                    "after_evidence": f"Approved by {attest.get('reviewer_name')}: {attest.get('notes') or 'Verified'}",
                    "patch_ids": patch_ids_for_clause,
                    "reason": "Authorized human verification recorded and approved.",
                }
                resolved_findings.append(entry)
                all_comparisons.append(entry)
            else:
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": "manual_verification_required",
                    "before_outcome": orig_outcome,
                    "after_outcome": new_outcome,
                    "before_evidence": orig_evidence,
                    "after_evidence": new_evidence,
                    "patch_ids": patch_ids_for_clause,
                    "reason": "Manual verification boundary preserved; requires authorized human evaluator sign-off.",
                }
                manual_items.append(entry)
                all_comparisons.append(entry)
            continue

        # Case 4: Originally NOT_TESTED
        if orig_outcome == "not_tested":
            if new_outcome == "passed" and classification == "automated":
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": "resolved",
                    "before_outcome": orig_outcome,
                    "after_outcome": new_outcome,
                    "before_evidence": orig_evidence,
                    "after_evidence": new_evidence,
                    "patch_ids": patch_ids_for_clause,
                    "reason": f"Deterministic check passed after previously being not_tested: {new_evidence}",
                }
                resolved_findings.append(entry)
                all_comparisons.append(entry)
            else:
                v_status = "not_tested" if new_outcome == "not_tested" else "validation_not_possible"
                entry = {
                    "gigw_clause_code": clause_code,
                    "clause_citation": citation,
                    "title": title,
                    "check_classification": classification,
                    "verification_status": v_status,
                    "before_outcome": orig_outcome,
                    "after_outcome": new_outcome,
                    "before_evidence": orig_evidence,
                    "after_evidence": new_evidence,
                    "patch_ids": patch_ids_for_clause,
                    "reason": "Check remains outside deterministic single-page HTML test coverage.",
                }
                not_tested_items.append(entry)
                all_comparisons.append(entry)
            continue

        # Case 5: Originally PASSED and still PASSED / non-failing
        all_comparisons.append(
            {
                "gigw_clause_code": clause_code,
                "clause_citation": citation,
                "title": title,
                "check_classification": classification,
                "verification_status": "unchanged_passed" if new_outcome == "passed" else new_outcome,
                "before_outcome": orig_outcome,
                "after_outcome": new_outcome,
                "before_evidence": orig_evidence,
                "after_evidence": new_evidence,
                "patch_ids": patch_ids_for_clause,
                "reason": "Previously passing check preserved.",
            }
        )

    still_failing_count = len(unresolved_findings)
    regressions_count = len(regressions)
    resolved_count = len(resolved_findings)
    manual_count = len(manual_items)
    not_tested_only = sum(1 for x in not_tested_items if x["verification_status"] == "not_tested")
    val_not_possible_count = sum(
        1 for x in not_tested_items if x["verification_status"] == "validation_not_possible"
    )

    if regressions_count > 0:
        overall_v_status = "regressions_detected"
    elif still_failing_count > 0 and resolved_count > 0:
        overall_v_status = "partial_remediation"
    elif still_failing_count > 0:
        overall_v_status = "unresolved"
    elif manual_count > 0 or val_not_possible_count > 0:
        overall_v_status = "manual_verification_pending"
    else:
        overall_v_status = "all_automated_resolved"

    before_passed = original_scan.get("checks_passed_count", 0)
    before_failed = original_scan.get("checks_failed_count", 0)
    after_passed = rescan_summary["checks_passed_count"]
    after_failed = rescan_summary["checks_failed_count"]

    before_score = original_scan.get("automated_score")
    after_score = rescan_summary.get("automated_score")

    scope_note = (
        "Comparison evaluated the untouched original HTML snapshot against the approved corrected HTML "
        "using identical deterministic GIGW 3.0 check rules. Live HTTP response headers and external "
        "broken-link probing are excluded from static HTML re-scans to avoid false passes or false regressions."
        if is_static_html_rescan
        else "Comparison evaluated two full URL assessments on the same target URL and clause scope."
    )

    score_explanation = (
        f"Automated check pass rate = passed / (passed + failed) across deterministically testable checks only "
        f"(Before: {before_passed}/{before_passed + before_failed} = {before_score}%; "
        f"After: {after_passed}/{after_passed + after_failed} = {after_score}%). "
        f"Excludes {manual_count} manual verification item(s) and {not_tested_only + val_not_possible_count} "
        "not-tested / static-unverifiable item(s). Preliminary automated scores do NOT represent official GIGW 3.0 certification."
    )

    cert_ref = f"NX-VER-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{str(uuid4())[:6].upper()}"

    return {
        "verification_id": str(uuid4()),
        "original_scan_id": original_scan["scan_id"],
        "rescan_id": rescan_id,
        "certificate_id": cert_ref,
        "target_url": original_scan["target_url"],
        "patch_ids": [p["patch_id"] for p in approved_patches],
        "comparison_scope_note": scope_note,
        "before_automated_score": before_score,
        "after_automated_score": after_score,
        "before_passed_count": before_passed,
        "after_passed_count": after_passed,
        "before_failed_count": before_failed,
        "after_failed_count": after_failed,
        "before_manual_count": original_scan.get("checks_manual_required_count", 0),
        "after_manual_count": rescan_summary["checks_manual_required_count"],
        "before_not_tested_count": original_scan.get("checks_not_tested_count", 0),
        "after_not_tested_count": rescan_summary["checks_not_tested_count"],
        "resolved_count": resolved_count,
        "still_failing_count": still_failing_count,
        "manual_required_count": manual_count,
        "not_tested_count": not_tested_only,
        "validation_not_possible_count": val_not_possible_count,
        "regressions_count": regressions_count,
        "verification_status": overall_v_status,
        "resolved_findings": resolved_findings,
        "unresolved_findings": unresolved_findings,
        "regressions": regressions,
        "manual_items": manual_items,
        "not_tested_items": not_tested_items,
        "all_comparisons": all_comparisons,
        "score_explanation": score_explanation,
        "certification_disclaimer": CERTIFICATION_DISCLAIMER,
        "original_snapshot_sha256": orig_snapshot_sha256,
        "corrected_html_sha256": corrected_html_sha256,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def build_verification_report_html(v: Dict[str, Any]) -> str:
    """Render an auditable HTML Verification Report without claiming official GIGW certification."""
    esc = html_escape.escape

    def _rows(items: Sequence[Dict[str, Any]], empty_msg: str) -> str:
        if not items:
            return f'<tr><td colspan="4" style="color:#515C89;">{esc(empty_msg)}</td></tr>'
        out = []
        for item in items:
            out.append(
                "<tr>"
                f"<td><strong>{esc(str(item.get('gigw_clause_code') or 'N/A'))}</strong><br/>"
                f"<small>{esc(str(item.get('title') or ''))}</small></td>"
                f"<td>{esc(str(item.get('before_outcome') or ''))} → {esc(str(item.get('after_outcome') or ''))}</td>"
                f"<td>{esc(str(item.get('verification_status') or ''))}</td>"
                f"<td>{esc(str(item.get('reason') or item.get('after_evidence') or ''))}</td>"
                "</tr>"
            )
        return "\n".join(out)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NEXAGOV Verification Report — {esc(v['certificate_id'])}</title>
  <style>
    body {{ font-family: Inter, system-ui, sans-serif; padding: 36px; color: #07152F; background: #F5F7FF; }}
    .card {{ max-width: 960px; margin: 0 auto; background: #FFFFFF; border: 1px solid #C4C5D6; border-radius: 14px; padding: 28px; }}
    .notice {{ background: #FEF3C7; border: 1px solid #F59E0B; color: #78350F; padding: 12px 16px; border-radius: 8px; margin: 14px 0; font-size: 13px; }}
    h1, h2 {{ color: #002E92; }}
    table {{ width: 100%; border-collapse: collapse; margin: 14px 0 24px; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid #E2E1EC; vertical-align: top; }}
    th {{ background: #EEF2FF; color: #07152F; }}
    .meta {{ font-size: 13px; color: #0B2D65; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>NEXAGOV Preliminary Audit Verification Report</h1>
    <p class="meta">
      <strong>Reference ID:</strong> {esc(v['certificate_id'])} |
      <strong>Target URL:</strong> {esc(v['target_url'])} |
      <strong>Status:</strong> {esc(v['verification_status'])}
    </p>
    <p class="meta">
      <strong>Original Scan ID:</strong> {esc(v['original_scan_id'])} |
      <strong>Re-scan ID:</strong> {esc(v['rescan_id'])} |
      <strong>Approved Patches:</strong> {len(v.get('patch_ids') or [])}
    </p>
    <div class="notice">
      <strong>Non-Certification Notice:</strong> {esc(v['certification_disclaimer'])}
    </div>
    <p class="meta"><strong>Score Scope &amp; Formula:</strong> {esc(v['score_explanation'])}</p>
    <p class="meta"><strong>Comparison Scope:</strong> {esc(v['comparison_scope_note'])}</p>
    <table>
      <tr><th>Metric</th><th>Before</th><th>After</th></tr>
      <tr><td>Preliminary Automated Check Score</td><td>{esc(str(v['before_automated_score']))}%</td><td>{esc(str(v['after_automated_score']))}%</td></tr>
      <tr><td>Automated Passed Checks</td><td>{v['before_passed_count']}</td><td>{v['after_passed_count']}</td></tr>
      <tr><td>Failed Deterministic Checks</td><td>{v['before_failed_count']}</td><td>{v['after_failed_count']}</td></tr>
      <tr><td>Resolved / Still Failing / Regressions</td><td colspan="2">Resolved: {v['resolved_count']} | Still Failing: {v['still_failing_count']} | New Regressions: {v['regressions_count']}</td></tr>
      <tr><td>Manual Verification Required / Not Tested</td><td colspan="2">Manual: {v['manual_required_count']} | Not Tested: {v['not_tested_count']} | Validation Not Possible: {v['validation_not_possible_count']}</td></tr>
    </table>

    <h2>New Regressions ({v['regressions_count']})</h2>
    <table>
      <tr><th>Clause &amp; Title</th><th>Before → After</th><th>Status</th><th>Evidence / Reason</th></tr>
      {_rows(v.get('regressions') or [], 'No regressions detected.')}
    </table>

    <h2>Resolved Findings ({v['resolved_count']})</h2>
    <table>
      <tr><th>Clause &amp; Title</th><th>Before → After</th><th>Status</th><th>Evidence / Reason</th></tr>
      {_rows(v.get('resolved_findings') or [], 'No findings met deterministic resolution criteria.')}
    </table>

    <h2>Unresolved / Still Failing ({v['still_failing_count']})</h2>
    <table>
      <tr><th>Clause &amp; Title</th><th>Before → After</th><th>Status</th><th>Evidence / Reason</th></tr>
      {_rows(v.get('unresolved_findings') or [], 'No failing findings remain in static HTML scope.')}
    </table>

    <h2>Manual Verification Required ({v['manual_required_count']})</h2>
    <table>
      <tr><th>Clause &amp; Title</th><th>Before → After</th><th>Status</th><th>Evidence / Reason</th></tr>
      {_rows(v.get('manual_items') or [], 'None.')}
    </table>

    <h2>Not Tested / Validation Not Possible ({v['not_tested_count'] + v['validation_not_possible_count']})</h2>
    <table>
      <tr><th>Clause &amp; Title</th><th>Before → After</th><th>Status</th><th>Evidence / Reason</th></tr>
      {_rows(v.get('not_tested_items') or [], 'None.')}
    </table>
  </div>
</body>
</html>
"""


def _row_to_verification_dict(row: Any) -> Dict[str, Any]:
    is_dict_like = hasattr(row, "keys")
    get = (lambda k: row[k]) if is_dict_like else (lambda k: getattr(row, k))

    def _jlist(raw: Any) -> List[Any]:
        try:
            parsed = json.loads(raw or "[]")
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    created_raw = get("created_at")
    created_iso = created_raw.isoformat() if hasattr(created_raw, "isoformat") else str(created_raw)

    return {
        "verification_id": get("id"),
        "original_scan_id": get("original_scan_id"),
        "rescan_id": get("rescan_id"),
        "certificate_id": get("certificate_id"),
        "target_url": get("target_url"),
        "patch_ids": _jlist(get("patch_ids_json")),
        "comparison_scope_note": get("comparison_scope_note"),
        "before_automated_score": get("before_automated_score"),
        "after_automated_score": get("after_automated_score"),
        "before_passed_count": get("before_passed_count"),
        "after_passed_count": get("after_passed_count"),
        "before_failed_count": get("before_failed_count"),
        "after_failed_count": get("after_failed_count"),
        "before_manual_count": get("before_manual_count"),
        "after_manual_count": get("after_manual_count"),
        "before_not_tested_count": get("before_not_tested_count"),
        "after_not_tested_count": get("after_not_tested_count"),
        "resolved_count": get("resolved_count"),
        "still_failing_count": get("still_failing_count"),
        "manual_required_count": get("manual_required_count"),
        "not_tested_count": get("not_tested_count"),
        "validation_not_possible_count": get("validation_not_possible_count"),
        "regressions_count": get("regressions_count"),
        "verification_status": get("verification_status"),
        "resolved_findings": _jlist(get("resolved_findings_json")),
        "unresolved_findings": _jlist(get("unresolved_findings_json")),
        "regressions": _jlist(get("regressions_json")),
        "manual_items": _jlist(get("manual_items_json")),
        "not_tested_items": _jlist(get("not_tested_items_json")),
        "all_comparisons": _jlist(get("all_comparisons_json")),
        "score_explanation": get("score_explanation"),
        "certification_disclaimer": get("certification_disclaimer"),
        "original_snapshot_sha256": get("original_snapshot_sha256"),
        "corrected_html_sha256": get("corrected_html_sha256"),
        "created_at": created_iso,
    }


# ---------------------------------------------------------------------------
# Pure-sqlite3 Verification Workflows (used by tests & CLI)
# ---------------------------------------------------------------------------

def attest_manual_clause_sqlite(
    db_path: str | Path,
    scan_id: str,
    clause_code: str,
    *,
    status: str = "verified",
    reviewer_name: str = "WIM Auditor",
    notes: str = "",
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        finding = conn.execute(
            "SELECT * FROM scan_findings WHERE scan_id = ? AND gigw_clause_code = ?",
            (scan_id, clause_code),
        ).fetchone()
        if not finding:
            raise KeyError(f"Clause {clause_code} not found under scan '{scan_id}'.")

        now_iso = datetime.now(timezone.utc).isoformat()
        existing = conn.execute(
            "SELECT id FROM manual_attestations WHERE scan_id = ? AND gigw_clause_code = ?",
            (scan_id, clause_code),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE manual_attestations SET status=?, reviewer_name=?, notes=?, updated_at=? WHERE id=?",
                (status, reviewer_name, notes, now_iso, existing["id"]),
            )
            att_id = existing["id"]
        else:
            att_id = str(uuid4())
            conn.execute(
                """
                INSERT INTO manual_attestations (
                    id, scan_id, gigw_clause_code, check_title, check_classification,
                    status, reviewer_name, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    att_id,
                    scan_id,
                    clause_code,
                    finding["title"],
                    finding["check_classification"],
                    status,
                    reviewer_name,
                    notes,
                    now_iso,
                ),
            )
        conn.commit()
        return {
            "id": att_id,
            "scan_id": scan_id,
            "gigw_clause_code": clause_code,
            "status": status,
            "reviewer_name": reviewer_name,
            "notes": notes,
        }
    finally:
        conn.close()


def run_verification_sqlite(
    db_path: str | Path,
    original_scan_id: str,
    *,
    rescan_id: Optional[str] = None,
    patch_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Execute full before/after verification, regression detection, and persist history via sqlite3."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        clauses = _load_clauses_from_sqlite(conn)
        clauses_by_code = {c.clause_code: c for c in clauses}

        orig_row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (original_scan_id,)).fetchone()
        if not orig_row:
            raise KeyError(f"Original assessment '{original_scan_id}' not found.")

        orig_findings = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ?", (original_scan_id,)
            ).fetchall()
        ]
        orig_dict = dict(orig_row)
        orig_dict["scan_id"] = orig_row["id"]

        orig_html = _read_snapshot_html(orig_row["snapshot_html_path"])
        orig_sha = _sha256_text(orig_html)

        # Load approved patches
        all_patch_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM autofix_patches WHERE scan_id = ? AND approval_status = 'approved' ORDER BY approved_at ASC, created_at ASC",
                (original_scan_id,),
            ).fetchall()
        ]
        if patch_ids is not None:
            requested_set = set(patch_ids)
            approved_patches = [p for p in all_patch_rows if p["id"] in requested_set]
            if len(approved_patches) != len(requested_set):
                raise ValueError("One or more specified patches are missing or not approved.")
        else:
            approved_patches = all_patch_rows

        for p in approved_patches:
            p["patch_id"] = p["id"]

        attest_rows = conn.execute(
            "SELECT * FROM manual_attestations WHERE scan_id = ?", (original_scan_id,)
        ).fetchall()
        attest_map = {r["gigw_clause_code"]: dict(r) for r in attest_rows}

        if rescan_id:
            re_row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (rescan_id,)).fetchone()
            if not re_row:
                raise KeyError(f"Re-scan '{rescan_id}' not found.")
            if re_row["target_url"] != orig_row["target_url"]:
                raise ValueError(
                    "Cannot compare unrelated assessments with different target URLs."
                )
            new_findings = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM scan_findings WHERE scan_id = ?", (rescan_id,)
                ).fetchall()
            ]
            if len(orig_findings) != len(new_findings) and (
                len(orig_findings) > 50 and len(new_findings) <= 50
                or len(new_findings) > 50 and len(orig_findings) <= 50
            ):
                raise ValueError(
                    "Cannot compare assessments run with mismatched clause inclusion configurations."
                )
            rescan_summary = {
                "automated_score": re_row["automated_score"],
                "checks_passed_count": re_row["checks_passed_count"],
                "checks_failed_count": re_row["checks_failed_count"],
                "checks_manual_required_count": re_row["checks_manual_required_count"],
                "checks_not_tested_count": re_row["checks_not_tested_count"],
            }
            resolved_rescan_id = rescan_id
            rescan_source_type = re_row["source_type"]
            corrected_sha = None
        else:
            # Build corrected HTML from untouched original snapshot + approved patches
            working_html = orig_html
            if working_html is not None:
                for p in approved_patches:
                    spliced = splice_patch_into_html(
                        working_html, p["original_snippet"], p["patched_snippet"]
                    )
                    if spliced is not None:
                        working_html = spliced
            elif approved_patches and approved_patches[-1].get("modified_full_html"):
                working_html = approved_patches[-1]["modified_full_html"]
            else:
                raise ValueError(
                    "No HTML snapshot or modified full HTML available to execute verification re-scan."
                )

            corrected_sha = _sha256_text(working_html)
            include_manual = len(orig_findings) > 45
            _page, _dom, new_findings, metadata = run_deterministic_audit_on_html(
                clauses,
                working_html,
                orig_row["target_url"],
                include_manual_clauses=include_manual,
            )
            rescan_summary = compute_outcome_summary(new_findings)
            resolved_rescan_id = str(uuid4())
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO scan_runs (
                    id, target_url, final_url, source_type, status, http_status,
                    fetch_duration_ms, automated_score, automated_checks_passed,
                    automated_checks_total, partial_checks_count, manual_checks_count,
                    checks_passed_count, checks_failed_count, checks_manual_required_count,
                    checks_not_tested_count, certification_notice, page_metadata_json,
                    snapshot_html_path, created_at, completed_at
                ) VALUES (?, ?, ?, 'remediated_html', 'completed', 200, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_rescan_id,
                    orig_row["target_url"],
                    orig_row["final_url"] or orig_row["target_url"],
                    rescan_summary["automated_score"],
                    rescan_summary["automated_checks_passed"],
                    rescan_summary["automated_checks_total"],
                    rescan_summary["partial_checks_count"],
                    rescan_summary["manual_checks_count"],
                    rescan_summary["checks_passed_count"],
                    rescan_summary["checks_failed_count"],
                    rescan_summary["checks_manual_required_count"],
                    rescan_summary["checks_not_tested_count"],
                    CERTIFICATION_DISCLAIMER,
                    json.dumps(metadata),
                    orig_row["snapshot_html_path"],
                    now_iso,
                    now_iso,
                ),
            )
            for fd in new_findings:
                conn.execute(
                    """
                    INSERT INTO scan_findings (
                        id, scan_id, gigw_clause_code, clause_citation, wcag_reference,
                        risks_addressed_json, title, category, check_outcome, severity,
                        priority, check_classification, verification_method, verification_status,
                        issue_description, selector_or_snippet, evidence, impact_summary,
                        suggested_remediation, confidence, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fd["id"],
                        resolved_rescan_id,
                        fd["gigw_clause_code"],
                        fd["clause_citation"],
                        fd["wcag_reference"],
                        json.dumps(fd["risks_addressed"]),
                        fd["title"],
                        fd["category"],
                        fd["check_outcome"],
                        fd["severity"],
                        fd["priority"],
                        fd["check_classification"],
                        fd["verification_method"],
                        fd["verification_status"],
                        fd["issue_description"],
                        fd["selector_or_snippet"],
                        fd["evidence"],
                        fd["impact_summary"],
                        fd["suggested_remediation"],
                        fd["confidence"],
                        fd["limitations"],
                        now_iso,
                    ),
                )
            rescan_source_type = "remediated_html"

        verification = _compare_and_verify_findings(
            original_scan=orig_dict,
            rescan_summary=rescan_summary,
            rescan_source_type=rescan_source_type,
            orig_findings=orig_findings,
            new_findings=new_findings,
            clauses_by_code=clauses_by_code,
            approved_patches=approved_patches,
            human_attestations=attest_map,
            rescan_id=resolved_rescan_id,
            orig_snapshot_sha256=orig_sha,
            corrected_html_sha256=corrected_sha,
        )

        conn.execute(
            """
            INSERT INTO verification_runs (
                id, original_scan_id, rescan_id, certificate_id, target_url, patch_ids_json,
                comparison_scope_note, before_automated_score, after_automated_score,
                before_passed_count, after_passed_count, before_failed_count, after_failed_count,
                before_manual_count, after_manual_count, before_not_tested_count, after_not_tested_count,
                resolved_count, still_failing_count, manual_required_count,
                not_tested_count, validation_not_possible_count, regressions_count,
                verification_status, resolved_findings_json, unresolved_findings_json,
                regressions_json, manual_items_json, not_tested_items_json,
                all_comparisons_json, score_explanation, certification_disclaimer,
                original_snapshot_sha256, corrected_html_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                verification["verification_id"],
                verification["original_scan_id"],
                verification["rescan_id"],
                verification["certificate_id"],
                verification["target_url"],
                json.dumps(verification["patch_ids"]),
                verification["comparison_scope_note"],
                verification["before_automated_score"],
                verification["after_automated_score"],
                verification["before_passed_count"],
                verification["after_passed_count"],
                verification["before_failed_count"],
                verification["after_failed_count"],
                verification["before_manual_count"],
                verification["after_manual_count"],
                verification["before_not_tested_count"],
                verification["after_not_tested_count"],
                verification["resolved_count"],
                verification["still_failing_count"],
                verification["manual_required_count"],
                verification["not_tested_count"],
                verification["validation_not_possible_count"],
                verification["regressions_count"],
                verification["verification_status"],
                json.dumps(verification["resolved_findings"]),
                json.dumps(verification["unresolved_findings"]),
                json.dumps(verification["regressions"]),
                json.dumps(verification["manual_items"]),
                json.dumps(verification["not_tested_items"]),
                json.dumps(verification["all_comparisons"]),
                verification["score_explanation"],
                verification["certification_disclaimer"],
                verification["original_snapshot_sha256"],
                verification["corrected_html_sha256"],
                verification["created_at"],
            ),
        )
        conn.commit()
        return verification
    finally:
        conn.close()


def list_verification_history_sqlite(
    db_path: str | Path, *, original_scan_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        if original_scan_id:
            rows = conn.execute(
                "SELECT * FROM verification_runs WHERE original_scan_id = ? ORDER BY created_at DESC",
                (original_scan_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM verification_runs ORDER BY created_at DESC"
            ).fetchall()
        return [_row_to_verification_dict(r) for r in rows]
    finally:
        conn.close()


def get_verification_sqlite(
    db_path: str | Path, verification_id: str
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        row = conn.execute(
            "SELECT * FROM verification_runs WHERE id = ?", (verification_id,)
        ).fetchone()
        if not row:
            raise KeyError(f"VerificationRun '{verification_id}' not found.")
        return _row_to_verification_dict(row)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# SQLModel Verification Workflows (used by FastAPI routes)
# ---------------------------------------------------------------------------

def attest_manual_clause_sqlmodel(
    session: Session,
    scan_id: str,
    clause_code: str,
    *,
    status: str = "verified",
    reviewer_name: str = "WIM Auditor",
    notes: str = "",
) -> Dict[str, Any]:
    finding = session.exec(
        select(ScanFinding)
        .where(ScanFinding.scan_id == scan_id)
        .where(ScanFinding.gigw_clause_code == clause_code)
    ).first()
    if not finding:
        raise KeyError(f"Clause {clause_code} not found under scan '{scan_id}'.")

    v_status = VerificationStatus(status)
    existing = session.exec(
        select(ManualAttestation)
        .where(ManualAttestation.scan_id == scan_id)
        .where(ManualAttestation.gigw_clause_code == clause_code)
    ).first()
    now = datetime.now(timezone.utc)
    if existing:
        existing.status = v_status
        existing.reviewer_name = reviewer_name
        existing.notes = notes
        existing.updated_at = now
        session.add(existing)
        session.commit()
        session.refresh(existing)
        att_id = existing.id
    else:
        row = ManualAttestation(
            id=str(uuid4()),
            scan_id=scan_id,
            gigw_clause_code=clause_code,
            check_title=finding.title,
            check_classification=finding.check_classification,
            status=v_status,
            reviewer_name=reviewer_name,
            notes=notes,
            updated_at=now,
        )
        session.add(row)
        session.commit()
        att_id = row.id
    return {
        "id": att_id,
        "scan_id": scan_id,
        "gigw_clause_code": clause_code,
        "status": status,
        "reviewer_name": reviewer_name,
        "notes": notes,
    }


def run_verification_sqlmodel(
    session: Session,
    original_scan_id: str,
    *,
    rescan_id: Optional[str] = None,
    patch_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for run_verification_sqlmodel.")

    orig_scan = session.exec(select(ScanRun).where(ScanRun.id == original_scan_id)).first()
    if not orig_scan:
        raise KeyError(f"Original assessment '{original_scan_id}' not found.")

    orig_findings_rows = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == original_scan_id)).all()
    )
    orig_findings = [
        {
            "id": r.id,
            "gigw_clause_code": r.gigw_clause_code,
            "clause_citation": r.clause_citation,
            "title": r.title,
            "category": r.category,
            "check_outcome": r.check_outcome,
            "check_classification": r.check_classification.value
            if hasattr(r.check_classification, "value")
            else str(r.check_classification),
            "evidence": r.evidence,
            "selector_or_snippet": r.selector_or_snippet,
        }
        for r in orig_findings_rows
    ]
    orig_dict = {
        "scan_id": orig_scan.id,
        "target_url": orig_scan.target_url,
        "source_type": orig_scan.source_type,
        "automated_score": orig_scan.automated_score,
        "checks_passed_count": orig_scan.checks_passed_count,
        "checks_failed_count": orig_scan.checks_failed_count,
        "checks_manual_required_count": orig_scan.checks_manual_required_count,
        "checks_not_tested_count": orig_scan.checks_not_tested_count,
    }

    orig_html = _read_snapshot_html(orig_scan.snapshot_html_path)
    orig_sha = _sha256_text(orig_html)

    all_approved = list(
        session.exec(
            select(AutoFixPatch)
            .where(AutoFixPatch.scan_id == original_scan_id)
            .where(AutoFixPatch.approval_status == "approved")
        ).all()
    )
    all_approved.sort(key=lambda p: p.approved_at or p.created_at)
    approved_dicts = [
        {
            "patch_id": p.id,
            "gigw_clause_code": p.gigw_clause_code,
            "original_snippet": p.original_snippet,
            "patched_snippet": p.patched_snippet,
            "modified_full_html": p.modified_full_html,
        }
        for p in all_approved
    ]
    if patch_ids is not None:
        req_set = set(patch_ids)
        approved_dicts = [p for p in approved_dicts if p["patch_id"] in req_set]
        if len(approved_dicts) != len(req_set):
            raise ValueError("One or more specified patches are missing or not approved.")

    attest_rows = list(
        session.exec(
            select(ManualAttestation).where(ManualAttestation.scan_id == original_scan_id)
        ).all()
    )
    attest_map = {
        a.gigw_clause_code: {
            "status": a.status.value if hasattr(a.status, "value") else str(a.status),
            "reviewer_name": a.reviewer_name,
            "notes": a.notes,
        }
        for a in attest_rows
    }

    clauses = _load_clauses_from_sqlmodel(session)
    clauses_by_code = {c.clause_code: c for c in clauses}

    if rescan_id:
        re_scan = session.exec(select(ScanRun).where(ScanRun.id == rescan_id)).first()
        if not re_scan:
            raise KeyError(f"Re-scan '{rescan_id}' not found.")
        if re_scan.target_url != orig_scan.target_url:
            raise ValueError("Cannot compare unrelated assessments with different target URLs.")
        re_rows = list(
            session.exec(select(ScanFinding).where(ScanFinding.scan_id == rescan_id)).all()
        )
        new_findings = [
            {
                "id": r.id,
                "gigw_clause_code": r.gigw_clause_code,
                "clause_citation": r.clause_citation,
                "title": r.title,
                "category": r.category,
                "check_outcome": r.check_outcome,
                "check_classification": r.check_classification.value
                if hasattr(r.check_classification, "value")
                else str(r.check_classification),
                "evidence": r.evidence,
                "selector_or_snippet": r.selector_or_snippet,
            }
            for r in re_rows
        ]
        if (len(orig_findings) > 50 and len(new_findings) <= 50) or (
            len(new_findings) > 50 and len(orig_findings) <= 50
        ):
            raise ValueError(
                "Cannot compare assessments run with mismatched clause inclusion configurations."
            )
        rescan_summary = {
            "automated_score": re_scan.automated_score,
            "checks_passed_count": re_scan.checks_passed_count,
            "checks_failed_count": re_scan.checks_failed_count,
            "checks_manual_required_count": re_scan.checks_manual_required_count,
            "checks_not_tested_count": re_scan.checks_not_tested_count,
        }
        resolved_rescan_id = rescan_id
        rescan_source_type = re_scan.source_type
        corrected_sha = None
    else:
        working_html = orig_html
        if working_html is not None:
            for p in approved_dicts:
                spliced = splice_patch_into_html(
                    working_html, p["original_snippet"], p["patched_snippet"]
                )
                if spliced is not None:
                    working_html = spliced
        elif approved_dicts and approved_dicts[-1].get("modified_full_html"):
            working_html = approved_dicts[-1]["modified_full_html"]
        else:
            raise ValueError(
                "No HTML snapshot or modified full HTML available to execute verification re-scan."
            )

        corrected_sha = _sha256_text(working_html)
        include_manual = len(orig_findings) > 45
        _page, _dom, new_findings, metadata = run_deterministic_audit_on_html(
            clauses,
            working_html,
            orig_scan.target_url,
            include_manual_clauses=include_manual,
        )
        rescan_summary = compute_outcome_summary(new_findings)
        now = datetime.now(timezone.utc)
        re_scan = ScanRun(
            id=str(uuid4()),
            target_url=orig_scan.target_url,
            final_url=orig_scan.final_url or orig_scan.target_url,
            source_type="remediated_html",
            status=ScanStatus.COMPLETED,
            http_status=200,
            fetch_duration_ms=0,
            automated_score=rescan_summary["automated_score"],
            automated_checks_passed=rescan_summary["automated_checks_passed"],
            automated_checks_total=rescan_summary["automated_checks_total"],
            partial_checks_count=rescan_summary["partial_checks_count"],
            manual_checks_count=rescan_summary["manual_checks_count"],
            checks_passed_count=rescan_summary["checks_passed_count"],
            checks_failed_count=rescan_summary["checks_failed_count"],
            checks_manual_required_count=rescan_summary["checks_manual_required_count"],
            checks_not_tested_count=rescan_summary["checks_not_tested_count"],
            certification_notice=CERTIFICATION_DISCLAIMER,
            page_metadata_json=json.dumps(metadata),
            snapshot_html_path=orig_scan.snapshot_html_path,
            created_at=now,
            completed_at=now,
        )
        session.add(re_scan)
        for fd in new_findings:
            session.add(
                ScanFinding(
                    id=fd["id"],
                    scan_id=re_scan.id,
                    gigw_clause_code=fd["gigw_clause_code"],
                    clause_citation=fd["clause_citation"],
                    wcag_reference=fd["wcag_reference"],
                    risks_addressed_json=json.dumps(fd["risks_addressed"]),
                    title=fd["title"],
                    category=fd["category"],
                    check_outcome=fd["check_outcome"],
                    severity=IssueSeverity(fd["severity"]),
                    priority=fd["priority"],
                    check_classification=CheckClassification(fd["check_classification"]),
                    verification_method=fd["verification_method"],
                    verification_status=VerificationStatus(fd["verification_status"]),
                    issue_description=fd["issue_description"],
                    selector_or_snippet=fd["selector_or_snippet"],
                    evidence=fd["evidence"],
                    impact_summary=fd["impact_summary"],
                    suggested_remediation=fd["suggested_remediation"],
                    confidence=fd["confidence"],
                    limitations=fd["limitations"],
                )
            )
        resolved_rescan_id = re_scan.id
        rescan_source_type = "remediated_html"

    verification = _compare_and_verify_findings(
        original_scan=orig_dict,
        rescan_summary=rescan_summary,
        rescan_source_type=rescan_source_type,
        orig_findings=orig_findings,
        new_findings=new_findings,
        clauses_by_code=clauses_by_code,
        approved_patches=approved_dicts,
        human_attestations=attest_map,
        rescan_id=resolved_rescan_id,
        orig_snapshot_sha256=orig_sha,
        corrected_html_sha256=corrected_sha,
    )

    v_row = VerificationRun(
        id=verification["verification_id"],
        original_scan_id=verification["original_scan_id"],
        rescan_id=verification["rescan_id"],
        certificate_id=verification["certificate_id"],
        target_url=verification["target_url"],
        patch_ids_json=json.dumps(verification["patch_ids"]),
        comparison_scope_note=verification["comparison_scope_note"],
        before_automated_score=verification["before_automated_score"],
        after_automated_score=verification["after_automated_score"],
        before_passed_count=verification["before_passed_count"],
        after_passed_count=verification["after_passed_count"],
        before_failed_count=verification["before_failed_count"],
        after_failed_count=verification["after_failed_count"],
        before_manual_count=verification["before_manual_count"],
        after_manual_count=verification["after_manual_count"],
        before_not_tested_count=verification["before_not_tested_count"],
        after_not_tested_count=verification["after_not_tested_count"],
        resolved_count=verification["resolved_count"],
        still_failing_count=verification["still_failing_count"],
        manual_required_count=verification["manual_required_count"],
        not_tested_count=verification["not_tested_count"],
        validation_not_possible_count=verification["validation_not_possible_count"],
        regressions_count=verification["regressions_count"],
        verification_status=verification["verification_status"],
        resolved_findings_json=json.dumps(verification["resolved_findings"]),
        unresolved_findings_json=json.dumps(verification["unresolved_findings"]),
        regressions_json=json.dumps(verification["regressions"]),
        manual_items_json=json.dumps(verification["manual_items"]),
        not_tested_items_json=json.dumps(verification["not_tested_items"]),
        all_comparisons_json=json.dumps(verification["all_comparisons"]),
        score_explanation=verification["score_explanation"],
        certification_disclaimer=verification["certification_disclaimer"],
        original_snapshot_sha256=verification["original_snapshot_sha256"],
        corrected_html_sha256=verification["corrected_html_sha256"],
    )
    session.add(v_row)
    session.commit()
    session.refresh(v_row)
    return _row_to_verification_dict(v_row)


def list_verification_history_sqlmodel(
    session: Session, *, original_scan_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    stmt = select(VerificationRun)
    if original_scan_id:
        stmt = stmt.where(VerificationRun.original_scan_id == original_scan_id)
    rows = list(session.exec(stmt).all())
    rows.sort(key=lambda r: r.created_at, reverse=True)
    return [_row_to_verification_dict(r) for r in rows]


def get_verification_sqlmodel(
    session: Session, verification_id: str
) -> Dict[str, Any]:
    row = session.exec(
        select(VerificationRun).where(VerificationRun.id == verification_id)
    ).first()
    if not row:
        raise KeyError(f"VerificationRun '{verification_id}' not found.")
    return _row_to_verification_dict(row)


def _compute_overview_from_rows(
    *,
    scans: List[Dict[str, Any]],
    verifications: List[Dict[str, Any]],
    latest_scan_findings: List[Dict[str, Any]],
    approved_patches_count: int,
    ai_analyses_count: int,
    critical_findings_count: int = 0,
    high_findings_count: int = 0,
) -> Dict[str, Any]:
    url_scans = [s for s in scans if s.get("source_type") != "remediated_html"]
    unique_websites = {s.get("target_url") for s in url_scans if s.get("target_url")}
    scored_scans = [
        s["automated_score"] for s in url_scans if s.get("automated_score") is not None
    ]
    avg_score = round(sum(scored_scans) / len(scored_scans), 1) if scored_scans else None

    total_passed = sum(int(s.get("checks_passed_count") or 0) for s in url_scans)
    total_failed = sum(int(s.get("checks_failed_count") or 0) for s in url_scans)
    total_manual = sum(int(s.get("checks_manual_required_count") or 0) for s in url_scans)

    latest_v = verifications[0] if verifications else None
    verified_resolved_count = sum(int(v.get("resolved_count") or 0) for v in verifications[:1])

    chapters = {
        "5.1": {"label": "Quality (5.1)", "passed": 0, "failed": 0, "manual": 0},
        "5.2": {"label": "Accessibility (5.2)", "passed": 0, "failed": 0, "manual": 0},
        "5.3": {"label": "Cybersecurity (5.3)", "passed": 0, "failed": 0, "manual": 0},
        "5.4": {"label": "Lifecycle (5.4)", "passed": 0, "failed": 0, "manual": 0},
    }
    lang_clauses: Dict[str, Dict[str, Any]] = {}
    for f in latest_scan_findings:
        code = str(f.get("gigw_clause_code") or "")
        outcome = f.get("check_outcome")
        prefix = code[:3]
        if prefix in chapters:
            if outcome == "passed":
                chapters[prefix]["passed"] += 1
            elif outcome == "failed":
                chapters[prefix]["failed"] += 1
            elif outcome == "manual_verification_required":
                chapters[prefix]["manual"] += 1
        if code in ("5.2.38", "5.2.39", "5.4.10"):
            lang_clauses[code] = {
                "clause_code": code,
                "title": f.get("title", ""),
                "outcome": outcome,
                "evidence": f.get("evidence", ""),
            }

    return {
        "assessments_count": len(url_scans),
        "websites_scanned_count": len(unique_websites),
        "total_runs_count": len(scans),
        "average_automated_score": avg_score,
        "total_passed_checks": total_passed,
        "total_failed_checks": total_failed,
        "critical_findings_count": critical_findings_count,
        "high_findings_count": high_findings_count,
        "total_manual_required": total_manual,
        "verifications_count": len(verifications),
        "verified_resolved_count": verified_resolved_count,
        "approved_patches_count": approved_patches_count,
        "ai_analyses_count": ai_analyses_count,
        "chapter_breakdown": list(chapters.values()),
        "language_checks": list(lang_clauses.values()),
        "latest_verification": latest_v,
        "recent_scans": [
            {
                "scan_id": s["id"],
                "target_url": s["target_url"],
                "source_type": s.get("source_type", "url"),
                "automated_score": s.get("automated_score"),
                "checks_passed_count": int(s.get("checks_passed_count") or 0),
                "checks_failed_count": int(s.get("checks_failed_count") or 0),
                "checks_manual_required_count": int(s.get("checks_manual_required_count") or 0),
                "created_at": s["created_at"],
            }
            for s in scans[:6]
        ],
        "certification_disclaimer": CERTIFICATION_DISCLAIMER,
    }


def get_dashboard_overview_sqlite(db_path: str | Path) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone5_tables_sqlite(conn)
        scan_rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM scan_runs ORDER BY created_at DESC").fetchall()
        ]
        ver_rows = [
            _row_to_verification_dict(r)
            for r in conn.execute(
                "SELECT * FROM verification_runs ORDER BY created_at DESC"
            ).fetchall()
        ]
        primary_scans = [s for s in scan_rows if s.get("source_type") != "remediated_html"]
        latest_findings: List[Dict[str, Any]] = []
        if primary_scans:
            latest_findings = [
                dict(r)
                for r in conn.execute(
                    "SELECT gigw_clause_code, title, check_outcome, evidence FROM scan_findings WHERE scan_id = ?",
                    (primary_scans[0]["id"],),
                ).fetchall()
            ]
        def _table_exists(tbl: str) -> bool:
            return (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (tbl,),
                ).fetchone()
                is not None
            )

        approved_cnt = (
            conn.execute(
                "SELECT COUNT(*) FROM autofix_patches WHERE approval_status = 'approved'"
            ).fetchone()[0]
            if _table_exists("autofix_patches")
            else 0
        )
        ai_cnt = (
            conn.execute("SELECT COUNT(*) FROM finding_ai_analyses").fetchone()[0]
            if _table_exists("finding_ai_analyses")
            else 0
        )
        sev_counts = {"critical": 0, "high": 0}
        if primary_scans and _table_exists("scan_findings"):
            for r in conn.execute(
                """
                SELECT LOWER(sf.severity) AS sev, COUNT(*) AS cnt
                FROM scan_findings sf
                JOIN scan_runs sr ON sr.id = sf.scan_id
                WHERE sr.source_type != 'remediated_html'
                  AND sf.check_outcome = 'failed'
                  AND LOWER(sf.severity) IN ('critical', 'high')
                GROUP BY LOWER(sf.severity)
                """
            ).fetchall():
                sev_counts[r["sev"]] = int(r["cnt"])
        return _compute_overview_from_rows(
            scans=scan_rows,
            verifications=ver_rows,
            latest_scan_findings=latest_findings,
            approved_patches_count=int(approved_cnt),
            ai_analyses_count=int(ai_cnt),
            critical_findings_count=sev_counts["critical"],
            high_findings_count=sev_counts["high"],
        )
    finally:
        conn.close()


def get_dashboard_overview_sqlmodel(session: Session) -> Dict[str, Any]:
    """Compute real, non-hardcoded governance overview metrics from persisted scans & verifications."""
    scans = list(session.exec(select(ScanRun)).all())
    scans.sort(key=lambda s: s.created_at, reverse=True)
    verifications = list(session.exec(select(VerificationRun)).all())
    verifications.sort(key=lambda v: v.created_at, reverse=True)

    scan_dicts = [
        {
            "id": s.id,
            "target_url": s.target_url,
            "source_type": s.source_type,
            "automated_score": s.automated_score,
            "checks_passed_count": s.checks_passed_count,
            "checks_failed_count": s.checks_failed_count,
            "checks_manual_required_count": s.checks_manual_required_count,
            "created_at": s.created_at.isoformat(),
        }
        for s in scans
    ]
    ver_dicts = [_row_to_verification_dict(v) for v in verifications]

    primary_scans = [s for s in scans if s.source_type != "remediated_html"]
    primary_ids = {s.id for s in primary_scans}
    latest_findings: List[Dict[str, Any]] = []
    if primary_scans:
        f_rows = list(
            session.exec(
                select(ScanFinding).where(ScanFinding.scan_id == primary_scans[0].id)
            ).all()
        )
        latest_findings = [
            {
                "gigw_clause_code": f.gigw_clause_code,
                "title": f.title,
                "check_outcome": f.check_outcome,
                "evidence": f.evidence,
            }
            for f in f_rows
        ]

    critical_cnt = 0
    high_cnt = 0
    if primary_ids:
        failed_rows = list(
            session.exec(
                select(ScanFinding).where(ScanFinding.check_outcome == "failed")
            ).all()
        )
        for f in failed_rows:
            if f.scan_id not in primary_ids:
                continue
            sev_val = (
                f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            ).lower()
            if sev_val == "critical":
                critical_cnt += 1
            elif sev_val == "high":
                high_cnt += 1

    approved_cnt = len(
        list(
            session.exec(
                select(AutoFixPatch).where(AutoFixPatch.approval_status == "approved")
            ).all()
        )
    )
    ai_cnt = len(list(session.exec(select(FindingAiAnalysis.id)).all()))

    return _compute_overview_from_rows(
        scans=scan_dicts,
        verifications=ver_dicts,
        latest_scan_findings=latest_findings,
        approved_patches_count=approved_cnt,
        ai_analyses_count=ai_cnt,
        critical_findings_count=critical_cnt,
        high_findings_count=high_cnt,
    )


def _build_citizen_lab_profiles(
    scan_id: str,
    target_url: str,
    findings: List[Dict[str, Any]],
    page_metadata: Dict[str, Any],
) -> Dict[str, Any]:
    by_code = {str(f.get("gigw_clause_code") or ""): f for f in findings}

    def _summarize(mode_id: str, codes: Sequence[str], fallback_note: str) -> Dict[str, Any]:
        matched = [by_code[c] for c in codes if c in by_code]
        passed = sum(1 for m in matched if m.get("check_outcome") == "passed")
        failed = sum(1 for m in matched if m.get("check_outcome") == "failed")
        manual = sum(
            1 for m in matched if m.get("check_outcome") == "manual_verification_required"
        )
        not_tested = sum(1 for m in matched if m.get("check_outcome") == "not_tested")
        if failed > 0:
            status_label = f"{failed} Deterministic Failure(s)"
            tone = "error"
        elif manual > 0 or not_tested > 0:
            status_label = f"{passed} Passed • {manual + not_tested} Manual/Review Needed"
            tone = "warning"
        elif passed > 0:
            status_label = f"{passed}/{passed} Automated Checks Passed"
            tone = "success"
        else:
            status_label = "No Matching Clauses Tested"
            tone = "neutral"

        evidence_parts = [
            f"[{m.get('gigw_clause_code')} {m.get('check_outcome')}] {m.get('evidence') or m.get('title')}"
            for m in matched[:3]
        ]
        return {
            "mode_id": mode_id,
            "clauses_checked": [m.get("gigw_clause_code") for m in matched],
            "passed_count": passed,
            "failed_count": failed,
            "manual_count": manual + not_tested,
            "status_label": status_label,
            "tone": tone,
            "insight": " | ".join(evidence_parts) if evidence_parts else fallback_note,
        }

    html_kb = round((int(page_metadata.get("html_bytes") or 0)) / 1024, 1)
    profiles = [
        _summarize("low-vision", ("5.2.15", "5.2.17"), "Verify 200% zoom reflow manually."),
        _summarize("color-blindness", ("5.2.14", "5.2.18"), "Verify inline color contrast ratios."),
        _summarize("keyboard-only", ("5.2.27", "5.2.33", "5.2.49"), "Test Tab navigation focus rings."),
        _summarize("screen-reader", ("5.2.1", "5.2.7", "5.2.38", "5.2.48"), "Test screen reader landmarks."),
        _summarize("mobile", ("5.1.18", "5.2.17"), "Check 320px/390px responsive viewport."),
        _summarize(
            "low-bandwidth",
            ("5.4.9", "5.1.6", "5.1.15"),
            f"Initial HTML document size: {html_kb} KB.",
        ),
    ]
    return {
        "scan_id": scan_id,
        "target_url": target_url,
        "html_kilobytes": html_kb,
        "profiles": profiles,
        "certification_disclaimer": CERTIFICATION_DISCLAIMER,
    }


def get_citizen_lab_profile_sqlite(db_path: str | Path, scan_id: str) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        scan = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")
        findings = [
            dict(r)
            for r in conn.execute(
                "SELECT gigw_clause_code, title, check_outcome, evidence FROM scan_findings WHERE scan_id = ?",
                (scan_id,),
            ).fetchall()
        ]
        meta = {}
        try:
            meta = json.loads(scan["page_metadata_json"] or "{}")
        except Exception:
            meta = {}
        return _build_citizen_lab_profiles(scan_id, scan["target_url"], findings, meta)
    finally:
        conn.close()


def get_citizen_lab_profile_sqlmodel(session: Session, scan_id: str) -> Dict[str, Any]:
    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")
    f_rows = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
    )
    findings = [
        {
            "gigw_clause_code": f.gigw_clause_code,
            "title": f.title,
            "check_outcome": f.check_outcome,
            "evidence": f.evidence,
        }
        for f in f_rows
    ]
    meta = {}
    try:
        meta = json.loads(scan.page_metadata_json or "{}")
    except Exception:
        meta = {}
    return _build_citizen_lab_profiles(scan.id, scan.target_url, findings, meta)
