"""AI Auto-Fix Studio Service: Safeguarded Gemini remediation, line diffs, deterministic validation, and persistence.

Preserves an untouched copy of the original HTML source, rejects unsafe scripts
or external resource injection, validates fixes deterministically via the
Milestone 2 audit engine, and never publishes changes to a live website.
"""

from __future__ import annotations

import difflib
import json
import re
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
        ScanFinding,
        ScanRun,
        ScanStatus,
        VerificationStatus,
    )

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    AutoFixPatch = Any  # type: ignore[misc,assignment]
    FindingAiAnalysis = Any  # type: ignore[misc,assignment]
    ScanFinding = Any  # type: ignore[misc,assignment]
    ScanRun = Any  # type: ignore[misc,assignment]
    HAS_SQLMODEL = False

from app.core.config import get_settings
from app.services.ai_intelligence_service import (
    GeminiCaller,
    GeminiServiceError,
    _strip_json_fences,
    call_gemini_text,
)
from app.services.audit_engine import (
    CERTIFICATION_DISCLAIMER,
    ClauseRecord,
    _load_clauses_from_sqlite,
    _load_clauses_from_sqlmodel,
    compute_outcome_summary,
    evaluate_single_clause_on_html,
    run_deterministic_audit_on_html,
)
from app.services.rag_service import format_citation, load_catalog_sqlite

AUTOFIX_RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "patched_snippet": {"type": "STRING"},
        "explanation": {"type": "STRING"},
        "expected_improvement": {"type": "STRING"},
        "summary_points": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
    },
    "required": [
        "patched_snippet",
        "explanation",
        "expected_improvement",
        "summary_points",
    ],
}

SCRIPT_TAG_RE = re.compile(r"<\s*script\b", re.IGNORECASE)
EVENT_HANDLER_RE = re.compile(r"\bon[a-z]{2,24}\s*=", re.IGNORECASE)
DANGEROUS_URI_RE = re.compile(r"(?:javascript|vbscript|data\s*:\s*text/html)\s*:", re.IGNORECASE)
UNSAFE_TAG_RE = re.compile(
    r"<\s*(?:iframe|object|embed|applet|base|meta\s+[^>]*http-equiv\s*=\s*['\"]?refresh)\b",
    re.IGNORECASE,
)
SERVER_CODE_RE = re.compile(r"(?:<\?php|<%|eval\s*\(|document\.write\s*\(|innerHTML\s*=)", re.IGNORECASE)
EXTERNAL_URL_RE = re.compile(
    r"""(?:src|href|action|poster|data)\s*=\s*['"]?\s*((?:https?:)?//[^'"\s>]+)|url\(\s*['"]?\s*((?:https?:)?//[^'"\s)]+)""",
    re.IGNORECASE,
)
HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")


class AutoFixSafeguardError(ValueError):
    """Raised when generated patch violates security or content-preservation safeguards."""

    def __init__(self, message: str, warnings: Sequence[str]) -> None:
        super().__init__(message)
        self.message = message
        self.warnings = list(warnings)


def ensure_milestone4_tables_sqlite(conn: sqlite3.Connection) -> None:
    """Create Milestone 4 autofix_patches table if running via raw sqlite3."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS autofix_patches (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            gigw_clause_code TEXT,
            clause_citation TEXT NOT NULL DEFAULT '',
            model_name TEXT NOT NULL DEFAULT 'gemini-4-hydrogen',
            original_snippet TEXT NOT NULL,
            patched_snippet TEXT NOT NULL,
            original_full_html_path TEXT,
            modified_full_html TEXT,
            diff_unified TEXT NOT NULL DEFAULT '',
            diff_lines_json TEXT NOT NULL DEFAULT '[]',
            explanation TEXT NOT NULL DEFAULT '',
            expected_improvement TEXT NOT NULL DEFAULT '',
            summary_points_json TEXT NOT NULL DEFAULT '[]',
            safeguard_status TEXT NOT NULL DEFAULT 'passed',
            safeguard_warnings_json TEXT NOT NULL DEFAULT '[]',
            validation_status TEXT NOT NULL DEFAULT 'validation_not_possible',
            validation_outcome TEXT,
            validation_details TEXT NOT NULL DEFAULT '',
            manual_verification_required INTEGER NOT NULL DEFAULT 1,
            approval_status TEXT NOT NULL DEFAULT 'pending',
            applied INTEGER NOT NULL DEFAULT 0,
            verified_after_apply INTEGER NOT NULL DEFAULT 0,
            resolved_issue INTEGER NOT NULL DEFAULT 0,
            approved_at TEXT,
            rejected_at TEXT,
            applied_at TEXT,
            validated_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _extract_external_urls(snippet: str) -> set[str]:
    urls: set[str] = set()
    for m in EXTERNAL_URL_RE.finditer(snippet):
        u = (m.group(1) or m.group(2) or "").strip().lower()
        if u:
            urls.add(u)
    return urls


def validate_patch_safeguards(
    original_snippet: str,
    patched_snippet: str,
    *,
    clause_code: Optional[str] = None,
) -> List[str]:
    """Enforce security, minimal-edit, and anti-injection safeguards on generated HTML/CSS.

    Raises AutoFixSafeguardError if any blocking rule is violated; returns non-blocking warnings.
    """
    orig = (original_snippet or "").strip()
    patched = (patched_snippet or "").strip()
    blocking: List[str] = []
    warnings: List[str] = []

    if not patched:
        blocking.append("Generated patch is empty.")
    elif patched == orig:
        blocking.append("Generated patch made no changes to the original snippet.")

    if len(patched) > max(20000, len(orig) * 6 + 4000):
        blocking.append("Generated patch exceeds safe size bounds for a targeted remediation.")

    # Must look like valid HTML/CSS/attribute fragment if original was markup
    if orig.startswith("<") and "<" not in patched:
        blocking.append("Generated patch must remain valid HTML/CSS markup.")

    # Reject script injection
    orig_scripts = len(SCRIPT_TAG_RE.findall(orig))
    new_scripts = len(SCRIPT_TAG_RE.findall(patched))
    if new_scripts > orig_scripts:
        blocking.append("Rejected unsafe <script> tag injection.")

    # Reject inline JS event handlers
    orig_events = len(EVENT_HANDLER_RE.findall(orig))
    new_events = len(EVENT_HANDLER_RE.findall(patched))
    if new_events > orig_events:
        blocking.append("Rejected unsafe inline event handler (on*=) injection.")

    # Reject dangerous URI schemes
    if DANGEROUS_URI_RE.search(patched) and not DANGEROUS_URI_RE.search(orig):
        blocking.append("Rejected unsafe javascript:/vbscript:/data:text/html URI scheme.")

    # Reject iframe / object / embed / meta refresh
    if UNSAFE_TAG_RE.search(patched) and not UNSAFE_TAG_RE.search(orig):
        blocking.append("Rejected unsafe embedded tag (iframe/object/embed/meta-refresh).")

    # Reject dynamic server/DOM execution tokens
    if SERVER_CODE_RE.search(patched) and not SERVER_CODE_RE.search(orig):
        blocking.append("Rejected unsafe dynamic execution token (eval/document.write/innerHTML/server tag).")

    # Reject unexpected external resource URLs
    orig_urls = _extract_external_urls(orig)
    new_urls = _extract_external_urls(patched) - orig_urls
    if new_urls:
        allowed_urls = {"https://www.india.gov.in", "https://www.india.gov.in/"} if clause_code == "5.1.12" else set()
        disallowed = sorted(u for u in new_urls if u not in allowed_urls)
        if disallowed:
            blocking.append(
                f"Rejected unexpected external resource URL injection: {', '.join(disallowed[:3])}"
            )

    # Preserve visible non-tag text inside targeted snippet
    orig_text = " ".join(HTML_TAG_STRIP_RE.sub(" ", orig).split())
    patched_text = " ".join(HTML_TAG_STRIP_RE.sub(" ", patched).split())
    if len(orig_text) >= 12:
        orig_words = set(orig_text.lower().split())
        patched_words = set(patched_text.lower().split())
        retained = len(orig_words & patched_words) / max(1, len(orig_words))
        if retained < 0.5:
            blocking.append(
                "Rejected patch because it removes or alters too much existing text content."
            )

    if blocking:
        raise AutoFixSafeguardError("; ".join(blocking), blocking)

    return warnings


def build_structured_diff(original_code: str, patched_code: str) -> Dict[str, Any]:
    """Generate line-level unified diff and structured diff lines for UI rendering."""
    orig_lines = original_code.splitlines()
    patch_lines = patched_code.splitlines()

    unified = "\n".join(
        difflib.unified_diff(
            orig_lines,
            patch_lines,
            fromfile="original.html",
            tofile="remediated.html",
            lineterm="",
        )
    )

    structured: List[Dict[str, Any]] = []
    added = 0
    removed = 0
    unchanged = 0

    matcher = difflib.SequenceMatcher(None, orig_lines, patch_lines)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                structured.append(
                    {
                        "type": "context",
                        "old_line": i1 + offset + 1,
                        "new_line": j1 + offset + 1,
                        "content": orig_lines[i1 + offset],
                    }
                )
                unchanged += 1
        elif tag in ("replace", "delete"):
            for offset in range(i2 - i1):
                structured.append(
                    {
                        "type": "remove",
                        "old_line": i1 + offset + 1,
                        "new_line": None,
                        "content": orig_lines[i1 + offset],
                    }
                )
                removed += 1
            if tag == "replace":
                for offset in range(j2 - j1):
                    structured.append(
                        {
                            "type": "add",
                            "old_line": None,
                            "new_line": j1 + offset + 1,
                            "content": patch_lines[j1 + offset],
                        }
                    )
                    added += 1
        elif tag == "insert":
            for offset in range(j2 - j1):
                structured.append(
                    {
                        "type": "add",
                        "old_line": None,
                        "new_line": j1 + offset + 1,
                        "content": patch_lines[j1 + offset],
                    }
                )
                added += 1

    return {
        "diff_unified": unified,
        "diff_lines": structured,
        "stats": {
            "lines_added": added,
            "lines_removed": removed,
            "lines_unchanged": unchanged,
        },
    }


def _extract_targeted_snippet(
    full_html: Optional[str], finding: Dict[str, Any]
) -> str:
    """Extract the smallest relevant HTML/CSS section for targeted remediation."""
    selector = (finding.get("selector_or_snippet") or "").strip()
    clause_code = finding.get("gigw_clause_code") or ""

    if full_html:
        if selector and selector in full_html:
            return selector

        # Targeted extraction by clause domain
        if clause_code in ("5.2.38", "5.1.2"):
            m = re.search(r"<html\b[^>]*>(?:[\s\S]{0,600}?</head>)?", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code in ("5.2.16", "5.2.28", "5.2.17"):
            m = re.search(r"<head\b[^>]*>[\s\S]{0,1800}?</head>", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code == "5.2.1":
            m = re.search(r"<img\b(?![^>]*\balt\s*=)[^>]*>", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code in ("5.2.14", "5.2.12", "5.2.34"):
            m = re.search(r"<style\b[^>]*>[\s\S]{0,1800}?</style>", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code in ("5.2.43", "5.2.44", "5.2.45", "5.1.18"):
            m = re.search(r"<form\b[^>]*>[\s\S]{0,1800}?</form>", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code in ("5.2.9", "5.2.33"):
            m = re.search(r"<main\b[^>]*>[\s\S]{0,1200}?</main>", full_html, re.IGNORECASE)
            if m:
                return m.group(0)
        if clause_code in ("5.2.27",):
            m = re.search(r"<body\b[^>]*>[\s\S]{0,600}", full_html, re.IGNORECASE)
            if m:
                return m.group(0)

    if selector:
        return selector

    # Fallback snippet anchored to finding evidence (without inventing document body)
    return full_html[:1200] if full_html else f"<!-- Evidence: {finding.get('evidence') or finding.get('title')} -->"


def splice_patch_into_html(
    full_html: Optional[str],
    original_snippet: str,
    patched_snippet: str,
) -> Optional[str]:
    """Apply targeted snippet replacement onto a copy of original_full_html, preserving everything else."""
    if not full_html:
        return None
    if original_snippet and original_snippet in full_html:
        return full_html.replace(original_snippet, patched_snippet, 1)

    # Fallback: match ignoring whitespace runs around tags
    norm_orig = original_snippet.strip()
    if norm_orig:
        escaped = re.escape(norm_orig)
        flexible_pattern = re.sub(r"\\\s+", r"\\s+", escaped)
        replaced, count = re.subn(flexible_pattern, lambda _m: patched_snippet, full_html, count=1)
        if count == 1:
            return replaced
    return None


def validate_patch_deterministically(
    clauses: List[ClauseRecord],
    finding: Dict[str, Any],
    *,
    patched_snippet: str,
    modified_full_html: Optional[str],
    target_url: str,
) -> Dict[str, Any]:
    """Re-run the Milestone 2 deterministic check for the finding's clause against modified HTML."""
    clause_code = finding.get("gigw_clause_code")
    classification = str(finding.get("check_classification") or "manual")
    clause_obj = next((c for c in clauses if c.clause_code == clause_code), None)

    if not clause_code or not clause_obj:
        return {
            "validation_status": "validation_not_possible",
            "validation_outcome": "not_tested",
            "validation_details": "Finding is not mapped to an authoritative GIGW 3.0 clause in the database.",
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    # Manual-only checks cannot be validated deterministically
    if classification == "manual" or not clause_obj.auto_check_key:
        return {
            "validation_status": "manual_verification_required",
            "validation_outcome": "manual_verification_required",
            "validation_details": (
                f"Clause {clause_code} requires manual evaluator verification "
                f"({clause_obj.evaluator_action or 'human WIM inspection'})."
            ),
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    # Determine HTML candidate to inspect
    html_to_check = modified_full_html
    if not html_to_check:
        # Only allow snippet-level validation if snippet contains full HTML document
        if "<html" in patched_snippet.lower() and "<body" in patched_snippet.lower():
            html_to_check = patched_snippet
        else:
            return {
                "validation_status": "validation_not_possible",
                "validation_outcome": "not_tested",
                "validation_details": (
                    "Full HTML document snapshot was not available to re-run deterministic check "
                    f"for Clause {clause_code}."
                ),
                "manual_verification_required": classification != "automated",
                "verified_after_apply": False,
                "resolved_issue": False,
            }

    # Server header / network checks cannot be validated from static HTML edits alone
    if clause_obj.auto_check_key in ("security_headers_tls", "broken_links_404", "gov_domain_check"):
        return {
            "validation_status": "validation_not_possible",
            "validation_outcome": "not_tested",
            "validation_details": (
                f"Clause {clause_code} ({clause_obj.auto_check_key}) depends on live HTTP server "
                "headers, DNS/domain configuration, or live link responses rather than static HTML alone."
            ),
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    eval_result = evaluate_single_clause_on_html(
        clauses, clause_code, html_to_check, target_url
    )
    if not eval_result:
        return {
            "validation_status": "validation_not_possible",
            "validation_outcome": "not_tested",
            "validation_details": f"No deterministic evaluator registered for Clause {clause_code}.",
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    outcome = eval_result["outcome"]
    evidence = eval_result["evidence"]

    if outcome == "failed":
        return {
            "validation_status": "fix_generated_validation_failed",
            "validation_outcome": "failed",
            "validation_details": f"Deterministic re-check for Clause {clause_code} still failed: {evidence}",
            "manual_verification_required": classification != "automated",
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    if outcome == "not_tested":
        return {
            "validation_status": "validation_not_possible",
            "validation_outcome": "not_tested",
            "validation_details": f"Check could not be tested deterministically: {evidence}",
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    if outcome == "manual_verification_required" or classification != "automated":
        return {
            "validation_status": "manual_verification_required",
            "validation_outcome": outcome,
            "validation_details": (
                f"Deterministic HTML deficiency cleared ({evidence}), but Clause {clause_code} "
                f"is classified as '{classification.replace('_', ' ')}' and still requires manual verification."
            ),
            "manual_verification_required": True,
            "verified_after_apply": False,
            "resolved_issue": False,
        }

    # Automated check genuinely passed with supporting evidence
    return {
        "validation_status": "fix_validated",
        "validation_outcome": "passed",
        "validation_details": f"Deterministic automated check for Clause {clause_code} passed: {evidence}",
        "manual_verification_required": False,
        "verified_after_apply": True,
        "resolved_issue": True,
    }


def _read_snapshot_html(snapshot_path: Optional[str]) -> Optional[str]:
    if not snapshot_path:
        return None
    p = Path(snapshot_path)
    if p.is_file():
        return p.read_text(encoding="utf-8", errors="replace")
    return None


def _generate_patch_core(
    *,
    scan: Dict[str, Any],
    finding: Dict[str, Any],
    clause: Optional[ClauseRecord],
    ai_analysis: Optional[Dict[str, Any]],
    clauses: List[ClauseRecord],
    original_html_override: Optional[str] = None,
    target_snippet_override: Optional[str] = None,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    """Run Gemini targeted fix generation, safeguards, diffing, and deterministic validation."""
    settings = get_settings()
    model_name = settings.gemini_model or "gemini-4-hydrogen"

    original_full_html = (
        original_html_override
        if original_html_override is not None
        else _read_snapshot_html(scan.get("snapshot_html_path"))
    )

    original_snippet = (
        target_snippet_override.strip()
        if target_snippet_override and target_snippet_override.strip()
        else _extract_targeted_snippet(original_full_html, finding)
    )

    clause_citation = (
        clause.citation
        if clause
        else (finding.get("clause_citation") or "GIGW 3.0 Reference")
    )
    clause_req = clause.requirement_text if clause else finding.get("issue_description", "")
    dev_action = clause.developer_action if clause else finding.get("suggested_remediation", "")

    ai_context_block = "None persisted yet."
    if ai_analysis:
        ai_context_block = (
            f"Plain Explanation: {ai_analysis.get('plain_language_explanation', '')}\n"
            f"Recommended Correction: {ai_analysis.get('recommended_correction', '')}\n"
            f"Who is affected: {ai_analysis.get('who_is_affected', '')}"
        )

    system_instruction = (
        "You are NEXAGOV's GIGW 3.0 Auto-Fix Code Remediation Engineer.\n"
        "Generate a minimal, targeted HTML/CSS correction for the supplied original snippet.\n"
        "STRICT SAFEGUARDS:\n"
        "1. Modify ONLY the relevant HTML/CSS attributes or tags needed to fix the finding.\n"
        "2. Preserve ALL unrelated text, links, IDs, classes, and structure verbatim.\n"
        "3. NEVER add <script> tags, inline event handlers (onclick/onload/onerror), "
        "javascript: URIs, <iframe>/<object>, or unexpected external URLs.\n"
        "4. NEVER invent GIGW clause numbers or requirements.\n"
        "5. Return strict JSON matching the schema with patched_snippet containing the complete "
        "replacement for original_snippet."
    )

    prompt = (
        f"ASSESSMENT ID: {scan['scan_id']} | TARGET URL: {scan['target_url']}\n"
        f"FINDING ID: {finding['finding_id']} | TITLE: {finding['title']}\n"
        f"DETERMINISTIC EVIDENCE: {finding.get('evidence') or 'None'}\n"
        f"AUTHORITATIVE CLAUSE: {clause_citation}\n"
        f"OFFICIAL REQUIREMENT: {clause_req}\n"
        f"DEVELOPER ACTION: {dev_action}\n\n"
        f"EXISTING AI ANALYSIS:\n{ai_context_block}\n\n"
        "ORIGINAL TARGETED HTML/CSS SNIPPET TO REMEDIATE (preserve unrelated content):\n"
        f"```html\n{original_snippet}\n```\n\n"
        "Return JSON with patched_snippet (complete corrected replacement for the snippet above), "
        "explanation, expected_improvement, and summary_points."
    )

    caller = gemini_caller or (
        lambda p, s, sch: call_gemini_text(
            p, system_instruction=s, response_schema=sch, model=model_name
        )
    )
    raw = caller(prompt, system_instruction, AUTOFIX_RESPONSE_SCHEMA)

    try:
        parsed = json.loads(_strip_json_fences(raw))
    except Exception as exc:
        raise GeminiServiceError(
            "Gemini returned invalid JSON for Auto-Fix patch generation.",
            status_code=502,
            code="gemini_invalid_json",
        ) from exc

    if not isinstance(parsed, dict) or not isinstance(parsed.get("patched_snippet"), str):
        raise GeminiServiceError(
            "Gemini Auto-Fix response is missing required patched_snippet string.",
            status_code=502,
            code="gemini_invalid_payload",
        )

    patched_snippet = parsed["patched_snippet"].strip()
    warnings = validate_patch_safeguards(
        original_snippet,
        patched_snippet,
        clause_code=finding.get("gigw_clause_code"),
    )

    modified_full_html = splice_patch_into_html(
        original_full_html, original_snippet, patched_snippet
    )
    if original_full_html and modified_full_html is None:
        warnings.append(
            "Original snippet could not be matched 1:1 into full HTML snapshot; snippet-only diff stored."
        )

    diff_data = build_structured_diff(original_snippet, patched_snippet)
    val_result = validate_patch_deterministically(
        clauses,
        finding,
        patched_snippet=patched_snippet,
        modified_full_html=modified_full_html,
        target_url=scan["target_url"],
    )

    summary_points = parsed.get("summary_points")
    if not isinstance(summary_points, list):
        summary_points = []
    clean_points = [str(pt).strip() for pt in summary_points if str(pt).strip()][:5]

    return {
        "patch_id": str(uuid4()),
        "scan_id": scan["scan_id"],
        "finding_id": finding["finding_id"],
        "gigw_clause_code": finding.get("gigw_clause_code"),
        "clause_citation": clause_citation,
        "model_name": model_name,
        "original_snippet": original_snippet,
        "patched_snippet": patched_snippet,
        "original_full_html_path": scan.get("snapshot_html_path"),
        "modified_full_html": modified_full_html,
        "has_full_html_patch": bool(modified_full_html),
        "diff_unified": diff_data["diff_unified"],
        "diff_lines": diff_data["diff_lines"],
        "diff_stats": diff_data["stats"],
        "explanation": str(parsed.get("explanation") or "").strip(),
        "expected_improvement": str(parsed.get("expected_improvement") or "").strip(),
        "summary_points": clean_points,
        "safeguard_status": "passed",
        "safeguard_warnings": warnings,
        "validation_status": val_result["validation_status"],
        "validation_outcome": val_result["validation_outcome"],
        "validation_details": val_result["validation_details"],
        "manual_verification_required": val_result["manual_verification_required"],
        "approval_status": "pending",
        "applied": False,
        "verified_after_apply": val_result["verified_after_apply"],
        "resolved_issue": val_result["resolved_issue"],
        "approved_at": None,
        "rejected_at": None,
        "applied_at": None,
        "validated_at": datetime.now(timezone.utc).isoformat(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def _row_to_patch_dict(row: Any) -> Dict[str, Any]:
    is_dict_like = hasattr(row, "keys")
    get = (lambda k: row[k]) if is_dict_like else (lambda k: getattr(row, k))

    def _iso(v: Any) -> Optional[str]:
        if v is None:
            return None
        return v.isoformat() if hasattr(v, "isoformat") else str(v)

    def _jlist(raw: Any) -> List[Any]:
        try:
            parsed = json.loads(raw or "[]")
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    diff_lines = _jlist(get("diff_lines_json"))
    added = sum(1 for d in diff_lines if isinstance(d, dict) and d.get("type") == "add")
    removed = sum(1 for d in diff_lines if isinstance(d, dict) and d.get("type") == "remove")
    unchanged = sum(1 for d in diff_lines if isinstance(d, dict) and d.get("type") == "context")

    return {
        "patch_id": get("id"),
        "scan_id": get("scan_id"),
        "finding_id": get("finding_id"),
        "gigw_clause_code": get("gigw_clause_code"),
        "clause_citation": get("clause_citation"),
        "model_name": get("model_name"),
        "original_snippet": get("original_snippet"),
        "patched_snippet": get("patched_snippet"),
        "original_full_html_path": get("original_full_html_path"),
        "has_full_html_patch": bool(get("modified_full_html")),
        "diff_unified": get("diff_unified"),
        "diff_lines": diff_lines,
        "diff_stats": {
            "lines_added": added,
            "lines_removed": removed,
            "lines_unchanged": unchanged,
        },
        "explanation": get("explanation"),
        "expected_improvement": get("expected_improvement"),
        "summary_points": _jlist(get("summary_points_json")),
        "safeguard_status": get("safeguard_status"),
        "safeguard_warnings": _jlist(get("safeguard_warnings_json")),
        "validation_status": get("validation_status"),
        "validation_outcome": get("validation_outcome"),
        "validation_details": get("validation_details"),
        "manual_verification_required": bool(get("manual_verification_required")),
        "approval_status": get("approval_status"),
        "applied": bool(get("applied")),
        "verified_after_apply": bool(get("verified_after_apply")),
        "resolved_issue": bool(get("resolved_issue")),
        "approved_at": _iso(get("approved_at")),
        "rejected_at": _iso(get("rejected_at")),
        "applied_at": _iso(get("applied_at")),
        "validated_at": _iso(get("validated_at")),
        "created_at": _iso(get("created_at")),
    }


# ---------------------------------------------------------------------------
# Pure-sqlite3 persistence & workflow functions (used by tests & CLI)
# ---------------------------------------------------------------------------

def generate_autofix_sqlite(
    db_path: str | Path,
    scan_id: str,
    finding_id: str,
    *,
    original_html_override: Optional[str] = None,
    target_snippet_override: Optional[str] = None,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone4_tables_sqlite(conn)
        clauses = _load_clauses_from_sqlite(conn)
        scan_row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan_row:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        f_row = conn.execute(
            "SELECT * FROM scan_findings WHERE id = ? AND scan_id = ?", (finding_id, scan_id)
        ).fetchone()
        if not f_row:
            raise KeyError(f"Finding '{finding_id}' not found under assessment '{scan_id}'.")

        ai_row = None
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_ai_analyses'"
        ).fetchone():
            ai_row = conn.execute(
                "SELECT * FROM finding_ai_analyses WHERE finding_id = ?", (finding_id,)
            ).fetchone()

        scan_dict = dict(scan_row)
        scan_dict["scan_id"] = scan_row["id"]
        finding_dict = dict(f_row)
        finding_dict["finding_id"] = f_row["id"]
        clause = next((c for c in clauses if c.clause_code == f_row["gigw_clause_code"]), None)

        patch = _generate_patch_core(
            scan=scan_dict,
            finding=finding_dict,
            clause=clause,
            ai_analysis=dict(ai_row) if ai_row else None,
            clauses=clauses,
            original_html_override=original_html_override,
            target_snippet_override=target_snippet_override,
            gemini_caller=gemini_caller,
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO autofix_patches (
                id, scan_id, finding_id, gigw_clause_code, clause_citation, model_name,
                original_snippet, patched_snippet, original_full_html_path, modified_full_html,
                diff_unified, diff_lines_json, explanation, expected_improvement,
                summary_points_json, safeguard_status, safeguard_warnings_json,
                validation_status, validation_outcome, validation_details,
                manual_verification_required, approval_status, applied,
                verified_after_apply, resolved_issue, validated_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                patch["patch_id"],
                patch["scan_id"],
                patch["finding_id"],
                patch["gigw_clause_code"],
                patch["clause_citation"],
                patch["model_name"],
                patch["original_snippet"],
                patch["patched_snippet"],
                patch["original_full_html_path"],
                patch["modified_full_html"],
                patch["diff_unified"],
                json.dumps(patch["diff_lines"]),
                patch["explanation"],
                patch["expected_improvement"],
                json.dumps(patch["summary_points"]),
                patch["safeguard_status"],
                json.dumps(patch["safeguard_warnings"]),
                patch["validation_status"],
                patch["validation_outcome"],
                patch["validation_details"],
                1 if patch["manual_verification_required"] else 0,
                patch["approval_status"],
                0,
                1 if patch["verified_after_apply"] else 0,
                1 if patch["resolved_issue"] else 0,
                patch["validated_at"],
                now_iso,
                now_iso,
            ),
        )
        conn.commit()
        return patch
    finally:
        conn.close()


def decide_patch_approval_sqlite(
    db_path: str | Path,
    patch_id: str,
    decision: str,
) -> Dict[str, Any]:
    if decision not in ("approve", "reject"):
        raise ValueError("Decision must be 'approve' or 'reject'.")

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone4_tables_sqlite(conn)
        row = conn.execute("SELECT * FROM autofix_patches WHERE id = ?", (patch_id,)).fetchone()
        if not row:
            raise KeyError(f"AutoFixPatch '{patch_id}' not found.")

        if row["safeguard_status"] == "rejected" and decision == "approve":
            raise AutoFixSafeguardError(
                "Cannot approve a patch rejected by security/preservation safeguards.",
                json.loads(row["safeguard_warnings_json"] or "[]"),
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        if decision == "approve":
            resolved = 1 if row["validation_status"] == "fix_validated" else 0
            conn.execute(
                """
                UPDATE autofix_patches
                SET approval_status='approved', applied=1, resolved_issue=?,
                    approved_at=?, applied_at=?, updated_at=?
                WHERE id=?
                """,
                (resolved, now_iso, now_iso, now_iso, patch_id),
            )
        else:
            conn.execute(
                """
                UPDATE autofix_patches
                SET approval_status='rejected', applied=0, resolved_issue=0,
                    rejected_at=?, updated_at=?
                WHERE id=?
                """,
                (now_iso, now_iso, patch_id),
            )
        conn.commit()
        updated = conn.execute("SELECT * FROM autofix_patches WHERE id = ?", (patch_id,)).fetchone()
        return _row_to_patch_dict(updated)
    finally:
        conn.close()


def revalidate_patch_sqlite(
    db_path: str | Path,
    patch_id: str,
    *,
    full_html_override: Optional[str] = None,
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone4_tables_sqlite(conn)
        row = conn.execute("SELECT * FROM autofix_patches WHERE id = ?", (patch_id,)).fetchone()
        if not row:
            raise KeyError(f"AutoFixPatch '{patch_id}' not found.")
        scan_row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (row["scan_id"],)).fetchone()
        f_row = conn.execute("SELECT * FROM scan_findings WHERE id = ?", (row["finding_id"],)).fetchone()
        if not scan_row or not f_row:
            raise KeyError("Parent ScanRun or ScanFinding not found.")

        clauses = _load_clauses_from_sqlite(conn)
        modified_html = full_html_override or row["modified_full_html"]
        if not modified_html:
            orig_full = _read_snapshot_html(row["original_full_html_path"] or scan_row["snapshot_html_path"])
            modified_html = splice_patch_into_html(
                orig_full, row["original_snippet"], row["patched_snippet"]
            )

        finding_dict = dict(f_row)
        finding_dict["finding_id"] = f_row["id"]
        val_result = validate_patch_deterministically(
            clauses,
            finding_dict,
            patched_snippet=row["patched_snippet"],
            modified_full_html=modified_html,
            target_url=scan_row["target_url"],
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        resolved = 1 if (val_result["resolved_issue"] and row["approval_status"] == "approved") else 0
        conn.execute(
            """
            UPDATE autofix_patches
            SET modified_full_html=?, validation_status=?, validation_outcome=?,
                validation_details=?, manual_verification_required=?,
                verified_after_apply=?, resolved_issue=?, validated_at=?, updated_at=?
            WHERE id=?
            """,
            (
                modified_html,
                val_result["validation_status"],
                val_result["validation_outcome"],
                val_result["validation_details"],
                1 if val_result["manual_verification_required"] else 0,
                1 if val_result["verified_after_apply"] else 0,
                resolved,
                now_iso,
                now_iso,
                patch_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM autofix_patches WHERE id = ?", (patch_id,)).fetchone()
        return _row_to_patch_dict(updated)
    finally:
        conn.close()


def build_downloadable_html_sqlite(
    db_path: str | Path,
    scan_id: str,
    *,
    patch_id: Optional[str] = None,
) -> Tuple[str, str]:
    """Assemble downloadable corrected HTML without touching the original snapshot."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone4_tables_sqlite(conn)
        scan = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        orig_html = _read_snapshot_html(scan["snapshot_html_path"])
        if patch_id:
            patches = conn.execute(
                "SELECT * FROM autofix_patches WHERE id = ? AND scan_id = ?",
                (patch_id, scan_id),
            ).fetchall()
            if not patches:
                raise KeyError(f"AutoFixPatch '{patch_id}' not found.")
        else:
            patches = conn.execute(
                "SELECT * FROM autofix_patches WHERE scan_id = ? AND approval_status = 'approved' ORDER BY approved_at ASC",
                (scan_id,),
            ).fetchall()

        if orig_html is not None:
            working = orig_html
            applied_any = False
            for p in patches:
                spliced = splice_patch_into_html(working, p["original_snippet"], p["patched_snippet"])
                if spliced is not None:
                    working = spliced
                    applied_any = True
                elif p["modified_full_html"] and not applied_any:
                    working = p["modified_full_html"]
                    applied_any = True
            return working, f"nexagov-remediated-{scan_id[:8]}.html"

        # If snapshot wasn't stored, inspect patch modified_full_html or build clean snippet wrapper
        if patches and patches[-1]["modified_full_html"]:
            return patches[-1]["modified_full_html"], f"nexagov-remediated-{scan_id[:8]}.html"

        body_snips = "\n\n".join(p["patched_snippet"] for p in patches)
        wrapped = (
            "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\" />\n"
            "  <title>NEXAGOV Remediated Snippet Export</title>\n</head>\n<body>\n"
            f"<!-- NEXAGOV Remediated Snippets for {scan['target_url']} -->\n{body_snips}\n</body>\n</html>\n"
        )
        return wrapped, f"nexagov-remediated-{scan_id[:8]}.html"
    finally:
        conn.close()


def rescan_corrected_html_sqlite(
    db_path: str | Path,
    scan_id: str,
    *,
    patch_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run deterministic audit on the corrected HTML and persist a remediated_html ScanRun."""
    html_doc, _filename = build_downloadable_html_sqlite(db_path, scan_id, patch_id=patch_id)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        orig_scan = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not orig_scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        clauses = _load_clauses_from_sqlite(conn)
        _page, _dom, findings_dicts, metadata = run_deterministic_audit_on_html(
            clauses, html_doc, orig_scan["target_url"], include_manual_clauses=True
        )
        summary = compute_outcome_summary(findings_dicts)
        new_scan_id = str(uuid4())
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
                new_scan_id,
                orig_scan["target_url"],
                orig_scan["final_url"] or orig_scan["target_url"],
                summary["automated_score"],
                summary["automated_checks_passed"],
                summary["automated_checks_total"],
                summary["partial_checks_count"],
                summary["manual_checks_count"],
                summary["checks_passed_count"],
                summary["checks_failed_count"],
                summary["checks_manual_required_count"],
                summary["checks_not_tested_count"],
                CERTIFICATION_DISCLAIMER,
                json.dumps(metadata),
                orig_scan["snapshot_html_path"],
                now_iso,
                now_iso,
            ),
        )
        for fd in findings_dicts:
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
                    new_scan_id,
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
        conn.commit()
        return {
            "original_scan_id": scan_id,
            "remediated_scan_id": new_scan_id,
            "target_url": orig_scan["target_url"],
            "before_automated_score": orig_scan["automated_score"],
            "after_automated_score": summary["automated_score"],
            "before_failed_count": orig_scan["checks_failed_count"],
            "after_failed_count": summary["checks_failed_count"],
            "checks_passed_count": summary["checks_passed_count"],
            "checks_manual_required_count": summary["checks_manual_required_count"],
            "certification_notice": CERTIFICATION_DISCLAIMER,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# SQLModel implementations (used by FastAPI endpoints)
# ---------------------------------------------------------------------------

def generate_autofix_sqlmodel(
    session: Session,
    scan_id: str,
    finding_id: str,
    *,
    original_html_override: Optional[str] = None,
    target_snippet_override: Optional[str] = None,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for generate_autofix_sqlmodel.")

    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")

    finding = session.exec(
        select(ScanFinding)
        .where(ScanFinding.id == finding_id)
        .where(ScanFinding.scan_id == scan_id)
    ).first()
    if not finding:
        raise KeyError(f"Finding '{finding_id}' not found under assessment '{scan_id}'.")

    ai_row = session.exec(
        select(FindingAiAnalysis).where(FindingAiAnalysis.finding_id == finding_id)
    ).first()

    clauses = _load_clauses_from_sqlmodel(session)
    clause = next((c for c in clauses if c.clause_code == finding.gigw_clause_code), None)

    scan_dict = {
        "scan_id": scan.id,
        "target_url": scan.target_url,
        "snapshot_html_path": scan.snapshot_html_path,
    }
    finding_dict = {
        "finding_id": finding.id,
        "scan_id": finding.scan_id,
        "gigw_clause_code": finding.gigw_clause_code,
        "clause_citation": finding.clause_citation,
        "wcag_reference": finding.wcag_reference,
        "title": finding.title,
        "category": finding.category,
        "check_outcome": finding.check_outcome,
        "check_classification": finding.check_classification.value
        if hasattr(finding.check_classification, "value")
        else str(finding.check_classification),
        "issue_description": finding.issue_description,
        "selector_or_snippet": finding.selector_or_snippet,
        "evidence": finding.evidence,
        "suggested_remediation": finding.suggested_remediation,
    }
    ai_dict = (
        {
            "plain_language_explanation": ai_row.plain_language_explanation,
            "recommended_correction": ai_row.recommended_correction,
            "who_is_affected": ai_row.who_is_affected,
        }
        if ai_row
        else None
    )

    patch = _generate_patch_core(
        scan=scan_dict,
        finding=finding_dict,
        clause=clause,
        ai_analysis=ai_dict,
        clauses=clauses,
        original_html_override=original_html_override,
        target_snippet_override=target_snippet_override,
        gemini_caller=gemini_caller,
    )

    now = datetime.now(timezone.utc)
    row = AutoFixPatch(
        id=patch["patch_id"],
        scan_id=patch["scan_id"],
        finding_id=patch["finding_id"],
        gigw_clause_code=patch["gigw_clause_code"],
        clause_citation=patch["clause_citation"],
        model_name=patch["model_name"],
        original_snippet=patch["original_snippet"],
        patched_snippet=patch["patched_snippet"],
        original_full_html_path=patch["original_full_html_path"],
        modified_full_html=patch["modified_full_html"],
        diff_unified=patch["diff_unified"],
        diff_lines_json=json.dumps(patch["diff_lines"]),
        explanation=patch["explanation"],
        expected_improvement=patch["expected_improvement"],
        summary_points_json=json.dumps(patch["summary_points"]),
        safeguard_status=patch["safeguard_status"],
        safeguard_warnings_json=json.dumps(patch["safeguard_warnings"]),
        validation_status=patch["validation_status"],
        validation_outcome=patch["validation_outcome"],
        validation_details=patch["validation_details"],
        manual_verification_required=patch["manual_verification_required"],
        approval_status="pending",
        applied=False,
        verified_after_apply=patch["verified_after_apply"],
        resolved_issue=patch["resolved_issue"],
        validated_at=now,
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return _row_to_patch_dict(row)


def list_patches_for_assessment_sqlmodel(
    session: Session, scan_id: str
) -> List[Dict[str, Any]]:
    rows = list(
        session.exec(select(AutoFixPatch).where(AutoFixPatch.scan_id == scan_id)).all()
    )
    rows.sort(key=lambda r: r.created_at, reverse=True)
    return [_row_to_patch_dict(r) for r in rows]


def get_patch_sqlmodel(session: Session, patch_id: str) -> Dict[str, Any]:
    row = session.exec(select(AutoFixPatch).where(AutoFixPatch.id == patch_id)).first()
    if not row:
        raise KeyError(f"AutoFixPatch '{patch_id}' not found.")
    return _row_to_patch_dict(row)


def decide_patch_approval_sqlmodel(
    session: Session, patch_id: str, decision: str
) -> Dict[str, Any]:
    if decision not in ("approve", "reject"):
        raise ValueError("Decision must be 'approve' or 'reject'.")
    row = session.exec(select(AutoFixPatch).where(AutoFixPatch.id == patch_id)).first()
    if not row:
        raise KeyError(f"AutoFixPatch '{patch_id}' not found.")

    if row.safeguard_status == "rejected" and decision == "approve":
        raise AutoFixSafeguardError(
            "Cannot approve a patch rejected by security/preservation safeguards.",
            json.loads(row.safeguard_warnings_json or "[]"),
        )

    now = datetime.now(timezone.utc)
    if decision == "approve":
        row.approval_status = "approved"
        row.applied = True
        row.approved_at = now
        row.applied_at = now
        row.resolved_issue = row.validation_status == "fix_validated"
    else:
        row.approval_status = "rejected"
        row.applied = False
        row.rejected_at = now
        row.resolved_issue = False
    row.updated_at = now
    session.add(row)
    session.commit()
    session.refresh(row)
    return _row_to_patch_dict(row)


def revalidate_patch_sqlmodel(
    session: Session, patch_id: str, *, full_html_override: Optional[str] = None
) -> Dict[str, Any]:
    row = session.exec(select(AutoFixPatch).where(AutoFixPatch.id == patch_id)).first()
    if not row:
        raise KeyError(f"AutoFixPatch '{patch_id}' not found.")
    scan = session.exec(select(ScanRun).where(ScanRun.id == row.scan_id)).first()
    finding = session.exec(select(ScanFinding).where(ScanFinding.id == row.finding_id)).first()
    if not scan or not finding:
        raise KeyError("Parent ScanRun or ScanFinding not found.")

    clauses = _load_clauses_from_sqlmodel(session)
    modified_html = full_html_override or row.modified_full_html
    if not modified_html:
        orig_full = _read_snapshot_html(row.original_full_html_path or scan.snapshot_html_path)
        modified_html = splice_patch_into_html(
            orig_full, row.original_snippet, row.patched_snippet
        )

    finding_dict = {
        "finding_id": finding.id,
        "gigw_clause_code": finding.gigw_clause_code,
        "check_classification": finding.check_classification.value
        if hasattr(finding.check_classification, "value")
        else str(finding.check_classification),
    }
    val_result = validate_patch_deterministically(
        clauses,
        finding_dict,
        patched_snippet=row.patched_snippet,
        modified_full_html=modified_html,
        target_url=scan.target_url,
    )
    now = datetime.now(timezone.utc)
    row.modified_full_html = modified_html
    row.validation_status = val_result["validation_status"]
    row.validation_outcome = val_result["validation_outcome"]
    row.validation_details = val_result["validation_details"]
    row.manual_verification_required = val_result["manual_verification_required"]
    row.verified_after_apply = val_result["verified_after_apply"]
    row.resolved_issue = bool(val_result["resolved_issue"] and row.approval_status == "approved")
    row.validated_at = now
    row.updated_at = now
    session.add(row)
    session.commit()
    session.refresh(row)
    return _row_to_patch_dict(row)


def build_downloadable_html_sqlmodel(
    session: Session, scan_id: str, *, patch_id: Optional[str] = None
) -> Tuple[str, str]:
    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")
    orig_html = _read_snapshot_html(scan.snapshot_html_path)

    if patch_id:
        row = session.exec(
            select(AutoFixPatch)
            .where(AutoFixPatch.id == patch_id)
            .where(AutoFixPatch.scan_id == scan_id)
        ).first()
        if not row:
            raise KeyError(f"AutoFixPatch '{patch_id}' not found.")
        patches = [row]
    else:
        patches = list(
            session.exec(
                select(AutoFixPatch)
                .where(AutoFixPatch.scan_id == scan_id)
                .where(AutoFixPatch.approval_status == "approved")
            ).all()
        )
        patches.sort(key=lambda r: r.approved_at or r.created_at)

    if orig_html is not None:
        working = orig_html
        applied_any = False
        for p in patches:
            spliced = splice_patch_into_html(working, p.original_snippet, p.patched_snippet)
            if spliced is not None:
                working = spliced
                applied_any = True
            elif p.modified_full_html and not applied_any:
                working = p.modified_full_html
                applied_any = True
        return working, f"nexagov-remediated-{scan_id[:8]}.html"

    if patches and patches[-1].modified_full_html:
        return patches[-1].modified_full_html, f"nexagov-remediated-{scan_id[:8]}.html"

    body_snips = "\n\n".join(p.patched_snippet for p in patches)
    wrapped = (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\" />\n"
        "  <title>NEXAGOV Remediated Snippet Export</title>\n</head>\n<body>\n"
        f"<!-- NEXAGOV Remediated Snippets for {scan.target_url} -->\n{body_snips}\n</body>\n</html>\n"
    )
    return wrapped, f"nexagov-remediated-{scan_id[:8]}.html"


def rescan_corrected_html_sqlmodel(
    session: Session, scan_id: str, *, patch_id: Optional[str] = None
) -> Dict[str, Any]:
    orig_scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not orig_scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")

    html_doc, _ = build_downloadable_html_sqlmodel(session, scan_id, patch_id=patch_id)
    clauses = _load_clauses_from_sqlmodel(session)
    _page, _dom, findings_dicts, metadata = run_deterministic_audit_on_html(
        clauses, html_doc, orig_scan.target_url, include_manual_clauses=True
    )
    summary = compute_outcome_summary(findings_dicts)
    now = datetime.now(timezone.utc)
    new_scan = ScanRun(
        id=str(uuid4()),
        target_url=orig_scan.target_url,
        final_url=orig_scan.final_url or orig_scan.target_url,
        source_type="remediated_html",
        status=ScanStatus.COMPLETED,
        http_status=200,
        fetch_duration_ms=0,
        automated_score=summary["automated_score"],
        automated_checks_passed=summary["automated_checks_passed"],
        automated_checks_total=summary["automated_checks_total"],
        partial_checks_count=summary["partial_checks_count"],
        manual_checks_count=summary["manual_checks_count"],
        checks_passed_count=summary["checks_passed_count"],
        checks_failed_count=summary["checks_failed_count"],
        checks_manual_required_count=summary["checks_manual_required_count"],
        checks_not_tested_count=summary["checks_not_tested_count"],
        certification_notice=CERTIFICATION_DISCLAIMER,
        page_metadata_json=json.dumps(metadata),
        snapshot_html_path=orig_scan.snapshot_html_path,
        created_at=now,
        completed_at=now,
    )
    session.add(new_scan)
    for fd in findings_dicts:
        session.add(
            ScanFinding(
                id=fd["id"],
                scan_id=new_scan.id,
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
    session.commit()
    return {
        "original_scan_id": scan_id,
        "remediated_scan_id": new_scan.id,
        "target_url": orig_scan.target_url,
        "before_automated_score": orig_scan.automated_score,
        "after_automated_score": summary["automated_score"],
        "before_failed_count": orig_scan.checks_failed_count,
        "after_failed_count": summary["checks_failed_count"],
        "checks_passed_count": summary["checks_passed_count"],
        "checks_manual_required_count": summary["checks_manual_required_count"],
        "certification_notice": CERTIFICATION_DISCLAIMER,
    }
