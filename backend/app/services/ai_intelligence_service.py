"""Gemini AI + Clause-Aware RAG Analysis & Assessment Chat Service.

Strictly grounded in deterministic ScanFinding evidence and the authoritative
GIGW 3.0 SQLite/SQLModel database. Gemini never alters deterministic check
outcomes, invents GIGW clauses, or claims portal certification.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from uuid import uuid4

try:
    from sqlmodel import Session, select
    from app.models.compliance import (
        ChatMessage,
        ChatSession,
        CitizenImpactPriority,
        FindingAiAnalysis,
        ScanFinding,
        ScanRun,
    )

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    ChatMessage = Any  # type: ignore[misc,assignment]
    ChatSession = Any  # type: ignore[misc,assignment]
    CitizenImpactPriority = Any  # type: ignore[misc,assignment]
    FindingAiAnalysis = Any  # type: ignore[misc,assignment]
    ScanFinding = Any  # type: ignore[misc,assignment]
    ScanRun = Any  # type: ignore[misc,assignment]
    HAS_SQLMODEL = False

from app.core.config import get_settings
from app.services.prioritization_service import (
    compute_and_persist_priorities_sqlite,
    compute_and_persist_priorities_sqlmodel,
    ensure_milestone3_tables_sqlite,
    score_finding_citizen_impact,
)
from app.services.rag_service import (
    CLAUSE_CODE_RE,
    ClauseData,
    RiskData,
    _load_catalog_from_session,
    load_catalog_sqlite,
    retrieve_clauses_structured,
    retrieve_evidence_for_finding_data,
)

AI_CERTIFICATION_DISCLAIMER = (
    "AI-generated explanation grounded in deterministic audit evidence and GIGW 3.0 clauses. "
    "AI analysis does not alter deterministic check outcomes or certify GIGW 3.0 compliance."
)

FINDING_ANALYSIS_SCHEMA: Dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "plain_language_explanation": {"type": "STRING"},
        "why_this_matters": {"type": "STRING"},
        "who_is_affected": {"type": "STRING"},
        "recommended_correction": {"type": "STRING"},
        "cited_clause_codes": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "manual_verification_guidance": {"type": "STRING"},
    },
    "required": [
        "plain_language_explanation",
        "why_this_matters",
        "who_is_affected",
        "recommended_correction",
        "cited_clause_codes",
        "manual_verification_guidance",
    ],
}


class GeminiServiceError(RuntimeError):
    """Explicit error raised when Gemini cannot fulfill a request safely."""

    def __init__(self, message: str, *, status_code: int = 502, code: str = "gemini_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


GeminiCaller = Callable[[str, str, Optional[Dict[str, Any]]], str]


def call_gemini_text(
    prompt: str,
    *,
    system_instruction: str,
    response_schema: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    timeout_seconds: float = 25.0,
) -> str:
    """Invoke Gemini via official google-genai SDK (or REST fallback in stdlib-only envs).

    Never fabricates fallback text when the API key is missing or upstream fails.
    """
    settings = get_settings()
    resolved_key = (api_key if api_key is not None else settings.gemini_api_key).strip()
    resolved_model = (model or settings.gemini_model or "gemini-4-hydrogen").strip()

    if not resolved_key:
        raise GeminiServiceError(
            "GEMINI_API_KEY is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets or backend/.env.",
            status_code=503,
            code="gemini_not_configured",
        )

    # Prefer official Google GenAI SDK when available
    try:
        from google import genai  # type: ignore
        from google.genai import types  # type: ignore

        client = genai.Client(
            api_key=resolved_key,
            http_options={"headers": {"User-Agent": "aistudio-build"}},
        )
        config_kwargs: Dict[str, Any] = {
            "system_instruction": system_instruction,
        }
        if response_schema is not None:
            config_kwargs["response_mime_type"] = "application/json"
            config_kwargs["response_schema"] = response_schema

        try:
            response = client.models.generate_content(
                model=resolved_model,
                contents=prompt,
                config=types.GenerateContentConfig(**config_kwargs),
            )
        except Exception as exc:
            msg = str(exc)
            lower = msg.lower()
            if "429" in msg or "quota" in lower or "rate" in lower or "resource_exhausted" in lower:
                raise GeminiServiceError(
                    f"Gemini rate limit or quota exceeded: {msg}",
                    status_code=429,
                    code="gemini_rate_limited",
                ) from exc
            if "401" in msg or "403" in msg or "api key" in lower or "permission" in lower:
                raise GeminiServiceError(
                    f"Gemini authentication failed: {msg}",
                    status_code=502,
                    code="gemini_auth_error",
                ) from exc
            raise GeminiServiceError(
                f"Gemini request failed: {msg}",
                status_code=502,
                code="gemini_upstream_error",
            ) from exc

        text = getattr(response, "text", None)
        if not text or not text.strip():
            raise GeminiServiceError(
                "Gemini returned an empty response.",
                status_code=502,
                code="gemini_empty_response",
            )
        return text.strip()
    except ImportError:
        pass

    # Pure-stdlib HTTP REST call to Gemini v1beta generateContent (used when SDK isn't installed)
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{urllib.parse.quote(resolved_model)}:generateContent"
    )
    payload: Dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
    }
    if response_schema is not None:
        payload["generationConfig"] = {
            "responseMimeType": "application/json",
            "responseSchema": response_schema,
        }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": resolved_key,
            "User-Agent": "aistudio-build",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body_snippet = ""
        try:
            body_snippet = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        if exc.code == 429:
            raise GeminiServiceError(
                f"Gemini rate limit exceeded (HTTP 429). {body_snippet}".strip(),
                status_code=429,
                code="gemini_rate_limited",
            ) from exc
        if exc.code in (401, 403):
            raise GeminiServiceError(
                f"Gemini authentication/permission error (HTTP {exc.code}). {body_snippet}".strip(),
                status_code=502,
                code="gemini_auth_error",
            ) from exc
        raise GeminiServiceError(
            f"Gemini upstream HTTP error {exc.code}. {body_snippet}".strip(),
            status_code=502,
            code="gemini_upstream_error",
        ) from exc
    except urllib.error.URLError as exc:
        raise GeminiServiceError(
            f"Unable to reach Gemini API: {exc.reason}",
            status_code=502,
            code="gemini_network_error",
        ) from exc
    except TimeoutError as exc:
        raise GeminiServiceError(
            "Timed out waiting for Gemini API response.",
            status_code=504,
            code="gemini_timeout",
        ) from exc

    try:
        parsed = json.loads(raw_body)
        candidates = parsed.get("candidates") or []
        parts = candidates[0]["content"]["parts"]
        text = "".join(str(p.get("text") or "") for p in parts).strip()
    except Exception as exc:
        raise GeminiServiceError(
            "Invalid JSON payload received from Gemini API.",
            status_code=502,
            code="gemini_invalid_payload",
        ) from exc

    if not text:
        raise GeminiServiceError(
            "Gemini returned an empty candidate text.",
            status_code=502,
            code="gemini_empty_response",
        )
    return text


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _format_rag_context_for_prompt(rag_result: Dict[str, Any]) -> str:
    lines: List[str] = []
    exact = rag_result.get("exact_matches") or []
    semantic = rag_result.get("semantic_related") or []

    lines.append("EXACT GIGW 3.0 CLAUSE MATCHES FROM DATABASE:")
    if not exact:
        lines.append("- None directly matched.")
    for item in exact:
        risks_str = ", ".join(
            f"{r['risk_code']} ({r['description']})" for r in item.get("risks_addressed") or []
        )
        lines.append(
            f"- [{item['citation']}] Title: {item['title']}\n"
            f"  Requirement: {item['requirement_text']}\n"
            f"  Statement: {item['statement']}\n"
            f"  Gov/Org Action: {item.get('gov_org_action') or 'N/A'}\n"
            f"  Developer Action: {item.get('developer_action') or 'N/A'}\n"
            f"  Evaluator Action: {item.get('evaluator_action') or 'N/A'}\n"
            f"  Verification Type: {item['verification_type']}\n"
            f"  Risks: {risks_str or 'None listed'}"
        )

    lines.append("\nSEMANTICALLY RELATED GIGW 3.0 REFERENCES FROM DATABASE:")
    if not semantic:
        lines.append("- None.")
    for item in semantic[:3]:
        lines.append(
            f"- [{item['citation']}] Title: {item['title']} | Verification: {item['verification_type']} | "
            f"Requirement: {item['requirement_text'][:280]}"
        )
    return "\n".join(lines)


def _build_verified_references(
    rag_result: Dict[str, Any],
    cited_codes: Sequence[str],
    clauses_by_code: Dict[str, ClauseData],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Build strictly DB-verified reference objects and drop any fabricated clause citations."""
    exact_map = {item["clause_code"]: item for item in (rag_result.get("exact_matches") or [])}
    semantic_map = {item["clause_code"]: item for item in (rag_result.get("semantic_related") or [])}

    verified: List[Dict[str, Any]] = []
    seen: set[str] = set()
    dropped_unverified: List[str] = []

    def _add_entry(code: str, match_kind: str, clause_dict_or_obj: Any) -> None:
        if code in seen:
            return
        seen.add(code)
        if isinstance(clause_dict_or_obj, dict):
            verified.append(
                {
                    "clause_code": clause_dict_or_obj["clause_code"],
                    "title": clause_dict_or_obj["title"],
                    "citation": clause_dict_or_obj["citation"],
                    "source_page": clause_dict_or_obj.get("source_page"),
                    "wcag_reference": clause_dict_or_obj.get("wcag_reference"),
                    "requirement_text": clause_dict_or_obj.get("requirement_text", ""),
                    "gov_org_action": clause_dict_or_obj.get("gov_org_action", ""),
                    "developer_action": clause_dict_or_obj.get("developer_action", ""),
                    "evaluator_action": clause_dict_or_obj.get("evaluator_action", ""),
                    "match_kind": match_kind,
                }
            )
        else:
            c = clause_dict_or_obj
            wcag = f" ({c.wcag_reference})" if c.wcag_reference else ""
            page = f", p. {c.source_page}" if c.source_page else ""
            verified.append(
                {
                    "clause_code": c.clause_code,
                    "title": c.title,
                    "citation": f"GIGW 3.0 Clause {c.clause_code}{wcag}{page}",
                    "source_page": c.source_page,
                    "wcag_reference": c.wcag_reference,
                    "requirement_text": c.requirement_text,
                    "gov_org_action": c.gov_org_action,
                    "developer_action": c.developer_action,
                    "evaluator_action": c.evaluator_action,
                    "match_kind": match_kind,
                }
            )

    # Always anchor exact RAG matches first
    for code, item in exact_map.items():
        _add_entry(code, "exact", item)

    for raw_code in cited_codes:
        norm_code = str(raw_code).strip()
        if norm_code in exact_map:
            _add_entry(norm_code, "exact", exact_map[norm_code])
        elif norm_code in semantic_map:
            _add_entry(norm_code, "semantic_related", semantic_map[norm_code])
        elif norm_code in clauses_by_code:
            _add_entry(norm_code, "semantic_related", clauses_by_code[norm_code])
        elif norm_code:
            dropped_unverified.append(norm_code)

    # Include top semantic references if none added yet
    for code, item in list(semantic_map.items())[:2]:
        _add_entry(code, "semantic_related", item)

    return verified, dropped_unverified


def analyze_finding_with_rag_and_gemini(
    finding: Dict[str, Any],
    clauses: Sequence[ClauseData],
    risks_map: Dict[str, RiskData],
    *,
    priority_info: Optional[Dict[str, Any]] = None,
    gemini_caller: Optional[GeminiCaller] = None,
    model_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Run evidence-based RAG + Gemini explanation for a single deterministic finding."""
    settings = get_settings()
    resolved_model = model_name or settings.gemini_model or "gemini-4-hydrogen"
    clauses_by_code = {c.clause_code: c for c in clauses}

    rag_result = retrieve_evidence_for_finding_data(clauses, risks_map, finding, top_k=5)

    clause_obj = clauses_by_code.get(finding.get("gigw_clause_code") or "")
    computed_priority = priority_info or score_finding_citizen_impact(finding, clause_obj, risks_map)

    system_instruction = (
        "You are NEXAGOV's GIGW 3.0 compliance analyst. You analyze deterministic website audit "
        "findings using ONLY the supplied HTML/HTTP evidence and the authoritative GIGW 3.0 database "
        "clauses retrieved via RAG.\n"
        "NON-NEGOTIABLE RULES:\n"
        "1. NEVER alter or contradict the deterministic check_outcome or severity.\n"
        "2. NEVER invent GIGW clause numbers, WCAG references, manual page numbers, or HTML evidence.\n"
        "3. Cite ONLY clause_code values listed in the provided RAG context.\n"
        "4. NEVER claim the portal is GIGW 3.0 certified.\n"
        "5. Clearly state when manual WIM/evaluator verification is required.\n"
        "Return strict JSON matching the requested schema."
    )

    prompt = (
        "DETERMINISTIC AUDIT FINDING:\n"
        f"- Finding ID: {finding.get('finding_id')}\n"
        f"- Title: {finding.get('title')}\n"
        f"- GIGW Clause Code: {finding.get('gigw_clause_code') or 'None'}\n"
        f"- Official Citation: {finding.get('clause_citation') or 'None'}\n"
        f"- Check Outcome (IMMUTABLE): {finding.get('check_outcome')}\n"
        f"- Classification: {finding.get('check_classification')}\n"
        f"- Deterministic Severity (IMMUTABLE): {finding.get('severity')}\n"
        f"- Verification Method: {finding.get('verification_method')}\n"
        f"- Evidence Extracted: {finding.get('evidence') or 'None collected'}\n"
        f"- Selector / HTML Snippet: {finding.get('selector_or_snippet') or 'None'}\n"
        f"- Limitations: {finding.get('limitations') or 'None'}\n\n"
        "CITIZEN IMPACT PRIORITISATION:\n"
        f"- Priority Score: {computed_priority['priority_score']}/100 ({computed_priority['priority_tier']})\n"
        f"- Blocks Essential Service: {computed_priority['blocks_essential_service']}\n"
        f"- Affected Citizen Groups: {', '.join(computed_priority['affected_citizen_groups'])}\n\n"
        f"{_format_rag_context_for_prompt(rag_result)}\n\n"
        "Generate a grounded JSON analysis explaining: plain_language_explanation, why_this_matters, "
        "who_is_affected, recommended_correction, cited_clause_codes (exact codes from the RAG context above), "
        "and manual_verification_guidance."
    )

    caller = gemini_caller or (
        lambda p, s, sch: call_gemini_text(p, system_instruction=s, response_schema=sch, model=resolved_model)
    )
    raw_response = caller(prompt, system_instruction, FINDING_ANALYSIS_SCHEMA)

    try:
        parsed = json.loads(_strip_json_fences(raw_response))
    except Exception as exc:
        raise GeminiServiceError(
            "Gemini returned non-JSON analysis when structured JSON was required.",
            status_code=502,
            code="gemini_invalid_json",
        ) from exc

    if not isinstance(parsed, dict):
        raise GeminiServiceError(
            "Gemini returned an unexpected JSON structure.",
            status_code=502,
            code="gemini_invalid_json",
        )

    raw_cited = parsed.get("cited_clause_codes") or []
    if not isinstance(raw_cited, list):
        raw_cited = []

    verified_refs, dropped_refs = _build_verified_references(rag_result, raw_cited, clauses_by_code)

    # Enforce deterministic manual verification preservation regardless of LLM phrasing
    classification = str(finding.get("check_classification") or "manual")
    outcome = str(finding.get("check_outcome") or "manual_verification_required")
    manual_required = (
        classification != "automated"
        or outcome in ("manual_verification_required", "not_tested")
    )

    manual_note = str(parsed.get("manual_verification_guidance") or "").strip()
    if manual_required and not manual_note:
        manual_note = (
            f"Manual evaluator verification is required because this check is classified as "
            f"'{classification.replace('_', ' ')}' (outcome: {outcome})."
        )
    elif manual_required and "manual" not in manual_note.lower():
        manual_note = (
            f"Manual verification remains required ({classification.replace('_', ' ')}). "
            + manual_note
        )

    return {
        "finding_id": finding["finding_id"],
        "scan_id": finding["scan_id"],
        "gigw_clause_code": finding.get("gigw_clause_code"),
        "model_name": resolved_model,
        "is_ai_generated": True,
        "deterministic_outcome": outcome,
        "deterministic_severity": finding.get("severity"),
        "check_classification": classification,
        "plain_language_explanation": str(parsed.get("plain_language_explanation") or "").strip(),
        "why_this_matters": str(parsed.get("why_this_matters") or "").strip(),
        "who_is_affected": str(parsed.get("who_is_affected") or "").strip(),
        "recommended_correction": str(parsed.get("recommended_correction") or "").strip(),
        "relevant_gigw_references": verified_refs,
        "rag_provenance": {
            "retrieval_mode": rag_result["retrieval_mode"],
            "exact_matches_count": len(rag_result["exact_matches"]),
            "semantic_related_count": len(rag_result["semantic_related"]),
            "dropped_unverified_citations": dropped_refs,
        },
        "manual_verification_required": manual_required,
        "manual_verification_note": manual_note,
        "certification_disclaimer": AI_CERTIFICATION_DISCLAIMER,
    }


def _upsert_finding_analysis_sqlite(
    conn: sqlite3.Connection, analysis: Dict[str, Any]
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    existing = conn.execute(
        "SELECT id FROM finding_ai_analyses WHERE finding_id = ?",
        (analysis["finding_id"],),
    ).fetchone()
    if existing:
        conn.execute(
            """
            UPDATE finding_ai_analyses
            SET model_name=?, is_ai_generated=?, plain_language_explanation=?,
                why_this_matters=?, who_is_affected=?, recommended_correction=?,
                relevant_gigw_references_json=?, rag_provenance_json=?,
                manual_verification_required=?, manual_verification_note=?,
                deterministic_outcome=?, certification_disclaimer=?, updated_at=?
            WHERE finding_id=?
            """,
            (
                analysis["model_name"],
                1 if analysis["is_ai_generated"] else 0,
                analysis["plain_language_explanation"],
                analysis["why_this_matters"],
                analysis["who_is_affected"],
                analysis["recommended_correction"],
                json.dumps(analysis["relevant_gigw_references"]),
                json.dumps(analysis["rag_provenance"]),
                1 if analysis["manual_verification_required"] else 0,
                analysis["manual_verification_note"],
                analysis["deterministic_outcome"],
                analysis["certification_disclaimer"],
                now_iso,
                analysis["finding_id"],
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO finding_ai_analyses (
                id, scan_id, finding_id, gigw_clause_code, model_name, is_ai_generated,
                plain_language_explanation, why_this_matters, who_is_affected,
                recommended_correction, relevant_gigw_references_json, rag_provenance_json,
                manual_verification_required, manual_verification_note,
                deterministic_outcome, certification_disclaimer, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                analysis["scan_id"],
                analysis["finding_id"],
                analysis["gigw_clause_code"],
                analysis["model_name"],
                1 if analysis["is_ai_generated"] else 0,
                analysis["plain_language_explanation"],
                analysis["why_this_matters"],
                analysis["who_is_affected"],
                analysis["recommended_correction"],
                json.dumps(analysis["relevant_gigw_references"]),
                json.dumps(analysis["rag_provenance"]),
                1 if analysis["manual_verification_required"] else 0,
                analysis["manual_verification_note"],
                analysis["deterministic_outcome"],
                analysis["certification_disclaimer"],
                now_iso,
                now_iso,
            ),
        )
    conn.commit()


def analyze_assessment_sqlite(
    db_path: str | Path,
    scan_id: str,
    *,
    finding_ids: Optional[Sequence[str]] = None,
    max_findings: int = 5,
    force: bool = False,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    """Compute citizen-impact prioritization and persist Gemini+RAG analyses in pure sqlite3."""
    clauses, risks_map = load_catalog_sqlite(db_path)
    priorities = compute_and_persist_priorities_sqlite(db_path, scan_id)

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone3_tables_sqlite(conn)
        scan = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")

        rows = conn.execute(
            "SELECT * FROM scan_findings WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        findings_by_id = {
            r["id"]: {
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
                "verification_method": r["verification_method"],
                "issue_description": r["issue_description"],
                "selector_or_snippet": r["selector_or_snippet"],
                "evidence": r["evidence"],
                "limitations": r["limitations"],
            }
            for r in rows
        }

        if finding_ids:
            target_ids = [fid for fid in finding_ids if fid in findings_by_id]
        else:
            target_ids = [p["finding_id"] for p in priorities[:max_findings]]

        priority_map = {p["finding_id"]: p for p in priorities}
        analyses: List[Dict[str, Any]] = []

        for fid in target_ids:
            if not force:
                cached = conn.execute(
                    "SELECT * FROM finding_ai_analyses WHERE finding_id = ?", (fid,)
                ).fetchone()
                if cached:
                    f_row = findings_by_id[fid]
                    analyses.append(
                        {
                            "finding_id": cached["finding_id"],
                            "scan_id": cached["scan_id"],
                            "gigw_clause_code": cached["gigw_clause_code"],
                            "model_name": cached["model_name"],
                            "is_ai_generated": bool(cached["is_ai_generated"]),
                            "deterministic_outcome": f_row["check_outcome"],
                            "deterministic_severity": f_row["severity"],
                            "check_classification": f_row["check_classification"],
                            "plain_language_explanation": cached["plain_language_explanation"],
                            "why_this_matters": cached["why_this_matters"],
                            "who_is_affected": cached["who_is_affected"],
                            "recommended_correction": cached["recommended_correction"],
                            "relevant_gigw_references": json.loads(
                                cached["relevant_gigw_references_json"] or "[]"
                            ),
                            "rag_provenance": json.loads(cached["rag_provenance_json"] or "{}"),
                            "manual_verification_required": bool(cached["manual_verification_required"]),
                            "manual_verification_note": cached["manual_verification_note"],
                            "certification_disclaimer": cached["certification_disclaimer"],
                        }
                    )
                    continue

            result = analyze_finding_with_rag_and_gemini(
                findings_by_id[fid],
                clauses,
                risks_map,
                priority_info=priority_map.get(fid),
                gemini_caller=gemini_caller,
            )
            _upsert_finding_analysis_sqlite(conn, result)
            analyses.append(result)

        return {
            "scan_id": scan_id,
            "target_url": scan["target_url"],
            "analyzed_count": len(analyses),
            "prioritized_findings_count": len(priorities),
            "certification_notice": scan["certification_notice"],
            "analyses": analyses,
            "priorities": priorities,
        }
    finally:
        conn.close()


def analyze_assessment_sqlmodel(
    session: Session,
    scan_id: str,
    *,
    finding_ids: Optional[Sequence[str]] = None,
    max_findings: int = 5,
    force: bool = False,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    """Compute citizen-impact prioritization and persist Gemini+RAG analyses via SQLModel."""
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for analyze_assessment_sqlmodel.")

    scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
    if not scan:
        raise KeyError(f"Assessment '{scan_id}' not found.")

    priorities = compute_and_persist_priorities_sqlmodel(session, scan_id)
    clauses, risks_map = _load_catalog_from_session(session)

    raw_findings = list(
        session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
    )
    findings_by_id = {
        f.id: {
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
            "verification_method": f.verification_method,
            "issue_description": f.issue_description,
            "selector_or_snippet": f.selector_or_snippet,
            "evidence": f.evidence,
            "limitations": f.limitations,
        }
        for f in raw_findings
    }

    if finding_ids:
        target_ids = [fid for fid in finding_ids if fid in findings_by_id]
    else:
        target_ids = [p["finding_id"] for p in priorities[:max_findings]]

    priority_map = {p["finding_id"]: p for p in priorities}
    analyses: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    for fid in target_ids:
        existing = session.exec(
            select(FindingAiAnalysis).where(FindingAiAnalysis.finding_id == fid)
        ).first()
        if existing and not force:
            f_row = findings_by_id[fid]
            analyses.append(
                {
                    "finding_id": existing.finding_id,
                    "scan_id": existing.scan_id,
                    "gigw_clause_code": existing.gigw_clause_code,
                    "model_name": existing.model_name,
                    "is_ai_generated": existing.is_ai_generated,
                    "deterministic_outcome": f_row["check_outcome"],
                    "deterministic_severity": f_row["severity"],
                    "check_classification": f_row["check_classification"],
                    "plain_language_explanation": existing.plain_language_explanation,
                    "why_this_matters": existing.why_this_matters,
                    "who_is_affected": existing.who_is_affected,
                    "recommended_correction": existing.recommended_correction,
                    "relevant_gigw_references": json.loads(
                        existing.relevant_gigw_references_json or "[]"
                    ),
                    "rag_provenance": json.loads(existing.rag_provenance_json or "{}"),
                    "manual_verification_required": existing.manual_verification_required,
                    "manual_verification_note": existing.manual_verification_note,
                    "certification_disclaimer": existing.certification_disclaimer,
                }
            )
            continue

        result = analyze_finding_with_rag_and_gemini(
            findings_by_id[fid],
            clauses,
            risks_map,
            priority_info=priority_map.get(fid),
            gemini_caller=gemini_caller,
        )

        if existing:
            existing.model_name = result["model_name"]
            existing.is_ai_generated = True
            existing.plain_language_explanation = result["plain_language_explanation"]
            existing.why_this_matters = result["why_this_matters"]
            existing.who_is_affected = result["who_is_affected"]
            existing.recommended_correction = result["recommended_correction"]
            existing.relevant_gigw_references_json = json.dumps(result["relevant_gigw_references"])
            existing.rag_provenance_json = json.dumps(result["rag_provenance"])
            existing.manual_verification_required = result["manual_verification_required"]
            existing.manual_verification_note = result["manual_verification_note"]
            existing.deterministic_outcome = result["deterministic_outcome"]
            existing.certification_disclaimer = result["certification_disclaimer"]
            existing.updated_at = now
            session.add(existing)
        else:
            session.add(
                FindingAiAnalysis(
                    id=str(uuid4()),
                    scan_id=scan_id,
                    finding_id=fid,
                    gigw_clause_code=result["gigw_clause_code"],
                    model_name=result["model_name"],
                    is_ai_generated=True,
                    plain_language_explanation=result["plain_language_explanation"],
                    why_this_matters=result["why_this_matters"],
                    who_is_affected=result["who_is_affected"],
                    recommended_correction=result["recommended_correction"],
                    relevant_gigw_references_json=json.dumps(result["relevant_gigw_references"]),
                    rag_provenance_json=json.dumps(result["rag_provenance"]),
                    manual_verification_required=result["manual_verification_required"],
                    manual_verification_note=result["manual_verification_note"],
                    deterministic_outcome=result["deterministic_outcome"],
                    certification_disclaimer=result["certification_disclaimer"],
                    created_at=now,
                    updated_at=now,
                )
            )
        session.commit()
        analyses.append(result)

    return {
        "scan_id": scan_id,
        "target_url": scan.target_url,
        "analyzed_count": len(analyses),
        "prioritized_findings_count": len(priorities),
        "certification_notice": scan.certification_notice,
        "analyses": analyses,
        "priorities": priorities,
    }


def _build_chat_prompt_and_references(
    question: str,
    clauses: Sequence[ClauseData],
    risks_map: Dict[str, RiskData],
    *,
    scan_summary: Optional[Dict[str, Any]] = None,
    priorities: Optional[Sequence[Dict[str, Any]]] = None,
    findings: Optional[Sequence[Dict[str, Any]]] = None,
    history: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Assemble strictly grounded prompt context and RAG matches for NEXA AI Assistant."""
    # Enrich RAG query with top finding clauses if user asks about "this site" / "most citizens"
    rag = retrieve_clauses_structured(clauses, risks_map, question, top_k=5)
    unsupported = rag["unsupported_clauses"]

    clauses_by_code = {c.clause_code: c for c in clauses}

    system_instruction = (
        "You are the NEXA AI Assistant inside NEXAGOV, a GIGW 3.0 & WCAG 2.1 AA compliance platform "
        "for Indian government websites.\n"
        "STRICT GROUNDING RULES:\n"
        "1. Answer ONLY from the provided assessment findings/evidence and authoritative GIGW 3.0 clauses.\n"
        "2. Do NOT invent GIGW clause numbers, manual page numbers, scores, or HTML evidence.\n"
        "3. If the user asks about a clause number listed under UNSUPPORTED_CLAUSES_NOT_IN_GIGW_3_0, "
        "explicitly state that that clause number does not exist in the authoritative GIGW 3.0 manual "
        "(which covers Chapter 5 clauses 5.1.x through 5.4.x) and cite only verified clauses.\n"
        "4. Never claim that automated checks certify a website as GIGW compliant; preserve manual verification notes.\n"
        "5. Keep answers clear, concise (3-6 sentences or crisp bullets), citing exact GIGW 3.0 clause codes and manual pages."
    )

    sections: List[str] = []
    if scan_summary:
        sections.append(
            "CURRENT ASSESSMENT CONTEXT:\n"
            f"- Scan ID: {scan_summary['scan_id']}\n"
            f"- Target URL: {scan_summary['target_url']}\n"
            f"- Automated Check Score: {scan_summary.get('automated_score')}\n"
            f"- Checks Passed: {scan_summary.get('checks_passed_count')}, "
            f"Failed: {scan_summary.get('checks_failed_count')}, "
            f"Manual Verification Required: {scan_summary.get('checks_manual_required_count')}\n"
            f"- Certification Notice: {scan_summary.get('certification_notice')}"
        )

    if priorities:
        sections.append("TOP PRIORITIZED FINDINGS BY CITIZEN IMPACT:")
        for p in list(priorities)[:6]:
            sections.append(
                f"- Rank #{p['priority_rank']} ({p['priority_tier']} {p['priority_score']}/100, "
                f"Deterministic Severity: {p['deterministic_severity']}, Outcome: {p['check_outcome']}): "
                f"{p['title']} [{p['clause_citation']}] — Groups: {', '.join(p['affected_citizen_groups'])}"
            )

    if findings:
        failed_evidence = [f for f in findings if f.get("check_outcome") == "failed"][:6]
        if failed_evidence:
            sections.append("EXTRACTED EVIDENCE FOR FAILED CHECKS:")
            for f in failed_evidence:
                sections.append(
                    f"- {f.get('title')} ({f.get('clause_citation')}): "
                    f"Evidence={f.get('evidence') or 'N/A'} | Snippet={f.get('selector_or_snippet') or 'N/A'}"
                )

    if unsupported:
        sections.append(
            "UNSUPPORTED_CLAUSES_NOT_IN_GIGW_3_0: "
            + ", ".join(unsupported)
            + " (You MUST explicitly inform the user that these clause numbers are not present in the GIGW 3.0 manual.)"
        )

    sections.append(_format_rag_context_for_prompt(rag))

    if history:
        recent = list(history)[-6:]
        sections.append("RECENT CONVERSATION HISTORY:")
        for msg in recent:
            sections.append(f"- {msg['role'].upper()}: {msg['content']}")

    sections.append(f"USER QUESTION:\n{question}")

    return {
        "system_instruction": system_instruction,
        "prompt": "\n\n".join(sections),
        "rag": rag,
        "unsupported_clauses": unsupported,
        "clauses_by_code": clauses_by_code,
    }


def _finalize_chat_reply(
    reply_text: str,
    rag: Dict[str, Any],
    unsupported: List[str],
    clauses_by_code: Dict[str, ClauseData],
) -> Dict[str, Any]:
    """Validate citations in the generated chat reply against the authoritative DB."""
    mentioned_valid = [
        c for c in CLAUSE_CODE_RE.findall(reply_text) if c in clauses_by_code
    ]
    verified_refs, _ = _build_verified_references(rag, mentioned_valid, clauses_by_code)

    # Guardrail notice if user asked about unsupported clause and model forgot to mention it
    final_reply = reply_text.strip()
    if unsupported:
        missing_str = ", ".join(unsupported)
        if not any(code in final_reply for code in unsupported):
            final_reply = (
                f"Note: Clause {missing_str} does not exist in the authoritative GIGW 3.0 manual "
                f"(Chapter 5 covers clauses 5.1.1–5.4.10).\n\n{final_reply}"
            )

    return {
        "reply": final_reply,
        "cited_clauses": verified_refs,
        "exact_matches": rag["exact_matches"],
        "semantic_related": rag["semantic_related"],
        "unsupported_clauses": unsupported,
    }


def chat_about_assessment_sqlite(
    db_path: str | Path,
    question: str,
    *,
    scan_id: Optional[str] = None,
    session_id: Optional[str] = None,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    """Run grounded assessment chat and persist session/messages in pure sqlite3."""
    clauses, risks_map = load_catalog_sqlite(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_milestone3_tables_sqlite(conn)

        scan_summary: Optional[Dict[str, Any]] = None
        findings_list: List[Dict[str, Any]] = []
        priorities: List[Dict[str, Any]] = []

        if scan_id:
            scan = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
            if not scan:
                raise KeyError(f"Assessment '{scan_id}' not found.")
            scan_summary = {
                "scan_id": scan["id"],
                "target_url": scan["target_url"],
                "automated_score": scan["automated_score"],
                "checks_passed_count": scan["checks_passed_count"],
                "checks_failed_count": scan["checks_failed_count"],
                "checks_manual_required_count": scan["checks_manual_required_count"],
                "certification_notice": scan["certification_notice"],
            }
            priorities = compute_and_persist_priorities_sqlite(db_path, scan_id)
            f_rows = conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            findings_list = [
                {
                    "finding_id": r["id"],
                    "gigw_clause_code": r["gigw_clause_code"],
                    "clause_citation": r["clause_citation"],
                    "title": r["title"],
                    "check_outcome": r["check_outcome"],
                    "evidence": r["evidence"],
                    "selector_or_snippet": r["selector_or_snippet"],
                }
                for r in f_rows
            ]

        # Resolve or create ChatSession
        resolved_session_id = session_id
        if resolved_session_id:
            sess_row = conn.execute(
                "SELECT id FROM chat_sessions WHERE id = ?", (resolved_session_id,)
            ).fetchone()
            if not sess_row:
                resolved_session_id = None

        now_iso = datetime.now(timezone.utc).isoformat()
        if not resolved_session_id:
            resolved_session_id = str(uuid4())
            title = (
                f"Assessment Chat: {scan_summary['target_url']}"
                if scan_summary
                else "GIGW 3.0 Compliance Session"
            )
            conn.execute(
                "INSERT INTO chat_sessions (id, scan_id, title, created_at) VALUES (?, ?, ?, ?)",
                (resolved_session_id, scan_id, title, now_iso),
            )
            conn.commit()

        history_rows = conn.execute(
            "SELECT role, content FROM chat_messages WHERE session_id = ? ORDER BY created_at ASC",
            (resolved_session_id,),
        ).fetchall()
        history = [{"role": r["role"], "content": r["content"]} for r in history_rows]

        ctx = _build_chat_prompt_and_references(
            question,
            clauses,
            risks_map,
            scan_summary=scan_summary,
            priorities=priorities,
            findings=findings_list,
            history=history,
        )

        caller = gemini_caller or (
            lambda p, s, sch: call_gemini_text(p, system_instruction=s, response_schema=sch)
        )
        reply_text = caller(ctx["prompt"], ctx["system_instruction"], None)
        finalized = _finalize_chat_reply(
            reply_text, ctx["rag"], ctx["unsupported_clauses"], ctx["clauses_by_code"]
        )

        # Persist user + assistant turns only after Gemini succeeded cleanly
        user_msg_id = str(uuid4())
        asst_msg_id = str(uuid4())
        t1 = datetime.now(timezone.utc).isoformat()
        t2 = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO chat_messages (id, session_id, role, content, cited_clauses_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_msg_id, resolved_session_id, "user", question, "[]", t1),
        )
        conn.execute(
            "INSERT INTO chat_messages (id, session_id, role, content, cited_clauses_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                asst_msg_id,
                resolved_session_id,
                "assistant",
                finalized["reply"],
                json.dumps(finalized["cited_clauses"]),
                t2,
            ),
        )
        conn.commit()

        settings = get_settings()
        return {
            "session_id": resolved_session_id,
            "scan_id": scan_id,
            "message_id": asst_msg_id,
            "model_name": settings.gemini_model,
            "is_ai_generated": True,
            "reply": finalized["reply"],
            "cited_clauses": finalized["cited_clauses"],
            "exact_matches": finalized["exact_matches"],
            "semantic_related": finalized["semantic_related"],
            "unsupported_clauses": finalized["unsupported_clauses"],
            "certification_disclaimer": AI_CERTIFICATION_DISCLAIMER,
        }
    finally:
        conn.close()


def chat_about_assessment_sqlmodel(
    session: Session,
    question: str,
    *,
    scan_id: Optional[str] = None,
    session_id: Optional[str] = None,
    gemini_caller: Optional[GeminiCaller] = None,
) -> Dict[str, Any]:
    """Run grounded assessment chat and persist session/messages via SQLModel."""
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for chat_about_assessment_sqlmodel.")

    clauses, risks_map = _load_catalog_from_session(session)
    scan_summary: Optional[Dict[str, Any]] = None
    findings_list: List[Dict[str, Any]] = []
    priorities: List[Dict[str, Any]] = []

    if scan_id:
        scan = session.exec(select(ScanRun).where(ScanRun.id == scan_id)).first()
        if not scan:
            raise KeyError(f"Assessment '{scan_id}' not found.")
        scan_summary = {
            "scan_id": scan.id,
            "target_url": scan.target_url,
            "automated_score": scan.automated_score,
            "checks_passed_count": scan.checks_passed_count,
            "checks_failed_count": scan.checks_failed_count,
            "checks_manual_required_count": scan.checks_manual_required_count,
            "certification_notice": scan.certification_notice,
        }
        priorities = compute_and_persist_priorities_sqlmodel(session, scan_id)
        f_rows = list(
            session.exec(select(ScanFinding).where(ScanFinding.scan_id == scan_id)).all()
        )
        findings_list = [
            {
                "finding_id": r.id,
                "gigw_clause_code": r.gigw_clause_code,
                "clause_citation": r.clause_citation,
                "title": r.title,
                "check_outcome": r.check_outcome,
                "evidence": r.evidence,
                "selector_or_snippet": r.selector_or_snippet,
            }
            for r in f_rows
        ]

    chat_sess: Optional[ChatSession] = None
    if session_id:
        chat_sess = session.exec(
            select(ChatSession).where(ChatSession.id == session_id)
        ).first()
    if not chat_sess:
        chat_sess = ChatSession(
            id=str(uuid4()),
            scan_id=scan_id,
            title=(
                f"Assessment Chat: {scan_summary['target_url']}"
                if scan_summary
                else "GIGW 3.0 Compliance Session"
            ),
        )
        session.add(chat_sess)
        session.commit()
        session.refresh(chat_sess)

    history_rows = list(
        session.exec(
            select(ChatMessage)
            .where(ChatMessage.session_id == chat_sess.id)
            .order_by(ChatMessage.created_at)
        ).all()
    )
    history = [{"role": r.role, "content": r.content} for r in history_rows]

    ctx = _build_chat_prompt_and_references(
        question,
        clauses,
        risks_map,
        scan_summary=scan_summary,
        priorities=priorities,
        findings=findings_list,
        history=history,
    )

    caller = gemini_caller or (
        lambda p, s, sch: call_gemini_text(p, system_instruction=s, response_schema=sch)
    )
    reply_text = caller(ctx["prompt"], ctx["system_instruction"], None)
    finalized = _finalize_chat_reply(
        reply_text, ctx["rag"], ctx["unsupported_clauses"], ctx["clauses_by_code"]
    )

    user_msg = ChatMessage(
        id=str(uuid4()),
        session_id=chat_sess.id,
        role="user",
        content=question,
        cited_clauses_json="[]",
    )
    asst_msg = ChatMessage(
        id=str(uuid4()),
        session_id=chat_sess.id,
        role="assistant",
        content=finalized["reply"],
        cited_clauses_json=json.dumps(finalized["cited_clauses"]),
    )
    session.add(user_msg)
    session.add(asst_msg)
    session.commit()

    settings = get_settings()
    return {
        "session_id": chat_sess.id,
        "scan_id": scan_id,
        "message_id": asst_msg.id,
        "model_name": settings.gemini_model,
        "is_ai_generated": True,
        "reply": finalized["reply"],
        "cited_clauses": finalized["cited_clauses"],
        "exact_matches": finalized["exact_matches"],
        "semantic_related": finalized["semantic_related"],
        "unsupported_clauses": finalized["unsupported_clauses"],
        "certification_disclaimer": AI_CERTIFICATION_DISCLAIMER,
    }
