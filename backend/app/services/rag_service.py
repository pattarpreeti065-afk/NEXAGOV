"""Clause-aware GIGW 3.0 RAG retriever and Gemini embedding ingestion service.

Supports:
- Exact GIGW 3.0 clause-code matching (5.1.x - 5.4.x)
- Exact WCAG 2.1 AA success criterion matching
- Chapter 4 risk-code matching (Q1-Q10, A1-A9, S1-S15)
- Lexical + optional Gemini embedding semantic retrieval
- Explicit separation of `exact_matches` vs `semantic_related` references
- Unsupported / non-existent clause detection so callers never fabricate citations
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from sqlmodel import Session, select
    from app.models.compliance import CheckClassification, GigwClause, GigwRisk

    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    CheckClassification = Any  # type: ignore[misc,assignment]
    GigwClause = Any  # type: ignore[misc,assignment]
    GigwRisk = Any  # type: ignore[misc,assignment]
    HAS_SQLMODEL = False

from app.core.config import get_settings

CLAUSE_CODE_RE = re.compile(r"\b(5\.[1-4]\.\d{1,2})\b")
EXPLICIT_CLAUSE_MENTION_RE = re.compile(
    r"(?:GIGW(?:\s*3\.0)?\s*(?:Clause|Rule|Section)?\s+|Clause\s+)(\d+\.\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
FIVE_SERIES_CODE_RE = re.compile(r"\b(5\.\d+(?:\.\d+)?)\b")
WCAG_CODE_RE = re.compile(
    r"(?:WCAG(?:\s*2\.1)?[\s:\-]*(?:AA|A)?[\s:\-]*(?:SC)?[\s:\-]*)?\b([1-4]\.\d\.\d{1,2})\b",
    re.IGNORECASE,
)
RISK_CODE_RE = re.compile(r"\b([QAS]\d{1,2})\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"[a-z0-9]{2,}")

VALID_CHAPTERS = {"5.1", "5.2", "5.3", "5.4"}

STOP_WORDS = {
    "the",
    "and",
    "for",
    "are",
    "with",
    "that",
    "this",
    "from",
    "what",
    "how",
    "does",
    "under",
    "gigw",
    "clause",
    "rule",
    "rules",
    "must",
    "should",
    "have",
    "not",
    "all",
    "any",
    "can",
    "which",
    "when",
    "where",
    "who",
    "into",
    "website",
    "websites",
    "portal",
}


@dataclass
class ClauseData:
    """ORM-agnostic view of an authoritative GigwClause record."""

    clause_code: str
    chapter: str
    section_name: str
    title: str
    statement: str
    requirement_text: str
    benefits: str
    gov_org_action: str
    developer_action: str
    evaluator_action: str
    wcag_reference: Optional[str]
    risks_addressed_json: str
    verification_type: str
    auto_check_key: Optional[str]
    mandatory_level: str
    source_page: Optional[int]
    search_text: str
    embedding_json: Optional[str]


@dataclass
class RiskData:
    """ORM-agnostic view of an authoritative GigwRisk record."""

    risk_code: str
    category: str
    description: str
    source_page: Optional[int]


def format_citation(clause: Any) -> str:
    """Format an exact, non-fabricated GIGW 3.0 manual citation."""
    wcag = f" ({clause.wcag_reference})" if getattr(clause, "wcag_reference", None) else ""
    page = f", p. {clause.source_page}" if getattr(clause, "source_page", None) else ""
    return f"GIGW 3.0 Clause {clause.clause_code}{wcag}{page}"


def _tokenize(text: str) -> List[str]:
    return [tok for tok in TOKEN_RE.findall(text.lower()) if tok not in STOP_WORDS]


def _cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _create_genai_client(api_key: str):
    from google import genai  # type: ignore

    return genai.Client(
        api_key=api_key,
        http_options={"headers": {"User-Agent": "aistudio-build"}},
    )


def _embed_query(query: str) -> Optional[List[float]]:
    settings = get_settings()
    if not settings.gemini_configured:
        return None
    try:
        client = _create_genai_client(settings.gemini_api_key)
        response = client.models.embed_content(
            model=settings.gemini_embedding_model,
            contents=query,
        )
        embeddings = getattr(response, "embeddings", None)
        if embeddings and len(embeddings) > 0:
            values = getattr(embeddings[0], "values", None)
            if values:
                return list(values)
    except Exception:
        return None
    return None


def _norm_vtype(v: Any) -> str:
    return v.value if hasattr(v, "value") else str(v)


def _load_catalog_from_session(session: Session) -> Tuple[List[ClauseData], Dict[str, RiskData]]:
    clauses_raw = list(session.exec(select(GigwClause)).all())
    risks_raw = list(session.exec(select(GigwRisk)).all())
    clauses = [
        ClauseData(
            clause_code=c.clause_code,
            chapter=c.chapter,
            section_name=c.section_name,
            title=c.title,
            statement=c.statement,
            requirement_text=c.requirement_text,
            benefits=c.benefits,
            gov_org_action=c.gov_org_action,
            developer_action=c.developer_action,
            evaluator_action=c.evaluator_action,
            wcag_reference=c.wcag_reference,
            risks_addressed_json=c.risks_addressed_json,
            verification_type=_norm_vtype(c.verification_type),
            auto_check_key=c.auto_check_key,
            mandatory_level=c.mandatory_level,
            source_page=c.source_page,
            search_text=c.search_text,
            embedding_json=c.embedding_json,
        )
        for c in clauses_raw
    ]
    risks = {
        r.risk_code: RiskData(
            risk_code=r.risk_code,
            category=r.category,
            description=r.description,
            source_page=r.source_page,
        )
        for r in risks_raw
    }
    return clauses, risks


def load_catalog_sqlite(db_path: str | Path) -> Tuple[List[ClauseData], Dict[str, RiskData]]:
    """Load authoritative GIGW 3.0 clauses and risks directly via stdlib sqlite3."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        clause_rows = conn.execute(
            """
            SELECT clause_code, chapter, section_name, title, statement, requirement_text,
                   benefits, gov_org_action, developer_action, evaluator_action,
                   wcag_reference, risks_addressed_json, verification_type, auto_check_key,
                   mandatory_level, source_page, search_text, embedding_json
            FROM gigw_clauses
            """
        ).fetchall()
        risk_rows = conn.execute(
            "SELECT risk_code, category, description, source_page FROM gigw_risks"
        ).fetchall()
    finally:
        conn.close()

    clauses = [
        ClauseData(
            clause_code=row["clause_code"],
            chapter=row["chapter"],
            section_name=row["section_name"] or "",
            title=row["title"],
            statement=row["statement"] or "",
            requirement_text=row["requirement_text"] or "",
            benefits=row["benefits"] or "",
            gov_org_action=row["gov_org_action"] or "",
            developer_action=row["developer_action"] or "",
            evaluator_action=row["evaluator_action"] or "",
            wcag_reference=row["wcag_reference"],
            risks_addressed_json=row["risks_addressed_json"] or "[]",
            verification_type=row["verification_type"] or "manual",
            auto_check_key=row["auto_check_key"],
            mandatory_level=row["mandatory_level"] or "Mandatory",
            source_page=row["source_page"],
            search_text=row["search_text"] or "",
            embedding_json=row["embedding_json"],
        )
        for row in clause_rows
    ]
    risks = {
        row["risk_code"]: RiskData(
            risk_code=row["risk_code"],
            category=row["category"],
            description=row["description"],
            source_page=row["source_page"],
        )
        for row in risk_rows
    }
    return clauses, risks


def ingest_embeddings(
    session: Session, *, force: bool = False
) -> Dict[str, Any]:
    """Generate and persist Gemini embeddings for all seeded GIGW 3.0 clauses."""
    if not HAS_SQLMODEL:
        raise RuntimeError("SQLModel is required for ingest_embeddings.")

    settings = get_settings()
    clauses = list(session.exec(select(GigwClause)).all())
    if not clauses:
        return {
            "status": "skipped",
            "reason": "No GIGW clauses present in database.",
            "clauses_total": 0,
            "clauses_embedded": 0,
        }

    if not settings.gemini_configured:
        return {
            "status": "skipped",
            "reason": "GEMINI_API_KEY is not configured; lexical & exact clause retrieval remains active.",
            "clauses_total": len(clauses),
            "clauses_embedded": sum(1 for c in clauses if c.embedding_json),
        }

    targets = [c for c in clauses if force or not c.embedding_json]
    if not targets:
        return {
            "status": "up_to_date",
            "reason": "All clauses already have stored embeddings.",
            "clauses_total": len(clauses),
            "clauses_embedded": len(clauses),
        }

    client = _create_genai_client(settings.gemini_api_key)
    embedded_now = 0
    batch_size = 20
    now = datetime.now(timezone.utc)

    for start in range(0, len(targets), batch_size):
        batch = targets[start : start + batch_size]
        contents = [c.search_text or f"{c.clause_code} {c.title} {c.requirement_text}" for c in batch]
        response = client.models.embed_content(
            model=settings.gemini_embedding_model,
            contents=contents,
        )
        vectors = getattr(response, "embeddings", []) or []
        for clause_obj, vec_obj in zip(batch, vectors):
            values = getattr(vec_obj, "values", None)
            if values:
                clause_obj.embedding_json = json.dumps(list(values))
                clause_obj.updated_at = now
                session.add(clause_obj)
                embedded_now += 1

    session.commit()
    total_embedded = sum(1 for c in session.exec(select(GigwClause)).all() if c.embedding_json)
    return {
        "status": "completed",
        "reason": f"Generated embeddings for {embedded_now} clauses via {settings.gemini_embedding_model}.",
        "clauses_total": len(clauses),
        "clauses_embedded": total_embedded,
    }


def _detect_unsupported_clauses(
    query: str,
    known_clause_codes: set[str],
    explicit_wcags: set[str],
) -> List[str]:
    """Identify clause numbers requested by the user that do not exist in GIGW 3.0."""
    candidates: set[str] = set()
    for match in EXPLICIT_CLAUSE_MENTION_RE.findall(query):
        if match in ("3.0", "2.1", "2.0"):
            continue
        candidates.add(match)
    for match in FIVE_SERIES_CODE_RE.findall(query):
        if match in VALID_CHAPTERS:
            continue
        candidates.add(match)

    unsupported = []
    for code in sorted(candidates):
        if code in known_clause_codes:
            continue
        if code in explicit_wcags:
            continue
        if code in VALID_CHAPTERS:
            continue
        unsupported.append(code)
    return unsupported


def _serialize_clause_hit(
    clause: ClauseData,
    risks: Dict[str, RiskData],
    *,
    score: float,
    reasons: List[str],
    match_kind: str,
) -> Dict[str, Any]:
    try:
        risk_codes = json.loads(clause.risks_addressed_json or "[]")
    except Exception:
        risk_codes = []

    linked_risks = [
        {
            "risk_code": rc,
            "category": risks[rc].category,
            "description": risks[rc].description,
            "source_page": risks[rc].source_page,
        }
        for rc in risk_codes
        if rc in risks
    ]

    return {
        "clause_code": clause.clause_code,
        "chapter": clause.chapter,
        "section_name": clause.section_name,
        "title": clause.title,
        "statement": clause.statement,
        "requirement_text": clause.requirement_text,
        "benefits": clause.benefits,
        "gov_org_action": clause.gov_org_action,
        "developer_action": clause.developer_action,
        "evaluator_action": clause.evaluator_action,
        "wcag_reference": clause.wcag_reference,
        "verification_type": clause.verification_type,
        "mandatory_level": clause.mandatory_level,
        "source_page": clause.source_page,
        "citation": format_citation(clause),
        "score": round(score, 4),
        "match_kind": match_kind,  # "exact" | "semantic_related"
        "match_reasons": reasons,
        "risks_addressed": linked_risks,
    }


def retrieve_clauses_structured(
    clauses: Sequence[ClauseData],
    risks: Dict[str, RiskData],
    query: str,
    *,
    top_k: int = 5,
    chapter: Optional[str] = None,
    verification_type: Optional[str] = None,
    forced_clause_code: Optional[str] = None,
    forced_wcag: Optional[str] = None,
    forced_risk_codes: Optional[Sequence[str]] = None,
    embed_fn: Optional[Callable[[str], Optional[List[float]]]] = None,
) -> Dict[str, Any]:
    """Retrieve GIGW 3.0 clauses distinguishing exact matches from semantic-related references."""
    filtered = list(clauses)
    if chapter:
        filtered = [c for c in filtered if c.chapter == chapter]
    if verification_type:
        filtered = [c for c in filtered if c.verification_type == verification_type]

    known_codes = {c.clause_code for c in clauses}

    explicit_clauses = set(CLAUSE_CODE_RE.findall(query))
    if forced_clause_code and forced_clause_code.strip() in known_codes:
        explicit_clauses.add(forced_clause_code.strip())

    explicit_wcags = set(WCAG_CODE_RE.findall(query))
    if forced_wcag:
        for w in WCAG_CODE_RE.findall(forced_wcag):
            explicit_wcags.add(w)

    explicit_risks = {r.upper() for r in RISK_CODE_RE.findall(query)}
    if forced_risk_codes:
        explicit_risks.update(str(r).upper() for r in forced_risk_codes if r)

    unsupported_clauses = _detect_unsupported_clauses(query, known_codes, explicit_wcags)

    query_tokens = _tokenize(query)
    unique_query_tokens = set(query_tokens)

    has_stored_embeddings = any(bool(c.embedding_json) for c in filtered)
    query_vec: Optional[List[float]] = None
    if has_stored_embeddings and query.strip():
        fn = embed_fn or _embed_query
        query_vec = fn(query)

    exact_scored: List[Tuple[float, ClauseData, List[str]]] = []
    semantic_scored: List[Tuple[float, ClauseData, List[str]]] = []

    for clause in filtered:
        exact_score = 0.0
        exact_reasons: List[str] = []
        semantic_score = 0.0
        semantic_reasons: List[str] = []

        if forced_clause_code and clause.clause_code == forced_clause_code.strip():
            exact_score += 12.0
            exact_reasons.append(f"finding_clause:{clause.clause_code}")
        elif clause.clause_code in explicit_clauses:
            exact_score += 8.0
            exact_reasons.append(f"exact_clause:{clause.clause_code}")

        if clause.wcag_reference:
            wcag_num = clause.wcag_reference.replace("WCAG 2.1", "").replace("-", "").strip()
            if wcag_num in explicit_wcags:
                exact_score += 6.0
                exact_reasons.append(f"exact_wcag:{wcag_num}")

        try:
            clause_risks = json.loads(clause.risks_addressed_json or "[]")
        except Exception:
            clause_risks = []

        matched_risks = explicit_risks.intersection(set(clause_risks))
        if matched_risks:
            # Only classify pure risk match as exact if user/finding referenced risk codes directly
            exact_score += 3.5 * len(matched_risks)
            exact_reasons.append(f"risk_match:{','.join(sorted(matched_risks))}")

        if unique_query_tokens:
            title_tokens = set(_tokenize(clause.title))
            stmt_tokens = set(_tokenize(clause.statement))
            req_tokens = set(_tokenize(clause.requirement_text))
            dev_tokens = set(_tokenize(clause.developer_action))
            full_tokens = set(_tokenize(clause.search_text))

            title_hits = len(unique_query_tokens & title_tokens)
            stmt_hits = len(unique_query_tokens & stmt_tokens)
            req_hits = len(unique_query_tokens & req_tokens)
            dev_hits = len(unique_query_tokens & dev_tokens)
            full_hits = len(unique_query_tokens & full_tokens)

            lexical_score = (
                title_hits * 2.2
                + stmt_hits * 1.6
                + req_hits * 1.2
                + dev_hits * 0.9
                + full_hits * 0.4
            ) / max(1.0, math.sqrt(len(unique_query_tokens)))

            if lexical_score > 0:
                semantic_score += lexical_score
                semantic_reasons.append("lexical_match")

        if query_vec and clause.embedding_json:
            try:
                clause_vec = json.loads(clause.embedding_json)
                sim = _cosine_similarity(query_vec, clause_vec)
                if sim > 0.25:
                    semantic_score += sim * 4.0
                    semantic_reasons.append(f"semantic_similarity:{sim:.2f}")
            except Exception:
                pass

        if exact_score > 0:
            exact_scored.append(
                (exact_score + semantic_score, clause, exact_reasons + semantic_reasons)
            )
        elif semantic_score > 0:
            semantic_scored.append((semantic_score, clause, semantic_reasons))

    exact_scored.sort(key=lambda item: (-item[0], item[1].clause_code))
    semantic_scored.sort(key=lambda item: (-item[0], item[1].clause_code))

    exact_items = [
        _serialize_clause_hit(c, risks, score=s, reasons=r, match_kind="exact")
        for s, c, r in exact_scored[:top_k]
    ]
    remaining_slots = max(1, top_k - len(exact_items)) if exact_items else top_k
    semantic_items = [
        _serialize_clause_hit(c, risks, score=s, reasons=r, match_kind="semantic_related")
        for s, c, r in semantic_scored[: max(top_k, remaining_slots)]
    ]

    combined = (exact_items + semantic_items)[:top_k]

    return {
        "query": query,
        "retrieval_mode": "hybrid_vector_and_clause" if query_vec else "clause_aware_lexical",
        "explicit_references": {
            "clauses": sorted(explicit_clauses),
            "wcag": sorted(explicit_wcags),
            "risks": sorted(explicit_risks),
        },
        "unsupported_clauses": unsupported_clauses,
        "exact_matches": exact_items,
        "semantic_related": semantic_items,
        "total_matches": len(exact_scored) + len(semantic_scored),
        "results": combined,
    }


def search_clauses(
    session: Session,
    query: str,
    *,
    top_k: int = 5,
    chapter: Optional[str] = None,
    verification_type: Optional[Any] = None,
) -> Dict[str, Any]:
    """Retrieve ranked GIGW 3.0 clauses via SQLModel session (backward-compatible API)."""
    clauses, risks = _load_catalog_from_session(session)
    vtype_str = _norm_vtype(verification_type) if verification_type else None
    return retrieve_clauses_structured(
        clauses,
        risks,
        query,
        top_k=top_k,
        chapter=chapter,
        verification_type=vtype_str,
    )


def retrieve_evidence_for_finding_data(
    clauses: Sequence[ClauseData],
    risks: Dict[str, RiskData],
    finding: Dict[str, Any],
    *,
    top_k: int = 5,
    embed_fn: Optional[Callable[[str], Optional[List[float]]]] = None,
) -> Dict[str, Any]:
    """Retrieve exact and semantically related GIGW 3.0 clauses for an audit finding."""
    risk_codes_raw = finding.get("risks_addressed") or []
    if isinstance(risk_codes_raw, str):
        try:
            risk_codes_raw = json.loads(risk_codes_raw)
        except Exception:
            risk_codes_raw = []

    query_parts = [
        str(finding.get("title") or ""),
        str(finding.get("category") or ""),
        str(finding.get("issue_description") or ""),
        str(finding.get("evidence") or ""),
        str(finding.get("wcag_reference") or ""),
    ]
    query_text = " ".join(p for p in query_parts if p).strip() or str(
        finding.get("gigw_clause_code") or "GIGW compliance"
    )

    return retrieve_clauses_structured(
        clauses,
        risks,
        query_text,
        top_k=top_k,
        forced_clause_code=finding.get("gigw_clause_code"),
        forced_wcag=finding.get("wcag_reference"),
        forced_risk_codes=risk_codes_raw,
        embed_fn=embed_fn,
    )


def retrieve_evidence_for_finding(
    session: Session,
    finding: Any,
    *,
    top_k: int = 5,
) -> Dict[str, Any]:
    """SQLModel convenience wrapper for finding-grounded RAG retrieval."""
    clauses, risks = _load_catalog_from_session(session)
    finding_dict = {
        "gigw_clause_code": getattr(finding, "gigw_clause_code", None),
        "wcag_reference": getattr(finding, "wcag_reference", None),
        "risks_addressed": getattr(finding, "risks_addressed_json", "[]"),
        "title": getattr(finding, "title", ""),
        "category": getattr(finding, "category", ""),
        "issue_description": getattr(finding, "issue_description", ""),
        "evidence": getattr(finding, "evidence", ""),
    }
    return retrieve_evidence_for_finding_data(clauses, risks, finding_dict, top_k=top_k)


def retrieve_grounded_context_sqlite(
    db_path: str | Path,
    query: str,
    *,
    top_k: int = 5,
    embed_fn: Optional[Callable[[str], Optional[List[float]]]] = None,
) -> Dict[str, Any]:
    """Pure-sqlite3 clause-aware RAG query helper."""
    clauses, risks = load_catalog_sqlite(db_path)
    return retrieve_clauses_structured(
        clauses, risks, query, top_k=top_k, embed_fn=embed_fn
    )
