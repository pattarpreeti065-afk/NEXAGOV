"""CLI script to initialize and seed the authoritative GIGW 3.0 rules database.

Uses Python standard library sqlite3 directly so it can run both inside full
FastAPI virtualenvs and in minimal Python 3.11 environments without extra packages.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def main() -> int:
    db_path = BACKEND_DIR / "data" / "nexagov.db"
    rules_json_path = BACKEND_DIR / "knowledge" / "gigw_3_0_rules.json"
    manual_pdf_path = (
        BACKEND_DIR.parent / "public" / "assets" / "aistudio" / "gigw_rule_8e3dc8c9.pdf"
    ).resolve()

    if not rules_json_path.is_file():
        print(f"ERROR: Canonical rules file not found at {rules_json_path}")
        return 1

    # Import only the pure-stdlib helper if sqlmodel is unavailable in this environment.
    try:
        from app.services.gigw_catalog import seed_catalog_sqlite

        risk_count, clause_count, classification_counts = seed_catalog_sqlite(
            db_path, rules_json_path
        )
    except ImportError:
        # Fallback pure-stdlib execution if sqlmodel isn't installed in current interpreter
        from datetime import datetime, timezone
        from uuid import uuid4

        with rules_json_path.open("r", encoding="utf-8") as fh:
            catalog = json.load(fh)
        risk_items = catalog["risks"]
        clause_items = catalog["clauses"]
        risk_lookup = {r["risk_code"]: r for r in risk_items}
        now_iso = datetime.now(timezone.utc).isoformat()

        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        try:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS gigw_risks (
                    id TEXT PRIMARY KEY,
                    risk_code TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source_page INTEGER,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS gigw_clauses (
                    id TEXT PRIMARY KEY,
                    clause_code TEXT NOT NULL UNIQUE,
                    chapter TEXT NOT NULL,
                    section_name TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    statement TEXT NOT NULL DEFAULT '',
                    requirement_text TEXT NOT NULL,
                    benefits TEXT NOT NULL DEFAULT '',
                    gov_org_action TEXT NOT NULL DEFAULT '',
                    developer_action TEXT NOT NULL DEFAULT '',
                    evaluator_action TEXT NOT NULL DEFAULT '',
                    wcag_reference TEXT,
                    risks_addressed_json TEXT NOT NULL DEFAULT '[]',
                    verification_type TEXT NOT NULL DEFAULT 'manual',
                    auto_check_key TEXT,
                    mandatory_level TEXT NOT NULL DEFAULT 'Mandatory',
                    source_page INTEGER,
                    search_text TEXT NOT NULL DEFAULT '',
                    embedding_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_gigw_risks_code ON gigw_risks (risk_code)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_gigw_risks_cat ON gigw_risks (category)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_gigw_clauses_code ON gigw_clauses (clause_code)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_gigw_clauses_chapter ON gigw_clauses (chapter)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_gigw_clauses_vtype ON gigw_clauses (verification_type)"
            )

            for r in risk_items:
                cur.execute(
                    """
                    INSERT INTO gigw_risks (id, risk_code, category, description, source_page, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(risk_code) DO UPDATE SET
                        category = excluded.category,
                        description = excluded.description,
                        source_page = excluded.source_page
                    """,
                    (
                        str(uuid4()),
                        r["risk_code"],
                        r["category"],
                        r["description"],
                        r.get("source_page"),
                        now_iso,
                    ),
                )

            classification_counts = {
                "automated": 0,
                "partially_automated": 0,
                "manual": 0,
            }
            for c in clause_items:
                vtype = c.get("verification_type", "manual")
                classification_counts[vtype] = classification_counts.get(vtype, 0) + 1
                risk_snippets = [
                    f"{code}: {risk_lookup[code]['description']}"
                    for code in c.get("risks_addressed", [])
                    if code in risk_lookup
                ]
                search_text = "\n".join(
                    p
                    for p in [
                        f"Clause {c['clause_code']}",
                        f"Chapter {c['chapter']} ({c['section_name']})",
                        c.get("wcag_reference") or "",
                        c.get("title", ""),
                        c.get("statement", ""),
                        c.get("requirement_text", ""),
                        f"Benefits: {c.get('benefits', '')}",
                        f"Government Organisation Action: {c.get('gov_org_action', '')}",
                        f"Developer Action: {c.get('developer_action', '')}",
                        f"Evaluator Action: {c.get('evaluator_action', '')}",
                        f"Verification Type: {vtype}",
                        f"Risks Addressed: {'; '.join(risk_snippets)}"
                        if risk_snippets
                        else "",
                    ]
                    if p
                )
                cur.execute(
                    """
                    INSERT INTO gigw_clauses (
                        id, clause_code, chapter, section_name, title, statement,
                        requirement_text, benefits, gov_org_action, developer_action,
                        evaluator_action, wcag_reference, risks_addressed_json,
                        verification_type, auto_check_key, mandatory_level,
                        source_page, search_text, embedding_json, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    ON CONFLICT(clause_code) DO UPDATE SET
                        chapter = excluded.chapter,
                        section_name = excluded.section_name,
                        title = excluded.title,
                        statement = excluded.statement,
                        requirement_text = excluded.requirement_text,
                        benefits = excluded.benefits,
                        gov_org_action = excluded.gov_org_action,
                        developer_action = excluded.developer_action,
                        evaluator_action = excluded.evaluator_action,
                        wcag_reference = excluded.wcag_reference,
                        risks_addressed_json = excluded.risks_addressed_json,
                        verification_type = excluded.verification_type,
                        auto_check_key = excluded.auto_check_key,
                        mandatory_level = excluded.mandatory_level,
                        source_page = excluded.source_page,
                        search_text = excluded.search_text,
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(uuid4()),
                        c["clause_code"],
                        c["chapter"],
                        c["section_name"],
                        c["title"],
                        c.get("statement", ""),
                        c["requirement_text"],
                        c.get("benefits", ""),
                        c.get("gov_org_action", ""),
                        c.get("developer_action", ""),
                        c.get("evaluator_action", ""),
                        c.get("wcag_reference"),
                        json.dumps(c.get("risks_addressed", [])),
                        vtype,
                        c.get("auto_check_key"),
                        c.get("mandatory_level", "Mandatory"),
                        c.get("source_page"),
                        search_text,
                        now_iso,
                        now_iso,
                    ),
                )

            conn.commit()
            risk_count = cur.execute("SELECT COUNT(*) FROM gigw_risks").fetchone()[0]
            clause_count = cur.execute("SELECT COUNT(*) FROM gigw_clauses").fetchone()[0]
        finally:
            conn.close()

    print(f"Database: {db_path}")
    print(f"Authoritative PDF present: {manual_pdf_path.is_file()} ({manual_pdf_path})")
    print(f"Seeded GIGW 3.0 Risks: {risk_count}")
    print(f"Seeded GIGW 3.0 Clauses: {clause_count}")
    print(f"Check Classification Breakdown: {classification_counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
