"""Automated test suite for Milestone 3: Evidence RAG, Citizen Impact Prioritization, Gemini Analysis & Chat."""

from __future__ import annotations

import http.server
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.ai_intelligence_service import (  # noqa: E402
    GeminiServiceError,
    analyze_assessment_sqlite,
    analyze_finding_with_rag_and_gemini,
    call_gemini_text,
    chat_about_assessment_sqlite,
)
from app.services.audit_engine import execute_and_persist_assessment_sqlite  # noqa: E402
from app.services.prioritization_service import (  # noqa: E402
    compute_and_persist_priorities_sqlite,
)
from app.services.rag_service import (  # noqa: E402
    load_catalog_sqlite,
    retrieve_clauses_structured,
    retrieve_evidence_for_finding_data,
)

FLAWED_PORTAL_HTML = """<!doctype html>
<html>
<head>
  <meta charset="UTF-8" />
  <style>
    body { color: #999999; background-color: #FFFFFF; }
  </style>
</head>
<body>
  <header>
    <nav><a href="/services">click here</a></nav>
  </header>
  <main>
    <h3>Welcome to Citizen Portal</h3>
    <img src="/logo.png" />
    <form action="/apply">
      <input type="text" name="applicant" />
    </form>
  </main>
</body>
</html>
"""


class _StubHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = FLAWED_PORTAL_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class Milestone3RagAiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_db = BACKEND_DIR / "data" / "nexagov.db"
        assert cls.source_db.is_file(), f"Seeded DB missing at {cls.source_db}"

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nexagov_m3_test_")
        self.db_path = Path(self.tmpdir) / "test_nexagov.db"
        shutil.copyfile(self.source_db, self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_flawed_scan(self) -> str:
        url = f"http://127.0.0.1:{self.port}/"
        result = execute_and_persist_assessment_sqlite(
            self.db_path,
            url,
            check_links=False,
            include_manual_clauses=True,
            allow_private_for_tests=True,
        )
        return result["scan_id"]

    def test_exact_vs_semantic_rag_separation_and_unsupported_clauses(self) -> None:
        clauses, risks = load_catalog_sqlite(self.db_path)

        # Exact clause code match
        res_clause = retrieve_clauses_structured(clauses, risks, "Explain GIGW 5.2.38", top_k=5)
        exact_codes = [c["clause_code"] for c in res_clause["exact_matches"]]
        semantic_codes = [c["clause_code"] for c in res_clause["semantic_related"]]
        self.assertIn("5.2.38", exact_codes)
        self.assertNotIn("5.2.38", semantic_codes)
        self.assertEqual(res_clause["unsupported_clauses"], [])

        # Exact WCAG 2.1 1.4.3 match
        res_wcag = retrieve_clauses_structured(
            clauses, risks, "WCAG 2.1 AA SC 1.4.3 color contrast failure", top_k=5
        )
        wcag_exact_codes = [c["clause_code"] for c in res_wcag["exact_matches"]]
        self.assertIn("5.2.14", wcag_exact_codes)
        self.assertTrue(all(item["match_kind"] == "exact" for item in res_wcag["exact_matches"]))
        self.assertTrue(
            all(item["match_kind"] == "semantic_related" for item in res_wcag["semantic_related"])
        )

        # Unsupported clause detection (e.g. non-existent GIGW 7.1 and 5.9.99)
        res_unsupported = retrieve_clauses_structured(
            clauses, risks, "What does GIGW 7.1 or Clause 5.9.99 mandate?", top_k=5
        )
        self.assertIn("7.1", res_unsupported["unsupported_clauses"])
        self.assertIn("5.9.99", res_unsupported["unsupported_clauses"])

        # Finding-level evidence retrieval includes exact clause + stakeholder actions + page
        finding = {
            "finding_id": "f-1",
            "gigw_clause_code": "5.2.1",
            "wcag_reference": "WCAG 2.1 - 1.1.1",
            "risks_addressed": ["A1", "A3"],
            "title": "Images Missing Alternative Text",
            "category": "Accessibility",
            "issue_description": "Banner image lacks alt attribute.",
            "evidence": "1 image missing alt attribute",
        }
        ev = retrieve_evidence_for_finding_data(clauses, risks, finding, top_k=5)
        self.assertEqual(ev["exact_matches"][0]["clause_code"], "5.2.1")
        self.assertTrue(ev["exact_matches"][0]["source_page"])
        self.assertTrue(ev["exact_matches"][0]["developer_action"])

    def test_citizen_impact_prioritization_transparency_and_persistence(self) -> None:
        scan_id = self._run_flawed_scan()
        ranked = compute_and_persist_priorities_sqlite(self.db_path, scan_id)

        self.assertGreater(len(ranked), 5)
        ranks = [item["priority_rank"] for item in ranked]
        self.assertEqual(ranks, list(range(1, len(ranked) + 1)))

        top = ranked[0]
        self.assertIn("deterministic_severity", top)
        self.assertIn("priority_score", top)
        self.assertIn("priority_tier", top)
        self.assertIn("affected_citizen_groups", top)
        self.assertGreater(len(top["affected_citizen_groups"]), 0)
        self.assertIn("Score breakdown", top["priority_explanation"])
        self.assertIn("kept separate from deterministic severity", top["priority_explanation"])

        # Verify DB persistence
        conn = sqlite3.connect(str(self.db_path))
        count = conn.execute(
            "SELECT COUNT(*) FROM citizen_impact_priorities WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, len(ranked))

    def test_evidence_grounded_gemini_analysis_and_manual_review_preservation(self) -> None:
        scan_id = self._run_flawed_scan()
        captured_prompts = []

        def fake_gemini_caller(prompt: str, system_inst: str, schema):
            captured_prompts.append((prompt, system_inst, schema))
            # Deliberately include one valid clause from DB and one fake clause 5.9.99
            return json.dumps(
                {
                    "plain_language_explanation": "This check found missing attributes in the scanned HTML.",
                    "why_this_matters": "Citizens using assistive technology cannot navigate reliably.",
                    "who_is_affected": "Blind screen-reader users and multilingual visitors.",
                    "recommended_correction": "Add the required attributes per the official GIGW 3.0 guidance.",
                    "cited_clause_codes": ["5.2.38", "5.9.99"],
                    "manual_verification_guidance": "Looks good automatically.",
                }
            )

        res = analyze_assessment_sqlite(
            self.db_path, scan_id, max_findings=3, gemini_caller=fake_gemini_caller
        )
        self.assertEqual(res["analyzed_count"], 3)
        self.assertEqual(len(captured_prompts), 3)

        # Prompt must contain actual deterministic evidence and DB GIGW clause citations
        first_prompt = captured_prompts[0][0]
        self.assertIn("Evidence Extracted:", first_prompt)
        self.assertIn("EXACT GIGW 3.0 CLAUSE MATCHES FROM DATABASE:", first_prompt)

        # Fake citation 5.9.99 must be stripped and logged as dropped_unverified_citations
        first_analysis = res["analyses"][0]
        self.assertTrue(first_analysis["is_ai_generated"])
        cited_codes = [r["clause_code"] for r in first_analysis["relevant_gigw_references"]]
        self.assertNotIn("5.9.99", cited_codes)
        self.assertIn("5.9.99", first_analysis["rag_provenance"]["dropped_unverified_citations"])
        self.assertIn("does not", first_analysis["certification_disclaimer"].lower())

        # Verify manual verification preservation on a partially_automated finding
        clauses, risks = load_catalog_sqlite(self.db_path)
        partial_finding = {
            "finding_id": "partial-test-1",
            "scan_id": scan_id,
            "gigw_clause_code": "5.2.38",
            "clause_citation": "GIGW 3.0 Clause 5.2.38 (WCAG 2.1 - 3.1.1), p. 58",
            "wcag_reference": "WCAG 2.1 - 3.1.1",
            "risks_addressed": ["A3"],
            "title": "Language of Page",
            "category": "Accessibility",
            "check_outcome": "manual_verification_required",
            "check_classification": "partially_automated",
            "severity": "critical",
            "priority": "P0",
            "verification_method": "partially_automated",
            "evidence": "Root html lacks lang attribute.",
            "selector_or_snippet": "<html>",
            "limitations": "Needs manual screen reader pronunciation check.",
        }
        partial_ai = analyze_finding_with_rag_and_gemini(
            partial_finding, clauses, risks, gemini_caller=fake_gemini_caller
        )
        self.assertEqual(partial_ai["deterministic_outcome"], "manual_verification_required")
        self.assertTrue(partial_ai["manual_verification_required"])
        self.assertIn("manual", partial_ai["manual_verification_note"].lower())

    def test_assessment_chat_persistence_and_unsupported_clause_guardrail(self) -> None:
        scan_id = self._run_flawed_scan()

        def fake_chat_caller(prompt: str, _system_inst: str, _schema):
            if "7.1" in prompt:
                return "Here is general guidance grounded in Clause 5.2.38 (p. 58)."
            return "Top citizen impact issue is missing language declaration under GIGW 3.0 Clause 5.2.38."

        turn1 = chat_about_assessment_sqlite(
            self.db_path,
            "Which finding affects the most citizens?",
            scan_id=scan_id,
            gemini_caller=fake_chat_caller,
        )
        self.assertTrue(turn1["session_id"])
        self.assertTrue(turn1["is_ai_generated"])
        self.assertIn("5.2.38", [c["clause_code"] for c in turn1["cited_clauses"]])

        # Follow-up asking about unsupported Clause 7.1 reuses same session and adds guardrail notice
        turn2 = chat_about_assessment_sqlite(
            self.db_path,
            "Does GIGW 7.1 apply here?",
            scan_id=scan_id,
            session_id=turn1["session_id"],
            gemini_caller=fake_chat_caller,
        )
        self.assertEqual(turn2["session_id"], turn1["session_id"])
        self.assertIn("7.1", turn2["unsupported_clauses"])
        self.assertIn("does not exist", turn2["reply"].lower())

        # Verify persisted chat history has 4 messages (2 user, 2 assistant)
        conn = sqlite3.connect(str(self.db_path))
        msg_count = conn.execute(
            "SELECT COUNT(*) FROM chat_messages WHERE session_id = ?", (turn1["session_id"],)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(msg_count, 4)

    def test_gemini_error_handling_without_fabricated_fallback(self) -> None:
        # Missing API key raises explicit 503 GeminiServiceError
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}, clear=False):
            with self.assertRaises(GeminiServiceError) as ctx_missing:
                call_gemini_text("Hello", system_instruction="Sys", api_key="")
            self.assertEqual(ctx_missing.exception.status_code, 503)
            self.assertEqual(ctx_missing.exception.code, "gemini_not_configured")

        # HTTP 429 rate limit raises explicit 429 GeminiServiceError (not fabricated prose)
        err_429 = urllib.error.HTTPError(
            url="https://generativelanguage.googleapis.com/test",
            code=429,
            msg="Too Many Requests",
            hdrs=None,
            fp=io.BytesIO(b'{"error": {"message": "Quota exceeded"}}'),
        )
        with patch("urllib.request.urlopen", side_effect=err_429):
            with self.assertRaises(GeminiServiceError) as ctx_429:
                call_gemini_text("Hello", system_instruction="Sys", api_key="test-key")
            self.assertEqual(ctx_429.exception.status_code, 429)
            self.assertEqual(ctx_429.exception.code, "gemini_rate_limited")

        # HTTP 500 upstream error raises explicit 502 GeminiServiceError
        err_500 = urllib.error.HTTPError(
            url="https://generativelanguage.googleapis.com/test",
            code=500,
            msg="Internal Server Error",
            hdrs=None,
            fp=io.BytesIO(b"upstream failure"),
        )
        with patch("urllib.request.urlopen", side_effect=err_500):
            with self.assertRaises(GeminiServiceError) as ctx_500:
                call_gemini_text("Hello", system_instruction="Sys", api_key="test-key")
            self.assertEqual(ctx_500.exception.status_code, 502)


if __name__ == "__main__":
    unittest.main(verbosity=2)
