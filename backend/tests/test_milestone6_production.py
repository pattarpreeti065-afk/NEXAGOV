"""Automated E2E production readiness test suite for Milestone 6."""

from __future__ import annotations

import http.server
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.ai_intelligence_service import analyze_assessment_sqlite  # noqa: E402
from app.services.audit_engine import (  # noqa: E402
    execute_and_persist_assessment_sqlite,
)
from app.services.audit_fetcher import (  # noqa: E402
    UrlValidationError,
    check_links_availability,
    validate_and_resolve_url,
)
from app.services.autofix_service import (  # noqa: E402
    AutoFixSafeguardError,
    decide_patch_approval_sqlite,
    generate_autofix_sqlite,
    revalidate_patch_sqlite,
)
from app.services.prioritization_service import (  # noqa: E402
    compute_and_persist_priorities_sqlite,
)
from app.services.pdf_report_service import (  # noqa: E402
    assemble_pdf_report_data_sqlite,
    generate_assessment_pdf_bytes,
)
from app.services.verification_service import (  # noqa: E402
    attest_manual_clause_sqlite,
    build_verification_report_html,
    get_citizen_lab_profile_sqlite,
    get_dashboard_overview_sqlite,
    run_verification_sqlite,
)

PORTAL_M6_HTML = """<!doctype html>
<html>
<head>
  <meta charset="UTF-8" />
  <meta name="description" content="Ministry Citizen Services Portal" />
  <meta name="keywords" content="citizen, services, portal" />
  <title>Citizen Services Portal</title>
</head>
<body>
  <header>
    <a href="#main-content">Skip to main content</a>
    <img src="/logo.png" />
  </header>
  <main id="main-content">
    <h1>Digital Citizen Services</h1>
    <h2>Application Status</h2>
    <p>Submit and track public grievance applications online.</p>
    <a href="/redirect-to-internal">Status Link</a>
  </main>
  <footer>
    <p>Content Owned by Ministry of Citizen Services</p>
    <p>Last Updated: 07 Dec 2026</p>
  </footer>
</body>
</html>
"""


class _StubPortalM6Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect-to-internal":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/internal-metadata")
            self.end_headers()
            return

        body = PORTAL_M6_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        if self.path == "/redirect-to-internal":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        return


class Milestone6ProductionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_db = BACKEND_DIR / "data" / "nexagov.db"
        assert cls.source_db.is_file(), "Seeded nexagov.db missing"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubPortalM6Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nexagov_m6_test_")
        self.db_path = Path(self.tmpdir) / "test_nexagov.db"
        shutil.copyfile(self.source_db, self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_17_section_pdf_generation_and_verification_integrity(self) -> None:
        url = f"http://127.0.0.1:{self.port}/"
        scan = execute_and_persist_assessment_sqlite(
            self.db_path,
            url,
            check_links=False,
            include_manual_clauses=True,
            allow_private_for_tests=True,
        )
        scan_id = scan["scan_id"]

        # Ensure Citizen-Impact Prioritisation + AI Recommendation are persisted cleanly
        prio = compute_and_persist_priorities_sqlite(self.db_path, scan_id)
        self.assertGreater(len(prio), 0)

        lang_finding = next(
            f for f in scan["findings"] if f["gigw_clause_code"] == "5.2.38"
        )

        def _stub_gemini(_sys: str, _prompt: str, _schema: dict | None = None) -> str:
            return json.dumps(
                {
                    "plain_language_explanation": "Root html element lacks lang attribute.",
                    "why_this_matters": "Screen readers rely on lang for pronunciation.",
                    "who_is_affected": "Blind and low-vision citizens using screen readers.",
                    "recommended_correction": 'Add lang="en" on <html>.',
                    "manual_verification_note": "Verify regional language declarations manually.",
                }
            )

        analyze_assessment_sqlite(
            self.db_path,
            scan_id,
            finding_ids=[lang_finding["id"]],
            max_findings=1,
            gemini_caller=_stub_gemini,
        )

        # Generate and approve an Auto-Fix patch for 5.2.38, then verify
        patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            lang_finding["id"],
            target_snippet_override="<html>",
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<html lang="en">',
                    "explanation": "Added lang='en' attribute on root html tag.",
                    "expected_improvement": "Enables screen reader language announcement.",
                    "summary_points": ["Added lang='en'"],
                }
            ),
        )
        decide_patch_approval_sqlite(self.db_path, patch["patch_id"], decision="approve")
        verification = run_verification_sqlite(self.db_path, scan_id)
        attest_manual_clause_sqlite(
            self.db_path,
            scan_id,
            "5.1.1",
            status="verified",
            reviewer_name="WIM Evaluator",
            notes="Verified editorial policy alignment manually.",
        )

        report_data = assemble_pdf_report_data_sqlite(
            self.db_path, scan_id, verification_id=verification["verification_id"]
        )
        pdf_bytes = generate_assessment_pdf_bytes(report_data)

        self.assertTrue(pdf_bytes.startswith(b"%PDF-1."))
        self.assertIn(b"%%EOF", pdf_bytes)
        self.assertGreater(len(pdf_bytes), 4000)

        decoded = pdf_bytes.decode("latin-1").replace("\\(", "(").replace("\\)", ")")
        required_markers = [
            "1. NEXAGOV - Digital Governance Intelligence",
            "2. Website URL & Assessment Date",
            "3. Executive Summary",
            "4. Preliminary Automated Assessment Metrics & Scope",
            "5-8. GIGW Findings by Category",
            "Quality (Chapter 5.1)",
            "Accessibility (Chapter 5.2)",
            "Cybersecurity (Chapter 5.3)",
            "Lifecycle Management (Chapter 5.4)",
            "9-10. Gemini AI Recommendations (AI-Generated) & Citizen-Impact Prioritisation",
            "[AI-GENERATED RECOMMENDATION",
            "11. Approved Auto-Fix Changes",
            "12. Before/After Comparison",
            "13. Resolved",
            "14. New Regressions",
            "15. Manual Verification Requirements",
            "16. Not-Tested",
            "17. Assessment Limitations & Non-Certification Disclaimer",
            "cannot certify a website as GIGW 3.0 compliant",
        ]
        for marker in required_markers:
            self.assertIn(marker, decoded, f"Missing PDF section marker: {marker}")

    def test_citizen_lab_and_dashboard_overview_use_persisted_data(self) -> None:
        url = f"http://127.0.0.1:{self.port}/"
        scan = execute_and_persist_assessment_sqlite(
            self.db_path,
            url,
            check_links=False,
            include_manual_clauses=True,
            allow_private_for_tests=True,
        )
        scan_id = scan["scan_id"]

        # Citizen Experience Lab real profile check
        lab = get_citizen_lab_profile_sqlite(self.db_path, scan_id)
        self.assertEqual(lab["scan_id"], scan_id)
        self.assertEqual(len(lab["profiles"]), 6)
        mode_ids = {p["mode_id"] for p in lab["profiles"]}
        self.assertEqual(
            mode_ids,
            {
                "low-vision",
                "color-blindness",
                "keyboard-only",
                "screen-reader",
                "mobile",
                "low-bandwidth",
            },
        )
        screen_reader = next(p for p in lab["profiles"] if p["mode_id"] == "screen-reader")
        self.assertGreater(screen_reader["failed_count"], 0)
        self.assertIn("5.2.38", screen_reader["clauses_checked"])
        self.assertNotIn("95% Citizen Usability Score", json.dumps(lab))

        # Dashboard overview real check (including critical & high finding counts)
        overview = get_dashboard_overview_sqlite(self.db_path)
        self.assertEqual(overview["assessments_count"], 1)
        self.assertEqual(overview["websites_scanned_count"], 1)
        self.assertGreater(overview["critical_findings_count"] + overview["high_findings_count"], 0)
        self.assertGreater(overview["critical_findings_count"], 0)
        self.assertEqual(overview["ai_analyses_count"], 0)
        self.assertEqual(overview["approved_patches_count"], 0)
        self.assertEqual(overview["verified_resolved_count"], 0)
        self.assertGreater(len(overview["chapter_breakdown"]), 0)
        self.assertGreater(len(overview["language_checks"]), 0)

        # Complete 12-step workflow delta: prioritize -> AI analyze -> reject + approve -> validate -> verify -> PDF -> dashboard
        compute_and_persist_priorities_sqlite(self.db_path, scan_id)
        lang_f = next(f for f in scan["findings"] if f["gigw_clause_code"] == "5.2.38")
        img_f = next(f for f in scan["findings"] if f["gigw_clause_code"] == "5.2.1")

        analyze_assessment_sqlite(
            self.db_path,
            scan_id,
            finding_ids=[lang_f["id"]],
            max_findings=1,
            gemini_caller=lambda _s, _p, _sch=None: json.dumps(
                {
                    "plain_language_explanation": "Missing lang attribute.",
                    "why_this_matters": "Screen readers need document language.",
                    "who_is_affected": "Visually impaired citizens.",
                    "recommended_correction": 'Add lang="en".',
                    "manual_verification_note": "Check regional scripts.",
                }
            ),
        )

        # Unsafe script injection must be rejected by Auto-Fix safeguard
        with self.assertRaises(AutoFixSafeguardError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                lang_f["id"],
                target_snippet_override="<html>",
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": '<html lang="en"><script>alert(1)</script>',
                        "explanation": "Unsafe patch.",
                        "expected_improvement": "Should be blocked.",
                        "summary_points": ["Blocked"],
                    }
                ),
            )

        # Reject one patch, approve + validate another
        rejected_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            img_f["id"],
            target_snippet_override='<img src="/logo.png" />',
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<img src="/logo.png" alt="Portal Logo" />',
                    "explanation": "Added alt text.",
                    "expected_improvement": "Screen reader label.",
                    "summary_points": ["Added alt text"],
                }
            ),
        )
        decide_patch_approval_sqlite(self.db_path, rejected_patch["patch_id"], decision="reject")

        approved_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            lang_f["id"],
            target_snippet_override="<html>",
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<html lang="en">',
                    "explanation": "Added lang='en'.",
                    "expected_improvement": "Accessible root lang.",
                    "summary_points": ["Added lang='en'"],
                }
            ),
        )
        revalidated = revalidate_patch_sqlite(self.db_path, approved_patch["patch_id"])
        self.assertEqual(revalidated["validation_status"], "fix_validated")
        decide_patch_approval_sqlite(self.db_path, approved_patch["patch_id"], decision="approve")

        ver = run_verification_sqlite(self.db_path, scan_id)
        self.assertGreaterEqual(ver["resolved_count"], 1)
        self.assertEqual(ver["regressions_count"], 0)

        pdf_out = generate_assessment_pdf_bytes(
            assemble_pdf_report_data_sqlite(
                self.db_path, scan_id, verification_id=ver["verification_id"]
            )
        )
        self.assertTrue(pdf_out.startswith(b"%PDF-1."))

        overview_after = get_dashboard_overview_sqlite(self.db_path)
        self.assertEqual(overview_after["assessments_count"], 1)
        self.assertEqual(overview_after["ai_analyses_count"], 1)
        self.assertEqual(overview_after["approved_patches_count"], 1)
        self.assertEqual(overview_after["verified_resolved_count"], ver["resolved_count"])
        self.assertEqual(overview_after["verifications_count"], 1)

    def test_ssrf_redirect_and_secret_leakage_protection(self) -> None:
        # 1. Direct SSRF targets must be rejected
        for blocked in (
            "http://127.0.0.1:8000/",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(UrlValidationError):
                validate_and_resolve_url(blocked, allow_private_for_tests=False)

        # 2. Link availability probing must validate 3xx redirects through SSRF guard
        base_url = f"http://127.0.0.1:{self.port}/"
        results, untested = check_links_availability(
            base_url,
            [{"href": "/redirect-to-internal", "text": "Status Link"}],
            timeout_seconds=3.0,
            allow_private_for_tests=True,
        )
        self.assertEqual(untested, 0)
        self.assertEqual(len(results), 1)
        # Stub redirected to 127.0.0.1:9 (closed/blocked) -> cannot succeed
        self.assertFalse(results[0].ok)

        # 3. Ensure server-side secrets never appear in generated reports
        dummy_secret = "SECRET_GEMINI_KEY_SHOULD_NEVER_LEAK_9911"
        old_val = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = dummy_secret
        try:
            url = f"http://127.0.0.1:{self.port}/"
            scan = execute_and_persist_assessment_sqlite(
                self.db_path,
                url,
                check_links=False,
                include_manual_clauses=True,
                allow_private_for_tests=True,
            )
            lang_finding = next(
                f for f in scan["findings"] if f["gigw_clause_code"] == "5.2.38"
            )
            patch = generate_autofix_sqlite(
                self.db_path,
                scan["scan_id"],
                lang_finding["id"],
                target_snippet_override="<html>",
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": '<html lang="en">',
                        "explanation": "Added lang='en' attribute on root html tag.",
                        "expected_improvement": "Enables screen reader language announcement.",
                        "summary_points": ["Added lang='en'"],
                    }
                ),
            )
            decide_patch_approval_sqlite(self.db_path, patch["patch_id"], decision="approve")
            ver = run_verification_sqlite(self.db_path, scan["scan_id"])
            html_report = build_verification_report_html(ver)
            pdf_bytes = generate_assessment_pdf_bytes(
                assemble_pdf_report_data_sqlite(self.db_path, scan["scan_id"])
            )
            self.assertNotIn(dummy_secret, html_report)
            self.assertNotIn(dummy_secret.encode("utf-8"), pdf_bytes)
        finally:
            if old_val is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = old_val


if __name__ == "__main__":
    unittest.main(verbosity=2)
