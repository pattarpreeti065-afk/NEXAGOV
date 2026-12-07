"""Automated test suite for Milestone 4: AI Auto-Fix Studio safeguards, diffs, validation, approval, and re-scan."""

from __future__ import annotations

import http.server
import json
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.ai_intelligence_service import GeminiServiceError  # noqa: E402
from app.services.audit_engine import execute_and_persist_assessment_sqlite  # noqa: E402
from app.services.autofix_service import (  # noqa: E402
    AutoFixSafeguardError,
    build_downloadable_html_sqlite,
    decide_patch_approval_sqlite,
    generate_autofix_sqlite,
    rescan_corrected_html_sqlite,
    revalidate_patch_sqlite,
)

PORTAL_WITH_BUGS_HTML = """<!doctype html>
<html>
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="Citizen Portal" />
  <meta name="keywords" content="portal, india" />
  <title>Citizen Services Portal</title>
</head>
<body>
  <header>
    <a href="#main-content">Skip to main content</a>
    <img src="/emblem.png" />
  </header>
  <main id="main-content">
    <h1>Public Grievance Redressal</h1>
    <p id="preserve-me">All citizen grievance petitions are tracked transparently.</p>
  </main>
  <footer>
    <p>Content Owned by Department of Governance</p>
    <p>Last Updated: 05 Dec 2026</p>
  </footer>
</body>
</html>
"""


class _StubPortalHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PORTAL_WITH_BUGS_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class Milestone4AutoFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_db = BACKEND_DIR / "data" / "nexagov.db"
        assert cls.source_db.is_file(), "Seeded nexagov.db missing"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubPortalHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nexagov_m4_test_")
        self.db_path = Path(self.tmpdir) / "test_nexagov.db"
        shutil.copyfile(self.source_db, self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_scan(self):
        url = f"http://127.0.0.1:{self.port}/"
        return execute_and_persist_assessment_sqlite(
            self.db_path,
            url,
            check_links=False,
            include_manual_clauses=True,
            allow_private_for_tests=True,
        )

    def _finding_by_clause(self, scan_result, clause_code: str):
        for f in scan_result["findings"]:
            if f["gigw_clause_code"] == clause_code:
                return f
        raise AssertionError(f"Clause {clause_code} not found in scan findings")

    def test_successful_html_correction_validation_approval_download_and_original_preservation(self) -> None:
        scan = self._run_scan()
        scan_id = scan["scan_id"]
        f_lang = self._finding_by_clause(scan, "5.2.38")
        self.assertEqual(f_lang["check_outcome"], "failed")

        # Verify original HTML snapshot exists untouched on disk
        conn = sqlite3.connect(str(self.db_path))
        snap_path_str = conn.execute(
            "SELECT snapshot_html_path FROM scan_runs WHERE id = ?", (scan_id,)
        ).fetchone()[0]
        conn.close()
        snap_path = Path(snap_path_str)
        self.assertTrue(snap_path.is_file())
        original_disk_bytes = snap_path.read_text(encoding="utf-8")

        def valid_lang_caller(prompt: str, _sys: str, _schema):
            self.assertIn("5.2.38", prompt)
            return json.dumps(
                {
                    "patched_snippet": '<html lang="en">',
                    "explanation": "Added lang=\"en\" to the root <html> element per GIGW 3.0 Clause 5.2.38 (WCAG 2.1 - 3.1.1).",
                    "expected_improvement": "Screen readers and translation tools now detect page language accurately.",
                    "summary_points": [
                        "Added lang=\"en\" attribute",
                        "Preserved all unrelated DOM markup",
                    ],
                }
            )

        patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_lang["id"],
            target_snippet_override="<html>",
            gemini_caller=valid_lang_caller,
        )

        # Structured diff & validation assertions
        self.assertEqual(patch["validation_status"], "fix_validated")
        self.assertEqual(patch["validation_outcome"], "passed")
        self.assertTrue(patch["verified_after_apply"])
        self.assertFalse(patch["manual_verification_required"])
        self.assertEqual(patch["approval_status"], "pending")
        self.assertFalse(patch["applied"])
        self.assertIn('-<html>', patch["diff_unified"])
        self.assertIn('+<html lang="en">', patch["diff_unified"])
        self.assertTrue(patch["has_full_html_patch"])

        # User approves patch (only resolves issue because deterministic validation passed)
        approved = decide_patch_approval_sqlite(self.db_path, patch["patch_id"], "approve")
        self.assertEqual(approved["approval_status"], "approved")
        self.assertTrue(approved["applied"])
        self.assertTrue(approved["resolved_issue"])

        # Downloadable corrected HTML preserves unrelated content & applies patch
        dl_html, _fname = build_downloadable_html_sqlite(self.db_path, scan_id)
        self.assertIn('<html lang="en">', dl_html)
        self.assertIn("All citizen grievance petitions are tracked transparently.", dl_html)

        # Re-scan corrected HTML shows 5.2.38 now passing and improved failed count
        rescan = rescan_corrected_html_sqlite(self.db_path, scan_id)
        self.assertLess(rescan["after_failed_count"], rescan["before_failed_count"])
        self.assertGreater(rescan["after_automated_score"], rescan["before_automated_score"])

        # Original snapshot on disk MUST remain completely untouched
        self.assertEqual(snap_path.read_text(encoding="utf-8"), original_disk_bytes)

    def test_failed_validation_and_manual_verification_preservation(self) -> None:
        scan = self._run_scan()
        scan_id = scan["scan_id"]
        f_lang = self._finding_by_clause(scan, "5.2.38")
        f_alt = self._finding_by_clause(scan, "5.2.1")  # partially_automated
        f_sec = self._finding_by_clause(scan, "5.3.2")  # security headers

        # 1. Generated patch that STILL fails deterministic check (lang="")
        def broken_lang_caller(_p, _s, _sch):
            return json.dumps(
                {
                    "patched_snippet": '<html lang="">',
                    "explanation": "Attempted lang fix.",
                    "expected_improvement": "Should declare language.",
                    "summary_points": ["Empty lang attribute"],
                }
            )

        failed_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_lang["id"],
            target_snippet_override="<html>",
            gemini_caller=broken_lang_caller,
        )
        self.assertEqual(failed_patch["validation_status"], "fix_generated_validation_failed")
        self.assertEqual(failed_patch["validation_outcome"], "failed")
        self.assertFalse(failed_patch["verified_after_apply"])
        self.assertFalse(failed_patch["resolved_issue"])

        # Approving a validation-failed patch must NOT mark the issue resolved
        approved_bad = decide_patch_approval_sqlite(
            self.db_path, failed_patch["patch_id"], "approve"
        )
        self.assertFalse(approved_bad["resolved_issue"])

        # 2. Partially automated clause (5.2.1 alt text): clears missing-alt check,
        # yet MUST preserve manual_verification_required
        def alt_caller(_p, _s, _sch):
            return json.dumps(
                {
                    "patched_snippet": '<img src="/emblem.png" alt="Department of Governance Emblem" />',
                    "explanation": "Added descriptive alt attribute per Clause 5.2.1.",
                    "expected_improvement": "Screen readers can announce the emblem.",
                    "summary_points": ["Added alt text"],
                }
            )

        alt_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_alt["id"],
            target_snippet_override='<img src="/emblem.png" />',
            gemini_caller=alt_caller,
        )
        self.assertEqual(alt_patch["validation_status"], "manual_verification_required")
        self.assertTrue(alt_patch["manual_verification_required"])
        self.assertFalse(alt_patch["resolved_issue"])

        # Reject suggestion sets rejected status and applied=False
        rejected = decide_patch_approval_sqlite(self.db_path, alt_patch["patch_id"], "reject")
        self.assertEqual(rejected["approval_status"], "rejected")
        self.assertFalse(rejected["applied"])
        self.assertFalse(rejected["resolved_issue"])

        # 3. Validation not possible for HTTP header / server check via HTML snippet alone
        def sec_caller(_p, _s, _sch):
            return json.dumps(
                {
                    "patched_snippet": '<meta http-equiv="X-Content-Type-Options" content="nosniff" />',
                    "explanation": "Server headers must be configured on web server.",
                    "expected_improvement": "Hardens transport headers.",
                    "summary_points": ["Note server header config"],
                }
            )

        sec_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_sec["id"],
            target_snippet_override="<!-- header missing -->",
            gemini_caller=sec_caller,
        )
        self.assertEqual(sec_patch["validation_status"], "validation_not_possible")
        reval = revalidate_patch_sqlite(self.db_path, sec_patch["patch_id"])
        self.assertEqual(reval["validation_status"], "validation_not_possible")

    def test_unsafe_code_and_invalid_output_rejection(self) -> None:
        scan = self._run_scan()
        scan_id = scan["scan_id"]
        f_alt = self._finding_by_clause(scan, "5.2.1")

        # 1. Script tag injection rejected
        with self.assertRaises(AutoFixSafeguardError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                f_alt["id"],
                target_snippet_override='<img src="/emblem.png" />',
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": '<img src="/emblem.png" alt="Logo" /><script>alert(1)</script>',
                        "explanation": "Injected script.",
                        "expected_improvement": "None",
                        "summary_points": [],
                    }
                ),
            )

        # 2. Inline event handler (onerror=) rejected
        with self.assertRaises(AutoFixSafeguardError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                f_alt["id"],
                target_snippet_override='<img src="/emblem.png" />',
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": '<img src="/emblem.png" alt="Logo" onerror="fetch(\'https://x\')" />',
                        "explanation": "Handler injection.",
                        "expected_improvement": "None",
                        "summary_points": [],
                    }
                ),
            )

        # 3. Unexpected external resource injection rejected
        with self.assertRaises(AutoFixSafeguardError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                f_alt["id"],
                target_snippet_override='<img src="/emblem.png" />',
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": '<img src="https://evil-cdn.example/tracker.png" alt="Logo" />',
                        "explanation": "External URL injection.",
                        "expected_improvement": "None",
                        "summary_points": [],
                    }
                ),
            )

        # 4. Unrelated visible text deletion rejected
        with self.assertRaises(AutoFixSafeguardError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                f_alt["id"],
                target_snippet_override='<main><p>All citizen grievance petitions are tracked transparently here</p></main>',
                gemini_caller=lambda _p, _s, _sch: json.dumps(
                    {
                        "patched_snippet": "<main><p>Ok</p></main>",
                        "explanation": "Wiped out unrelated text.",
                        "expected_improvement": "None",
                        "summary_points": [],
                    }
                ),
            )

        # 5. Invalid non-JSON output raises GeminiServiceError cleanly
        with self.assertRaises(GeminiServiceError):
            generate_autofix_sqlite(
                self.db_path,
                scan_id,
                f_alt["id"],
                target_snippet_override='<img src="/emblem.png" />',
                gemini_caller=lambda _p, _s, _sch: "not valid json {{{",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
