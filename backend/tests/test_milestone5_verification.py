"""Automated test suite for Milestone 5: Verification, Before/After Comparison, Regressions & Reports."""

from __future__ import annotations

import hashlib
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

from app.services.audit_engine import execute_and_persist_assessment_sqlite  # noqa: E402
from app.services.autofix_service import (  # noqa: E402
    decide_patch_approval_sqlite,
    generate_autofix_sqlite,
)
from app.services.verification_service import (  # noqa: E402
    attest_manual_clause_sqlite,
    build_verification_report_html,
    get_verification_sqlite,
    list_verification_history_sqlite,
    run_verification_sqlite,
)

# Fixture HTML:
# - Missing <html lang> (5.2.38 automated fail)
# - Missing viewport (5.2.16 automated fail)
# - Missing alt on img (5.2.1 partially_automated fail)
# - Has <title>Citizen Portal Home</title> (5.2.28 automated pass)
# - Has h1 -> h2 hierarchy (5.2.6 pass), skip link (5.2.7 pass), description/keywords/owner/date
PORTAL_M5_HTML = """<!doctype html>
<html>
<head>
  <meta charset="UTF-8" />
  <meta name="description" content="Official Governance Portal" />
  <meta name="keywords" content="governance, india" />
  <title>Citizen Portal Home</title>
</head>
<body>
  <header>
    <a href="#main-content">Skip to main content</a>
    <img src="/emblem.png" />
  </header>
  <main id="main-content">
    <h1>Public Grievance Redressal</h1>
    <h2>Portal Services</h2>
    <p>Transparent digital governance services for citizens.</p>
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
        body = PORTAL_M5_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class _OtherPortalHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<!doctype html><html lang='en'><head><title>Other Site</title></head><body><h1>Hi</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class Milestone5VerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_db = BACKEND_DIR / "data" / "nexagov.db"
        assert cls.source_db.is_file(), "Seeded nexagov.db missing"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubPortalHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        cls.other_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtherPortalHandler)
        cls.other_port = cls.other_server.server_address[1]
        cls.other_thread = threading.Thread(target=cls.other_server.serve_forever, daemon=True)
        cls.other_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.other_server.shutdown()
        cls.other_server.server_close()

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nexagov_m5_test_")
        self.db_path = Path(self.tmpdir) / "test_nexagov.db"
        shutil.copyfile(self.source_db, self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_scan(self, include_manual: bool = True, port_override: int | None = None):
        port = port_override or self.port
        url = f"http://127.0.0.1:{port}/"
        return execute_and_persist_assessment_sqlite(
            self.db_path,
            url,
            check_links=False,
            include_manual_clauses=include_manual,
            allow_private_for_tests=True,
        )

    def _finding_by_clause(self, scan_result, clause_code: str):
        for f in scan_result["findings"]:
            if f["gigw_clause_code"] == clause_code:
                return f
        raise AssertionError(f"Clause {clause_code} not found in scan findings")

    def _by_clause(self, items, clause_code: str):
        for item in items:
            if item.get("gigw_clause_code") == clause_code:
                return item
        return None

    def test_resolved_remaining_manual_not_tested_multiple_patches_history_and_report(self) -> None:
        scan = self._run_scan(include_manual=True)
        scan_id = scan["scan_id"]

        conn = sqlite3.connect(str(self.db_path))
        snap_path_str = conn.execute(
            "SELECT snapshot_html_path FROM scan_runs WHERE id = ?", (scan_id,)
        ).fetchone()[0]
        conn.close()
        snap_path = Path(snap_path_str)
        orig_bytes = snap_path.read_text(encoding="utf-8")
        orig_sha = hashlib.sha256(orig_bytes.encode("utf-8")).hexdigest()

        # Approve multiple patches:
        # 1) 5.2.38 <html lang="en"> (automated -> resolved)
        # 2) 5.2.1 <img src="/emblem.png" alt="Department of Governance Emblem" /> (partially_automated -> manual_verification_required)
        # Leave 5.2.16 (viewport) unpatched -> still_failing
        f_lang = self._finding_by_clause(scan, "5.2.38")
        f_alt = self._finding_by_clause(scan, "5.2.1")

        p_lang = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_lang["id"],
            target_snippet_override="<html>",
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<html lang="en">',
                    "explanation": "Declared language attribute.",
                    "expected_improvement": "Screen readers announce language.",
                    "summary_points": ["Added lang='en'"],
                }
            ),
        )
        decide_patch_approval_sqlite(self.db_path, p_lang["patch_id"], "approve")

        p_alt = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_alt["id"],
            target_snippet_override='<img src="/emblem.png" />',
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<img src="/emblem.png" alt="Department of Governance Emblem" />',
                    "explanation": "Added descriptive alt attribute.",
                    "expected_improvement": "Announces emblem to screen readers.",
                    "summary_points": ["Added alt text"],
                }
            ),
        )
        decide_patch_approval_sqlite(self.db_path, p_alt["patch_id"], "approve")

        v1 = run_verification_sqlite(self.db_path, scan_id)

        # 1. Resolved automated finding
        c_lang = self._by_clause(v1["resolved_findings"], "5.2.38")
        self.assertIsNotNone(c_lang)
        self.assertEqual(c_lang["verification_status"], "resolved")
        self.assertEqual(c_lang["before_outcome"], "failed")
        self.assertEqual(c_lang["after_outcome"], "passed")
        self.assertIn(p_lang["patch_id"], c_lang["patch_ids"])

        # 2. Remaining failed finding (5.1.18 viewport left unpatched)
        c_vp = self._by_clause(v1["unresolved_findings"], "5.1.18")
        self.assertIsNotNone(c_vp)
        self.assertEqual(c_vp["verification_status"], "still_failing")

        # 3. Partially automated & manual boundaries preserved without human sign-off
        c_alt_manual = self._by_clause(v1["manual_items"], "5.2.1")
        self.assertIsNotNone(c_alt_manual)
        self.assertEqual(c_alt_manual["verification_status"], "manual_verification_required")

        # 4. Not-tested & static-unverifiable live-network checks preserved honestly (no false pass/regression)
        c_links = self._by_clause(v1["not_tested_items"], "5.2.18")
        self.assertIsNotNone(c_links)
        self.assertIn(c_links["verification_status"], ("not_tested", "validation_not_possible"))
        c_sec = self._by_clause(v1["not_tested_items"], "5.3.2")
        self.assertIsNotNone(c_sec)
        self.assertEqual(c_sec["verification_status"], "validation_not_possible")

        # 5. Multiple patches recorded & partial_remediation status
        self.assertEqual(len(v1["patch_ids"]), 2)
        self.assertEqual(v1["regressions_count"], 0)
        self.assertEqual(v1["verification_status"], "partial_remediation")
        self.assertGreater(v1["after_automated_score"], v1["before_automated_score"])

        # 6. Original snapshot integrity completely preserved
        self.assertEqual(v1["original_snapshot_sha256"], orig_sha)
        self.assertEqual(snap_path.read_text(encoding="utf-8"), orig_bytes)

        # 7. Authorized human attestation allows manual/partially automated clause to resolve on re-verification
        attest_manual_clause_sqlite(
            self.db_path,
            scan_id,
            "5.2.1",
            status="verified",
            reviewer_name="NIC WIM Lead",
            notes="Verified emblem alt text matches official department title.",
        )
        v2 = run_verification_sqlite(self.db_path, scan_id)
        self.assertIsNotNone(self._by_clause(v2["resolved_findings"], "5.2.1"))

        # 8. Verification history persistence & retrieval
        hist = list_verification_history_sqlite(self.db_path, original_scan_id=scan_id)
        self.assertEqual(len(hist), 2)
        fetched = get_verification_sqlite(self.db_path, v1["verification_id"])
        self.assertEqual(fetched["certificate_id"], v1["certificate_id"])

        # 9. Report HTML accuracy & non-certification disclaimer
        report_html = build_verification_report_html(v1)
        self.assertIn(v1["certificate_id"], report_html)
        self.assertIn("Non-Certification Notice", report_html)
        self.assertIn("do NOT represent official GIGW 3.0 certification", report_html)
        self.assertIn("5.2.38", report_html)
        self.assertIn("5.1.18", report_html)

    def test_regression_detection_and_previously_passed_now_failed(self) -> None:
        scan = self._run_scan(include_manual=True)
        scan_id = scan["scan_id"]

        # Ensure 5.2.48 (Valid Markup Parsing & Unique IDs) originally PASSED
        f_ids = self._finding_by_clause(scan, "5.2.48")
        self.assertEqual(f_ids["check_outcome"], "passed")

        # Simulate a bad approved patch that preserves text ("Portal Services") so safeguards pass,
        # yet accidentally introduces a duplicate id="main-content" causing 5.2.48 to regress to failed!
        f_lang = self._finding_by_clause(scan, "5.2.38")
        bad_patch = generate_autofix_sqlite(
            self.db_path,
            scan_id,
            f_lang["id"],
            target_snippet_override="<h2>Portal Services</h2>",
            gemini_caller=lambda _p, _s, _sch: json.dumps(
                {
                    "patched_snippet": '<h2 id="main-content">Portal Services</h2>',
                    "explanation": "Added section ID for styling.",
                    "expected_improvement": "Visual anchor.",
                    "summary_points": ["Added id attribute"],
                }
            ),
        )
        decide_patch_approval_sqlite(self.db_path, bad_patch["patch_id"], "approve")

        ver = run_verification_sqlite(self.db_path, scan_id)
        self.assertEqual(ver["verification_status"], "regressions_detected")
        self.assertGreaterEqual(ver["regressions_count"], 1)
        reg = self._by_clause(ver["regressions"], "5.2.48")
        self.assertIsNotNone(reg)
        self.assertEqual(reg["regression_type"], "previously_passed_now_failed")
        self.assertEqual(reg["before_outcome"], "passed")
        self.assertEqual(reg["after_outcome"], "failed")

    def test_rejects_unrelated_or_mismatched_audit_comparisons(self) -> None:
        scan_a = self._run_scan(include_manual=True, port_override=self.port)
        scan_other = self._run_scan(include_manual=True, port_override=self.other_port)
        scan_no_manual = self._run_scan(include_manual=False, port_override=self.port)

        # Different target URLs must fail safely
        with self.assertRaises(ValueError):
            run_verification_sqlite(
                self.db_path,
                scan_a["scan_id"],
                rescan_id=scan_other["scan_id"],
            )

        # Mismatched clause-inclusion scopes must fail safely
        with self.assertRaises(ValueError):
            run_verification_sqlite(
                self.db_path,
                scan_a["scan_id"],
                rescan_id=scan_no_manual["scan_id"],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
