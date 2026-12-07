"""Automated test suite for the NEXAGOV deterministic website audit engine."""

from __future__ import annotations

import http.server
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

from app.services.audit_engine import (  # noqa: E402
    CERTIFICATION_DISCLAIMER,
    CHECK_REGISTRY,
    execute_and_persist_assessment_sqlite,
)
from app.services.audit_fetcher import (  # noqa: E402
    UrlValidationError,
    validate_and_resolve_url,
)
from app.services.html_inspector import contrast_ratio, parse_css_color  # noqa: E402


GOOD_PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="Official citizen portal for public services" />
  <meta name="keywords" content="governance, citizen, services" />
  <title>Department of Digital Governance | Government of India</title>
  <link rel="stylesheet" href="/static/site.css" />
  <link rel="stylesheet" href="/static/print.css" media="print" />
  <style>
    .hero-btn { color: #07152F; background-color: #FFFFFF; }
    a:focus-visible { outline: 2px solid #087BFF; }
  </style>
</head>
<body>
  <header>
    <a href="#main-content">Skip to main content</a>
    <nav aria-label="Primary">
      <a href="/about">About Us</a>
      <a href="/contact">Contact Us</a>
      <a href="/help">Help</a>
      <a href="/ok">Public Services</a>
      <a href="/missing-404">Broken Circular</a>
      <a href="/hi" lang="hi">हिन्दी</a>
    </nav>
  </header>
  <main id="main-content">
    <h1>Public Services Portal</h1>
    <h2>Citizen Schemes</h2>
    <img src="/emblem.png" alt="State Emblem of India" />
    <table>
      <caption>Service SLA Table</caption>
      <thead><tr><th scope="col">Service</th><th scope="col">Days</th></tr></thead>
      <tbody><tr><td>Certificate</td><td>7</td></tr></tbody>
    </table>
    <form action="/feedback" method="post">
      <label for="email-input">Official Email</label>
      <input id="email-input" name="email" type="email" autocomplete="email" />
    </form>
    <a href="https://www.india.gov.in" target="_blank" rel="noopener noreferrer">National Portal of India</a>
    <a href="https://example-external-org.org/report" target="_blank">External Survey (external site)</a>
    <a href="https://x.com/NIC_India" target="_blank">Official X Handle</a>
  </main>
  <footer>
    <p>Content Owned by Department of Digital Governance, Government of India</p>
    <p>Last Updated: 01 Dec 2026</p>
    <a href="/privacy">Privacy Policy</a>
  </footer>
</body>
</html>
"""

POOR_PORTAL_HTML = """<!doctype html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no" />
  <style>
    a { outline: none; }
    .muted-btn { color: #94A3B8; background-color: #FFFFFF; }
  </style>
</head>
<body>
  <div id="dup-1">Banner</div>
  <div id="dup-1" onclick="submitPortal()">Submit</div>
  <h1>Portal Home</h1>
  <h3>Skipped Heading Level</h3>
  <img src="/banner.png" />
  <a href="/info">Click here</a>
  <form>
    <input type="text" name="email" placeholder="Enter email" />
  </form>
  <p>नमस्ते नागरिक पोर्टल</p>
  <p>This section is under construction.</p>
</body>
</html>
"""


class _TestPortalHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/missing-404":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self):
        if self.path == "/missing-404":
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<h1>Not Found</h1>")
            return
        if self.path == "/poor":
            body = POOR_PORTAL_HTML.encode("utf-8")
        else:
            body = GOOD_PORTAL_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestDeterministicAuditEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_db = BACKEND_DIR / "data" / "nexagov.db"
        assert cls.source_db.is_file(), "Seeded nexagov.db is required for tests"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TestPortalHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _copy_db(self, tmpdir: str) -> Path:
        dst = Path(tmpdir) / "test_nexagov.db"
        shutil.copy2(self.source_db, dst)
        return dst

    def test_ssrf_and_url_validation_blocks_unsafe_targets(self) -> None:
        unsafe_urls = [
            "",
            "http://127.0.0.1:8000/health",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@india.gov.in/",
        ]
        for bad in unsafe_urls:
            with self.assertRaises(UrlValidationError, msg=f"Should reject {bad}"):
                validate_and_resolve_url(bad, allow_private_for_tests=False)

    def test_wcag_contrast_math(self) -> None:
        fg_fail = parse_css_color("#94A3B8")
        fg_pass = parse_css_color("#07152F")
        bg = parse_css_color("#FFFFFF")
        assert fg_fail and fg_pass and bg
        self.assertLess(contrast_ratio(fg_fail, bg), 4.5)
        self.assertGreater(contrast_ratio(fg_pass, bg), 10.0)

    def test_db_check_keys_match_registry(self) -> None:
        conn = sqlite3.connect(str(self.source_db))
        rows = conn.execute(
            "SELECT auto_check_key FROM gigw_clauses WHERE auto_check_key IS NOT NULL"
        ).fetchall()
        conn.close()
        keys = {r[0] for r in rows}
        self.assertEqual(len(keys), 41)
        self.assertEqual(keys - set(CHECK_REGISTRY.keys()), set())

    def test_good_portal_audit_and_broken_link_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = self._copy_db(tmpdir)
            res = execute_and_persist_assessment_sqlite(
                db_path,
                f"http://127.0.0.1:{self.port}/good",
                check_links=True,
                include_manual_clauses=True,
                allow_private_for_tests=True,
            )
            self.assertEqual(res["certification_notice"], CERTIFICATION_DISCLAIMER)
            by_code = {f["gigw_clause_code"]: f for f in res["findings"]}
            self.assertEqual(len(by_code), 88)

            # Automated passing HTML checks
            self.assertEqual(by_code["5.1.17"]["check_outcome"], "passed")
            self.assertEqual(by_code["5.1.18"]["check_outcome"], "passed")
            self.assertEqual(by_code["5.2.28"]["check_outcome"], "passed")
            self.assertEqual(by_code["5.2.38"]["check_outcome"], "passed")
            self.assertEqual(by_code["5.2.48"]["check_outcome"], "passed")

            # Broken link /missing-404 must deterministically fail 5.4.7
            self.assertEqual(by_code["5.4.7"]["check_outcome"], "failed")
            self.assertIn("404", by_code["5.4.7"]["evidence"])

            # Plaintext HTTP + missing HSTS/CSP must fail 5.3.2
            self.assertEqual(by_code["5.3.2"]["check_outcome"], "failed")

            # Non-testable non-text contrast without browser engine must be not_tested
            self.assertEqual(by_code["5.2.18"]["check_outcome"], "not_tested")

            # Manual clause must remain manual_verification_required
            self.assertEqual(by_code["5.3.1"]["check_outcome"], "manual_verification_required")
            self.assertEqual(by_code["5.3.1"]["verification_method"], "manual_review_required")

            # Every finding has all required structured fields
            for item in res["findings"]:
                self.assertTrue(item["id"])
                self.assertTrue(item["gigw_clause_code"])
                self.assertTrue(item["clause_citation"])
                self.assertTrue(item["issue_description"])
                self.assertTrue(item["evidence"])
                self.assertTrue(item["verification_method"])
                self.assertTrue(item["severity"])
                self.assertTrue(item["priority"])
                self.assertTrue(item["suggested_remediation"])
                self.assertTrue(item["confidence"])

    def test_poor_portal_detects_all_major_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = self._copy_db(tmpdir)
            res = execute_and_persist_assessment_sqlite(
                db_path,
                f"http://127.0.0.1:{self.port}/poor",
                check_links=False,
                include_manual_clauses=True,
                allow_private_for_tests=True,
            )
            by_code = {f["gigw_clause_code"]: f for f in res["findings"]}
            self.assertEqual(by_code["5.2.38"]["check_outcome"], "failed")  # missing html lang
            self.assertEqual(by_code["5.2.28"]["check_outcome"], "failed")  # missing title
            self.assertEqual(by_code["5.2.48"]["check_outcome"], "failed")  # duplicate ID dup-1
            self.assertEqual(by_code["5.2.1"]["check_outcome"], "failed")   # img missing alt
            self.assertEqual(by_code["5.2.32"]["check_outcome"], "failed")  # skipped heading h1->h3
            self.assertEqual(by_code["5.2.30"]["check_outcome"], "failed")  # "Click here"
            self.assertEqual(by_code["5.2.45"]["check_outcome"], "failed")  # unlabelled input
            self.assertEqual(by_code["5.2.33"]["check_outcome"], "failed")  # outline: none
            self.assertEqual(by_code["5.2.49"]["check_outcome"], "failed")  # div onclick without role
            self.assertEqual(by_code["5.2.14"]["check_outcome"], "failed")  # #94A3B8 on #FFFFFF
            self.assertEqual(by_code["5.2.15"]["check_outcome"], "failed")  # user-scalable=no
            self.assertEqual(by_code["5.4.8"]["check_outcome"], "failed")   # under construction
            self.assertEqual(by_code["5.2.39"]["check_outcome"], "failed")  # Indic without inline lang
            self.assertEqual(by_code["5.1.19"]["check_outcome"], "not_tested")  # no tables on page
            self.assertEqual(by_code["5.4.7"]["check_outcome"], "not_tested")   # check_links=False

            # Verify persistence in SQLite scan_runs + scan_findings
            conn = sqlite3.connect(str(db_path))
            run_cnt = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
            find_cnt = conn.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0]
            conn.close()
            self.assertEqual(run_cnt, 1)
            self.assertEqual(find_cnt, 88)


if __name__ == "__main__":
    unittest.main(verbosity=2)
