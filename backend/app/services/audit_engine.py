"""Deterministic DB-driven GIGW 3.0 website audit engine.

Reuses authoritative GigwClause and GigwRisk records from the database without
duplicating rules, fabricating results, or claiming GIGW certification from
automated checks alone.
"""

from __future__ import annotations

import json
import sqlite3
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple
from uuid import uuid4

try:
    from sqlmodel import Session, select
    from app.models.compliance import (
        CheckClassification,
        GigwClause,
        GigwRisk,
        IssueSeverity,
        ScanFinding,
        ScanRun,
        ScanStatus,
        VerificationStatus,
    )
    HAS_SQLMODEL = True
except ImportError:  # pragma: no cover - stdlib test/CLI fallback
    Session = Any  # type: ignore[misc,assignment]
    select = None  # type: ignore[assignment]
    HAS_SQLMODEL = False

if TYPE_CHECKING:
    from sqlmodel import Session
    from app.models.compliance import ScanFinding, ScanRun
from app.services.audit_fetcher import (
    FetchedPage,
    LinkCheckResult,
    UrlValidationError,
    check_links_availability,
    fetch_html_safely,
)
from app.services.html_inspector import (
    FILE_SIZE_HINT_RE,
    SOCIAL_DOMAINS,
    VAGUE_LINK_TEXTS,
    DomInspection,
    inspect_html_document,
)

CERTIFICATION_DISCLAIMER = (
    "Automated and partial HTML/HTTP diagnostics cannot certify a website as GIGW 3.0 compliant. "
    "Official GIGW 3.0 certification requires full manual WIM attestation, assistive technology "
    "evaluation, and NIC/STQC/CERT-In security audit clearance."
)

GOV_DOMAINS = (".gov.in", ".nic.in", ".edu.in", ".res.in", ".ac.in")


@dataclass
class ClauseRecord:
    clause_code: str
    chapter: str
    section_name: str
    title: str
    statement: str
    requirement_text: str
    gov_org_action: str
    developer_action: str
    evaluator_action: str
    wcag_reference: Optional[str]
    risks_addressed: List[str]
    verification_type: str
    auto_check_key: Optional[str]
    source_page: Optional[int]

    @property
    def citation(self) -> str:
        wcag = f" ({self.wcag_reference})" if self.wcag_reference else ""
        page = f", p. {self.source_page}" if self.source_page else ""
        return f"GIGW 3.0 Clause {self.clause_code}{wcag}{page}"


@dataclass
class CheckEvaluation:
    outcome: str  # passed | failed | manual_verification_required | not_tested
    severity: str  # critical | high | medium | low
    priority: str  # P0 | P1 | P2 | P3
    evidence: str
    selector_or_snippet: Optional[str]
    confidence: str  # high | medium | low
    limitations: str
    issue_description_override: Optional[str] = None


def _severity_priority_for_clause(clause: ClauseRecord, outcome: str) -> Tuple[str, str]:
    if outcome == "passed":
        return "low", "P3"
    if outcome == "not_tested":
        return "low", "P3"
    if clause.chapter == "5.3" or clause.clause_code in ("5.1.17", "5.1.21", "5.2.1", "5.2.38", "5.2.45"):
        return "critical", "P0"
    if clause.chapter == "5.2" or clause.clause_code in ("5.1.1", "5.1.18", "5.4.1", "5.4.3", "5.4.7", "5.4.10"):
        return "high", "P1"
    return "medium", "P2"


def _make_eval(
    clause: ClauseRecord,
    outcome: str,
    evidence: str,
    *,
    selector_or_snippet: Optional[str] = None,
    confidence: str = "high",
    limitations: str = "",
    severity_override: Optional[str] = None,
    priority_override: Optional[str] = None,
    issue_description_override: Optional[str] = None,
) -> CheckEvaluation:
    default_sev, default_pri = _severity_priority_for_clause(clause, outcome)
    return CheckEvaluation(
        outcome=outcome,
        severity=severity_override or default_sev,
        priority=priority_override or default_pri,
        evidence=evidence,
        selector_or_snippet=selector_or_snippet,
        confidence=confidence,
        limitations=limitations,
        issue_description_override=issue_description_override,
    )


# ---------------------------------------------------------------------------
# Modular deterministic check evaluators (all keyed by DB auto_check_key)
# ---------------------------------------------------------------------------

def _check_page_title_lang_meta(
    clause: ClauseRecord, page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    missing: List[str] = []
    if not dom.title:
        missing.append("<title>")
    if not dom.html_lang:
        missing.append("<html lang>")
    if not dom.meta_description:
        missing.append('<meta name="description">')
    if not dom.meta_keywords:
        missing.append('<meta name="keywords">')
    if not dom.meta_charset:
        missing.append('<meta charset>')

    if missing:
        return _make_eval(
            clause,
            "failed",
            f"Missing required document metadata elements: {', '.join(missing)}.",
            selector_or_snippet=f"<html lang={dom.html_lang!r}><title>{dom.title[:60]}</title>",
            confidence="high",
            limitations="Automated check inspects initial HTML document head only.",
        )
    return _make_eval(
        clause,
        "passed",
        f"Verified title='{dom.title[:60]}', lang='{dom.html_lang}', charset='{dom.meta_charset}', description & keywords present.",
        selector_or_snippet=f'<html lang="{dom.html_lang}"> <title>{dom.title[:50]}</title>',
        confidence="high",
        limitations="Semantic quality of title and meta keywords is not scored automatically.",
    )


def _check_wcag_page_language(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.html_lang:
        return _make_eval(
            clause,
            "failed",
            "Root <html> element does not declare a non-empty lang attribute.",
            selector_or_snippet="<html>",
            confidence="high",
            limitations="Single-page HTML inspection.",
        )
    return _make_eval(
        clause,
        "passed",
        f'Root <html> declares lang="{dom.html_lang}".',
        selector_or_snippet=f'<html lang="{dom.html_lang}">',
        confidence="high",
        limitations="Assumes declared BCP-47 tag matches the actual primary language of rendered copy.",
    )


def _check_wcag_page_titled(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.title:
        return _make_eval(
            clause,
            "failed",
            "Document has no non-empty <title> element.",
            selector_or_snippet="<head> missing <title>",
            confidence="high",
            limitations="Single-page HTML inspection.",
        )
    return _make_eval(
        clause,
        "passed",
        f"Document <title> is present: '{dom.title[:80]}'.",
        selector_or_snippet=f"<title>{dom.title[:80]}</title>",
        confidence="high",
        limitations="Topic accuracy across multi-page workflows requires human editorial review.",
    )


def _check_wcag_parsing_unique_ids(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    problems: List[str] = []
    if dom.duplicate_ids:
        problems.append(f"Duplicate IDs: {', '.join(dom.duplicate_ids[:8])}")
    if dom.duplicate_tag_attrs:
        problems.append(f"Duplicate tag attributes: {', '.join(dom.duplicate_tag_attrs[:5])}")
    if problems:
        return _make_eval(
            clause,
            "failed",
            "; ".join(problems),
            selector_or_snippet=problems[0],
            confidence="high",
            limitations="Checks duplicate IDs and repeated attributes in fetched HTML; full W3C Nu schema validation is external.",
        )
    return _make_eval(
        clause,
        "passed",
        "Zero duplicate element IDs and zero duplicate attributes detected in HTML DOM.",
        confidence="high",
        limitations="Checks unique IDs and duplicate attributes; full DTD/HTML5 living standard validation is external.",
    )


def _check_wcag_language_of_parts(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if dom.has_indic_unicode and not dom.inline_lang_parts:
        return _make_eval(
            clause,
            "failed",
            "Indic script Unicode text detected in document body, but no inline lang attribute (e.g. lang='hi') was found on sub-elements.",
            selector_or_snippet="<body> contains Indic characters without inline lang='...'",
            confidence="medium",
            limitations="Detects Indic Unicode blocks vs inline lang attributes; Latin-script foreign phrases require human review.",
        )
    if dom.inline_lang_parts:
        return _make_eval(
            clause,
            "manual_verification_required",
            f"Detected inline lang attributes on body elements ({', '.join(sorted(set(dom.inline_lang_parts))[:6])}); verify all mixed-language passages are tagged.",
            confidence="medium",
            limitations="Human review required to confirm every foreign/regional phrase carries an accurate BCP-47 tag.",
        )
    return _make_eval(
        clause,
        "not_tested",
        "No non-ASCII Indic script passages or inline lang attributes detected to verify mixed-language tagging.",
        confidence="low",
        limitations="Automatic script detection checks Indic Unicode ranges only.",
    )


def _check_css_off_readability(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    has_main = bool(dom.landmarks.get("main") or dom.landmarks.get("role=main"))
    has_headings = len(dom.headings) > 0
    if not has_main and not has_headings:
        return _make_eval(
            clause,
            "failed",
            "Page lacks both semantic <main> landmark and structured <h1>-<h6> headings for readable unstyled linearisation.",
            confidence="medium",
            limitations="Static DOM inspection cannot verify visual overlap when stylesheets are toggled off in a browser.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Semantic structure indicators present (headings={len(dom.headings)}, main_landmark={has_main}); confirm unstyled reading order in browser.",
        confidence="medium",
        limitations="Visual unstyled readability check requires disabling CSS in a browser.",
    )


def _check_data_table_markup(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    data_tables = [t for t in dom.tables if not t["is_presentation"]]
    if not data_tables:
        return _make_eval(
            clause,
            "not_tested",
            "No semantic data <table> elements found on this page.",
            confidence="high",
            limitations="Table markup check applies only when tabular data exists on the page.",
        )
    bad = [t for t in data_tables if t["th_count"] == 0]
    if bad:
        return _make_eval(
            clause,
            "failed",
            f"{len(bad)} of {len(data_tables)} data table(s) lack <th> header cells.",
            selector_or_snippet="<table> missing <th> / <caption>",
            confidence="high",
            limitations="Does not distinguish layout tables lacking role='presentation' from true data tables.",
        )
    missing_scope = [t for t in data_tables if t["th_with_scope"] == 0]
    if missing_scope:
        return _make_eval(
            clause,
            "manual_verification_required",
            f"All {len(data_tables)} table(s) have <th> cells, but {len(missing_scope)} lack explicit scope attributes or <caption>.",
            confidence="medium",
            limitations="Complex multi-level tables require manual screen-reader verification.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(data_tables)} data table(s) include <th> with scope attributes; confirm logical row/column associations manually.",
        confidence="medium",
        limitations="Cell-to-header semantic accuracy requires human inspection.",
    )


def _check_image_alt_text(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.images:
        return _make_eval(
            clause,
            "not_tested",
            "No <img> elements found in the fetched HTML document.",
            confidence="high",
            limitations="Background CSS images, canvas graphics, and dynamically injected JS images are not evaluated.",
        )
    missing_alt = [img for img in dom.images if not img["has_alt"]]
    if missing_alt:
        sample = missing_alt[0]["src"] or "(inline/no src)"
        return _make_eval(
            clause,
            "failed",
            f"{len(missing_alt)} of {len(dom.images)} <img> element(s) are missing the alt attribute.",
            selector_or_snippet=f'<img src="{sample}">',
            confidence="high",
            limitations="Evaluates static HTML <img> tags; semantic accuracy of existing alt text still requires review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(dom.images)} <img> element(s) include an alt attribute; human verification required to confirm descriptive equivalence.",
        confidence="medium",
        limitations="Automated HTML inspection verifies presence of alt attributes, not whether descriptions accurately convey image meaning.",
    )


def _check_info_relationships(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    issues: List[str] = []
    if not (dom.landmarks.get("main") or dom.landmarks.get("role=main")):
        issues.append("missing <main> or role='main' landmark")
    if not (dom.landmarks.get("nav") or dom.landmarks.get("role=navigation")):
        issues.append("missing <nav> or role='navigation' landmark")
    if not dom.headings:
        issues.append("no <h1>-<h6> headings present")
    if issues:
        return _make_eval(
            clause,
            "failed",
            f"Structural HTML relationship gaps detected: {'; '.join(issues)}.",
            selector_or_snippet=", ".join(issues),
            confidence="high",
            limitations="Automated check inspects landmarks and headings; visual-vs-DOM semantics require manual accessibility review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Landmarks ({dict(dom.landmarks)}) and {len(dom.headings)} headings detected; verify screen-reader structural fidelity manually.",
        confidence="medium",
        limitations="Programmatic equivalence of visual groupings (cards, fieldsets) requires assistive technology testing.",
    )


def _check_headings_and_labels(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.headings:
        return _make_eval(
            clause,
            "failed",
            "No semantic headings (<h1>-<h6>) found in the document.",
            confidence="high",
            limitations="Static DOM inspection.",
        )
    empty_headings = [h for h in dom.headings if h["is_empty"]]
    h1_count = sum(1 for h in dom.headings if h["level"] == 1)
    skips: List[str] = []
    for idx in range(1, len(dom.headings)):
        prev_lvl = dom.headings[idx - 1]["level"]
        curr_lvl = dom.headings[idx]["level"]
        if curr_lvl - prev_lvl > 1:
            skips.append(f"h{prev_lvl}->h{curr_lvl}")

    problems: List[str] = []
    if empty_headings:
        problems.append(f"{len(empty_headings)} empty heading tag(s)")
    if h1_count == 0:
        problems.append("missing primary <h1> heading")
    if skips:
        problems.append(f"skipped heading levels ({', '.join(skips[:5])})")

    if problems:
        return _make_eval(
            clause,
            "failed",
            f"Heading hierarchy defects detected across {len(dom.headings)} headings: {'; '.join(problems)}.",
            selector_or_snippet=f"Headings sequence: {[h['level'] for h in dom.headings[:12]]}",
            confidence="high",
            limitations="Whether non-empty heading wording clearly describes topic/purpose requires human review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Valid heading hierarchy with {h1_count} <h1> and {len(dom.headings)} non-empty headings; confirm topic descriptiveness manually.",
        confidence="medium",
        limitations="Clarity and topical accuracy of headings/labels require editorial review.",
    )


def _check_bypass_blocks(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    skip_links = [
        lnk
        for lnk in dom.links[:8]
        if lnk["href"].startswith("#")
        and any(kw in (lnk["text"] + " " + lnk["aria_label"]).lower() for kw in ("skip", "main content", "content"))
    ]
    if not skip_links:
        return _make_eval(
            clause,
            "failed",
            "No 'Skip to main content' in-page anchor link detected near the top of the document.",
            selector_or_snippet="Top navigation links lack href='#main...' skip link",
            confidence="high",
            limitations="Checks first 8 anchor elements for skip-navigation patterns; keyboard focus shift still requires browser testing.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Skip-link detected ('{skip_links[0]['text']}' -> '{skip_links[0]['href']}'); confirm visible focus on Tab and target focus shift.",
        selector_or_snippet=f'<a href="{skip_links[0]["href"]}">{skip_links[0]["text"]}</a>',
        confidence="medium",
        limitations="Visibility on keyboard focus and actual DOM focus transfer require browser verification.",
    )


def _check_link_purpose(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.links:
        return _make_eval(
            clause,
            "not_tested",
            "No anchor links (<a>) found on this page.",
            confidence="high",
            limitations="Applies only when links exist.",
        )
    empty_links = [
        lnk
        for lnk in dom.links
        if not lnk["text"] and not lnk["aria_label"] and not lnk["title"]
    ]
    vague_links = [
        lnk
        for lnk in dom.links
        if lnk["text"].lower() in VAGUE_LINK_TEXTS and not lnk["aria_label"]
    ]
    if empty_links or vague_links:
        details: List[str] = []
        if empty_links:
            details.append(f"{len(empty_links)} link(s) with empty accessible name")
        if vague_links:
            sample = ", ".join(repr(l["text"]) for l in vague_links[:4])
            details.append(f"{len(vague_links)} ambiguous link(s) ({sample})")
        return _make_eval(
            clause,
            "failed",
            f"Link accessibility issues across {len(dom.links)} links: {'; '.join(details)}.",
            selector_or_snippet=(empty_links or vague_links)[0]["href"][:100],
            confidence="high",
            limitations="Contextual clues in surrounding paragraph/table cells are not automatically resolved.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(dom.links)} links have non-empty, non-generic text/aria-labels; confirm contextual clarity manually.",
        confidence="medium",
        limitations="Contextual purpose clarity requires human review.",
    )


def _check_external_link_alert(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    non_gov_ext = [
        lnk
        for lnk in dom.links
        if lnk["is_external"]
        and lnk["abs_href"].startswith(("http://", "https://"))
        and not any(
            (urllib.parse.urlparse(lnk["abs_href"]).hostname or "").lower().endswith(dom_sfx)
            for dom_sfx in GOV_DOMAINS
        )
    ]
    if not non_gov_ext:
        return _make_eval(
            clause,
            "not_tested",
            "No external non-government HTTP/HTTPS links detected on this page.",
            confidence="high",
            limitations="Only inspects anchor hrefs in initial HTML.",
        )
    unmarked = [
        lnk
        for lnk in non_gov_ext
        if lnk["target"].lower() != "_blank"
        and "external" not in (lnk["text"] + " " + lnk["aria_label"] + " " + lnk["title"]).lower()
    ]
    if unmarked:
        return _make_eval(
            clause,
            "failed",
            f"{len(unmarked)} of {len(non_gov_ext)} external non-government link(s) lack target='_blank' or external-site indicator.",
            selector_or_snippet=unmarked[0]["abs_href"][:120],
            confidence="medium",
            limitations="JavaScript-intercepted external link confirmation modals cannot be verified without executing scripts.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(non_gov_ext)} external non-government link(s) carry target='_blank' or text notices; verify user alert dialog/accuracy manually.",
        confidence="medium",
        limitations="Link accuracy and JS warning popups require manual browser testing.",
    )


def _check_national_portal_link(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    np_links = [
        lnk
        for lnk in dom.links
        if "india.gov.in" in lnk["abs_href"].lower()
    ]
    if not np_links:
        return _make_eval(
            clause,
            "failed",
            "No link to the National Portal of India (india.gov.in) detected in page HTML.",
            confidence="high",
            limitations="Only evaluates fetched page HTML; required primarily on homepage.",
        )
    opens_new = any(lnk["target"].lower() == "_blank" for lnk in np_links)
    if not opens_new:
        return _make_eval(
            clause,
            "failed",
            "National Portal (india.gov.in) link found, but it does not specify target='_blank' to open in a new window.",
            selector_or_snippet=np_links[0]["abs_href"],
            confidence="high",
            limitations="Checks target='_blank' attribute; JS window.open handlers are not executed.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Prominent National Portal link detected ({np_links[0]['abs_href']}) with target='_blank'; verify visual prominence on homepage.",
        confidence="medium",
        limitations="Visual prominence on homepage requires human inspection.",
    )


def _check_form_labels(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.inputs:
        return _make_eval(
            clause,
            "not_tested",
            "No visible form input, select, or textarea controls detected on this page.",
            confidence="high",
            limitations="Applies only to pages containing user input controls.",
        )
    unlabelled = [inp for inp in dom.inputs if not inp.get("has_label")]
    if unlabelled:
        sample = unlabelled[0]
        return _make_eval(
            clause,
            "failed",
            f"{len(unlabelled)} of {len(dom.inputs)} form control(s) lack an associated <label>, aria-label, aria-labelledby, or title.",
            selector_or_snippet=f"<{sample['tag']} type=\"{sample['type']}\" name=\"{sample['name'] or 'unnamed'}\">",
            confidence="high",
            limitations="Placeholder-only inputs are treated as non-compliant labels; format instruction clarity still requires manual review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(dom.inputs)} form control(s) have programmatic labels; verify visible format hints and mandatory field instructions manually.",
        confidence="medium",
        limitations="Presence of visible format examples/instructions requires manual form walkthrough.",
    )


def _check_identify_input_purpose(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    personal_inputs = [
        inp
        for inp in dom.inputs
        if inp["type"] in ("email", "tel")
        or any(
            kw in (inp["name"] + " " + inp["id"]).lower()
            for kw in ("name", "email", "phone", "mobile", "address", "pin", "postal")
        )
    ]
    if not personal_inputs:
        return _make_eval(
            clause,
            "not_tested",
            "No personal-data input fields (name, email, phone, address, postal) detected on this page.",
            confidence="high",
            limitations="Heuristic checks common personal input types and field names.",
        )
    missing_ac = [inp for inp in personal_inputs if not inp["autocomplete"]]
    if missing_ac:
        return _make_eval(
            clause,
            "failed",
            f"{len(missing_ac)} of {len(personal_inputs)} personal-data input(s) lack an HTML autocomplete attribute.",
            selector_or_snippet=f"<{missing_ac[0]['tag']} name=\"{missing_ac[0]['name'] or missing_ac[0]['id']}\">",
            confidence="medium",
            limitations="Detects presence of autocomplete attribute; token validity requires manual verification.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(personal_inputs)} personal-data input(s) specify autocomplete attributes; verify exact WCAG 1.3.5 token values manually.",
        confidence="medium",
        limitations="Requires confirming autocomplete tokens match the semantic user field.",
    )


def _check_feedback_form(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    fb_links = [
        lnk
        for lnk in dom.links
        if any(kw in (lnk["text"] + " " + lnk["href"]).lower() for kw in ("feedback", "grievance", "suggestion"))
    ]
    if not fb_links and dom.form_count == 0:
        return _make_eval(
            clause,
            "failed",
            "No Feedback/Grievance link or online form detected on this page.",
            confidence="medium",
            limitations="Single-page inspection; feedback form may reside on a dedicated subpage.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Feedback link/form indicator present (feedback_links={len(fb_links)}, forms={dom.form_count}); response SLA workflow requires manual audit.",
        confidence="medium",
        limitations="Timely departmental grievance/feedback response mechanism cannot be verified from HTML.",
    )


def _check_focus_visible(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if dom.has_focus_outline_suppression and not dom.has_custom_focus_visible_rule:
        return _make_eval(
            clause,
            "failed",
            "Embedded <style> contains 'outline: none/0' without an explicit :focus or :focus-visible replacement rule.",
            selector_or_snippet="CSS outline: none without :focus-visible styling",
            confidence="medium",
            limitations="Inspects embedded <style> blocks only; external CSS stylesheets and computed focus rings require browser testing.",
        )
    if dom.has_custom_focus_visible_rule:
        return _make_eval(
            clause,
            "manual_verification_required",
            "Custom :focus/:focus-visible styling found in embedded CSS; verify visual contrast across all controls via keyboard.",
            confidence="medium",
            limitations="External stylesheets and interactive keyboard focus traversal require manual browser inspection.",
        )
    return _make_eval(
        clause,
        "not_tested",
        "No embedded <style> focus outline rules found; focus indicators in external CSS require browser keyboard testing.",
        confidence="low",
        limitations="External stylesheet rules are not downloaded or evaluated dynamically.",
    )


def _check_name_role_value(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    problems: List[str] = []
    if dom.clickable_non_native:
        problems.append(
            f"{len(dom.clickable_non_native)} clickable non-native element(s) missing ARIA role/tabindex (e.g. {dom.clickable_non_native[0]})"
        )
    if dom.custom_role_missing_name:
        problems.append(
            f"{len(dom.custom_role_missing_name)} custom ARIA widget(s) missing aria-label/aria-labelledby"
        )
    if dom.positive_tabindex_elements:
        problems.append(
            f"{len(dom.positive_tabindex_elements)} element(s) with positive tabindex>0 disrupting Tab order"
        )
    if problems:
        return _make_eval(
            clause,
            "failed",
            "; ".join(problems),
            selector_or_snippet=(dom.clickable_non_native or dom.custom_role_missing_name or dom.positive_tabindex_elements)[0],
            confidence="medium",
            limitations="Static HTML inspection; JS event listeners attached dynamically via addEventListener are not detected.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        "No static clickable <div>/<span> or unlabelled custom ARIA role defects found; verify JS-rendered widgets in browser Accessibility Tree.",
        confidence="medium",
        limitations="Dynamic JavaScript widgets (modals, tabs, custom selects) require live DOM inspection.",
    )


def _check_label_in_name(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    mismatches = [
        lnk
        for lnk in dom.links
        if lnk["text"] and lnk["aria_label"] and lnk["text"].lower() not in lnk["aria_label"].lower()
    ]
    if mismatches:
        return _make_eval(
            clause,
            "failed",
            f"{len(mismatches)} link(s) have an aria-label that does not contain the visible link text.",
            selector_or_snippet=f'visible="{mismatches[0]["text"][:40]}" vs aria-label="{mismatches[0]["aria_label"][:40]}"',
            confidence="high",
            limitations="Evaluates static <a> elements; buttons/custom widgets outside <a> require manual review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        "No visible-text vs aria-label mismatches found on static links; verify all buttons and form controls manually.",
        confidence="medium",
        limitations="Full control inventory requires inspecting rendered UI components.",
    )


def _check_color_contrast(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    obs = dom.contrast_observations
    if not obs:
        return _make_eval(
            clause,
            "not_tested",
            "No inline style or embedded <style> rules declaring both foreground color and background-color were found.",
            confidence="low",
            limitations="External CSS stylesheets and background images require headless browser computed-style evaluation.",
        )
    failures = [o for o in obs if not o.passes_aa]
    if failures:
        worst = min(failures, key=lambda o: o.ratio)
        return _make_eval(
            clause,
            "failed",
            f"{len(failures)} of {len(obs)} measurable CSS color pair(s) fail WCAG 2.1 AA contrast threshold. Lowest: {worst.fg} on {worst.bg} = {worst.ratio}:1 ({worst.source}).",
            selector_or_snippet=f"{worst.source}: color:{worst.fg}; background:{worst.bg} ({worst.ratio}:1)",
            confidence="high",
            limitations="Covers inline and embedded CSS declarations with explicit color+background pairs; external stylesheets require browser testing.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(obs)} measurable inline/embedded color pairs meet >=4.5:1 (or 3:1 large text); external stylesheets still require browser audit.",
        confidence="medium",
        limitations="External CSS files and text over background images/gradients require browser computed-style measurement.",
    )


def _check_non_text_contrast(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    return _make_eval(
        clause,
        "not_tested",
        "Non-text UI component boundary and focus-ring contrast against adjacent computed backgrounds cannot be reliably measured without browser layout rendering.",
        confidence="low",
        limitations="Requires headless browser rendering of computed border, SVG, and focus-ring pixels.",
    )


def _check_css_responsive_viewport(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.meta_viewport:
        return _make_eval(
            clause,
            "failed",
            'Missing <meta name="viewport"> declaration for responsive mobile rendering.',
            selector_or_snippet="<head> missing viewport meta tag",
            confidence="high",
            limitations="Static HTML inspection; CSS media query breakpoints in external stylesheets are not parsed.",
        )
    if "width=device-width" not in dom.meta_viewport.lower():
        return _make_eval(
            clause,
            "failed",
            f'Viewport meta tag present ("{dom.meta_viewport}") but lacks width=device-width.',
            selector_or_snippet=f'<meta name="viewport" content="{dom.meta_viewport}">',
            confidence="high",
            limitations="Static HTML inspection.",
        )
    if dom.stylesheet_count == 0 and not dom.contrast_observations:
        return _make_eval(
            clause,
            "failed",
            "No external CSS stylesheets linked (<link rel='stylesheet'>).",
            confidence="medium",
            limitations="Inline/embedded style tags may still style the document.",
        )
    return _make_eval(
        clause,
        "passed",
        f'Verified responsive <meta name="viewport" content="{dom.meta_viewport}"> and {dom.stylesheet_count} linked stylesheet(s).',
        selector_or_snippet=f'<meta name="viewport" content="{dom.meta_viewport}">',
        confidence="high",
        limitations="Actual layout adaptation at 320px/768px/1280px requires visual/browser inspection.",
    )


def _check_resize_text(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if dom.meta_viewport:
        vp = dom.meta_viewport.lower()
        if "user-scalable=no" in vp or "user-scalable=0" in vp or "maximum-scale=1" in vp:
            return _make_eval(
                clause,
                "failed",
                f'Viewport meta tag restricts user pinch-zoom / text scaling: "{dom.meta_viewport}".',
                selector_or_snippet=f'<meta name="viewport" content="{dom.meta_viewport}">',
                confidence="high",
                limitations="Checks viewport zoom locks; 200% browser text zoom clipping requires rendered browser test.",
            )
    return _make_eval(
        clause,
        "manual_verification_required",
        "No viewport pinch-zoom lock detected; test 200% browser zoom manually to verify zero text overlap or clipping.",
        confidence="medium",
        limitations="Container overflow at 200% zoom requires rendered browser testing.",
    )


def _check_reflow_viewport(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.meta_viewport or "width=device-width" not in dom.meta_viewport.lower():
        return _make_eval(
            clause,
            "failed",
            "Missing width=device-width viewport configuration required for 320 CSS pixel reflow.",
            confidence="high",
            limitations="Static HTML inspection.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f'Viewport configured ("{dom.meta_viewport}"); verify zero horizontal scrolling at 320px CSS width (400% zoom on 1280px) in browser.',
        confidence="medium",
        limitations="Horizontal overflow check at 320px requires layout engine rendering.",
    )


def _check_print_stylesheet(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if dom.has_print_css:
        return _make_eval(
            clause,
            "manual_verification_required",
            "Print stylesheet (@media print or media='print') detected; verify A4 print preview legibility manually.",
            confidence="medium",
            limitations="Actual A4 pagination and clipping require print preview verification.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        "No inline @media print or <link media='print'> tag detected in initial HTML; external CSS may still define @media print rules.",
        confidence="low",
        limitations="External stylesheets are not fetched to scan for @media print blocks.",
    )


def _check_broken_links(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, link_results: List[LinkCheckResult], untested_count: int
) -> CheckEvaluation:
    if not link_results:
        return _make_eval(
            clause,
            "not_tested",
            "No HTTP/HTTPS anchor links were tested (either page had no external/internal HTTP links or link checking was disabled).",
            confidence="low",
            limitations="Link checking was either disabled or zero HTTP(S) links existed on the page.",
        )
    broken = [r for r in link_results if not r.ok]
    if broken:
        sample = "; ".join(
            f"{b.url[:80]} ({b.status_code or b.error})" for b in broken[:4]
        )
        return _make_eval(
            clause,
            "failed",
            f"{len(broken)} of {len(link_results)} sampled link(s) failed availability check: {sample} ({untested_count} remaining links not sampled).",
            selector_or_snippet=broken[0].url,
            confidence="high",
            limitations=f"Sampled {len(link_results)} links on this single page; {untested_count} additional links and multi-page crawl remain untested.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(link_results)} sampled links returned HTTP 2xx/3xx; {untested_count} remaining links on page and deeper pages require full site crawl.",
        confidence="medium",
        limitations=f"Bounded check sampled {len(link_results)} links ({untested_count} unsampled on page).",
    )


def _check_under_construction(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    bad_links = [
        lnk["href"]
        for lnk in dom.links
        if "under-construction" in lnk["href"].lower()
        or "under construction" in lnk["text"].lower()
        or "coming soon" in lnk["text"].lower()
    ]
    if bad_links or dom.under_construction_matches:
        sample = (bad_links or dom.under_construction_matches)[0]
        return _make_eval(
            clause,
            "failed",
            f"Detected 'under construction' / 'coming soon' indicator in page content or links: {sample!r}.",
            selector_or_snippet=str(sample)[:120],
            confidence="high",
            limitations="Checks visible text and link labels on this single page only.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        "No 'under construction' or 'coming soon' phrases detected on this page; verify subpages manually.",
        confidence="medium",
        limitations="Single-page scan only; unvisited subpages may contain stub pages.",
    )


def _check_accessible_docs(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    downloads = [lnk for lnk in dom.links if lnk["is_download"]]
    if not downloads:
        return _make_eval(
            clause,
            "not_tested",
            "No downloadable binary document links (.pdf/.doc/.xls/.zip) detected on this page.",
            confidence="high",
            limitations="Applies when non-HTML documents are linked.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Detected {len(downloads)} downloadable document link(s) (e.g. {downloads[0]['href'][:80]}); manual check required to verify PDF/UA tagging vs scanned image PDFs.",
        confidence="medium",
        limitations="PDF internal tagging and OCR/selectable text inspection require downloading and parsing each document.",
    )


def _check_downloadable_metadata(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    downloads = [lnk for lnk in dom.links if lnk["is_download"]]
    if not downloads:
        return _make_eval(
            clause,
            "not_tested",
            "No downloadable file links (.pdf, .doc, .xls, .zip) found on this page.",
            confidence="high",
            limitations="Applies only when downloadable material is present.",
        )
    missing_size = [
        lnk for lnk in downloads if not FILE_SIZE_HINT_RE.search(lnk["text"])
    ]
    if missing_size:
        return _make_eval(
            clause,
            "failed",
            f"{len(missing_size)} of {len(downloads)} downloadable link(s) omit file size metadata in link text (e.g. '{missing_size[0]['text'][:50]}').",
            selector_or_snippet=missing_size[0]["href"][:120],
            confidence="medium",
            limitations="File size/format badges placed outside the <a> tag in sibling DOM nodes may require manual verification.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"All {len(downloads)} downloadable link(s) include size indicators in anchor text; verify usage instructions & exact sizes manually.",
        confidence="medium",
        limitations="Accuracy of stated file size and usage instructions requires manual check.",
    )


def _check_security_headers_tls(
    clause: ClauseRecord, page: FetchedPage, _dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    h = page.headers
    missing_headers: List[str] = []
    if not page.is_https:
        missing_headers.append("HTTPS (served over plaintext HTTP)")
    if "strict-transport-security" not in h:
        missing_headers.append("Strict-Transport-Security (HSTS)")
    if "content-security-policy" not in h:
        missing_headers.append("Content-Security-Policy (CSP)")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing_headers.append("X-Frame-Options / CSP frame-ancestors")
    if "x-content-type-options" not in h:
        missing_headers.append("X-Content-Type-Options")
    if "referrer-policy" not in h:
        missing_headers.append("Referrer-Policy")

    server_banner = h.get("server", "")
    banner_leaks_version = bool(server_banner and any(ch.isdigit() for ch in server_banner))
    if banner_leaks_version:
        missing_headers.append(f"Server version banner exposed ('{server_banner}')")

    observed_summary = (
        f"HTTPS={page.is_https}, HSTS={'yes' if 'strict-transport-security' in h else 'no'}, "
        f"CSP={'yes' if 'content-security-policy' in h else 'no'}, "
        f"X-Frame-Options={'yes' if 'x-frame-options' in h else 'no'}, "
        f"X-Content-Type-Options={'yes' if 'x-content-type-options' in h else 'no'}, "
        f"Referrer-Policy={'yes' if 'referrer-policy' in h else 'no'}"
    )
    if missing_headers:
        return _make_eval(
            clause,
            "failed",
            f"HTTP/TLS header gaps detected: {'; '.join(missing_headers)}. Observed: {observed_summary}.",
            selector_or_snippet=observed_summary,
            confidence="high",
            limitations="HTTP/header inspection covers public response headers only; HSP hosting, WAF/IDS, container, and cipher-suite audits require server/infra review.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Core HTTP security headers and HTTPS verified ({observed_summary}); HSP hosting, container security, and DevOps checks require attestation.",
        confidence="medium",
        limitations="Hosting Service Provider (Section A) and Container/DevOps (Section B/C) controls cannot be verified via public HTTP.",
    )


def _check_gov_domain(
    clause: ClauseRecord, page: FetchedPage, _dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    host = (urllib.parse.urlparse(page.final_url).hostname or "").lower()
    if any(host == d.lstrip(".") or host.endswith(d) for d in GOV_DOMAINS):
        return _make_eval(
            clause,
            "passed",
            f"Final resolved hostname '{host}' belongs to official Indian government/academic domain namespace.",
            selector_or_snippet=host,
            confidence="high",
            limitations="Academic suffixes (.edu.in/.res.in/.ac.in) require eligibility confirmation.",
        )
    return _make_eval(
        clause,
        "failed",
        f"Hostname '{host}' is not under nic.in, gov.in, edu.in, res.in, or ac.in.",
        selector_or_snippet=host,
        confidence="high",
        limitations="Applies strictly to official Indian government websites.",
    )


def _check_privacy_policy_link(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    priv = [
        lnk
        for lnk in dom.links
        if "privacy" in (lnk["text"] + " " + lnk["href"]).lower()
    ]
    if not priv:
        return _make_eval(
            clause,
            "failed",
            "No citizen-facing Privacy Policy link detected on the page.",
            confidence="high",
            limitations="Internal WIM-approved Security Policy and Contingency Management Plan require offline document verification.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Privacy Policy link found ({priv[0]['href'][:80]}); WIM approval of Security Policy, Privacy Policy, and Contingency Plan requires manual verification.",
        confidence="medium",
        limitations="Approved internal policies cannot be verified purely from footer links.",
    )


def _check_ownership_metadata(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.ownership_match:
        return _make_eval(
            clause,
            "failed",
            "No clear government ownership phrase ('Content Owned by', 'Ministry of', 'Department of', 'Government of India') found in visible page text.",
            confidence="medium",
            limitations="Single-page text heuristic; regional-language ownership statements may use non-English wording.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Ownership statement indicator found ('{dom.ownership_match}'); confirm standalone context across subpages manually.",
        confidence="medium",
        limitations="Subpage standalone navigation/ownership checks require multi-page review.",
    )


def _check_last_updated(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    if not dom.last_updated_match:
        return _make_eval(
            clause,
            "failed",
            "No 'Last Updated' or 'Last Reviewed' date indicator detected in visible page text.",
            confidence="medium",
            limitations="Single-page text regex check; regional-language date labels or JS-injected timestamps may not appear in initial HTML.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Update indicator found ('{dom.last_updated_match}'); verify accuracy against recent content revisions manually.",
        confidence="medium",
        limitations="Cannot automatically verify whether the displayed timestamp reflects actual content updates.",
    )


def _make_nav_link_checker(label: str, keywords: Tuple[str, ...]) -> Callable:
    def _checker(
        clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
    ) -> CheckEvaluation:
        matched = [
            lnk
            for lnk in dom.links
            if any(kw in (lnk["text"] + " " + lnk["href"]).lower() for kw in keywords)
        ]
        if not matched:
            return _make_eval(
                clause,
                "failed",
                f"No '{label}' link detected among {len(dom.links)} page links.",
                confidence="medium",
                limitations="Single-page HTML inspection; English keyword matching.",
            )
        return _make_eval(
            clause,
            "manual_verification_required",
            f"'{label}' link detected ({matched[0]['href'][:80]}); verify page completeness and accuracy manually.",
            confidence="medium",
            limitations="Content completeness and currency require manual inspection.",
        )

    return _checker


def _check_social_media(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    social = [
        lnk
        for lnk in dom.links
        if any(dom_name in lnk["abs_href"].lower() for dom_name in SOCIAL_DOMAINS)
    ]
    if not social:
        return _make_eval(
            clause,
            "failed",
            "No links to verified official social media channels detected in page HTML.",
            confidence="medium",
            limitations="JS-rendered social widgets may not appear in initial static HTML.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"Detected {len(social)} social media link(s) (e.g. {social[0]['abs_href'][:80]}); confirm official account ownership manually.",
        confidence="medium",
        limitations="Authenticity of linked social handles requires manual check.",
    )


def _check_minimum_homepage(
    clause: ClauseRecord, _page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    checks = {
        "title": bool(dom.title),
        "ownership": bool(dom.ownership_match),
        "navigation": bool(dom.landmarks.get("nav") or dom.landmarks.get("role=navigation") or len(dom.links) >= 5),
        "last_updated": bool(dom.last_updated_match),
        "contact_or_about": any(
            kw in (l["text"] + " " + l["href"]).lower()
            for l in dom.links
            for kw in ("contact", "about")
        ),
    }
    missing = [k for k, ok in checks.items() if not ok]
    if missing:
        return _make_eval(
            clause,
            "failed",
            f"Minimum prescribed homepage indicators missing: {', '.join(missing)}.",
            confidence="medium",
            limitations="Evaluates core structural indicators on initial HTML.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        "Core minimum homepage structural elements present; verify full GIGW checklist manually.",
        confidence="medium",
        limitations="Full subpage content completeness requires human review.",
    )


def _check_bilingual_unicode(
    clause: ClauseRecord, page: FetchedPage, dom: DomInspection, _links: List[LinkCheckResult], _untested: int
) -> CheckEvaluation:
    charset_ok = "utf-8" in (dom.meta_charset or page.declared_charset).lower()
    lang_links = [
        lnk
        for lnk in dom.links
        if any(
            kw in (lnk["text"] + " " + lnk["href"] + " " + lnk["aria_label"]).lower()
            for kw in ("hindi", "हिन्दी", "english", "language", "/hi", "lang=hi")
        )
        or INDIC_LINK_HINT(lnk["text"])
    ]
    if not charset_ok:
        return _make_eval(
            clause,
            "failed",
            f"Document charset is '{dom.meta_charset or page.declared_charset}' instead of UTF-8 Unicode.",
            confidence="high",
            limitations="Static charset inspection.",
        )
    if not lang_links:
        return _make_eval(
            clause,
            "failed",
            "UTF-8 Unicode declared, but no prominent bilingual/Hindi language selection link detected in HTML.",
            confidence="medium",
            limitations="Single-page inspection; JS-rendered language modal or regional-only labels may differ.",
        )
    return _make_eval(
        clause,
        "manual_verification_required",
        f"UTF-8 Unicode and language switcher indicator detected ('{lang_links[0]['text'][:40]}'); verify entry-level language selection UX and translation parity manually.",
        confidence="medium",
        limitations="Simultaneous bilingual content parity and entry prompt UX require manual review.",
    )


def INDIC_LINK_HINT(text: str) -> bool:
    return any("\u0900" <= ch <= "\u0d7f" for ch in text)


CHECK_REGISTRY: Dict[str, Callable] = {
    "page_title_lang_meta": _check_page_title_lang_meta,
    "wcag_page_language": _check_wcag_page_language,
    "wcag_page_titled": _check_wcag_page_titled,
    "wcag_parsing_unique_ids": _check_wcag_parsing_unique_ids,
    "wcag_language_of_parts": _check_wcag_language_of_parts,
    "css_off_readability": _check_css_off_readability,
    "data_table_markup": _check_data_table_markup,
    "wcag_non_text_alt": _check_image_alt_text,
    "wcag_info_relationships": _check_info_relationships,
    "wcag_headings_and_labels": _check_headings_and_labels,
    "wcag_bypass_blocks": _check_bypass_blocks,
    "wcag_link_purpose": _check_link_purpose,
    "external_link_alert": _check_external_link_alert,
    "national_portal_link": _check_national_portal_link,
    "wcag_labels_or_instructions": _check_form_labels,
    "wcag_identify_input_purpose": _check_identify_input_purpose,
    "feedback_form_presence": _check_feedback_form,
    "wcag_focus_visible": _check_focus_visible,
    "wcag_name_role_value": _check_name_role_value,
    "wcag_label_in_name": _check_label_in_name,
    "wcag_contrast_minimum": _check_color_contrast,
    "wcag_non_text_contrast": _check_non_text_contrast,
    "css_responsive_viewport": _check_css_responsive_viewport,
    "wcag_resize_text": _check_resize_text,
    "wcag_reflow_viewport": _check_reflow_viewport,
    "print_stylesheet_a4": _check_print_stylesheet,
    "broken_links_404": _check_broken_links,
    "under_construction_links": _check_under_construction,
    "accessible_document_formats": _check_accessible_docs,
    "downloadable_file_metadata": _check_downloadable_metadata,
    "security_headers_tls": _check_security_headers_tls,
    "gov_domain_check": _check_gov_domain,
    "security_privacy_policies_links": _check_privacy_policy_link,
    "ownership_metadata": _check_ownership_metadata,
    "last_updated_date": _check_last_updated,
    "about_us_link": _make_nav_link_checker("About Us", ("about", "about-us", "about_us")),
    "contact_us_link": _make_nav_link_checker("Contact Us", ("contact", "contact-us", "contact_us")),
    "help_section_link": _make_nav_link_checker("Help", ("help", "faq")),
    "social_media_links": _check_social_media,
    "minimum_homepage_content": _check_minimum_homepage,
    "bilingual_unicode_switcher": _check_bilingual_unicode,
}


def _evaluate_all_clauses(
    clauses: List[ClauseRecord],
    page: FetchedPage,
    dom: DomInspection,
    link_results: List[LinkCheckResult],
    untested_links: int,
    *,
    include_manual_clauses: bool = True,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    for clause in clauses:
        if clause.auto_check_key and clause.auto_check_key in CHECK_REGISTRY:
            ev: CheckEvaluation = CHECK_REGISTRY[clause.auto_check_key](
                clause, page, dom, link_results, untested_links
            )
            verification_method = (
                "automated_deterministic"
                if clause.verification_type == "automated"
                else "partially_automated_dom_check"
            )
            if ev.outcome == "not_tested":
                verification_method = "not_tested"
        else:
            if not include_manual_clauses:
                continue
            ev = _make_eval(
                clause,
                "manual_verification_required",
                f"Manual evaluation required: {clause.evaluator_action}",
                confidence="low",
                limitations=(
                    "Cannot be deterministically verified from single-page HTTP/HTML inspection; "
                    "requires human WIM, assistive-technology, or NIC/STQC/CERT-In verification."
                ),
            )
            verification_method = "manual_review_required"

        v_status = {
            "passed": "verified",
            "failed": "non_compliant",
            "manual_verification_required": "needs_review",
            "not_tested": "pending",
        }[ev.outcome]

        remediation_parts = [p for p in (clause.developer_action, clause.gov_org_action) if p]
        findings.append(
            {
                "id": str(uuid4()),
                "gigw_clause_code": clause.clause_code,
                "clause_citation": clause.citation,
                "wcag_reference": clause.wcag_reference,
                "risks_addressed": clause.risks_addressed,
                "title": clause.title,
                "category": clause.section_name,
                "check_outcome": ev.outcome,
                "severity": ev.severity,
                "priority": ev.priority,
                "check_classification": clause.verification_type,
                "verification_method": verification_method,
                "verification_status": v_status,
                "issue_description": ev.issue_description_override or clause.statement or clause.requirement_text,
                "selector_or_snippet": ev.selector_or_snippet,
                "evidence": ev.evidence,
                "impact_summary": f"Addresses GIGW risk(s): {', '.join(clause.risks_addressed)}"
                if clause.risks_addressed
                else clause.requirement_text,
                "suggested_remediation": " ".join(remediation_parts),
                "confidence": ev.confidence,
                "limitations": ev.limitations,
            }
        )

    return findings


def _build_page_metadata(page: FetchedPage, dom: DomInspection, link_results: List[LinkCheckResult], untested_links: int) -> Dict[str, Any]:
    return {
        "requested_url": page.requested_url,
        "final_url": page.final_url,
        "http_status": page.status_code,
        "is_https": page.is_https,
        "upgraded_to_https": page.upgraded_to_https,
        "redirect_hops": len(page.redirect_chain),
        "fetch_duration_ms": page.fetch_duration_ms,
        "declared_charset": dom.meta_charset or page.declared_charset,
        "html_lang": dom.html_lang,
        "title": dom.title,
        "images_count": len(dom.images),
        "headings_count": len(dom.headings),
        "links_count": len(dom.links),
        "forms_count": dom.form_count,
        "inputs_count": len(dom.inputs),
        "tables_count": len(dom.tables),
        "contrast_pairs_measured": len(dom.contrast_observations),
        "links_sampled": len(link_results),
        "links_broken": sum(1 for r in link_results if not r.ok),
        "links_not_sampled": untested_links,
        "security_headers": {
            hdr: (hdr in page.headers)
            for hdr in (
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
            )
        },
    }


def _clause_sort_tuple(code: str) -> Tuple[int, ...]:
    out = []
    for seg in code.split("."):
        try:
            out.append(int(seg))
        except ValueError:
            out.append(0)
    return tuple(out)


def _load_clauses_from_sqlmodel(session: Session) -> List[ClauseRecord]:
    rows = list(session.exec(select(GigwClause)).all())
    rows.sort(key=lambda r: _clause_sort_tuple(r.clause_code))
    records: List[ClauseRecord] = []
    for row in rows:
        try:
            risks = json.loads(row.risks_addressed_json or "[]")
        except Exception:
            risks = []
        vtype = (
            row.verification_type.value
            if hasattr(row.verification_type, "value")
            else str(row.verification_type)
        )
        records.append(
            ClauseRecord(
                clause_code=row.clause_code,
                chapter=row.chapter,
                section_name=row.section_name,
                title=row.title,
                statement=row.statement,
                requirement_text=row.requirement_text,
                gov_org_action=row.gov_org_action,
                developer_action=row.developer_action,
                evaluator_action=row.evaluator_action,
                wcag_reference=row.wcag_reference,
                risks_addressed=risks,
                verification_type=vtype,
                auto_check_key=row.auto_check_key,
                source_page=row.source_page,
            )
        )
    return records


def _load_clauses_from_sqlite(conn: sqlite3.Connection) -> List[ClauseRecord]:
    rows = conn.execute(
        """
        SELECT clause_code, chapter, section_name, title, statement, requirement_text,
               gov_org_action, developer_action, evaluator_action, wcag_reference,
               risks_addressed_json, verification_type, auto_check_key, source_page
        FROM gigw_clauses
        """
    ).fetchall()
    records: List[ClauseRecord] = []
    for r in rows:
        try:
            risks = json.loads(r[10] or "[]")
        except Exception:
            risks = []
        records.append(
            ClauseRecord(
                clause_code=r[0],
                chapter=r[1],
                section_name=r[2],
                title=r[3],
                statement=r[4],
                requirement_text=r[5],
                gov_org_action=r[6],
                developer_action=r[7],
                evaluator_action=r[8],
                wcag_reference=r[9],
                risks_addressed=risks,
                verification_type=r[11],
                auto_check_key=r[12],
                source_page=r[13],
            )
        )
    records.sort(key=lambda c: _clause_sort_tuple(c.clause_code))
    return records


def _save_html_snapshot(scan_id: str, html: str, base_dir: Optional[Path] = None) -> str:
    """Persist an untouched copy of the scanned HTML on disk for Auto-Fix diffing & rollback."""
    root = base_dir or (Path(__file__).resolve().parents[2] / "data")
    snap_dir = root / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_path = (snap_dir / f"{scan_id}.html").resolve()
    snap_path.write_text(html, encoding="utf-8")
    return str(snap_path)


def evaluate_single_clause_on_html(
    clauses: List[ClauseRecord],
    clause_code: str,
    html: str,
    target_url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    """Deterministically re-evaluate one GIGW 3.0 clause against modified HTML."""
    clause = next((c for c in clauses if c.clause_code == clause_code), None)
    if not clause:
        return None

    is_https = target_url.lower().startswith("https://")
    page = FetchedPage(
        requested_url=target_url,
        final_url=target_url,
        status_code=200,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        html=html,
        declared_charset=None,
        fetch_duration_ms=0,
        redirect_chain=[],
        is_https=is_https,
        upgraded_to_https=False,
    )
    dom = inspect_html_document(html, target_url)

    if clause.auto_check_key and clause.auto_check_key in CHECK_REGISTRY:
        ev: CheckEvaluation = CHECK_REGISTRY[clause.auto_check_key](
            clause, page, dom, [], len(dom.links)
        )
        verification_method = (
            "automated_deterministic"
            if clause.verification_type == "automated"
            else "partially_automated_dom_check"
        )
        if ev.outcome == "not_tested":
            verification_method = "not_tested"
    else:
        ev = _make_eval(
            clause,
            "manual_verification_required",
            f"Manual evaluation required: {clause.evaluator_action}",
            confidence="low",
            limitations="Cannot be deterministically verified from HTML/CSS inspection alone.",
        )
        verification_method = "manual_review_required"

    return {
        "clause_code": clause.clause_code,
        "verification_type": clause.verification_type,
        "verification_method": verification_method,
        "outcome": ev.outcome,
        "severity": ev.severity,
        "evidence": ev.evidence,
        "selector_or_snippet": ev.selector_or_snippet,
        "confidence": ev.confidence,
        "limitations": ev.limitations,
    }


def run_deterministic_audit_on_html(
    clauses: List[ClauseRecord],
    html: str,
    target_url: str,
    *,
    include_manual_clauses: bool = True,
) -> Tuple[FetchedPage, DomInspection, List[Dict[str, Any]], Dict[str, Any]]:
    """Run deterministic audit directly on a corrected HTML document without live network fetch."""
    if not clauses:
        raise RuntimeError("GIGW 3.0 rules database is empty.")
    is_https = target_url.lower().startswith("https://")
    page = FetchedPage(
        requested_url=target_url,
        final_url=target_url,
        status_code=200,
        headers={},
        html=html,
        declared_charset=None,
        fetch_duration_ms=0,
        redirect_chain=[],
        is_https=is_https,
        upgraded_to_https=False,
    )
    dom = inspect_html_document(html, target_url)
    findings = _evaluate_all_clauses(
        clauses,
        page,
        dom,
        [],
        len(dom.links),
        include_manual_clauses=include_manual_clauses,
    )
    metadata = _build_page_metadata(page, dom, [], len(dom.links))
    return page, dom, findings, metadata


def run_deterministic_audit(
    clauses: List[ClauseRecord],
    target_url: str,
    *,
    check_links: bool = True,
    include_manual_clauses: bool = True,
    allow_private_for_tests: bool = False,
) -> Tuple[FetchedPage, DomInspection, List[Dict[str, Any]], Dict[str, Any]]:
    """Fetch target HTML safely and execute all DB-backed deterministic checks."""
    if not clauses:
        raise RuntimeError(
            "GIGW 3.0 rules database is empty; cannot execute audit without authoritative rules."
        )

    page = fetch_html_safely(
        target_url, allow_private_for_tests=allow_private_for_tests
    )
    dom = inspect_html_document(page.html, page.final_url)

    link_results: List[LinkCheckResult] = []
    untested_links = len(dom.links)
    if check_links and dom.links:
        link_results, untested_links = check_links_availability(
            page.final_url,
            dom.links,
            allow_private_for_tests=allow_private_for_tests,
        )

    findings = _evaluate_all_clauses(
        clauses,
        page,
        dom,
        link_results,
        untested_links,
        include_manual_clauses=include_manual_clauses,
    )
    metadata = _build_page_metadata(page, dom, link_results, untested_links)
    return page, dom, findings, metadata


def compute_outcome_summary(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    passed = sum(1 for f in findings if f["check_outcome"] == "passed")
    failed = sum(1 for f in findings if f["check_outcome"] == "failed")
    manual_req = sum(
        1 for f in findings if f["check_outcome"] == "manual_verification_required"
    )
    not_tested = sum(1 for f in findings if f["check_outcome"] == "not_tested")
    evaluated = passed + failed
    score = round(100.0 * passed / evaluated, 1) if evaluated > 0 else None

    auto_total = sum(1 for f in findings if f["check_classification"] == "automated")
    partial_total = sum(
        1 for f in findings if f["check_classification"] == "partially_automated"
    )
    manual_total = sum(1 for f in findings if f["check_classification"] == "manual")

    return {
        "automated_score": score,
        "automated_checks_passed": passed,
        "automated_checks_total": evaluated,
        "partial_checks_count": partial_total,
        "manual_checks_count": manual_total,
        "checks_passed_count": passed,
        "checks_failed_count": failed,
        "checks_manual_required_count": manual_req,
        "checks_not_tested_count": not_tested,
        "automated_clause_count": auto_total,
    }


def execute_and_persist_assessment_sqlmodel(
    session: Session,
    target_url: str,
    *,
    check_links: bool = True,
    include_manual_clauses: bool = True,
    allow_private_for_tests: bool = False,
) -> Tuple[ScanRun, List[ScanFinding]]:
    """Run deterministic assessment and persist ScanRun + ScanFinding rows via SQLModel."""
    clauses = _load_clauses_from_sqlmodel(session)
    scan = ScanRun(
        target_url=target_url,
        source_type="url",
        status=ScanStatus.RUNNING,
        certification_notice=CERTIFICATION_DISCLAIMER,
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    try:
        page, _dom, findings_dicts, metadata = run_deterministic_audit(
            clauses,
            target_url,
            check_links=check_links,
            include_manual_clauses=include_manual_clauses,
            allow_private_for_tests=allow_private_for_tests,
        )
    except UrlValidationError:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.now(timezone.utc)
        session.add(scan)
        session.commit()
        raise
    except Exception as exc:
        scan.status = ScanStatus.FAILED
        scan.error_message = str(exc)
        scan.completed_at = datetime.now(timezone.utc)
        session.add(scan)
        session.commit()
        raise

    summary = compute_outcome_summary(findings_dicts)
    snap_path = _save_html_snapshot(scan.id, page.html)
    scan.final_url = page.final_url
    scan.status = ScanStatus.COMPLETED
    scan.http_status = page.status_code
    scan.fetch_duration_ms = page.fetch_duration_ms
    scan.automated_score = summary["automated_score"]
    scan.automated_checks_passed = summary["automated_checks_passed"]
    scan.automated_checks_total = summary["automated_checks_total"]
    scan.partial_checks_count = summary["partial_checks_count"]
    scan.manual_checks_count = summary["manual_checks_count"]
    scan.checks_passed_count = summary["checks_passed_count"]
    scan.checks_failed_count = summary["checks_failed_count"]
    scan.checks_manual_required_count = summary["checks_manual_required_count"]
    scan.checks_not_tested_count = summary["checks_not_tested_count"]
    scan.page_metadata_json = json.dumps(metadata)
    scan.snapshot_html_path = snap_path
    scan.completed_at = datetime.now(timezone.utc)
    session.add(scan)

    saved_findings: List[ScanFinding] = []
    for fd in findings_dicts:
        row = ScanFinding(
            id=fd["id"],
            scan_id=scan.id,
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
        session.add(row)
        saved_findings.append(row)

    session.commit()
    session.refresh(scan)
    return scan, saved_findings


def execute_and_persist_html_assessment_sqlmodel(
    session: Session,
    html_content: str,
    label: str,
    *,
    include_manual_clauses: bool = True,
) -> Tuple[ScanRun, List[ScanFinding]]:
    """Run deterministic GIGW 3.0 audit on an uploaded HTML document and persist ScanRun + ScanFinding."""
    clauses = _load_clauses_from_sqlmodel(session)
    safe_label = (label or "uploaded-portal.html").strip()[:200]
    pseudo_url = f"https://uploaded.local/{safe_label}"

    _page, _dom, findings_dicts, metadata = run_deterministic_audit_on_html(
        clauses,
        html_content,
        pseudo_url,
        include_manual_clauses=include_manual_clauses,
    )
    summary = compute_outcome_summary(findings_dicts)
    scan = ScanRun(
        target_url=safe_label,
        final_url=safe_label,
        source_type="html_upload",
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
        completed_at=datetime.now(timezone.utc),
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    snap_path = _save_html_snapshot(scan.id, html_content)
    scan.snapshot_html_path = snap_path
    session.add(scan)

    saved_findings: List[ScanFinding] = []
    for fd in findings_dicts:
        row = ScanFinding(
            id=fd["id"],
            scan_id=scan.id,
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
        session.add(row)
        saved_findings.append(row)

    session.commit()
    session.refresh(scan)
    return scan, saved_findings


def execute_and_persist_assessment_sqlite(
    db_path: Path,
    target_url: str,
    *,
    check_links: bool = True,
    include_manual_clauses: bool = True,
    allow_private_for_tests: bool = False,
) -> Dict[str, Any]:
    """Pure-stdlib SQLite runner for verification tests when SQLModel isn't installed."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_runs (
                id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                final_url TEXT,
                source_type TEXT NOT NULL DEFAULT 'url',
                status TEXT NOT NULL,
                http_status INTEGER,
                fetch_duration_ms INTEGER,
                automated_score REAL,
                automated_checks_passed INTEGER NOT NULL DEFAULT 0,
                automated_checks_total INTEGER NOT NULL DEFAULT 0,
                partial_checks_count INTEGER NOT NULL DEFAULT 0,
                manual_checks_count INTEGER NOT NULL DEFAULT 0,
                checks_passed_count INTEGER NOT NULL DEFAULT 0,
                checks_failed_count INTEGER NOT NULL DEFAULT 0,
                checks_manual_required_count INTEGER NOT NULL DEFAULT 0,
                checks_not_tested_count INTEGER NOT NULL DEFAULT 0,
                certification_notice TEXT NOT NULL DEFAULT '',
                page_metadata_json TEXT NOT NULL DEFAULT '{}',
                snapshot_html_path TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                gigw_clause_code TEXT,
                clause_citation TEXT NOT NULL DEFAULT '',
                wcag_reference TEXT,
                risks_addressed_json TEXT NOT NULL DEFAULT '[]',
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                check_outcome TEXT NOT NULL DEFAULT 'manual_verification_required',
                severity TEXT NOT NULL,
                priority TEXT NOT NULL DEFAULT 'P2',
                check_classification TEXT NOT NULL,
                verification_method TEXT NOT NULL DEFAULT '',
                verification_status TEXT NOT NULL,
                issue_description TEXT NOT NULL DEFAULT '',
                selector_or_snippet TEXT,
                evidence TEXT,
                impact_summary TEXT,
                suggested_remediation TEXT NOT NULL DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'high',
                limitations TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        clauses = _load_clauses_from_sqlite(conn)
        page, _dom, findings_dicts, metadata = run_deterministic_audit(
            clauses,
            target_url,
            check_links=check_links,
            include_manual_clauses=include_manual_clauses,
            allow_private_for_tests=allow_private_for_tests,
        )
        summary = compute_outcome_summary(findings_dicts)
        scan_id = str(uuid4())
        snap_path = _save_html_snapshot(scan_id, page.html, base_dir=Path(db_path).resolve().parent)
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
            ) VALUES (?, ?, ?, 'url', 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                target_url,
                page.final_url,
                page.status_code,
                page.fetch_duration_ms,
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
                snap_path,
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
                    scan_id,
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
            "scan_id": scan_id,
            "target_url": target_url,
            "final_url": page.final_url,
            "http_status": page.status_code,
            "certification_notice": CERTIFICATION_DISCLAIMER,
            "summary": summary,
            "metadata": metadata,
            "findings": findings_dicts,
        }
    finally:
        conn.close()
