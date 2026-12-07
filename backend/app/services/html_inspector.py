"""Pure-stdlib HTML/CSS DOM inspector and WCAG 2.1 contrast ratio calculator."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

NAMED_CSS_COLORS: Dict[str, Tuple[int, int, int]] = {
    "black": (0, 0, 0),
    "white": (255, 255, 255),
    "red": (255, 0, 0),
    "green": (0, 128, 0),
    "blue": (0, 0, 255),
    "navy": (0, 0, 128),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "silver": (192, 192, 192),
    "maroon": (128, 0, 0),
    "yellow": (255, 255, 0),
    "olive": (128, 128, 0),
    "lime": (0, 255, 0),
    "aqua": (0, 255, 255),
    "cyan": (0, 255, 255),
    "teal": (0, 128, 128),
    "purple": (128, 0, 128),
    "fuchsia": (255, 0, 255),
    "orange": (255, 165, 0),
    "darkgray": (169, 169, 169),
    "darkgrey": (169, 169, 169),
    "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211),
}

INDIC_SCRIPT_RE = re.compile(r"[\u0900-\u0D7F]")
DOWNLOAD_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|zip|rar|csv)(?:$|\?)", re.I)
FILE_SIZE_HINT_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:kb|mb|gb|bytes)\b", re.I)
LAST_UPDATED_RE = re.compile(
    r"(?:last\s*(?:updated|reviewed|modified)|updated\s*on|reviewed\s*on)\s*[:\-]?\s*([A-Za-z0-9,\-/\s]{4,35})",
    re.I,
)
UNDER_CONSTRUCTION_RE = re.compile(
    r"\b(?:under\s+construction|page\s+under\s+development|coming\s+soon)\b", re.I
)
OWNERSHIP_RE = re.compile(
    r"(?:content\s+owned\s+by|owned\s+by|ministry\s+of|department\s+of|government\s+of\s+india|national\s+informatics\s+centre)",
    re.I,
)
SOCIAL_DOMAINS = (
    "twitter.com",
    "x.com",
    "facebook.com",
    "youtube.com",
    "youtu.be",
    "instagram.com",
    "linkedin.com",
    "kooapp.com",
)
VAGUE_LINK_TEXTS = {
    "click here",
    "here",
    "read more",
    "more",
    "link",
    "download",
    "view",
    "details",
    "know more",
}


def parse_css_color(
    raw: str, *, background_rgb: Tuple[int, int, int] = (255, 255, 255)
) -> Optional[Tuple[int, int, int]]:
    """Parse #hex, rgb(), rgba(), or named CSS color into an sRGB (r, g, b) tuple."""
    val = (raw or "").strip().lower()
    if not val or val in ("transparent", "inherit", "initial", "unset", "currentcolor"):
        return None
    if val in NAMED_CSS_COLORS:
        return NAMED_CSS_COLORS[val]
    if val.startswith("#"):
        hex_part = val[1:]
        if len(hex_part) == 3 and all(c in "0123456789abcdef" for c in hex_part):
            return tuple(int(c * 2, 16) for c in hex_part)  # type: ignore[return-value]
        if len(hex_part) == 6 and all(c in "0123456789abcdef" for c in hex_part):
            return (
                int(hex_part[0:2], 16),
                int(hex_part[2:4], 16),
                int(hex_part[4:6], 16),
            )
        return None
    rgb_match = re.match(
        r"rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([0-9.]+))?\s*\)",
        val,
    )
    if rgb_match:
        r = min(255, int(rgb_match.group(1)))
        g = min(255, int(rgb_match.group(2)))
        b = min(255, int(rgb_match.group(3)))
        alpha_str = rgb_match.group(4)
        if alpha_str is not None:
            alpha = max(0.0, min(1.0, float(alpha_str)))
            br, bg, bb = background_rgb
            return (
                round(alpha * r + (1 - alpha) * br),
                round(alpha * g + (1 - alpha) * bg),
                round(alpha * b + (1 - alpha) * bb),
            )
        return (r, g, b)
    return None


def _channel_luminance(channel_8bit: int) -> float:
    srgb = channel_8bit / 255.0
    if srgb <= 0.03928:
        return srgb / 12.92
    return ((srgb + 0.055) / 1.055) ** 2.4


def relative_luminance(rgb: Tuple[int, int, int]) -> float:
    return (
        0.2126 * _channel_luminance(rgb[0])
        + 0.7152 * _channel_luminance(rgb[1])
        + 0.0722 * _channel_luminance(rgb[2])
    )


def contrast_ratio(fg: Tuple[int, int, int], bg: Tuple[int, int, int]) -> float:
    l1 = relative_luminance(fg)
    l2 = relative_luminance(bg)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _extract_inline_color_pair(
    style_str: str,
) -> Optional[Tuple[str, str, Tuple[int, int, int], Tuple[int, int, int], float, bool]]:
    decls: Dict[str, str] = {}
    for item in style_str.split(";"):
        if ":" in item:
            prop, val = item.split(":", 1)
            decls[prop.strip().lower()] = val.strip()

    fg_raw = decls.get("color")
    bg_raw = decls.get("background-color") or decls.get("background")
    if not fg_raw or not bg_raw:
        return None
    # Strip trailing tokens like `!important` or background shorthand extras
    fg_token = fg_raw.split()[0]
    bg_token = bg_raw.split()[0]
    bg_rgb = parse_css_color(bg_token)
    if not bg_rgb:
        return None
    fg_rgb = parse_css_color(fg_token, background_rgb=bg_rgb)
    if not fg_rgb:
        return None
    ratio = contrast_ratio(fg_rgb, bg_rgb)

    font_size_raw = decls.get("font-size", "")
    is_large = False
    px_match = re.match(r"(\d+(?:\.\d+)?)\s*px", font_size_raw)
    pt_match = re.match(r"(\d+(?:\.\d+)?)\s*pt", font_size_raw)
    if px_match and float(px_match.group(1)) >= 24.0:
        is_large = True
    elif pt_match and float(pt_match.group(1)) >= 18.0:
        is_large = True
    return fg_token, bg_token, fg_rgb, bg_rgb, round(ratio, 2), is_large


@dataclass
class ContrastObservation:
    source: str
    fg: str
    bg: str
    ratio: float
    is_large_text: bool
    passes_aa: bool


@dataclass
class DomInspection:
    html_lang: Optional[str] = None
    title: str = ""
    meta_charset: Optional[str] = None
    meta_viewport: Optional[str] = None
    meta_description: Optional[str] = None
    meta_keywords: Optional[str] = None
    stylesheet_count: int = 0
    has_print_css: bool = False
    has_focus_outline_suppression: bool = False
    has_custom_focus_visible_rule: bool = False
    duplicate_ids: List[str] = field(default_factory=list)
    duplicate_tag_attrs: List[str] = field(default_factory=list)
    images: List[Dict[str, Any]] = field(default_factory=list)
    headings: List[Dict[str, Any]] = field(default_factory=list)
    landmarks: Dict[str, int] = field(default_factory=dict)
    links: List[Dict[str, Any]] = field(default_factory=list)
    form_count: int = 0
    inputs: List[Dict[str, Any]] = field(default_factory=list)
    tables: List[Dict[str, Any]] = field(default_factory=list)
    positive_tabindex_elements: List[str] = field(default_factory=list)
    clickable_non_native: List[str] = field(default_factory=list)
    custom_role_missing_name: List[str] = field(default_factory=list)
    inline_lang_parts: List[str] = field(default_factory=list)
    contrast_observations: List[ContrastObservation] = field(default_factory=list)
    visible_text: str = ""
    has_indic_unicode: bool = False
    last_updated_match: Optional[str] = None
    ownership_match: Optional[str] = None
    under_construction_matches: List[str] = field(default_factory=list)


class _DomHtmlParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        self.result = DomInspection()

        self._id_counts: Dict[str, int] = {}
        self._label_fors: set[str] = set()
        self._in_title = False
        self._in_style = False
        self._in_script = False
        self._style_chunks: List[str] = []
        self._visible_chunks: List[str] = []

        self._current_heading: Optional[Dict[str, Any]] = None
        self._current_link: Optional[Dict[str, Any]] = None
        self._current_table: Optional[Dict[str, Any]] = None
        self._label_depth = 0
        self._in_body = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        seen_attr_names: set[str] = set()
        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl in seen_attr_names:
                self.result.duplicate_tag_attrs.append(f"<{tag_l}> duplicate attr '{kl}'")
            seen_attr_names.add(kl)
            attr_map[kl] = v if v is not None else ""

        if "id" in attr_map and attr_map["id"].strip():
            elem_id = attr_map["id"].strip()
            self._id_counts[elem_id] = self._id_counts.get(elem_id, 0) + 1

        if tag_l == "html":
            self.result.html_lang = attr_map.get("lang", "").strip() or None
        elif tag_l == "body":
            self._in_body = True
        elif tag_l == "title":
            self._in_title = True
        elif tag_l == "style":
            self._in_style = True
        elif tag_l == "script":
            self._in_script = True
        elif tag_l == "meta":
            if "charset" in attr_map:
                self.result.meta_charset = attr_map["charset"].strip()
            http_equiv = attr_map.get("http-equiv", "").lower()
            if http_equiv == "content-type" and "charset=" in attr_map.get("content", "").lower():
                self.result.meta_charset = attr_map["content"].strip()
            name = attr_map.get("name", "").lower()
            if name == "viewport":
                self.result.meta_viewport = attr_map.get("content", "").strip()
            elif name == "description":
                self.result.meta_description = attr_map.get("content", "").strip()
            elif name == "keywords":
                self.result.meta_keywords = attr_map.get("content", "").strip()
        elif tag_l == "link":
            rel = attr_map.get("rel", "").lower()
            media = attr_map.get("media", "").lower()
            if "stylesheet" in rel:
                self.result.stylesheet_count += 1
                if "print" in media:
                    self.result.has_print_css = True

        # Landmarks
        if tag_l in ("header", "nav", "main", "footer", "aside"):
            self.result.landmarks[tag_l] = self.result.landmarks.get(tag_l, 0) + 1
        role = attr_map.get("role", "").lower().strip()
        if role in ("main", "navigation", "banner", "contentinfo"):
            self.result.landmarks[f"role={role}"] = (
                self.result.landmarks.get(f"role={role}", 0) + 1
            )

        # Inline language of parts inside body
        if self._in_body and tag_l != "html" and attr_map.get("lang", "").strip():
            self.result.inline_lang_parts.append(attr_map["lang"].strip())

        # Positive tabindex & clickable non-native indicators
        tabindex_raw = attr_map.get("tabindex", "").strip()
        if tabindex_raw.isdigit() and int(tabindex_raw) > 0:
            self.result.positive_tabindex_elements.append(
                f"<{tag_l} tabindex=\"{tabindex_raw}\">"
            )
        if tag_l in ("div", "span", "li", "p") and "onclick" in attr_map:
            if not role or not tabindex_raw:
                self.result.clickable_non_native.append(
                    f"<{tag_l} onclick=... role=\"{role or 'missing'}\" tabindex=\"{tabindex_raw or 'missing'}\">"
                )

        if role in ("button", "link", "tab", "checkbox", "switch", "menuitem"):
            has_acc_name = bool(
                attr_map.get("aria-label", "").strip()
                or attr_map.get("aria-labelledby", "").strip()
                or attr_map.get("title", "").strip()
            )
            if not has_acc_name and tag_l not in ("button", "a", "input"):
                self.result.custom_role_missing_name.append(
                    f"<{tag_l} role=\"{role}\">"
                )

        # Inline style color contrast
        if "style" in attr_map:
            pair = _extract_inline_color_pair(attr_map["style"])
            if pair:
                fg_tok, bg_tok, _fg_rgb, _bg_rgb, ratio, is_large = pair
                threshold = 3.0 if is_large else 4.5
                self.result.contrast_observations.append(
                    ContrastObservation(
                        source=f"inline <{tag_l}> style",
                        fg=fg_tok,
                        bg=bg_tok,
                        ratio=ratio,
                        is_large_text=is_large,
                        passes_aa=(ratio >= threshold),
                    )
                )

        # Images
        if tag_l == "img":
            has_alt = "alt" in attr_map
            alt_text = attr_map.get("alt", "")
            is_decorative = (
                (has_alt and alt_text == "")
                or attr_map.get("role", "").lower() == "presentation"
                or attr_map.get("aria-hidden", "").lower() == "true"
            )
            self.result.images.append(
                {
                    "src": attr_map.get("src", "")[:120],
                    "has_alt": has_alt,
                    "alt_text": alt_text[:120],
                    "is_decorative": is_decorative,
                }
            )
            if self._current_link is not None and alt_text.strip():
                self._current_link["text"] += " " + alt_text.strip()

        # Headings
        if tag_l in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._current_heading = {"level": int(tag_l[1]), "text": ""}

        # Links
        if tag_l == "a":
            href = attr_map.get("href", "").strip()
            abs_href = urllib.parse.urljoin(self.base_url, href) if href else ""
            link_host = (urllib.parse.urlparse(abs_href).hostname or "").lower()
            is_external = bool(
                link_host
                and self.base_host
                and link_host != self.base_host
                and not link_host.endswith("." + self.base_host)
            )
            self._current_link = {
                "href": href,
                "abs_href": abs_href,
                "text": "",
                "aria_label": attr_map.get("aria-label", "").strip(),
                "title": attr_map.get("title", "").strip(),
                "target": attr_map.get("target", "").strip(),
                "rel": attr_map.get("rel", "").strip(),
                "lang": attr_map.get("lang", "").strip(),
                "is_external": is_external,
                "is_download": bool(DOWNLOAD_EXT_RE.search(href)),
            }

        # Forms & Labels & Inputs
        if tag_l == "form":
            self.result.form_count += 1
        elif tag_l == "label":
            self._label_depth += 1
            for_attr = attr_map.get("for", "").strip()
            if for_attr:
                self._label_fors.add(for_attr)
        elif tag_l in ("input", "select", "textarea"):
            itype = attr_map.get("type", "text").lower() if tag_l == "input" else tag_l
            if itype not in ("hidden", "submit", "button", "reset", "image"):
                self.result.inputs.append(
                    {
                        "tag": tag_l,
                        "type": itype,
                        "id": attr_map.get("id", "").strip(),
                        "name": attr_map.get("name", "").strip(),
                        "autocomplete": attr_map.get("autocomplete", "").strip(),
                        "aria_label": attr_map.get("aria-label", "").strip(),
                        "aria_labelledby": attr_map.get("aria-labelledby", "").strip(),
                        "title": attr_map.get("title", "").strip(),
                        "placeholder": attr_map.get("placeholder", "").strip(),
                        "wrapped_in_label": self._label_depth > 0,
                    }
                )

        # Tables
        if tag_l == "table":
            self._current_table = {
                "has_caption": False,
                "has_thead": False,
                "th_count": 0,
                "th_with_scope": 0,
                "is_presentation": attr_map.get("role", "").lower() in ("presentation", "none"),
            }
        elif self._current_table is not None:
            if tag_l == "caption":
                self._current_table["has_caption"] = True
            elif tag_l == "thead":
                self._current_table["has_thead"] = True
            elif tag_l == "th":
                self._current_table["th_count"] += 1
                if attr_map.get("scope", "").strip():
                    self._current_table["th_with_scope"] += 1

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        elif tag_l == "style":
            self._in_style = False
        elif tag_l == "script":
            self._in_script = False
        elif tag_l == "label" and self._label_depth > 0:
            self._label_depth -= 1
        elif tag_l in ("h1", "h2", "h3", "h4", "h5", "h6") and self._current_heading:
            self._current_heading["text"] = re.sub(
                r"\s+", " ", self._current_heading["text"]
            ).strip()
            self._current_heading["is_empty"] = len(self._current_heading["text"]) == 0
            self.result.headings.append(self._current_heading)
            self._current_heading = None
        elif tag_l == "a" and self._current_link:
            self._current_link["text"] = re.sub(
                r"\s+", " ", self._current_link["text"]
            ).strip()
            self.result.links.append(self._current_link)
            self._current_link = None
        elif tag_l == "table" and self._current_table is not None:
            self.result.tables.append(self._current_table)
            self._current_table = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.result.title += data
        elif self._in_style:
            self._style_chunks.append(data)
        elif self._in_script:
            return
        else:
            if self._in_body:
                self._visible_chunks.append(data)
            if self._current_heading is not None:
                self._current_heading["text"] += " " + data
            if self._current_link is not None:
                self._current_link["text"] += " " + data

    def finalize(self) -> DomInspection:
        self.result.title = re.sub(r"\s+", " ", self.result.title).strip()
        self.result.duplicate_ids = sorted(
            eid for eid, count in self._id_counts.items() if count > 1
        )
        for inp in self.result.inputs:
            inp_id = inp["id"]
            inp["has_label"] = bool(
                inp["wrapped_in_label"]
                or (inp_id and inp_id in self._label_fors)
                or inp["aria_label"]
                or inp["aria_labelledby"]
                or inp["title"]
            )

        # Parse embedded <style> blocks for print CSS, focus outline suppression, and color pairs
        combined_css = "\n".join(self._style_chunks)
        if combined_css:
            if "@media print" in combined_css.lower():
                self.result.has_print_css = True
            if re.search(r"outline\s*:\s*(?:none|0)\b", combined_css, re.I):
                self.result.has_focus_outline_suppression = True
            if re.search(r":focus(?:-visible)?\s*\{[^}]*(?:outline|box-shadow|border)", combined_css, re.I):
                self.result.has_custom_focus_visible_rule = True

            for selector, block in re.findall(r"([^{}]+)\{([^{}]+)\}", combined_css):
                pair = _extract_inline_color_pair(block)
                if pair:
                    fg_tok, bg_tok, _fg_rgb, _bg_rgb, ratio, is_large = pair
                    threshold = 3.0 if is_large else 4.5
                    self.result.contrast_observations.append(
                        ContrastObservation(
                            source=f"<style> '{selector.strip()[:45]}'",
                            fg=fg_tok,
                            bg=bg_tok,
                            ratio=ratio,
                            is_large_text=is_large,
                            passes_aa=(ratio >= threshold),
                        )
                    )

        visible_text = re.sub(r"\s+", " ", " ".join(self._visible_chunks)).strip()
        self.result.visible_text = visible_text
        self.result.has_indic_unicode = bool(INDIC_SCRIPT_RE.search(visible_text))
        upd = LAST_UPDATED_RE.search(visible_text)
        if upd:
            self.result.last_updated_match = upd.group(0).strip()[:90]
        own = OWNERSHIP_RE.search(visible_text)
        if own:
            self.result.ownership_match = own.group(0).strip()
        self.result.under_construction_matches = UNDER_CONSTRUCTION_RE.findall(visible_text)[:5]
        return self.result


def inspect_html_document(html: str, base_url: str) -> DomInspection:
    """Parse an HTML string into structured accessibility, quality, and security indicators."""
    parser = _DomHtmlParser(base_url=base_url)
    parser.feed(html)
    parser.close()
    return parser.finalize()
