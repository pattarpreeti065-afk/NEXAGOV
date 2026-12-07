"""Safe HTTP/HTTPS URL validation, SSRF-hardened fetching, and bounded link verification."""

from __future__ import annotations

import ipaddress
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_URL_LENGTH = 500
MAX_REDIRECTS = 5
MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MB safety cap
DEFAULT_TIMEOUT_SECONDS = 12.0
LINK_CHECK_TIMEOUT_SECONDS = 4.0
MAX_LINKS_TO_CHECK = 12

BLOCKED_HOSTNAMES = {
    "localhost",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


class UrlValidationError(ValueError):
    """Raised when a user-supplied URL fails syntactic or safety validation."""

    def __init__(self, message: str, code: str = "invalid_url") -> None:
        super().__init__(message)
        self.code = code


@dataclass
class FetchedPage:
    requested_url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    html: str
    declared_charset: str
    fetch_duration_ms: int
    redirect_chain: List[str] = field(default_factory=list)
    upgraded_to_https: bool = False
    is_https: bool = False


@dataclass
class LinkCheckResult:
    url: str
    is_external: bool
    status_code: Optional[int]
    ok: bool
    error: Optional[str] = None


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True
    return False


def validate_and_resolve_url(
    raw_url: str, *, allow_private_for_tests: bool = False
) -> Tuple[str, str]:
    """Validate URL syntax, enforce http/https, and block private/loopback/metadata targets."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise UrlValidationError("Please provide a website URL.", code="empty_url")
    if len(cleaned) > MAX_URL_LENGTH:
        raise UrlValidationError(
            f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.",
            code="url_too_long",
        )
    if any(ord(ch) < 32 for ch in cleaned) or " " in cleaned:
        raise UrlValidationError(
            "URL contains invalid control or whitespace characters.",
            code="malformed_url",
        )

    if re.match(r"^(?:javascript|data|vbscript|file|ftp|mailto|tel):", cleaned, re.I):
        raise UrlValidationError(
            "Only http and https website URLs are supported.",
            code="unsupported_scheme",
        )

    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlValidationError(
            "Only http and https website URLs are supported.",
            code="unsupported_scheme",
        )
    if parsed.username or parsed.password:
        raise UrlValidationError(
            "URLs containing embedded username or password credentials are not permitted.",
            code="credentials_not_allowed",
        )

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise UrlValidationError(
            "URL contains an invalid port number.",
            code="invalid_port",
        ) from exc

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise UrlValidationError("URL must contain a valid hostname.", code="missing_host")

    if not allow_private_for_tests:
        if (
            hostname in BLOCKED_HOSTNAMES
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            raise UrlValidationError(
                "Auditing local or internal hostnames is not permitted.",
                code="blocked_host",
            )

        # Check literal IPv4/IPv6 first
        try:
            literal_ip = ipaddress.ip_address(hostname)
            if _is_disallowed_ip(literal_ip):
                raise UrlValidationError(
                    "Auditing private, loopback, or link-local IP addresses is not permitted.",
                    code="blocked_ip",
                )
        except ValueError:
            pass

        port = parsed_port or (443 if scheme == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UrlValidationError(
                f"Could not resolve hostname '{hostname}' via DNS.",
                code="dns_resolution_failed",
            ) from exc

        if not addr_infos:
            raise UrlValidationError(
                f"No routable addresses returned for hostname '{hostname}'.",
                code="dns_empty",
            )

        for info in addr_infos:
            sockaddr = info[4]
            resolved_ip_str = sockaddr[0].split("%")[0]
            try:
                resolved_ip = ipaddress.ip_address(resolved_ip_str)
            except ValueError:
                continue
            if _is_disallowed_ip(resolved_ip):
                raise UrlValidationError(
                    "Target hostname resolves to a private or restricted IP range.",
                    code="blocked_resolved_ip",
                )

    normalized = urllib.parse.urlunparse(
        (
            scheme,
            parsed.netloc,
            parsed.path or "/",
            parsed.params,
            parsed.query,
            "",
        )
    )
    return normalized, hostname


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _extract_charset(content_type: str, raw_bytes: bytes) -> str:
    match = re.search(r"charset=([a-zA-Z0-9_\-]+)", content_type, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    head_sample = raw_bytes[:2048].decode("ascii", errors="ignore")
    meta_match = re.search(
        r'<meta[^>]+charset=["\']?\s*([a-zA-Z0-9_\-]+)', head_sample, re.IGNORECASE
    )
    if meta_match:
        return meta_match.group(1).strip()
    return "utf-8"


def fetch_html_safely(
    raw_url: str,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_HTML_BYTES,
    allow_private_for_tests: bool = False,
) -> FetchedPage:
    """Safely fetch an HTML page with redirect-hop validation, size caps, and strict timeouts."""
    current_url, _ = validate_and_resolve_url(
        raw_url, allow_private_for_tests=allow_private_for_tests
    )
    initial_scheme = urllib.parse.urlparse(current_url).scheme.lower()
    opener = urllib.request.build_opener(_NoRedirectHandler())
    redirect_chain: List[str] = []
    started = time.perf_counter()

    for _hop in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            current_url,
            method="GET",
            headers={
                "User-Agent": "NEXAGOV-GIGW-Auditor/1.0 (+https://india.gov.in)",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
                "Accept-Language": "en-IN,en;q=0.9,hi;q=0.8",
            },
        )
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                status_code = int(getattr(resp, "status", 200))
                headers = {k.lower(): v for k, v in resp.headers.items()}
                content_type = headers.get("content-type", "")
                if content_type and not any(
                    allowed in content_type.lower()
                    for allowed in ("text/html", "application/xhtml+xml", "text/plain")
                ):
                    raise UrlValidationError(
                        f"Expected HTML document but received Content-Type '{content_type}'.",
                        code="non_html_content",
                    )

                chunks: List[bytes] = []
                total_read = 0
                while True:
                    block = resp.read(65536)
                    if not block:
                        break
                    total_read += len(block)
                    if total_read > max_bytes:
                        chunks.append(block[: max_bytes - (total_read - len(block))])
                        break
                    chunks.append(block)
                raw_bytes = b"".join(chunks)
                charset = _extract_charset(content_type, raw_bytes)
                try:
                    html = raw_bytes.decode(charset, errors="replace")
                except LookupError:
                    html = raw_bytes.decode("utf-8", errors="replace")

                elapsed_ms = int((time.perf_counter() - started) * 1000)
                final_scheme = urllib.parse.urlparse(current_url).scheme.lower()
                return FetchedPage(
                    requested_url=raw_url,
                    final_url=current_url,
                    status_code=status_code,
                    headers=headers,
                    html=html,
                    declared_charset=charset,
                    fetch_duration_ms=elapsed_ms,
                    redirect_chain=redirect_chain,
                    upgraded_to_https=(initial_scheme == "http" and final_scheme == "https"),
                    is_https=(final_scheme == "https"),
                )
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308):
                location = err.headers.get("Location") or err.headers.get("location")
                if not location:
                    raise RuntimeError(
                        f"Target returned redirect status {err.code} without Location header."
                    ) from err
                next_url = urllib.parse.urljoin(current_url, location.strip())
                validated_next, _ = validate_and_resolve_url(
                    next_url, allow_private_for_tests=allow_private_for_tests
                )
                redirect_chain.append(validated_next)
                current_url = validated_next
                continue

            raise RuntimeError(
                f"Target server returned HTTP {err.code} ({err.reason})."
            ) from err
        except UrlValidationError:
            raise
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise RuntimeError(f"Failed to fetch target URL: {exc}") from exc

    raise RuntimeError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).")


def check_links_availability(
    base_url: str,
    candidate_links: List[Dict[str, str]],
    *,
    max_links: int = MAX_LINKS_TO_CHECK,
    timeout_seconds: float = LINK_CHECK_TIMEOUT_SECONDS,
    allow_private_for_tests: bool = False,
) -> Tuple[List[LinkCheckResult], int]:
    """Check HTTP status of a bounded sample of unique links using SSRF-safe validation."""
    base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
    seen: set[str] = set()
    internal_queue: List[Tuple[str, bool]] = []
    external_queue: List[Tuple[str, bool]] = []

    for link in candidate_links:
        raw_href = (link.get("href") or "").strip()
        if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        abs_url = urllib.parse.urljoin(base_url, raw_href)
        parsed = urllib.parse.urlparse(abs_url)
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        clean_url = urllib.parse.urlunparse(
            (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.params, parsed.query, "")
        )
        if clean_url in seen:
            continue
        seen.add(clean_url)
        link_host = (parsed.hostname or "").lower()
        is_ext = bool(link_host and base_host and link_host != base_host and not link_host.endswith("." + base_host))
        if is_ext:
            external_queue.append((clean_url, True))
        else:
            internal_queue.append((clean_url, False))

    ordered = (internal_queue[:8] + external_queue[:4])[:max_links]
    if len(ordered) < max_links:
        remaining = [item for item in internal_queue + external_queue if item not in ordered]
        ordered.extend(remaining[: max_links - len(ordered)])

    untested_count = max(0, len(seen) - len(ordered))
    opener = urllib.request.build_opener(_NoRedirectHandler())
    results: List[LinkCheckResult] = []

    for url, is_ext in ordered:
        try:
            validated_url, _ = validate_and_resolve_url(
                url, allow_private_for_tests=allow_private_for_tests
            )
        except UrlValidationError as exc:
            results.append(
                LinkCheckResult(
                    url=url,
                    is_external=is_ext,
                    status_code=None,
                    ok=False,
                    error=str(exc),
                )
            )
            continue

        status: Optional[int] = None
        err_msg: Optional[str] = None
        current_link_url = validated_url
        for method in ("HEAD", "GET"):
            hops_followed = 0
            while hops_followed <= 3:
                req = urllib.request.Request(
                    current_link_url,
                    method=method,
                    headers={
                        "User-Agent": "NEXAGOV-LinkChecker/1.0",
                        "Accept": "*/*",
                    },
                )
                try:
                    with opener.open(req, timeout=timeout_seconds) as resp:
                        status = int(getattr(resp, "status", 200))
                        if method == "GET":
                            resp.read(1024)
                        break
                except urllib.error.HTTPError as http_err:
                    status = int(http_err.code)
                    if status in (301, 302, 303, 307, 308):
                        loc = http_err.headers.get("Location") or http_err.headers.get("location")
                        if not loc or hops_followed >= 3:
                            err_msg = f"Redirect blocked or limit reached (HTTP {status})"
                            break
                        next_target = urllib.parse.urljoin(current_link_url, loc.strip())
                        try:
                            current_link_url, _ = validate_and_resolve_url(
                                next_target, allow_private_for_tests=allow_private_for_tests
                            )
                        except UrlValidationError as val_exc:
                            status = None
                            err_msg = str(val_exc)
                            break
                        hops_followed += 1
                        continue
                    if method == "HEAD" and status in (403, 405, 501):
                        break
                    err_msg = f"HTTP {status}"
                    break
                except Exception as exc:
                    err_msg = str(exc)
                    break
            if status is not None and not (method == "HEAD" and status in (403, 405, 501)):
                break
            if err_msg and method == "HEAD" and status is None:
                break

        ok = status is not None and 200 <= status < 400
        results.append(
            LinkCheckResult(
                url=current_link_url,
                is_external=is_ext,
                status_code=status,
                ok=ok,
                error=None if ok else (err_msg or "Unreachable"),
            )
        )

    return results, untested_count
