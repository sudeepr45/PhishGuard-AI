"""Bounded static HTML inspection with DNS-pinned outbound connections.

No browser engine, JavaScript, cookies, form submission, or persistence is used.
"""

from __future__ import annotations

import asyncio
import certifi
import http.client
import ipaddress
import logging
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_REDIRECTS = 4
MAX_RESPONSE_BYTES = 1_000_000
TOTAL_TIMEOUT_SECONDS = 18.0
CONNECT_TIMEOUT_SECONDS = 4.0
READ_TIMEOUT_SECONDS = 4.0
ALLOWED_PORTS = {"http": {80}, "https": {443}}
METADATA_HOSTS = {"metadata.google.internal", "metadata.google", "metadata"}
# Explicitly reject special-use ranges even where a Python version classifies a
# narrow exception as globally reachable. In particular, transition/translation
# prefixes can otherwise obscure a non-public IPv4 destination.
_SPECIAL_USE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
    "fc00::/7", "fe80::/10", "ff00::/8",
))
logger = logging.getLogger(__name__)


def _is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Mapped IPv4 addresses must be judged by their embedded IPv4 value too.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return _is_public_address(address.ipv4_mapped)
    return address.is_global and not any(address in network for network in _SPECIAL_USE_NETWORKS if network.version == address.version)


class InspectionBlocked(ValueError):
    """The destination or redirect was rejected by an SSRF guard."""


class InspectionUnavailable(RuntimeError):
    """The page could not be safely fetched or inspected."""


@dataclass
class _HTMLSignals:
    title: str | None = None
    form_count: int = 0
    password_field_count: int = 0
    credential_field_count: int = 0
    external_form_count: int = 0
    external_link_count: int = 0
    suspicious_external_link_count: int = 0
    misleading_anchor_count: int = 0
    credential_indicators: list[str] = field(default_factory=list)
    examples: list[str] = field(default_factory=list)


def _safe_url(value: str) -> tuple[str, str, int]:
    if not isinstance(value, str) or not value or len(value) > 8192:
        raise InspectionBlocked("invalid_url")
    if any(ord(c) < 32 or c.isspace() or c == "\\" for c in value):
        raise InspectionBlocked("invalid_url")
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        port = parts.port or (443 if scheme == "https" else 80)
    except (ValueError, UnicodeError):
        raise InspectionBlocked("invalid_url") from None
    if scheme not in ALLOWED_PORTS or not host or parts.username is not None or parts.password is not None:
        raise InspectionBlocked("unsupported_url")
    if port not in ALLOWED_PORTS[scheme]:
        raise InspectionBlocked("unsupported_port")
    if host in METADATA_HOSTS or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise InspectionBlocked("restricted_host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _is_public_address(ip):
            raise InspectionBlocked("restricted_address")
    path = parts.path or "/"
    host_for_netloc = f"[{host}]" if ":" in host else host
    netloc = host_for_netloc if port == (443 if scheme == "https" else 80) else f"{host_for_netloc}:{port}"
    target = urlunsplit((scheme, netloc, path, parts.query, ""))
    return target, host, port


async def _resolve(host: str, port: int) -> list[tuple[int, tuple]]:
    try:
        answers = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=3.0,
        )
    except (OSError, asyncio.TimeoutError):
        raise InspectionUnavailable("dns_unavailable") from None
    addresses: list[tuple[int, tuple]] = []
    for family, _, _, _, sockaddr in answers:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            raise InspectionBlocked("invalid_resolution") from None
        if not _is_public_address(ip):
            raise InspectionBlocked("restricted_resolution")
        addresses.append((family, sockaddr))
    if not addresses:
        raise InspectionUnavailable("dns_unavailable")
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, family: int, address: tuple):
        super().__init__(host, port, timeout=CONNECT_TIMEOUT_SECONDS)
        self._family, self._address = family, address

    def connect(self):
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT_SECONDS)
        try:
            sock.connect(self._address)
        except Exception:
            sock.close()
            raise
        self.sock = sock


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    def connect(self):
        super().connect()
        try:
            context = ssl.create_default_context()
            # Keep OS trust roots and supplement them with certifi's maintained
            # public CA bundle. Verification remains enabled; this handles
            # Windows Python installations whose default CA set is incomplete.
            context.load_verify_locations(cafile=certifi.where())
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)
            self.sock.settimeout(READ_TIMEOUT_SECONDS)
        except Exception:
            self.close()
            raise


def _transport_failure_category(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_certificate_verification"
    if isinstance(exc, ssl.SSLError):
        return "tls_handshake"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "network_timeout"
    if isinstance(exc, PermissionError):
        return "socket_permission"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, http.client.HTTPException):
        return "http_protocol"
    if isinstance(exc, OSError):
        return "network_io"
    return "transport_error"


def _fetch_once(url: str, host: str, port: int, address: tuple[int, tuple], deadline: float) -> tuple[int, dict[str, str], bytes, str | None]:
    parsed = urlsplit(url)
    family, sockaddr = address
    cls = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
    conn = cls(host, port, family, sockaddr)
    target = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    try:
        conn.request("GET", target, headers={
            "Host": parsed.netloc,
            "User-Agent": "PhishGuard-Static-Inspector/1.0",
            "Accept": "text/html, application/xhtml+xml;q=0.9",
            "Accept-Encoding": "identity",
            "Connection": "close",
        })
        # HTTPConnection.getresponse() clears conn.sock when the server sends
        # Connection: close. Keep the socket handle before reading the response
        # so bounded per-read timeouts still work for that normal HTTP behavior.
        transport_socket = conn.sock
        if transport_socket is None:
            raise InspectionUnavailable("fetch_failed")
        transport_socket.settimeout(min(READ_TIMEOUT_SECONDS, max(0.1, deadline - time.monotonic())))
        response = conn.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        chunks: list[bytes] = []
        remaining = MAX_RESPONSE_BYTES + 1
        while remaining:
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                raise InspectionUnavailable("time_limit")
            # A server honoring Connection: close makes HTTPConnection clear
            # its socket after headers. The response file keeps draining that
            # socket, but settimeout on the cleared handle raises WinError
            # 10038. Update while the connection still owns an open socket;
            # otherwise the timeout set immediately before getresponse remains
            # active for the response file.
            if conn.sock is not None:
                conn.sock.settimeout(min(READ_TIMEOUT_SECONDS, time_left))
            chunk = response.read(min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        body = b"".join(chunks)
        location = headers.get("location")
        return response.status, headers, body, location
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        logger.warning(
            "Website inspection transport failed category=%s exception_type=%s",
            _transport_failure_category(exc),
            type(exc).__name__,
        )
        raise InspectionUnavailable("fetch_failed") from None
    finally:
        conn.close()


class _Inspector(HTMLParser):
    _credential = ("password", "passwd", "username", "user_name", "email", "account", "login", "credential", "auth")

    def __init__(self, page_host: str):
        super().__init__(convert_charrefs=True)
        self.page_host = page_host
        self.signals = _HTMLSignals()
        self._form_action_external = False
        self._form_credential = False
        self._anchor_href: str | None = None
        self._anchor_text: list[str] = []
        self._title_depth = 0
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, attrs):
        values = {str(key).lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self._title_depth += 1
        if tag in {"script", "style", "noscript", "template"}:
            self._hidden_depth += 1
        if tag == "form":
            self.signals.form_count += 1
            action = values.get("action", "")
            self._form_action_external = False
            if action:
                try:
                    action_host = (urlsplit(urljoin("https://" + self.page_host + "/", action)).hostname or "").encode("idna").decode("ascii").lower()
                    self._form_action_external = bool(action_host and action_host != self.page_host)
                except (ValueError, UnicodeError):
                    self._form_action_external = True
            self._form_credential = False
        if tag == "input":
            kind = values.get("type", "text").lower()
            descriptor = " ".join((values.get("name", ""), values.get("id", ""), values.get("autocomplete", ""))).lower()
            if kind == "password":
                self.signals.password_field_count += 1
                self._form_credential = True
                self._add_indicator("password_input")
            elif any(term in descriptor for term in self._credential):
                self.signals.credential_field_count += 1
                self._form_credential = True
                self._add_indicator("credential_related_field")
        if tag in {"input", "textarea", "select"}:
            descriptor = " ".join((values.get("name", ""), values.get("id", ""), values.get("autocomplete", ""))).lower()
            if values.get("type", "").lower() == "password" or any(term in descriptor for term in self._credential):
                self._form_credential = True
        if tag == "a":
            self._anchor_href = values.get("href")
            self._anchor_text = []

    def handle_endtag(self, tag: str):
        if tag == "title" and self._title_depth:
            self._title_depth -= 1
        if tag in {"script", "style", "noscript", "template"} and self._hidden_depth:
            self._hidden_depth -= 1
        if tag == "form":
            if self._form_action_external and self._form_credential:
                self.signals.external_form_count += 1
                self._add_indicator("external_credential_form")
            self._form_action_external = self._form_credential = False
        if tag == "a" and self._anchor_href:
            self._finish_anchor()

    def handle_data(self, data: str):
        if self._hidden_depth:
            return
        if self._title_depth:
            self.signals.title = ((self.signals.title or "") + data).strip()[:160]
        if self._anchor_href is not None:
            self._anchor_text.append(data)

    def _add_indicator(self, value: str):
        if value not in self.signals.credential_indicators:
            self.signals.credential_indicators.append(value)

    def _finish_anchor(self):
        raw_href = self._anchor_href or ""
        self._anchor_href = None
        if not raw_href or raw_href.startswith(("#", "mailto:", "tel:", "javascript:")):
            return
        try:
            parsed = urlsplit(urljoin("https://" + self.page_host + "/", raw_href))
            host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
        except (ValueError, UnicodeError):
            return
        if not host:
            return
        if host != self.page_host:
            self.signals.external_link_count += 1
        text = " ".join(" ".join(self._anchor_text).split()).strip()
        self._anchor_text = []
        looks_like_host = "." in text and " " not in text and "/" not in text
        if looks_like_host:
            try:
                text_host = (urlsplit("//" + text).hostname or "").encode("idna").decode("ascii").lower()
            except (ValueError, UnicodeError):
                text_host = ""
            if text_host and text_host != host:
                self.signals.misleading_anchor_count += 1
                self._add_indicator("anchor_text_destination_mismatch")
        try:
            ipaddress.ip_address(host)
            suspicious = True
        except ValueError:
            suspicious = host.startswith("xn--") or ".xn--" in host
        if parsed.scheme == "http" and self.page_host and raw_href.lower().startswith("http://"):
            suspicious = True
        if host != self.page_host and suspicious:
            self.signals.suspicious_external_link_count += 1
        if (suspicious or (text and looks_like_host and self.signals.misleading_anchor_count)) and len(self.signals.examples) < 5:
            self.signals.examples.append(f"{text[:80] or '[no label]'} → {host}")


def _safe_display_url(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port and not ((parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)) else host
    return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))[:300]


async def inspect_website(url: str) -> dict:
    """Fetch and inspect bounded static HTML; no destination is opened by a browser."""
    started = time.monotonic()
    current = url
    redirects: list[str] = []
    initial_https = urlsplit(url).scheme.lower() == "https" if isinstance(url, str) else False
    try:
        for redirect_index in range(MAX_REDIRECTS + 1):
            if time.monotonic() - started > TOTAL_TIMEOUT_SECONDS:
                raise InspectionUnavailable("time_limit")
            current, host, port = _safe_url(current)
            addresses = await _resolve(host, port)
            deadline = started + TOTAL_TIMEOUT_SECONDS
            status, headers, body, location = await asyncio.wait_for(
                asyncio.to_thread(_fetch_once, current, host, port, addresses[0], deadline),
                timeout=max(0.1, TOTAL_TIMEOUT_SECONDS - (time.monotonic() - started)),
            )
            if status in {301, 302, 303, 307, 308}:
                if not location:
                    raise InspectionUnavailable("redirect_without_location")
                if redirect_index >= MAX_REDIRECTS:
                    raise InspectionUnavailable("redirect_limit")
                try:
                    next_url = urljoin(current, location)
                except ValueError:
                    raise InspectionBlocked("invalid_url") from None
                # Validate before formatting: malformed Location values must not
                # escape via urlsplit in result rendering.
                current, _, _ = _safe_url(next_url)
                redirects.append(_safe_display_url(current))
                continue
            if status < 200 or status >= 300:
                raise InspectionUnavailable("http_status")
            content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type not in {"text/html", "application/xhtml+xml"}:
                raise InspectionUnavailable("unsupported_content_type")
            if headers.get("content-encoding", "identity").lower() not in {"", "identity"}:
                raise InspectionUnavailable("unsupported_content_encoding")
            if len(body) > MAX_RESPONSE_BYTES:
                raise InspectionUnavailable("response_too_large")
            charset = "utf-8"
            content_type_header = headers.get("content-type", "")
            for parameter in content_type_header.split(";")[1:]:
                key, _, value = parameter.partition("=")
                if key.strip().lower() == "charset" and value.strip(" \"'"):
                    charset = value.strip(" \"'")[:40]
            try:
                document = body.decode(charset, errors="replace")
            except LookupError:
                document = body.decode("utf-8", errors="replace")
            parser = _Inspector(host)
            parser.feed(document)
            parser.close()
            signals = parser.signals
            credential_present = bool(signals.password_field_count or signals.credential_field_count)
            return {
                "status": "inspected",
                "requested_url": _safe_display_url(url),
                "final_url": _safe_display_url(current),
                "https_requested": initial_https,
                "https_final": urlsplit(current).scheme.lower() == "https",
                "redirect_count": len(redirects),
                "redirects": redirects,
                "http_status": status,
                "title": signals.title,
                "signals": asdict(signals),
                "credential_collection_indicated": credential_present,
                "limitations": [
                    "Only bounded server-returned HTML was inspected; JavaScript and dynamically loaded content were not executed or inspected.",
                    "No form was submitted and no page controls were interacted with.",
                    "This inspection does not verify reputation, ownership, TLS quality, or whether the site is safe.",
                    "A missing signal is not evidence that a page is benign.",
                ],
            }
        raise InspectionUnavailable("redirect_limit")
    except InspectionBlocked as exc:
        return {"status": "blocked", "reason": str(exc), "requested_url": _safe_display_url(url) if isinstance(url, str) and url.startswith(("http://", "https://")) else None,
                "https_requested": initial_https, "redirect_count": len(redirects), "redirects": redirects,
                "limitations": ["The destination was not fetched because its address or URL failed a safety policy check."]}
    except InspectionUnavailable as exc:
        reason = str(exc) or "inspection_unavailable"
        return {"status": "unavailable", "reason": reason, "requested_url": _safe_display_url(url) if isinstance(url, str) and url.startswith(("http://", "https://")) else None,
                "https_requested": initial_https, "redirect_count": len(redirects), "redirects": redirects,
                "limitations": ["The page could not be inspected within the supported network, content, or time limits.", "No conclusion about page safety can be drawn."]}
    except asyncio.TimeoutError:
        return {"status": "unavailable", "reason": "time_limit", "requested_url": _safe_display_url(url) if isinstance(url, str) and url.startswith(("http://", "https://")) else None,
                "https_requested": initial_https, "redirect_count": len(redirects), "redirects": redirects,
                "limitations": ["The page could not be inspected within the supported network, content, or time limits.", "No conclusion about page safety can be drawn."]}
