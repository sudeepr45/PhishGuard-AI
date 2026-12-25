from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from backend.src import website_inspection as inspection
import backend.src.api as api_module
from backend.src.api import create_app


PUBLIC_ADDRESS = (2, ("93.184.216.34", 443))


def run(coro):
    return asyncio.run(coro)


def test_rejects_local_and_non_http_targets_before_resolution():
    for url in (
        "http://127.0.0.1/", "http://[::1]/", "http://10.0.0.2/",
        "http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/",
        "file:///etc/passwd", "ftp://example.com/", "https://example.com:8443/",
        "https://user:pass@example.com/", "http://service.local/",
    ):
        result = run(inspection.inspect_website(url))
        assert result["status"] == "blocked", (url, result)


@pytest.mark.parametrize("address", [
    "0.1.2.3", "100.64.0.1", "192.0.0.9", "198.18.0.1", "240.0.0.1",
    "::ffff:127.0.0.1", "64:ff9b::7f00:1", "100::1", "2001:1::1",
    "2002:7f00:1::", "3fff::1", "fc00::1", "fe80::1", "ff02::1",
])
def test_rejects_special_use_literal_addresses(address):
    result = run(inspection.inspect_website(f"http://[{address}]/" if ":" in address else f"http://{address}/"))
    assert result["status"] == "blocked", (address, result)


def test_rejects_private_dns_answer_even_when_another_answer_is_public(monkeypatch):
    async def getaddrinfo(_host, _port, type):
        assert type == inspection.socket.SOCK_STREAM
        return [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("127.0.0.1", 443))]

    class Loop:
        def getaddrinfo(self, *args, **kwargs):
            return getaddrinfo(*args, **kwargs)

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    with pytest.raises(inspection.InspectionBlocked, match="restricted_resolution"):
        run(inspection._resolve("example.com", 443))


@pytest.mark.parametrize("address,family", [
    ("192.0.0.9", 2), ("64:ff9b::7f00:1", 10), ("2001:1::1", 10),
])
def test_rejects_special_use_dns_answers(monkeypatch, address, family):
    async def getaddrinfo(_host, _port, type):
        assert type == inspection.socket.SOCK_STREAM
        return [(family, 1, 6, "", (address, 443, 0, 0) if family == 10 else (address, 443))]

    class Loop:
        def getaddrinfo(self, *args, **kwargs):
            return getaddrinfo(*args, **kwargs)

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    with pytest.raises(inspection.InspectionBlocked, match="restricted_resolution"):
        run(inspection._resolve("example.com", 443))


def test_each_redirect_is_revalidated_before_fetch(monkeypatch):
    calls = []

    async def resolve(host, port):
        calls.append((host, port))
        if host == "internal.example":
            raise inspection.InspectionBlocked("restricted_resolution")
        return [PUBLIC_ADDRESS]

    def fetch(url, host, port, address, deadline):
        return 302, {"location": "http://internal.example/admin"}, b"", "http://internal.example/admin"

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", fetch)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "blocked"
    assert result["redirect_count"] == 1
    assert result["redirects"] == ["http://internal.example/admin"]
    assert calls == [("example.com", 443), ("internal.example", 80)]


def test_malformed_redirect_location_is_blocked_without_escaping(monkeypatch):
    async def resolve(_host, port):
        return [(2, ("93.184.216.34", port))]

    def fetch(*_args):
        return 302, {"location": "http://[broken/"}, b"", "http://[broken/"

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", fetch)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "blocked"
    assert result["reason"] == "invalid_url"


def test_inspects_static_html_and_reports_forms_links_and_limits(monkeypatch):
    html = b"""<!doctype html><html><title>Example login</title><body>
      <form action='https://capture.example/collect'><input type=password name=password>
      <input name=username></form>
      <a href='https://different.example/login'>trusted.example</a>
      <a href='http://outside.example/'>external</a>
      <script>document.forms[0].submit()</script>
      </body></html>"""

    async def resolve(_host, port):
        return [(2, ("93.184.216.34", port))]

    def fetch(url, host, port, address, deadline):
        return 200, {"content-type": "text/html; charset=utf-8"}, html, None

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", fetch)
    result = run(inspection.inspect_website("https://example.com/login?private=value"))
    assert result["status"] == "inspected"
    assert result["https_requested"] is True and result["https_final"] is True
    assert result["title"] == "Example login"
    assert result["signals"]["form_count"] == 1
    assert result["signals"]["password_field_count"] == 1
    assert result["signals"]["external_form_count"] == 1
    assert result["signals"]["external_link_count"] == 2
    assert result["signals"]["misleading_anchor_count"] == 1
    assert result["credential_collection_indicated"] is True
    assert "?private=value" not in result["requested_url"]
    assert any("JavaScript" in item for item in result["limitations"])


@pytest.mark.parametrize(
    ("headers", "body", "reason"),
    [
        ({"content-type": "application/pdf"}, b"pdf", "unsupported_content_type"),
        ({"content-type": "text/html", "content-encoding": "gzip"}, b"x", "unsupported_content_encoding"),
        ({"content-type": "text/html"}, b"x" * (inspection.MAX_RESPONSE_BYTES + 1), "response_too_large"),
    ],
    ids=["unsupported-type", "unsupported-encoding", "oversized-body"],
)
def test_unsupported_or_oversized_responses_fail_safely(monkeypatch, headers, body, reason):
    async def resolve(_host, port):
        return [(2, ("93.184.216.34", port))]

    def fetch(_url, _host, _port, _address, _deadline):
        return 200, headers, body, None

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", fetch)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "unavailable"
    assert result["reason"] == reason
    assert any("No conclusion" in item for item in result["limitations"])


def test_redirect_limit_and_network_failure_are_unavailable(monkeypatch):
    async def resolve(_host, port):
        return [(2, ("93.184.216.34", port))]

    def redirect(_url, _host, _port, _address, _deadline):
        return 302, {"location": "https://example.com/again"}, b"", "https://example.com/again"

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", redirect)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "unavailable"
    assert result["reason"] == "redirect_limit"

    def fail(*_args):
        raise inspection.InspectionUnavailable("fetch_failed")

    monkeypatch.setattr(inspection, "_fetch_once", fail)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "unavailable"
    assert result["reason"] == "fetch_failed"


def test_pinned_connection_uses_only_the_validated_sockaddr(monkeypatch):
    observed = {}

    class FakeSocket:
        def __init__(self, family, kind):
            observed["family"] = family

        def settimeout(self, value):
            observed["timeout"] = value

        def connect(self, sockaddr):
            observed["sockaddr"] = sockaddr

        def close(self):
            pass

    monkeypatch.setattr(inspection.socket, "socket", FakeSocket)
    conn = inspection._PinnedHTTPConnection("example.com", 443, 2, ("93.184.216.34", 443))
    conn.connect()
    assert observed["sockaddr"] == ("93.184.216.34", 443)


def test_pinned_https_keeps_verification_and_loads_certifi_roots(monkeypatch):
    observed = {}

    class FakeSocket:
        def __init__(self, family, kind):
            observed["family"] = family

        def settimeout(self, value):
            observed["timeout"] = value

        def connect(self, sockaddr):
            observed["sockaddr"] = sockaddr

        def close(self):
            pass

    class FakeContext:
        def load_verify_locations(self, *, cafile):
            observed["cafile"] = cafile

        def wrap_socket(self, sock, *, server_hostname):
            observed["server_hostname"] = server_hostname
            return sock

    monkeypatch.setattr(inspection.socket, "socket", FakeSocket)
    monkeypatch.setattr(inspection.ssl, "create_default_context", FakeContext)
    conn = inspection._PinnedHTTPSConnection("example.com", 443, 2, ("93.184.216.34", 443))
    conn.connect()
    assert observed["sockaddr"] == ("93.184.216.34", 443)
    assert observed["cafile"] == inspection.certifi.where()
    assert observed["server_hostname"] == "example.com"


def test_fetch_failure_logs_only_safe_category_and_exception_type(monkeypatch, caplog):
    class FailedConnection:
        def __init__(self, *_args):
            pass

        def request(self, *_args, **_kwargs):
            raise inspection.ssl.SSLCertVerificationError("private=do-not-log")

        def close(self):
            pass

    monkeypatch.setattr(inspection, "_PinnedHTTPSConnection", FailedConnection)
    with pytest.raises(inspection.InspectionUnavailable, match="fetch_failed"):
        inspection._fetch_once(
            "https://example.com/?token=do-not-log",
            "example.com",
            443,
            PUBLIC_ADDRESS,
            inspection.time.monotonic() + inspection.TOTAL_TIMEOUT_SECONDS,
        )
    assert "category=tls_certificate_verification" in caplog.text
    assert "exception_type=SSLCertVerificationError" in caplog.text
    assert "do-not-log" not in caplog.text


def test_fetch_reads_response_when_httpconnection_clears_socket_for_close(monkeypatch):
    observed = {"timeouts": []}

    class FakeSocket:
        def settimeout(self, value):
            observed["timeouts"].append(value)

    class FakeResponse:
        status = 200

        def getheaders(self):
            return [("Content-Type", "text/html")]

        def read(self, _limit):
            if observed.get("read"):
                return b""
            observed["read"] = True
            return b"<title>example</title>"

    class ClosingConnection:
        def __init__(self, *_args):
            self.sock = FakeSocket()

        def request(self, *_args, **_kwargs):
            pass

        def getresponse(self):
            self.sock = None
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(inspection, "_PinnedHTTPSConnection", ClosingConnection)
    status, headers, body, location = inspection._fetch_once(
        "https://example.com/",
        "example.com",
        443,
        PUBLIC_ADDRESS,
        inspection.time.monotonic() + inspection.TOTAL_TIMEOUT_SECONDS,
    )
    assert status == 200
    assert headers["content-type"] == "text/html"
    assert body == b"<title>example</title>"
    assert location is None
    assert observed["timeouts"]


def test_proxy_environment_does_not_change_direct_pinned_connection(monkeypatch):
    observed = {}

    class FakeSocket:
        def __init__(self, family, kind):
            observed["family"] = family

        def settimeout(self, _value):
            pass

        def connect(self, sockaddr):
            observed["sockaddr"] = sockaddr

        def close(self):
            pass

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
    monkeypatch.setattr(inspection.socket, "socket", FakeSocket)
    conn = inspection._PinnedHTTPConnection("example.com", 80, 2, ("93.184.216.34", 80))
    conn.connect()
    assert observed == {"family": 2, "sockaddr": ("93.184.216.34", 80)}


def test_malformed_html_is_parsed_within_bounded_static_inspection(monkeypatch):
    async def resolve(_host, port):
        return [(2, ("93.184.216.34", port))]

    def fetch(*_args):
        return 200, {"content-type": "text/html; charset=not-a-real-charset"}, b"<title>broken<title><form><input type=password><a href='http://[bad'>unfinished", None

    monkeypatch.setattr(inspection, "_resolve", resolve)
    monkeypatch.setattr(inspection, "_fetch_once", fetch)
    result = run(inspection.inspect_website("https://example.com/"))
    assert result["status"] == "inspected"
    assert result["signals"]["form_count"] == 1
    assert result["signals"]["password_field_count"] == 1


def test_api_exposes_separate_inspection_and_does_not_create_history(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")
    monkeypatch.setenv("PHISHGUARD_ENABLE_WEBSITE_INSPECTION", "true")
    monkeypatch.delenv("RENDER", raising=False)
    database_path = tmp_path / "not-created" / "history.sqlite3"

    async def fake_inspection(url):
        return {"status": "blocked", "reason": "restricted_address", "requested_url": None,
                "limitations": ["Destination was not fetched."]}

    monkeypatch.setattr(api_module, "inspect_website", fake_inspection)
    client = TestClient(create_app(artifact=None, database_path=database_path))
    response = client.post("/inspect-website", json={"url": "https://127.0.0.1/"})
    assert response.status_code == 200
    assert response.json()["status"] == "blocked"
    assert not database_path.parent.exists()
    assert client.post("/inspect-website", json={"url": "file:///etc/passwd"}).status_code == 422
    assert client.post("/inspect-website", json={"url": "https://example.com:8443/"}).status_code == 200
    assert not database_path.parent.exists()


def test_render_hard_disables_public_website_inspection_even_when_enabled(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("PHISHGUARD_ENABLE_WEBSITE_INSPECTION", "true")
    app = create_app(artifact=None)
    assert not any(getattr(route, "path", None) == "/inspect-website" for route in app.routes)
    response = TestClient(app).post("/inspect-website", json={"url": "https://example.com/"})
    assert response.status_code == 404
    assert TestClient(app).get("/healthz").json()["website_inspection_available"] is False


def test_local_feature_switch_reports_unavailable_and_omits_route(monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("PHISHGUARD_ENABLE_WEBSITE_INSPECTION", "false")
    app = create_app(artifact=None)

    assert not any(getattr(route, "path", None) == "/inspect-website" for route in app.routes)
    assert TestClient(app).get("/healthz").json()["website_inspection_available"] is False


def test_local_app_openapi_and_inspection_route_use_same_app(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "false")
    monkeypatch.setenv("PHISHGUARD_ENABLE_WEBSITE_INSPECTION", "true")
    monkeypatch.delenv("RENDER", raising=False)

    async def fake_inspection(url):
        return {"status": "inspected", "requested_url": url}

    monkeypatch.setattr(api_module, "inspect_website", fake_inspection)
    client = TestClient(create_app(artifact=None, database_path=tmp_path / "history.sqlite3"))

    schema_response = client.get("/openapi.json")
    assert schema_response.status_code == 200
    assert "/inspect-website" in schema_response.json()["paths"]
    inspection_response = client.post("/inspect-website", json={"url": "https://example.com/"})
    assert inspection_response.status_code == 200
    assert inspection_response.json() == {"status": "inspected", "requested_url": "https://example.com/"}
