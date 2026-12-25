from __future__ import annotations

import asyncio
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from backend.src import threat_intel
from backend.src.api import create_app


def run(coro):
    return asyncio.run(coro)


def test_lookup_requires_server_side_api_key(monkeypatch):
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    result = run(threat_intel.check_url_reputation("https://example.com/"))
    assert result["status"] == "unavailable"
    assert result["reason"] == "not_configured"


@pytest.mark.parametrize(
    "body,expected",
    [
        (b'{"threats":[]}', "no_match"),
        (b'{"threats":[{"url":"https://example.com/","threatTypes":["SOCIAL_ENGINEERING"]}]}', "known_threat"),
        (b"not-json", "unavailable"),
        (b'{"threats":{}}', "unavailable"),
        (b'{"threats":[{}]}', "unavailable"),
    ],
)
def test_lookup_response_shapes_are_separated(monkeypatch, body, expected):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return body

    observed = {}

    def open_request(request, timeout):
        observed["request"] = request
        observed["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(threat_intel.urllib.request, "urlopen", open_request)
    result = threat_intel._lookup("https://example.com/", "server-secret")
    assert result["status"] == expected
    assert "server-secret" in observed["request"].full_url
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(observed["request"].full_url).query)
    assert query["urls"] == ["https://example.com/"]
    assert observed["request"].data is None
    assert observed["timeout"] == threat_intel.TIMEOUT_SECONDS


def test_lookup_rate_limit_and_provider_failure_are_unavailable_or_limited(monkeypatch):
    def rate_limited(*_args, **_kwargs):
        raise threat_intel.urllib.error.HTTPError("https://provider/", 429, "quota", {}, None)

    monkeypatch.setattr(threat_intel.urllib.request, "urlopen", rate_limited)
    assert threat_intel._lookup("https://example.com", "key")["status"] == "rate_limited"

    def unavailable(*_args, **_kwargs):
        raise threat_intel.urllib.error.URLError("offline")

    monkeypatch.setattr(threat_intel.urllib.request, "urlopen", unavailable)
    result = threat_intel._lookup("https://example.com", "key")
    assert result["status"] == "unavailable"
    assert result["reason"] == "provider_unavailable"


def test_api_exposes_opt_in_reputation_without_opening_destination(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    client = TestClient(create_app(artifact=None))
    response = client.post("/threat-intel", json={"url": "https://example.com/"})
    assert response.status_code == 200
    assert response.json()["status"] == "unavailable"
    assert response.json()["reason"] == "not_configured"
