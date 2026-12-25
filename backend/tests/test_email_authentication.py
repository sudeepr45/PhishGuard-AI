from __future__ import annotations

import asyncio
import json
import subprocess
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.src import email_authentication as auth
import backend.src.api as api_module
from backend.src.api import create_app


def run(coro):
    return asyncio.run(coro)


def test_domain_and_selector_inputs_are_canonical_and_bounded():
    assert auth.normalize_domain(" Example.COM. ") == "example.com"
    assert auth.normalize_selectors(["google", "default", "GOOGLE"]) == ["google", "default"]
    for value in ("https://example.com", "user@example.com", "localhost", "a..b"):
        with pytest.raises(ValueError):
            auth.normalize_domain(value)
    with pytest.raises(ValueError, match="selectors"):
        auth.normalize_selectors([f"selector{i}" for i in range(11)])
    with pytest.raises(ValueError, match="letters"):
        auth.normalize_selectors(["bad.selector"])


def test_windows_resolver_parses_quoted_split_txt_records_without_shell(monkeypatch):
    monkeypatch.setattr(auth.sys, "platform", "win32")
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured.update(kwargs)
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "status": "available",
                "records": [
                    {
                        "Name": "google.com",
                        "Type": "TXT",
                        "TTL": 300,
                        "Strings": ["v=spf1 include:_spf.google.com ~all"],
                        "Section": "Answer",
                    },
                    {
                        "Name": "google.com",
                        "Type": "TXT",
                        "TTL": 300,
                        "Strings": ["google-site-verification=quoted-value"],
                        "Section": "Answer",
                    },
                    {
                        "Name": "google.com",
                        "Type": "TXT",
                        "TTL": 300,
                        "Strings": ["split-record=first", ";second"],
                        "Section": "Answer",
                    },
                ],
            }),
        )

    monkeypatch.setattr(auth.subprocess, "run", fake_run)
    result = auth._query_txt("example.com")
    assert result == auth._TxtAnswer("available", [
        "v=spf1 include:_spf.google.com ~all",
        "google-site-verification=quoted-value",
        "split-record=first;second",
    ])
    assert auth._spf(result)["status"] == "present"
    assert isinstance(captured["command"], list)
    assert captured["shell"] is False
    assert captured["timeout"] == auth._POWERSHELL_TIMEOUT_SECONDS
    assert captured["env"]["PHISHGUARD_DNS_QUERY_NAME"] == "example.com"
    assert "Resolve-DnsName" in captured["command"][-1]


def test_windows_resolver_timeout_and_missing_command_are_unavailable(monkeypatch):
    monkeypatch.setattr(auth.sys, "platform", "win32")

    def timed_out(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("powershell.exe", auth._POWERSHELL_TIMEOUT_SECONDS)

    monkeypatch.setattr(auth.subprocess, "run", timed_out)
    assert auth._query_txt("example.com") == auth._TxtAnswer("unavailable", [])

    def missing(*_args, **_kwargs):
        raise FileNotFoundError("powershell.exe")

    monkeypatch.setattr(auth.subprocess, "run", missing)
    assert auth._query_txt("example.com") == auth._TxtAnswer("unavailable", [])


def test_windows_resolver_distinguishes_no_txt_answer_from_lookup_failure(monkeypatch):
    monkeypatch.setattr(auth.sys, "platform", "win32")
    monkeypatch.setattr(
        auth.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"status": "missing", "records": []}),
        ),
    )
    assert auth._query_txt("example.com") == auth._TxtAnswer("missing", [])


@pytest.mark.parametrize(
    "stdout,returncode",
    [
        ("not-json", 0),
        (json.dumps({"status": "available", "records": [{"Type": "TXT", "Strings": [2]}]}), 0),
        (json.dumps({"status": "missing", "records": []}), 1),
    ],
)
def test_windows_resolver_malformed_or_nonzero_results_are_unavailable(monkeypatch, stdout, returncode):
    monkeypatch.setattr(auth.sys, "platform", "win32")
    monkeypatch.setattr(
        auth.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=returncode, stdout=stdout),
    )
    assert auth._query_txt("example.com") == auth._TxtAnswer("unavailable", [])


def test_non_windows_keeps_dnspython_txt_lookup(monkeypatch):
    import dns.resolver

    monkeypatch.setattr(auth.sys, "platform", "linux")
    calls = []

    class FakeResolver:
        def __init__(self, configure):
            assert configure is True
            self.timeout = None
            self.lifetime = None

        def resolve(self, name, record_type, lifetime):
            calls.append((name, record_type, lifetime, self.timeout, self.lifetime))
            return [SimpleNamespace(strings=[b"v=spf1 ", b"-all"])]

    monkeypatch.setattr(dns.resolver, "Resolver", FakeResolver)
    monkeypatch.setattr(auth.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("Windows fallback must not run"))
    assert auth._query_txt("example.com") == auth._TxtAnswer("available", ["v=spf1 -all"])
    assert calls == [("example.com", "TXT", auth.DNS_TIMEOUT_SECONDS, auth.DNS_TIMEOUT_SECONDS, auth.DNS_TIMEOUT_SECONDS)]


def test_non_windows_dnspython_preserves_no_answer_and_resolver_failure(monkeypatch):
    import dns.resolver

    monkeypatch.setattr(auth.sys, "platform", "linux")

    class NoAnswerResolver:
        def __init__(self, configure):
            pass

        def resolve(self, *_args, **_kwargs):
            raise dns.resolver.NoAnswer

    monkeypatch.setattr(dns.resolver, "Resolver", NoAnswerResolver)
    assert auth._query_txt("example.com") == auth._TxtAnswer("missing", [])

    class FailedResolver:
        def __init__(self, configure):
            raise dns.resolver.NoNameservers

    monkeypatch.setattr(dns.resolver, "Resolver", FailedResolver)
    assert auth._query_txt("example.com") == auth._TxtAnswer("unavailable", [])


def test_spf_and_dmarc_presence_missing_misconfiguration_and_unavailable():
    assert auth._spf(auth._TxtAnswer("missing", []))["status"] == "missing"
    assert auth._spf(auth._TxtAnswer("unavailable", []))["status"] == "unavailable"
    assert auth._spf(auth._TxtAnswer("available", ["v=spf1 -all", "v=spf1 ~all"]))["status"] == "misconfigured"
    assert auth._spf(auth._TxtAnswer("available", ["v=spf1 include:mail.example -all"]))["status"] == "present"
    assert auth._dmarc(auth._TxtAnswer("missing", []))["status"] == "missing"
    assert auth._dmarc(auth._TxtAnswer("unavailable", []))["status"] == "unavailable"
    assert auth._dmarc(auth._TxtAnswer("available", ["v=DMARC1; p=reject; p=none"]))["status"] == "misconfigured"
    assert auth._dmarc(auth._TxtAnswer("available", ["v=DMARC1; p=quarantine"]))["status"] == "present"


def test_dkim_is_scoped_to_user_supplied_selector_and_message_auth_is_unverified(monkeypatch):
    queried = []

    def query(name):
        queried.append(name)
        if name.startswith("_dmarc"):
            return auth._TxtAnswer("available", ["v=DMARC1; p=reject"])
        if name.startswith("google._domainkey"):
            return auth._TxtAnswer("available", ["v=DKIM1; k=rsa; p=publickey"])
        return auth._TxtAnswer("missing", [])

    monkeypatch.setattr(auth, "_query_txt", query)
    result = run(auth.inspect_email_authentication("example.com", ["google", "notpublished"]))
    assert queried == ["example.com", "_dmarc.example.com", "google._domainkey.example.com", "notpublished._domainkey.example.com"]
    assert [item["status"] for item in result["dkim"]] == ["present", "missing"]
    assert result["message_authentication"]["status"] == "not_verified"


def test_dkim_selector_omission_is_indeterminate_not_missing(monkeypatch):
    monkeypatch.setattr(auth, "_query_txt", lambda _name: auth._TxtAnswer("available", []))
    result = run(auth.inspect_email_authentication("example.com", []))
    assert result["dkim"] == []
    assert result["dkim_status"] == "selector_required"


def test_api_exposes_email_dns_checks_and_rejects_invalid_domains(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")

    async def fake_inspection(domain, selectors):
        return {"domain": domain, "selectors": selectors}

    monkeypatch.setattr(api_module, "inspect_email_authentication", fake_inspection)
    client = TestClient(create_app(artifact=None))
    response = client.post("/email-authentication", json={"domain": "Example.com", "selectors": ["google"]})
    assert response.status_code == 200
    assert response.json() == {"domain": "example.com", "selectors": ["google"]}
    assert client.post("/email-authentication", json={"domain": "https://example.com"}).status_code == 422
