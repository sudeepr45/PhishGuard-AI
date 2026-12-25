"""Domain DNS authentication policy inspection (not message authentication)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

DNS_TIMEOUT_SECONDS = 2.5
MAX_SELECTORS = 10
_SELECTOR = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
_POWERSHELL_TIMEOUT_SECONDS = DNS_TIMEOUT_SECONDS

_WINDOWS_TXT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
    $answer = @(Resolve-DnsName -Name $env:PHISHGUARD_DNS_QUERY_NAME -Type TXT -ErrorAction Stop)
    if ($answer.Count -eq 0) {
        [pscustomobject]@{ status = 'missing'; records = @() } | ConvertTo-Json -Compress -Depth 5
    } else {
        # Preserve the native Type value (Resolve-DnsName uses the string TXT)
        # and Strings array so Python can parse both normal and split TXT RRs.
        [pscustomobject]@{ status = 'available'; records = $answer } | ConvertTo-Json -Compress -Depth 8
    }
} catch {
    $message = [string]$_.Exception.Message
    if ($message -match '(?i)NXDOMAIN|DNS_ERROR_RCODE_NAME_ERROR|DNS_INFO_NO_RECORDS|no records matching query|DNS name does not exist|DNS name not found') {
        [pscustomobject]@{ status = 'missing'; records = @() } | ConvertTo-Json -Compress -Depth 5
    } else {
        [pscustomobject]@{ status = 'unavailable'; records = @() } | ConvertTo-Json -Compress -Depth 5
    }
}
""".strip()


@dataclass
class _TxtAnswer:
    status: str
    values: list[str]


def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if len(candidate) > 246 or not candidate or "." not in candidate or any(
        not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in candidate.split(".")
    ):
        raise ValueError("Enter a valid domain name.")
    return candidate


def normalize_selectors(values: list[str]) -> list[str]:
    if len(values) > MAX_SELECTORS:
        raise ValueError(f"Check no more than {MAX_SELECTORS} DKIM selectors at once.")
    result = []
    for value in values:
        selector = value.strip()
        if selector and not _SELECTOR.fullmatch(selector):
            raise ValueError("DKIM selectors may contain letters, digits, hyphens, and underscores.")
        if selector and selector.lower() not in {item.lower() for item in result}:
            result.append(selector)
    return result


def _query_txt(name: str) -> _TxtAnswer:
    if sys.platform == "win32":
        return _query_txt_windows(name)
    return _query_txt_dnspython(name)


def _query_txt_windows(name: str) -> _TxtAnswer:
    """Use Windows DNS APIs through Resolve-DnsName without invoking a shell."""
    command = [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        _WINDOWS_TXT_SCRIPT,
    ]
    environment = os.environ.copy()
    environment["PHISHGUARD_DNS_QUERY_NAME"] = name
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=environment,
            timeout=_POWERSHELL_TIMEOUT_SECONDS,
            check=False,
            shell=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return _TxtAnswer("unavailable", [])
    if result.returncode != 0:
        return _TxtAnswer("unavailable", [])
    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        return _TxtAnswer("unavailable", [])
    if not isinstance(payload, dict) or payload.get("status") not in {"available", "missing", "unavailable"}:
        return _TxtAnswer("unavailable", [])
    status = payload["status"]
    if status != "available":
        return _TxtAnswer(status, [])
    records = payload.get("records")
    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list):
        return _TxtAnswer("unavailable", [])
    values: list[str] = []
    for record in records:
        if not isinstance(record, dict):
            return _TxtAnswer("unavailable", [])
        record_type = record.get("Type", record.get("type"))
        if not isinstance(record_type, (str, int)) or isinstance(record_type, bool):
            return _TxtAnswer("unavailable", [])
        if str(record_type).upper() not in {"TXT", "16"}:
            continue
        pieces = record.get("Strings", record.get("strings"))
        if isinstance(pieces, str):
            pieces = [pieces]
        if not isinstance(pieces, list) or not pieces or not all(isinstance(piece, str) for piece in pieces):
            return _TxtAnswer("unavailable", [])
        # A TXT resource record can contain multiple character strings. They
        # form one policy value and must be concatenated without added spaces.
        values.append("".join(pieces))
    if not values:
        return _TxtAnswer("missing", [])
    return _TxtAnswer("available", values)


def _query_txt_dnspython(name: str) -> _TxtAnswer:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return _TxtAnswer("unavailable", [])
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = DNS_TIMEOUT_SECONDS
        resolver.lifetime = DNS_TIMEOUT_SECONDS
        answers = resolver.resolve(name, "TXT", lifetime=DNS_TIMEOUT_SECONDS)
        values = [b"".join(item).decode("utf-8", "replace") for item in (answer.strings for answer in answers)]
        return _TxtAnswer("available", values)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return _TxtAnswer("missing", [])
    except (dns.exception.DNSException, OSError):
        return _TxtAnswer("unavailable", [])


def _spf(answer: _TxtAnswer) -> dict:
    records = [value for value in answer.values if re.match(r"(?i)^v=spf1(?:\s|$)", value.strip())]
    if answer.status == "unavailable":
        return {"status": "unavailable", "records": [], "explanation": "DNS did not return a usable answer; SPF status is unknown."}
    if not records:
        return {"status": "missing", "records": [], "explanation": "No SPF TXT policy was found at this domain."}
    if len(records) != 1:
        return {"status": "misconfigured", "records": records, "explanation": "More than one SPF policy was returned; a domain should publish one SPF record."}
    tokens = records[0].split()
    if tokens[0].lower() != "v=spf1" or len(tokens) < 2 or tokens[-1] not in {"-all", "~all", "+all", "?all"}:
        return {"status": "misconfigured", "records": records, "explanation": "The SPF policy is missing a recognizable terminal all mechanism or has invalid syntax."}
    return {"status": "present", "records": records, "explanation": "An SPF policy is published. DNS presence does not show whether a particular message passed SPF."}


def _dmarc(answer: _TxtAnswer) -> dict:
    records = [value for value in answer.values if re.match(r"(?i)^v=dmarc1(?:[;\s]|$)", value.strip())]
    if answer.status == "unavailable":
        return {"status": "unavailable", "records": [], "explanation": "DNS did not return a usable answer; DMARC status is unknown."}
    if not records:
        return {"status": "missing", "records": [], "explanation": "No DMARC TXT policy was found at _dmarc for this domain."}
    if len(records) != 1:
        return {"status": "misconfigured", "records": records, "explanation": "More than one DMARC policy was returned."}
    tags = {}
    for tag in records[0].split(";"):
        key, separator, value = tag.strip().partition("=")
        if separator and key:
            if key.lower() in tags:
                return {"status": "misconfigured", "records": records, "explanation": "The DMARC policy repeats a tag."}
            tags[key.lower()] = value.strip()
    if tags.get("v", "").lower() != "dmarc1" or tags.get("p", "").lower() not in {"none", "quarantine", "reject"}:
        return {"status": "misconfigured", "records": records, "explanation": "The DMARC policy must start with v=DMARC1 and include a valid p= policy."}
    return {"status": "present", "records": records, "explanation": "A DMARC policy is published. DNS presence does not show whether a particular message passed DMARC."}


def _inspect(domain: str, selectors: list[str]) -> dict:
    root = _query_txt(domain)
    dmarc = _query_txt(f"_dmarc.{domain}")
    dkim = []
    for selector in selectors:
        answer = _query_txt(f"{selector}._domainkey.{domain}")
        records = [value for value in answer.values if value.strip().lower().startswith("v=dkim1") or "p=" in value.lower()]
        if answer.status == "unavailable":
            dkim.append({"selector": selector, "status": "unavailable", "records": [], "explanation": "DNS lookup failed; this selector's DKIM status is unknown."})
        elif not records:
            dkim.append({"selector": selector, "status": "missing", "records": [], "explanation": "No DKIM key record was found for this supplied selector."})
        elif any("p=" not in record.lower() for record in records):
            dkim.append({"selector": selector, "status": "misconfigured", "records": records, "explanation": "The DKIM record does not contain a public-key p= tag."})
        else:
            dkim.append({"selector": selector, "status": "present", "records": records, "explanation": "A DKIM key record is published for this selector; this does not prove a message signature passed."})
    return {
        "domain": domain,
        "spf": _spf(root),
        "dkim": dkim,
        "dkim_status": "selector_required" if not selectors else "checked_selectors",
        "dmarc": _dmarc(dmarc),
        "message_authentication": {
            "status": "not_verified",
            "explanation": "A domain DNS policy does not authenticate a specific message. Pasted Authentication-Results headers are untrusted and are not treated as receiving-server evidence.",
        },
        "limitations": [
            "DKIM keys are published per selector. DNS has no standard way to enumerate every selector; supply the s= value from the message's DKIM-Signature header.",
            "DNS record presence does not prove that a particular message passed SPF, DKIM, or DMARC.",
            "A DNS timeout or resolver failure is reported as unavailable, never as a failed or missing policy.",
        ],
    }


async def inspect_email_authentication(domain: str, selectors: list[str]) -> dict:
    normalized_domain = normalize_domain(domain)
    normalized_selectors = normalize_selectors(selectors)
    if any(len(f"{selector}._domainkey.{normalized_domain}") > 253 for selector in normalized_selectors):
        raise ValueError("The domain and DKIM selector are too long for a DNS name.")
    try:
        return await asyncio.wait_for(asyncio.to_thread(_inspect, normalized_domain, normalized_selectors), timeout=(DNS_TIMEOUT_SECONDS * (2 + len(normalized_selectors)) + 1))
    except asyncio.TimeoutError:
        return {
            "domain": normalized_domain,
            "spf": {"status": "unavailable", "records": [], "explanation": "DNS lookup timed out; SPF status is unknown."},
            "dkim": [{"selector": selector, "status": "unavailable", "records": [], "explanation": "DNS lookup timed out; DKIM status is unknown."} for selector in normalized_selectors],
            "dkim_status": "selector_required" if not normalized_selectors else "checked_selectors",
            "dmarc": {"status": "unavailable", "records": [], "explanation": "DNS lookup timed out; DMARC status is unknown."},
            "message_authentication": {"status": "not_verified", "explanation": "No message-level authentication has been verified."},
            "limitations": ["A DNS timeout is unavailable, not a failed authentication result."],
        }
