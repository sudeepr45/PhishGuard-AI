"""Opt-in Google Safe Browsing URL lookup; never fetches the submitted URL."""

from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .website_inspection import InspectionBlocked, _safe_url

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
MAX_RESPONSE_BYTES = 128_000
TIMEOUT_SECONDS = 5.0


def _lookup(url: str, api_key: str) -> dict:
    query = urllib.parse.urlencode([("key", api_key), ("urls", url), ("alt", "json")])
    request = urllib.request.Request(
        f"{SAFE_BROWSING_ENDPOINT}?{query}",
        headers={"Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            return {"status": "rate_limited", "source": "Google Safe Browsing", "reason": "rate_limited"}
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "provider_error"}
    except (urllib.error.URLError, TimeoutError, OSError):
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "provider_unavailable"}
    if len(raw) > MAX_RESPONSE_BYTES:
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "invalid_response"}
    try:
        body = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "invalid_response"}
    if not isinstance(body, dict) or ("threats" in body and not isinstance(body["threats"], list)):
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "invalid_response"}
    matches = body.get("threats", [])
    if any(not isinstance(item, dict) or not isinstance(item.get("threatTypes"), list) or
           not all(isinstance(kind, str) for kind in item["threatTypes"]) for item in matches):
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "invalid_response"}
    match_types = sorted({kind for item in matches for kind in item["threatTypes"]})
    return {
        "status": "known_threat" if matches else "no_match",
        "source": "Google Safe Browsing",
        "threat_types": match_types,
        "interpretation": (
            "Google Safe Browsing returned a possible threat-list match; this is a reputation signal, not a certainty."
            if matches else "No match was returned by this lookup; that does not establish that the URL is safe."
        ),
    }


async def check_url_reputation(url: str) -> dict:
    """Check URL text with Safe Browsing after explicit user action."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "not_configured"}
    try:
        canonical, _, _ = _safe_url(url)
    except InspectionBlocked:
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "unsupported_url"}
    try:
        return await asyncio.wait_for(asyncio.to_thread(_lookup, canonical, api_key), timeout=TIMEOUT_SECONDS + 1)
    except asyncio.TimeoutError:
        return {"status": "unavailable", "source": "Google Safe Browsing", "reason": "provider_timeout"}
