"""DNS-over-HTTPS helpers built on the shared HTTP client.

Tools should use these helpers instead of ``socket``/``dnspython`` so every
query goes through the same timeout, size limit and egress policy.
"""
from __future__ import annotations

import urllib.parse
from typing import Any, Dict, List, Optional

from .http import HTTPClient

DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


def doh_json(
    http: HTTPClient,
    name: str,
    rtype: str,
    *,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    last_error = ""
    for endpoint in DOH_ENDPOINTS:
        if endpoint.endswith("/resolve"):
            query = urllib.parse.urlencode({"name": name, "type": rtype})
            url = f"{endpoint}?{query}"
        else:
            query = urllib.parse.urlencode(
                {"name": name, "type": rtype, "ct": "application/dns-json"}
            )
            url = f"{endpoint}?{query}"
        try:
            response = http.get(
                url,
                headers={"Accept": "application/dns-json", "User-Agent": "TheBigBrother-VX2/11.0"},
                timeout=timeout,
            )
        except Exception as exc:  # noqa: BLE001 - fall through to the next resolver
            last_error = f"{type(exc).__name__}: {exc}"
            continue
        if response.status == 200 and isinstance(response.json, dict):
            data = dict(response.json)
            data["_resolver"] = endpoint
            return data
        last_error = response.error or f"HTTP {response.status}"
    return {"Status": -1, "Answer": [], "_error": last_error}


def doh_answers(http: HTTPClient, name: str, rtype: str, *, timeout: float = 5.0) -> List[str]:
    data = doh_json(http, name, rtype, timeout=timeout)
    values: List[str] = []
    for answer in data.get("Answer", []) or []:
        value = str(answer.get("data", "")).strip().strip('"')
        if value and value not in values:
            values.append(value)
    return values


def doh_txt(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return [value.strip('"') for value in doh_answers(http, name, "TXT", timeout=timeout)]


def doh_mx(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return doh_answers(http, name, "MX", timeout=timeout)


def doh_ns(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return doh_answers(http, name, "NS", timeout=timeout)


def doh_cname(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return doh_answers(http, name, "CNAME", timeout=timeout)


def doh_caa(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return doh_answers(http, name, "CAA", timeout=timeout)


def doh_a(http: HTTPClient, name: str, *, timeout: float = 5.0) -> List[str]:
    return doh_answers(http, name, "A", timeout=timeout)


def first_txt(http: HTTPClient, name: str, prefix: str = "", *, timeout: float = 5.0) -> Optional[str]:
    for value in doh_txt(http, name, timeout=timeout):
        if not prefix or value.lower().startswith(prefix.lower()):
            return value
    return None
