"""Native VX.2 plugin: JavaScript reconnaissance.

Fetches the page and its same-page scripts, then extracts API endpoints,
source maps and secret-shaped strings. Secrets are masked in the output; the
finding tells you where to look without dumping the credential into a report.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

SCRIPT_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
SOURCE_MAP_RE = re.compile(r"""sourceMappingURL=([^\s*]+)""", re.I)
ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|rest|internal|admin|auth|oauth|debug)[^"'`\s]*)["'`]""",
    re.I,
)
FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete)|\.open)\(\s*["'`]([^"'`]+)["'`]""", re.I)
SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
GENERIC_SECRET_RE = re.compile(
    r"""(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']([^"']{8,})["']""",
    re.I,
)
SENSITIVE_ENDPOINT_RE = re.compile(r"(admin|internal|debug|actuator|swagger|graphql|token|auth)", re.I)


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _mask(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "…"
    return value[:4] + "…" + value[-4:]


def _extract_endpoints(text: str) -> List[str]:
    found = set()
    for match in ENDPOINT_RE.findall(text):
        found.add(match.split("?")[0][:300])
    for match in FETCH_RE.findall(text):
        value = match.strip()
        if value.startswith("/") or value.startswith("http"):
            found.add(value.split("?")[0][:300])
    return sorted(found)


def _extract_secrets(text: str) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.findall(text):
            found.setdefault(name, [])
            if match not in found[name]:
                found[name].append(match)
    for match in GENERIC_SECRET_RE.findall(text):
        if len(match) >= 8 and not match.lower().startswith(("http", "function", "undefined")):
            found.setdefault("generic_assignment", [])
            if match not in found["generic_assignment"]:
                found["generic_assignment"].append(match)
    return found


class JsReconTool:
    spec = ToolSpec(
        id="js_recon",
        name="JavaScript Recon",
        pack="web",
        description=(
            "Fetch the page and its scripts, extract API endpoints and source "
            "maps, and detect secret-shaped strings (masked in the output)."
        ),
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN",
                placeholder="https://example.com",
                hint="Scheme optional; https is assumed.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "javascript", "secrets", "endpoints", "appsec", "passive"],
        cache_ttl=600,
        timeout_seconds=90.0,
        sample="https://example.com",
        sources=["Live page + same-page scripts"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = _base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid URL or domain.",
                risk=make_risk(0),
            )

        page = await asyncio.to_thread(ctx.http.get, base, timeout=15.0)
        if page.status != 200:
            return ResultEnvelope(
                tool=self.spec.id,
                target=base,
                status="degraded",
                summary=f"Could not fetch {base} (HTTP {page.status}).",
                data={"base": base},
            )

        script_urls = []
        for match in SCRIPT_RE.findall(page.text):
            url = urljoin(base + "/", match)
            if urlsplit(url).hostname == urlsplit(base).hostname and url not in script_urls:
                script_urls.append(url)
        script_urls = script_urls[:12]

        script_responses = await asyncio.gather(
            *[asyncio.to_thread(ctx.http.get, url, timeout=15.0) for url in script_urls]
        )
        all_text = page.text
        scripts = []
        source_maps = set()
        for url, response in zip(script_urls, script_responses):
            if response.status != 200:
                scripts.append({"url": url, "status": response.status, "bytes": 0})
                continue
            all_text += "\n" + response.text
            maps = SOURCE_MAP_RE.findall(response.text)
            for map_path in maps:
                source_maps.add(urljoin(url, map_path))
            scripts.append({"url": url, "status": response.status, "bytes": len(response.body)})

        endpoints = _extract_endpoints(all_text)
        secrets = _extract_secrets(all_text)
        sensitive_endpoints = [value for value in endpoints if SENSITIVE_ENDPOINT_RE.search(value)]

        findings: List[Finding] = []
        score = 0
        if secrets:
            score += min(45, 15 + len(secrets) * 5)
            findings.append(
                Finding(
                    severity="high",
                    title="Secret-shaped strings in client-side JavaScript",
                    detail="Potential credentials were found in shipped scripts: "
                    + ", ".join(sorted(secrets.keys()))
                    + ". Values are masked in this result.",
                    recommendation="Move secrets server-side, rotate exposed keys and add a pre-commit secret scanner.",
                    tags=["javascript", "secrets"],
                    confidence=0.65,
                )
            )
        if source_maps:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="Source maps exposed",
                    detail=f"{len(source_maps)} sourceMappingURL reference(s) are reachable.",
                    recommendation="Remove production source maps or restrict them to authenticated builds.",
                    tags=["javascript", "source-map"],
                    confidence=0.8,
                )
            )
        if sensitive_endpoints:
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="Sensitive-looking API endpoints",
                    detail="Client code references: " + ", ".join(sensitive_endpoints[:10]),
                    recommendation="Review each endpoint for authentication and authorization.",
                    tags=["javascript", "api"],
                    confidence=0.7,
                )
            )
        if not scripts:
            findings.append(
                Finding(
                    severity="info",
                    title="No same-origin scripts found",
                    detail="The page did not reference same-origin script files.",
                    confidence=0.5,
                )
            )

        masked_secrets = {
            name: [_mask(value) for value in values[:20]]
            for name, values in secrets.items()
        }
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.75),
            summary=(
                f"JavaScript recon for {base}: {len(scripts)} script(s), "
                f"{len(endpoints)} endpoint(s), {len(secrets)} secret pattern(s), "
                f"{len(source_maps)} source map(s)."
            ),
            findings=findings,
            data={
                "base": base,
                "scripts": scripts,
                "endpoints": endpoints[:200],
                "sensitive_endpoints": sensitive_endpoints[:50],
                "secrets": masked_secrets,
                "source_maps": sorted(source_maps)[:50],
            },
            sources=[{"name": "Live page + scripts", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = JsReconTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
