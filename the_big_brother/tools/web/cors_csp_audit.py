"""Native VX.2 plugin: CORS and CSP audit.

Sends a controlled Origin header, inspects CORS policy, and parses the
Content-Security-Policy for common bypass patterns. Read-only.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

EVIL_ORIGIN = "https://evil.example"


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _csp_directives(value: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for part in value.split(";"):
        bits = part.strip().split()
        if not bits:
            continue
        directives[bits[0].lower()] = bits[1:]
    return directives


class CorsCspAuditTool:
    spec = ToolSpec(
        id="cors_csp_audit",
        name="CORS & CSP Audit",
        pack="web",
        description=(
            "Send a controlled Origin header, inspect CORS policy, and parse CSP "
            "for wildcard, unsafe-inline/eval and missing-default-src patterns."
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
        tags=["web", "cors", "csp", "headers", "appsec", "passive"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live HTTP response"],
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

        response = await asyncio.to_thread(
            ctx.http.get,
            base,
            headers={"Origin": EVIL_ORIGIN},
            timeout=15.0,
        )
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        allow_origin = headers.get("access-control-allow-origin", "")
        allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
        allow_methods = headers.get("access-control-allow-methods", "")
        csp = headers.get("content-security-policy", "")
        csp_ro = headers.get("content-security-policy-report-only", "")

        findings: List[Finding] = []
        score = 0
        cors = {
            "allow_origin": allow_origin,
            "allow_credentials": allow_credentials,
            "allow_methods": allow_methods,
        }

        if allow_origin == "*" and allow_credentials:
            score += 80
            findings.append(
                Finding(
                    severity="critical",
                    title="CORS wildcard with credentials",
                    detail="Access-Control-Allow-Origin is * while credentials are allowed.",
                    recommendation="Never combine a wildcard origin with credentials; use an explicit allowlist.",
                    tags=["cors", "critical"],
                    confidence=0.95,
                )
            )
        elif allow_origin == "*":
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="CORS allows any origin",
                    detail="Access-Control-Allow-Origin is *.",
                    recommendation="Restrict origins to the applications that need access.",
                    tags=["cors"],
                    confidence=0.8,
                )
            )
        elif allow_origin == EVIL_ORIGIN:
            score += 50
            findings.append(
                Finding(
                    severity="high",
                    title="CORS reflects an arbitrary Origin",
                    detail=f"The server reflected {EVIL_ORIGIN} in Access-Control-Allow-Origin.",
                    recommendation="Validate the Origin against an explicit allowlist.",
                    tags=["cors"],
                    confidence=0.9,
                )
            )
        elif allow_origin == "null":
            score += 25
            findings.append(
                Finding(
                    severity="medium",
                    title="CORS allows the null origin",
                    detail="Access-Control-Allow-Origin is null.",
                    recommendation="Do not trust null origins; use an explicit allowlist.",
                    tags=["cors"],
                    confidence=0.85,
                )
            )

        if allow_methods.strip() == "*":
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="CORS allows every method",
                    detail="Access-Control-Allow-Methods is *.",
                    recommendation="List only the methods the application needs.",
                    tags=["cors"],
                    confidence=0.8,
                )
            )

        if not csp and not csp_ro:
            score += 25
            findings.append(
                Finding(
                    severity="medium",
                    title="No Content-Security-Policy",
                    detail="The response has no CSP or CSP-Report-Only header.",
                    recommendation="Deploy a restrictive CSP starting with default-src 'self'.",
                    tags=["csp"],
                    confidence=0.9,
                )
            )
        else:
            policy = csp or csp_ro
            directives = _csp_directives(policy)
            policy_lower = policy.lower()
            if "*" in policy_lower and re_wildcard_source(directives):
                score += 45
                findings.append(
                    Finding(
                        severity="high",
                        title="CSP allows wildcard sources",
                        detail="A CSP directive contains *.",
                        recommendation="Replace wildcard sources with explicit hosts or nonces.",
                        tags=["csp"],
                        confidence=0.9,
                    )
                )
            if "'unsafe-inline'" in policy_lower:
                score += 20
                findings.append(
                    Finding(
                        severity="medium",
                        title="CSP allows unsafe-inline",
                        detail="Inline scripts/styles are allowed, weakening XSS protection.",
                        recommendation="Use nonces or hashes instead of 'unsafe-inline'.",
                        tags=["csp"],
                        confidence=0.9,
                    )
                )
            if "'unsafe-eval'" in policy_lower:
                score += 20
                findings.append(
                    Finding(
                        severity="medium",
                        title="CSP allows unsafe-eval",
                        detail="eval() and similar dynamic code paths are permitted.",
                        recommendation="Remove 'unsafe-eval' and refactor the code that needs it.",
                        tags=["csp"],
                        confidence=0.9,
                    )
                )
            if "default-src" not in directives:
                score += 10
                findings.append(
                    Finding(
                        severity="low",
                        title="CSP has no default-src",
                        detail="Directives without an explicit fallback are less predictable.",
                        recommendation="Add default-src 'self' as the baseline.",
                        tags=["csp"],
                        confidence=0.8,
                    )
                )
            if csp_ro and not csp:
                score += 5
                findings.append(
                    Finding(
                        severity="low",
                        title="CSP is report-only",
                        detail="The policy does not block; it only reports violations.",
                        recommendation="Move to an enforcing Content-Security-Policy after tuning.",
                        tags=["csp"],
                        confidence=0.8,
                    )
                )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No CORS or CSP weaknesses detected",
                    detail="The tested response did not expose the common patterns checked here.",
                    confidence=0.5,
                )
            )

        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.85),
            summary=f"CORS/CSP audit for {base}: {len(findings)} finding(s), risk {score}/100.",
            findings=findings,
            data={
                "base": base,
                "cors": cors,
                "csp": csp,
                "csp_report_only": csp_ro,
                "directives": _csp_directives(csp or csp_ro),
            },
            sources=[{"name": "Live HTTP response", "url": base, "status": "ok"}],
        ).sort_findings()


def re_wildcard_source(directives: Dict[str, List[str]]) -> bool:
    return any("*" in values for values in directives.values())


_TOOL = CorsCspAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
