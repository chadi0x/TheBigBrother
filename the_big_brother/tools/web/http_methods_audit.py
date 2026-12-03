"""Native VX.2 plugin: HTTP methods audit.

Checks OPTIONS/TRACE and advertised methods for dangerous exposure.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


class HttpMethodsAuditTool:
    spec = ToolSpec(
        id="http_methods_audit",
        name="HTTP Methods Audit",
        pack="web",
        description="Check OPTIONS/TRACE and advertised methods for dangerous HTTP exposure.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="active",
        auth="none",
        risk="low",
        tags=["web", "http", "methods", "trace", "active"],
        cache_ttl=300,
        sample="https://example.com",
        sources=["Live HTTP methods"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not target.startswith("http"):
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        options_response, trace_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.request, target, method="OPTIONS", timeout=10.0),
            asyncio.to_thread(ctx.http.request, target, method="TRACE", timeout=10.0),
        )
        allow = (options_response.headers or {}).get("allow", "")
        methods = [item.strip().upper() for item in allow.split(",") if item.strip()]
        findings = []
        score = 0
        if trace_response.status == 200:
            score += 55
            findings.append(Finding(severity="high", title="TRACE method enabled", detail="TRACE returned 200; this can enable Cross-Site Tracing.", recommendation="Disable TRACE at the web server or edge.", tags=["http", "trace"], confidence=0.9))
        dangerous = [method for method in methods if method in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
        if dangerous:
            score += 20
            findings.append(Finding(severity="medium", title="Dangerous methods advertised", detail=", ".join(dangerous), recommendation="Restrict write methods to authenticated administrative paths.", tags=["http", "methods"], confidence=0.8))
        if "*" in methods:
            score += 10
            findings.append(Finding(severity="low", title="Allow: * advertised", detail="The server advertises all methods.", confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="No dangerous HTTP methods detected", detail=f"OPTIONS={options_response.status}, TRACE={trace_response.status}.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"HTTP methods audit: OPTIONS={options_response.status}, TRACE={trace_response.status}, allow={allow or 'not advertised'}.",
            findings=findings,
            data={"target": target, "options_status": options_response.status, "trace_status": trace_response.status, "allow": allow, "methods": methods},
            sources=[{"name": "Live HTTP methods", "url": target, "status": "ok"}],
        ).sort_findings()


_TOOL = HttpMethodsAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
