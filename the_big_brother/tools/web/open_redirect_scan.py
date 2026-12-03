"""Native VX.2 plugin: open redirect scan.

Tests common redirect parameters with an external canary and reports reflected
redirects.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import quote, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

PARAMS = ("next", "url", "redirect", "return", "continue", "dest", "target", "r")
CANARY = "https://evil.example/canary"


class OpenRedirectScanTool:
    spec = ToolSpec(
        id="open_redirect_scan",
        name="Open Redirect Scan",
        pack="web",
        description="Test common redirect parameters with an external canary and report reflected redirects.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="active",
        auth="none",
        risk="low",
        tags=["web", "redirect", "phishing", "active"],
        cache_ttl=300,
        sample="https://example.com",
        sources=["Live HTTP redirects"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        separator = "&" if "?" in target else "?"
        findings: List[Finding] = []
        hits: List[Dict[str, Any]] = []
        for param in PARAMS:
            url = f"{target}{separator}{param}={quote(CANARY, safe='')}"
            response = await asyncio.to_thread(ctx.http.get, url, timeout=10.0, allow_redirects=False)
            location = (response.headers or {}).get("location", "")
            if response.status in (301, 302, 303, 307, 308) and "evil.example" in location:
                hits.append({"param": param, "status": response.status, "location": location})
                findings.append(
                    Finding(
                        severity="high",
                        title=f"Open redirect via '{param}'",
                        detail=f"{url} redirected to {location}.",
                        recommendation="Validate redirect destinations against an allowlist.",
                        tags=["redirect", "phishing"],
                        confidence=0.9,
                    )
                )
        if not findings:
            findings.append(Finding(severity="info", title="No reflected open redirect", detail=f"{len(PARAMS)} parameter(s) tested.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(75 if hits else 0, confidence=0.85),
            summary=f"Open redirect scan for {urlsplit(target).hostname}: {len(hits)} reflected redirect(s).",
            findings=findings,
            data={"target": target, "hits": hits, "params_tested": list(PARAMS)},
            sources=[{"name": "Live HTTP redirects", "url": target, "status": "ok"}],
        ).sort_findings()


_TOOL = OpenRedirectScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
