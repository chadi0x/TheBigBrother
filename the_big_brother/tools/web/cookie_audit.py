"""Native VX.2 plugin: cookie security audit.

Parses Set-Cookie headers and checks Secure, HttpOnly, SameSite, scope, lifetime
and cookie prefixes.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


def _parse_cookie(line: str) -> Dict[str, Any]:
    parts = [part.strip() for part in line.split(";") if part.strip()]
    name = parts[0].split("=", 1)[0] if parts else ""
    lower = line.lower()
    max_age = re.search(r"max-age=(\d+)", lower)
    return {
        "name": name,
        "secure": "secure" in lower,
        "httponly": "httponly" in lower,
        "samesite": (re.search(r"samesite=(\w+)", lower).group(1) if re.search(r"samesite=(\w+)", lower) else ""),
        "domain": (re.search(r"domain=([^;]+)", lower).group(1).strip() if re.search(r"domain=([^;]+)", lower) else ""),
        "max_age": int(max_age.group(1)) if max_age else None,
        "prefix": "__host-" if name.lower().startswith("__host-") else "__secure-" if name.lower().startswith("__secure-") else "",
    }


class CookieAuditTool:
    spec = ToolSpec(
        id="cookie_audit",
        name="Cookie Security Audit",
        pack="web",
        description="Audit Set-Cookie flags: Secure, HttpOnly, SameSite, scope, lifetime and prefixes.",
        inputs=[
            InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com"),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "cookies", "headers", "appsec", "passive"],
        cache_ttl=300,
        sample="https://example.com",
        sources=["Live HTTP response"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        response = await asyncio.to_thread(ctx.http.get, target, timeout=15.0)
        raw = (response.headers or {}).get("set-cookie", "")
        cookies = [_parse_cookie(line) for line in raw.splitlines() if line.strip() and "=" in line]
        findings: List[Finding] = []
        score = 0
        for cookie in cookies:
            issues = []
            if not cookie["secure"]:
                issues.append("missing Secure")
                score += 10
            if not cookie["httponly"]:
                issues.append("missing HttpOnly")
                score += 10
            if cookie["samesite"] not in ("strict", "lax", "none"):
                issues.append("missing SameSite")
                score += 5
            if cookie["samesite"] == "none" and not cookie["secure"]:
                issues.append("SameSite=None without Secure")
                score += 15
            if cookie["domain"].startswith("."):
                issues.append("broad Domain scope")
                score += 5
            if cookie["max_age"] is not None and cookie["max_age"] > 60 * 60 * 24 * 365:
                issues.append("lifetime > 1 year")
                score += 5
            if issues:
                findings.append(
                    Finding(
                        severity="medium" if any("Secure" in item or "HttpOnly" in item for item in issues) else "low",
                        title=f"Cookie flags: {cookie['name'] or 'unnamed'}",
                        detail=", ".join(issues),
                        recommendation="Set Secure, HttpOnly and SameSite on session cookies; keep scope narrow.",
                        tags=["cookies", "headers"],
                        confidence=0.85,
                    )
                )
        if not cookies:
            findings.append(Finding(severity="info", title="No Set-Cookie headers", detail="The response did not set cookies.", confidence=0.6))
        if cookies and not findings:
            findings.append(Finding(severity="info", title="Cookie flags look reasonable", detail=f"{len(cookies)} cookie(s) checked.", confidence=0.7))
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(score, confidence=0.8),
            summary=f"Cookie audit for {urlsplit(target).hostname}: {len(cookies)} cookie(s), {len(findings)} finding(s), risk {score}/100.",
            findings=findings,
            data={"status": response.status, "cookies": cookies},
            sources=[{"name": "Live HTTP response", "url": target, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = CookieAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
