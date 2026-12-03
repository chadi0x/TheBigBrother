"""Native VX.2 plugin: technology fingerprint.

Detects servers, frameworks, CMS, JS stacks and CDNs from headers, cookies and
page artifacts. Read-only.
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

PATTERNS = (
    ("WordPress", r"/wp-content/|/wp-includes/|wp-json"),
    ("Drupal", r"sites/default/|Drupal\.settings|/core/misc/drupal"),
    ("Joomla", r"/media/system/js/|com_content"),
    ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
    ("Magento", r"/static/version\d+/|Magento"),
    ("React", r"__REACT_DEVTOOLS|data-reactroot|react-dom"),
    ("Next.js", r"__NEXT_DATA__|/_next/static/"),
    ("Vue", r"__VUE__|data-v-[a-f0-9]{8}"),
    ("Angular", r"ng-version=|ng-app"),
    ("Laravel", r"laravel_session|XSRF-TOKEN"),
    ("Django", r"csrftoken|__admin__"),
    ("Ruby on Rails", r"csrf-token|_rails_session"),
    ("ASP.NET", r"__VIEWSTATE|ASP\.NET_SessionId"),
    ("Cloudflare", r"cloudflare|__cf_bm|cf-ray"),
    ("Fastly", r"fastly|x-served-by"),
    ("Akamai", r"akamai|x-akamai"),
    ("Nginx", r"nginx"),
    ("Apache", r"apache"),
    ("Vercel", r"vercel|x-vercel"),
    ("Netlify", r"netlify"),
)


class TechFingerprintTool:
    spec = ToolSpec(
        id="tech_fingerprint",
        name="Technology Fingerprint",
        pack="web",
        description="Detect servers, frameworks, CMS, JS stacks and CDNs from headers, cookies and page artifacts.",
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN",
                placeholder="https://example.com",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "fingerprint", "technology", "passive", "keyless"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live HTTP response"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        response = await asyncio.to_thread(ctx.http.get, target, timeout=15.0)
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        haystack = " ".join(
            [
                response.text[:200000],
                " ".join(headers.values()),
                headers.get("set-cookie", ""),
            ]
        ).lower()
        technologies: List[Dict[str, str]] = []
        for name, pattern in PATTERNS:
            match = re.search(pattern, haystack, re.I)
            if match:
                technologies.append({"name": name, "evidence": match.group(0)[:120]})
        for header, label in (("server", "Server"), ("x-powered-by", "X-Powered-By"), ("via", "Via"), ("x-generator", "Generator")):
            if headers.get(header):
                technologies.append({"name": label, "evidence": headers[header][:160]})
        findings: List[Finding] = []
        if technologies:
            findings.append(
                Finding(
                    severity="info",
                    title="Technology fingerprint",
                    detail=", ".join(sorted({item["name"] for item in technologies})),
                    recommendation="Review versions and remove unnecessary technology disclosure.",
                    tags=["web", "fingerprint"],
                    confidence=0.8,
                )
            )
        if headers.get("server") and re.search(r"\d+\.\d+", headers["server"]):
            findings.append(
                Finding(
                    severity="low",
                    title="Server version disclosed",
                    detail=headers["server"][:160],
                    recommendation="Suppress detailed server version headers at the edge.",
                    tags=["web", "disclosure"],
                    confidence=0.8,
                )
            )
        if not findings:
            findings.append(Finding(severity="info", title="No technology fingerprint identified", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(8 if headers.get("server") and re.search(r"\d+\.\d+", headers["server"]) else 0, confidence=0.8),
            summary=f"Technology fingerprint for {urlsplit(target).hostname}: {len({item['name'] for item in technologies})} signal(s).",
            findings=findings,
            data={"status": response.status, "technologies": technologies, "headers": {k: v for k, v in headers.items() if k in ("server", "x-powered-by", "via", "x-generator", "content-type")}},
            sources=[{"name": "Live HTTP response", "url": target, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = TechFingerprintTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
