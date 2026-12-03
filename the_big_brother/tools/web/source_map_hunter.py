"""Native VX.2 plugin: source map hunter.

Finds sourceMappingURL references in same-origin scripts, fetches the maps, and
reports exposed source trees and embedded source content.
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
MAP_RE = re.compile(r"""sourceMappingURL=([^\s*]+)""", re.I)


class SourceMapHunterTool:
    spec = ToolSpec(
        id="source_map_hunter",
        name="Source Map Hunter",
        pack="web",
        description="Find sourceMappingURL references in page scripts, fetch the maps and report exposed source trees.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "sourcemap", "javascript", "appsec", "passive"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live page + scripts"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        host = urlsplit(target).hostname
        if not host:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        page = await asyncio.to_thread(ctx.http.get, target, timeout=15.0)
        scripts = []
        for value in SCRIPT_RE.findall(page.text):
            url = urljoin(target, value)
            if urlsplit(url).hostname == host and url not in scripts:
                scripts.append(url)
        scripts = scripts[:12]
        responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, url, timeout=15.0) for url in scripts])
        maps: List[Dict[str, Any]] = []
        for script, response in zip(scripts, responses):
            if response.status != 200:
                continue
            for map_ref in MAP_RE.findall(response.text):
                map_url = urljoin(script, map_ref)
                if map_url in {item["url"] for item in maps}:
                    continue
                map_response = await asyncio.to_thread(ctx.http.get, map_url, timeout=15.0)
                payload = map_response.json if isinstance(map_response.json, dict) else {}
                sources = payload.get("sources") if isinstance(payload.get("sources"), list) else []
                maps.append(
                    {
                        "script": script,
                        "url": map_url,
                        "status": map_response.status,
                        "size": len(map_response.body),
                        "sources": sources[:30],
                        "source_count": len(sources),
                        "sources_content": len(payload.get("sourcesContent") or []),
                    }
                )
        findings: List[Finding] = []
        exposed = [item for item in maps if item["status"] == 200]
        if exposed:
            findings.append(
                Finding(
                    severity="medium",
                    title="Source maps are publicly accessible",
                    detail=f"{len(exposed)} map(s) returned source paths"
                    + (f"; {sum(item['source_count'] for item in exposed)} source file(s)" if any(item["source_count"] for item in exposed) else ""),
                    recommendation="Remove production source maps or restrict them to authenticated builds.",
                    tags=["sourcemap", "javascript", "exposure"],
                    confidence=0.85,
                )
            )
        if any(item["sources_content"] for item in exposed):
            findings.append(
                Finding(
                    severity="high",
                    title="Source map embeds original source content",
                    detail="sourcesContent is present in at least one map, reconstructing the source tree.",
                    recommendation="Disable sourcesContent in production maps or remove the maps.",
                    tags=["sourcemap", "source-code"],
                    confidence=0.9,
                )
            )
        if not findings:
            findings.append(Finding(severity="info", title="No exposed source maps", detail=f"{len(scripts)} script(s) checked.", confidence=0.6))
        score = 25 if exposed else 0
        if any(item["sources_content"] for item in exposed):
            score = 55
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(score, confidence=0.8),
            summary=f"Source map hunt for {host}: {len(scripts)} script(s), {len(exposed)} exposed map(s).",
            findings=findings,
            data={"target": target, "scripts": scripts, "maps": maps},
            sources=[{"name": "Live page + scripts", "url": target, "status": "ok" if page.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = SourceMapHunterTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
