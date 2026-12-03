"""Native VX.2 plugin: API discovery.

Probes common API/schema paths and reports JSON endpoints, OpenAPI/Swagger
documents and GraphQL surfaces.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

PATHS = ("api", "api/v1", "api/v2", "graphql", "openapi.json", "swagger.json", "api/docs", ".well-known/openapi.json", "v1/models")


class ApiDiscoveryTool:
    spec = ToolSpec(
        id="api_discovery",
        name="API Discovery",
        pack="web",
        description="Probe common API, OpenAPI/Swagger and GraphQL paths and report reachable JSON surfaces.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "api", "openapi", "graphql", "discovery", "passive"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live HTTP paths"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, urljoin(base, path), timeout=10.0) for path in PATHS])
        findings: List[Finding] = []
        hits: List[Dict[str, Any]] = []
        score = 0
        for path, response in zip(PATHS, responses):
            if response.status != 200:
                continue
            payload = response.json
            is_json = isinstance(payload, (dict, list))
            kind = ""
            if path in ("openapi.json", "swagger.json", ".well-known/openapi.json") and isinstance(payload, dict) and ("openapi" in payload or "swagger" in payload):
                kind = "OpenAPI/Swagger"
            elif path == "graphql":
                kind = "GraphQL endpoint"
            elif is_json:
                kind = "JSON API"
            if not kind:
                continue
            hits.append({"path": path, "kind": kind, "status": response.status, "url": urljoin(base, path)})
            severity = "medium" if kind == "OpenAPI/Swagger" else "low" if kind == "GraphQL endpoint" else "info"
            score += {"medium": 15, "low": 8, "info": 2}[severity]
            findings.append(
                Finding(
                    severity=severity,
                    title=f"Reachable {kind}",
                    detail=f"{urljoin(base, path)} returned {response.status}.",
                    recommendation="Review authentication and documentation exposure.",
                    tags=["api", "discovery"],
                    confidence=0.8,
                )
            )
        if not findings:
            findings.append(Finding(severity="info", title="No common API endpoints found", detail=f"{len(PATHS)} path(s) probed.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"API discovery for {urlsplit(target).hostname}: {len(hits)} endpoint(s) found.",
            findings=findings,
            data={"target": target, "hits": hits, "probes": {path: response.status for path, response in zip(PATHS, responses)}},
            sources=[{"name": "Live HTTP paths", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = ApiDiscoveryTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
