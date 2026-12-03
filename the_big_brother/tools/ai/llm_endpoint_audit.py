"""Native VX.2 plugin: LLM endpoint audit.

Checks common Ollama/OpenAI-compatible endpoints for unauthenticated model
listing, docs and health exposure.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


class LlmEndpointAuditTool:
    spec = ToolSpec(
        id="llm_endpoint_audit",
        name="LLM Endpoint Audit",
        pack="ai",
        description="Check an Ollama/OpenAI-compatible endpoint for unauthenticated models, docs and health exposure.",
        inputs=[InputField(name="target", label="ENDPOINT URL", placeholder="http://localhost:11434")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["ai", "llm", "ollama", "openai", "exposure", "keyless"],
        cache_ttl=300,
        sample="http://localhost:11434",
        sources=["Live HTTP endpoints"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter an endpoint URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {
            "ollama_tags": "api/tags",
            "openai_models": "v1/models",
            "docs": "docs",
            "openapi": "openapi.json",
            "health": "health",
        }
        responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, urljoin(base, path), timeout=8.0) for path in probes.values()])
        by_key = dict(zip(probes.keys(), responses))
        findings = []
        score = 0
        tags = by_key["ollama_tags"].json if isinstance(by_key["ollama_tags"].json, dict) else {}
        models = tags.get("models") if isinstance(tags.get("models"), list) else []
        if models:
            score += 45
            findings.append(Finding(severity="high", title="Unauthenticated Ollama model listing", detail=f"{len(models)} model(s) exposed.", recommendation="Require authentication and restrict network access.", tags=["llm", "ollama", "exposure"], confidence=0.9))
        openai = by_key["openai_models"].json if isinstance(by_key["openai_models"].json, dict) else {}
        if isinstance(openai.get("data"), list) and openai.get("data"):
            score += 40
            findings.append(Finding(severity="high", title="Unauthenticated OpenAI-compatible models", detail=f"{len(openai['data'])} model(s) exposed.", recommendation="Require API keys and restrict network access.", tags=["llm", "openai", "exposure"], confidence=0.9))
        if by_key["docs"].status == 200:
            score += 10
            findings.append(Finding(severity="low", title="Interactive API docs exposed", detail="/docs returned 200.", recommendation="Disable docs in production or restrict them.", tags=["llm", "docs"], confidence=0.8))
        if by_key["openapi"].status == 200:
            score += 10
            findings.append(Finding(severity="low", title="OpenAPI schema exposed", detail="/openapi.json returned 200.", recommendation="Restrict schema access in production.", tags=["llm", "openapi"], confidence=0.8))
        if by_key["health"].status == 200:
            findings.append(Finding(severity="info", title="Health endpoint exposed", detail="/health returned 200.", confidence=0.6))
        if not findings:
            findings.append(Finding(severity="info", title="No obvious LLM endpoint exposure", detail="None of the common endpoints returned model data or docs.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"LLM endpoint audit for {target}: {len(findings)} finding(s), risk {min(100, score)}/100.",
            findings=findings,
            data={"target": target, "probes": {key: response.status for key, response in by_key.items()}, "model_count": len(models)},
            sources=[{"name": "Live HTTP endpoints", "url": target, "status": "ok"}],
        ).sort_findings()


_TOOL = LlmEndpointAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
