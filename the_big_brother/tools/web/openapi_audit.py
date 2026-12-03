"""Native VX.2 plugin: OpenAPI / Swagger exposure audit.

Discovers a public spec, inventories operations and authentication, and flags
sensitive or destructive endpoints. It does not send authenticated requests.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
)
SENSITIVE_PATH_RE = re.compile(r"(admin|internal|debug|billing|users|auth|token|upload|export|config|secret)", re.I)
DESTRUCTIVE_METHODS = {"put", "patch", "delete"}


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _operations(spec: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    global_security = spec.get("security")
    operations: List[Dict[str, Any]] = []
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, operation in methods.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                continue
            if not isinstance(operation, dict):
                operation = {}
            security = operation.get("security", global_security)
            operations.append(
                {
                    "path": path,
                    "method": method.upper(),
                    "summary": operation.get("summary", ""),
                    "operation_id": operation.get("operationId", ""),
                    "tags": operation.get("tags", []),
                    "secured": bool(security),
                    "sensitive": bool(SENSITIVE_PATH_RE.search(path)),
                    "destructive": method.lower() in DESTRUCTIVE_METHODS,
                }
            )
    return operations, len(paths)


class OpenApiAuditTool:
    spec = ToolSpec(
        id="openapi_audit",
        name="OpenAPI / Swagger Audit",
        pack="web",
        description=(
            "Discover a public OpenAPI/Swagger spec, inventory operations, check "
            "global/per-operation security, and flag sensitive or destructive "
            "endpoints."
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
        tags=["api", "openapi", "swagger", "appsec", "passive", "keyless"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live OpenAPI/Swagger spec"],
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

        spec = None
        spec_url = ""
        for path in SPEC_PATHS:
            url = urljoin(base + "/", path.lstrip("/"))
            response = await asyncio.to_thread(ctx.http.get, url, timeout=12.0)
            if response.status == 200 and isinstance(response.json, dict):
                payload = response.json
                if "paths" in payload and ("openapi" in payload or "swagger" in payload):
                    spec = payload
                    spec_url = response.final_url or url
                    break

        if not spec:
            return ResultEnvelope(
                tool=self.spec.id,
                target=base,
                risk=make_risk(0),
                summary=f"No public OpenAPI/Swagger spec found at {base}.",
                findings=[
                    Finding(
                        severity="info",
                        title="No public API spec",
                        detail="None of the common spec paths returned a valid OpenAPI document.",
                        confidence=0.6,
                    )
                ],
                data={"base": base, "found": False, "paths_checked": list(SPEC_PATHS)},
            )

        operations, path_count = _operations(spec)
        unauthenticated = [op for op in operations if not op["secured"]]
        sensitive = [op for op in operations if op["sensitive"]]
        destructive = [op for op in operations if op["destructive"]]
        destructive_sensitive = [op for op in operations if op["destructive"] and op["sensitive"]]
        servers = spec.get("servers") if isinstance(spec.get("servers"), list) else []
        insecure_servers = [
            server.get("url") for server in servers if isinstance(server, dict) and str(server.get("url", "")).startswith("http://")
        ]

        findings: List[Finding] = []
        score = 15  # a public spec is itself information disclosure
        findings.append(
            Finding(
                severity="info",
                title="Public API specification",
                detail=f"{path_count} path(s), {len(operations)} operation(s) exposed at {spec_url}.",
                recommendation="Publish specs only when intended; keep internal APIs behind auth.",
                confidence=0.9,
            )
        )
        if unauthenticated:
            score += min(30, 10 + len(unauthenticated) * 2)
            findings.append(
                Finding(
                    severity="high" if len(unauthenticated) > 5 else "medium",
                    title="Operations without a declared security requirement",
                    detail=f"{len(unauthenticated)} operation(s) declare no security. Inspect: "
                    + ", ".join(f"{op['method']} {op['path']}" for op in unauthenticated[:10]),
                    recommendation="Declare security schemes globally or per operation; verify enforcement at the gateway.",
                    tags=["api", "auth"],
                    confidence=0.7,
                )
            )
        if destructive_sensitive:
            score += 15
            findings.append(
                Finding(
                    severity="high",
                    title="Destructive methods on sensitive paths",
                    detail=", ".join(f"{op['method']} {op['path']}" for op in destructive_sensitive[:10]),
                    recommendation="Require strong authorization and audit logging for these operations.",
                    tags=["api", "destructive"],
                    confidence=0.8,
                )
            )
        elif sensitive:
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="Sensitive-looking API paths",
                    detail=", ".join(f"{op['method']} {op['path']}" for op in sensitive[:10]),
                    recommendation="Review authentication and data exposure for these paths.",
                    tags=["api", "sensitive"],
                    confidence=0.7,
                )
            )
        if insecure_servers:
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="Insecure server URL in spec",
                    detail=", ".join(str(url) for url in insecure_servers[:5]),
                    recommendation="Use HTTPS server URLs in published specifications.",
                    tags=["api", "tls"],
                    confidence=0.8,
                )
            )

        info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.8),
            summary=(
                f"OpenAPI audit for {base}: {path_count} path(s), {len(operations)} operation(s), "
                f"{len(unauthenticated)} without declared security, {len(sensitive)} sensitive path(s)."
            ),
            findings=findings,
            data={
                "base": base,
                "found": True,
                "spec_url": spec_url,
                "title": info.get("title", ""),
                "version": info.get("version", ""),
                "openapi": spec.get("openapi") or spec.get("swagger"),
                "servers": servers,
                "path_count": path_count,
                "operation_count": len(operations),
                "unauthenticated_operations": unauthenticated[:100],
                "sensitive_operations": sensitive[:100],
                "destructive_operations": destructive[:100],
                "security_schemes": spec.get("components", {}).get("securitySchemes", {})
                if isinstance(spec.get("components"), dict)
                else {},
            },
            sources=[{"name": "Live OpenAPI/Swagger spec", "url": spec_url, "status": "ok"}],
        ).sort_findings()


_TOOL = OpenApiAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
