"""Native VX.2 plugin: exposed service discovery.

Probes common management and data-service paths on one host and validates
response signatures before reporting. It does not port-scan; it only checks
well-known HTTP paths that are frequently exposed by mistake.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

# (service, path, required JSON keys, severity, note)
PROBES = (
    ("Kubernetes API", "/version", ("gitVersion", "major", "minor"), "critical", "Anonymous API server reachable."),
    ("Docker Engine API", "/version", ("ApiVersion", "MinAPIVersion"), "critical", "Unauthenticated Docker API."),
    ("Elasticsearch", "/_cluster/health", ("cluster_name", "status"), "high", "Cluster health readable."),
    ("Elasticsearch indices", "/_cat/indices?format=json", ("health", "index"), "high", "Index metadata readable."),
    ("Jenkins", "/api/json", ("_class", "jobs"), "high", "Jenkins API readable."),
    ("Grafana", "/api/health", ("database", "version"), "medium", "Grafana health endpoint readable."),
    ("Spring Actuator", "/actuator", ("_links",), "high", "Actuator index exposed."),
    ("Spring Actuator env", "/actuator/env", ("activeProfiles", "propertySources"), "critical", "Environment properties exposed."),
    ("Prometheus", "/api/v1/status/buildinfo", ("version", "revision"), "medium", "Prometheus build info readable."),
    ("RabbitMQ management", "/api/overview", ("rabbitmq_version", "management_version"), "high", "Management API readable."),
    ("Kibana", "/api/status", ("version", "status"), "medium", "Kibana status readable."),
    ("Jupyter", "/api", ("version", "notebook_dir"), "high", "Jupyter API readable."),
    ("MinIO", "/minio/health/live", (), "medium", "MinIO health endpoint reachable."),
)

SEVERITY_SCORE = {"critical": 35, "high": 20, "medium": 10, "low": 5}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _detected(response, keys: tuple) -> bool:
    if response.status != 200:
        return False
    if not keys:
        return True
    payload = response.json
    if not isinstance(payload, dict):
        return False
    return all(key in payload for key in keys)


class ExposedServicesTool:
    spec = ToolSpec(
        id="exposed_services",
        name="Exposed Service Discovery",
        pack="cloud",
        description=(
            "Probe common management/data-service HTTP paths (Kubernetes, Docker, "
            "Elasticsearch, Jenkins, Grafana, Actuator, Prometheus, RabbitMQ, "
            "Kibana, Jupyter, MinIO) and validate response signatures."
        ),
        inputs=[
            InputField(
                name="target",
                label="URL / HOST",
                placeholder="https://example.com",
                hint="Only well-known HTTP paths are checked; no port scan.",
            )
        ],
        mode="active",
        auth="none",
        risk="high",
        tags=["cloud", "exposure", "appsec", "active", "keyless"],
        cache_ttl=300,
        timeout_seconds=90.0,
        requires_authorization=True,
        sample="https://example.com",
        sources=["Live HTTP probes"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = _base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid URL or host.",
                risk=make_risk(0),
            )

        responses = await asyncio.gather(
            *[
                asyncio.to_thread(ctx.http.get, urljoin(base + "/", path.lstrip("/")), timeout=6.0)
                for _service, path, _keys, _severity, _note in PROBES
            ]
        )

        findings: List[Finding] = []
        detected: List[Dict[str, Any]] = []
        probes: List[Dict[str, Any]] = []
        score = 0
        for (service, path, keys, severity, note), response in zip(PROBES, responses):
            hit = _detected(response, keys)
            probes.append(
                {
                    "service": service,
                    "path": path,
                    "status": response.status,
                    "detected": hit,
                    "content_type": response.headers.get("content-type", ""),
                }
            )
            if not hit:
                continue
            score += SEVERITY_SCORE.get(severity, 5)
            detected.append({"service": service, "path": path, "severity": severity})
            findings.append(
                Finding(
                    severity=severity,
                    title=f"Exposed {service}",
                    detail=f"{note} Path {path} returned a matching signature (HTTP {response.status}).",
                    recommendation="Require authentication, restrict network access and review the exposed data.",
                    tags=["exposure", "misconfiguration", "cloud"],
                    confidence=0.9,
                )
            )

        if not detected:
            findings.append(
                Finding(
                    severity="info",
                    title="No common exposed services detected",
                    detail="The probed paths did not return matching signatures. This is not a clean bill of health.",
                    confidence=0.5,
                )
            )

        score = min(100, score)
        summary = (
            f"Exposed-service scan for {base}: {len(detected)} service(s) detected "
            f"across {len(PROBES)} probes."
            if detected
            else f"Exposed-service scan for {base}: no matching signatures across {len(PROBES)} probes."
        )
        findings.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 9))
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.85),
            summary=summary,
            findings=findings,
            data={"base": base, "detected": detected, "probes": probes},
            sources=[{"name": "Live HTTP probes", "url": base, "status": "ok"}],
        )


_TOOL = ExposedServicesTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
