"""Native VX.2 workflow: one-click domain investigation.

Runs the passive domain checks in parallel, then merges their findings,
entities, IOCs, sources and risk into one envelope. This is the CLI/API/MCP
"one command" experience; individual tools remain available for deep dives.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import IOC, Entity, Finding, InputField, ResultEnvelope, SourceRef, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import is_domain, normalize_domain

STEPS = (
    ("dns", "dns_intel", {}),
    ("email_auth", "email_auth_audit", {}),
    ("subdomains", "subdomain_enum", {"resolve": False}),
    ("security_txt", "security_txt", {}),
    ("http", "http_audit", {}),
)


def _dedupe_findings(findings: List[Finding]) -> List[Finding]:
    seen = set()
    output = []
    for finding in findings:
        key = (finding.severity, finding.title, finding.detail[:120])
        if key in seen:
            continue
        seen.add(key)
        output.append(finding)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    output.sort(key=lambda item: order.get(item.severity, 9))
    return output


def _dedupe_entities(entities: List[Entity]) -> List[Entity]:
    seen = set()
    output = []
    for entity in entities:
        key = (entity.type, entity.value)
        if key in seen:
            continue
        seen.add(key)
        output.append(entity)
    return output


def _dedupe_iocs(iocs: List[IOC]) -> List[IOC]:
    seen = set()
    output = []
    for ioc in iocs:
        key = (ioc.type, ioc.value)
        if key in seen:
            continue
        seen.add(key)
        output.append(ioc)
    return output


class DomainInvestigationTool:
    spec = ToolSpec(
        id="domain_investigation",
        name="Domain Investigation",
        pack="workflow",
        description=(
            "One-click passive domain investigation: DNS matrix, email "
            "authentication, subdomain enumeration, security.txt posture and "
            "HTTP hardening, merged into one evidence envelope."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOMAIN",
                placeholder="example.com",
                hint="Bare domain. Runs five passive checks in parallel.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["workflow", "domain", "one-click", "passive", "keyless"],
        cache_ttl=600,
        timeout_seconds=180.0,
        sample="example.com",
        sources=["dns_intel", "email_auth_audit", "subdomain_enum", "security_txt", "http_audit"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        domain = normalize_domain(str(params.get("target") or ""))
        if not is_domain(domain):
            return ResultEnvelope(
                tool=self.spec.id,
                target=domain,
                status="error",
                summary="Enter a valid domain, e.g. example.com",
                risk=make_risk(0),
            )

        calls = [
            registry.run(tool_id, target=domain, params=dict(extra), context=ctx)
            for _name, tool_id, extra in STEPS
        ]
        responses = await asyncio.gather(*calls, return_exceptions=True)

        findings: List[Finding] = []
        entities: List[Entity] = []
        iocs: List[IOC] = []
        source_map: Dict[str, SourceRef] = {}
        notes: List[str] = []
        step_status: Dict[str, str] = {}
        step_payloads: Dict[str, Any] = {}
        risks: List[int] = []
        successes = 0

        for (name, tool_id, _extra), response in zip(STEPS, responses):
            if isinstance(response, Exception):
                step_status[name] = "error"
                notes.append(f"{tool_id}: {type(response).__name__}: {response}")
                continue
            step_status[name] = response.status
            step_payloads[name] = response.to_dict()
            if response.status in ("success", "degraded"):
                successes += 1
                findings.extend(response.findings)
                entities.extend(response.entities)
                iocs.extend(response.iocs)
                for source in response.sources:
                    if isinstance(source, SourceRef):
                        name, url, status = source.name, source.url, source.status
                    elif isinstance(source, dict):
                        name = str(source.get("name") or source.get("source") or "unknown")
                        url = str(source.get("url") or "")
                        status = str(source.get("status") or "ok")
                    else:
                        name, url, status = str(source), "", "ok"
                    if name:
                        source_map.setdefault(name, SourceRef(name=name, url=url, status=status))
                risks.append(response.risk.score)
            else:
                notes.append(f"{tool_id}: {response.error or response.summary}")

        findings = _dedupe_findings(findings)
        entities = _dedupe_entities(entities)
        iocs = _dedupe_iocs(iocs)

        unique_sources = list(source_map.values())

        risk = max(risks) if risks else 0
        critical = sum(1 for finding in findings if finding.severity == "critical")
        high = sum(1 for finding in findings if finding.severity == "high")
        risk = min(100, risk + critical * 5 + high * 2)

        if successes == 0:
            status = "degraded"
        elif any(value == "error" for value in step_status.values()):
            status = "degraded"
        else:
            status = "success"

        summary = (
            f"Domain investigation for {domain}: {successes}/{len(STEPS)} steps succeeded, "
            f"{len(findings)} finding(s) ({critical} critical, {high} high), "
            f"{len(entities)} entity/entities, risk {risk}/100."
        )
        return ResultEnvelope(
            status=status,
            tool=self.spec.id,
            target=domain,
            risk=make_risk(risk, confidence=0.8),
            summary=summary,
            findings=findings,
            entities=entities,
            iocs=iocs,
            sources=unique_sources,
            data={
                "domain": domain,
                "steps": step_status,
                "step_results": step_payloads,
                "entity_count": len(entities),
                "ioc_count": len(iocs),
            },
            notes=notes,
        ).sort_findings()


_TOOL = DomainInvestigationTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
