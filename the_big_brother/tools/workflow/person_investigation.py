"""Native VX.2 workflow: authorized person investigation.

Given an email, username or phone number, run the relevant public-source tools
and merge the evidence. Person-targeting: requires explicit authorization.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Tuple

from ...core.context import ToolContext
from ...core.models import IOC, Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ._merge import aggregate_risk, dedupe_entities, dedupe_findings, dedupe_iocs, merge_sources

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{7,18}$")
USERNAME_RE = re.compile(r"^@?[A-Za-z0-9_.-]{2,39}$")

EMAIL_STEPS: Tuple[Tuple[str, str], ...] = (
    ("mail", "mail_tracer"),
    ("breach", "breach_vault"),
    ("accounts", "email_account_map"),
    ("sigint", "sigint_sweep"),
)
USERNAME_STEPS: Tuple[Tuple[str, str], ...] = (
    ("phantom", "phantom_id"),
    ("github", "github_identity"),
    ("sigint", "sigint_sweep"),
    ("code", "code_hunter"),
)
PHONE_STEPS: Tuple[Tuple[str, str], ...] = (
    ("phone", "phone_intel"),
    ("sigint", "sigint_sweep"),
    ("stealer", "hudson_rock"),
)


def detect_type(value: str) -> str:
    target = value.strip()
    if EMAIL_RE.match(target):
        return "email"
    if PHONE_RE.match(target) and sum(char.isdigit() for char in target) >= 8:
        return "phone"
    if USERNAME_RE.match(target):
        return "username"
    return "unknown"


class PersonInvestigationTool:
    spec = ToolSpec(
        id="person_investigation",
        name="Person Investigation",
        pack="workflow",
        description=(
            "Authorized person investigation across email, username or phone: "
            "account mapping, breach exposure, social footprint and GitHub identity."
        ),
        inputs=[
            InputField(
                name="target",
                label="EMAIL / USERNAME / PHONE",
                placeholder="user@example.com",
                hint="Person-targeting workflow. Requires explicit authorization.",
            )
        ],
        mode="passive",
        auth="none",
        risk="high",
        tags=["workflow", "person", "email", "username", "phone", "authorized"],
        cache_ttl=300,
        timeout_seconds=150.0,
        requires_authorization=True,
        sample="user@example.com",
        sources=["mail_tracer", "breach_vault", "email_account_map", "phantom_id", "github_identity", "phone_intel"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide an email, username or phone number.",
                risk=make_risk(0),
            )
        kind = detect_type(target)
        if kind == "unknown":
            return ResultEnvelope(
                tool=self.spec.id,
                target=target,
                status="error",
                summary="Could not detect the identifier type; use an email, username or phone number.",
                risk=make_risk(0),
            )

        steps = EMAIL_STEPS if kind == "email" else USERNAME_STEPS if kind == "username" else PHONE_STEPS
        calls = [
            registry.run(tool_id, target=target, params={}, authorized=True, context=ctx)
            for _name, tool_id in steps
        ]
        responses = await asyncio.gather(*calls, return_exceptions=True)

        findings: List[Finding] = []
        entities: List[Entity] = []
        iocs: List[IOC] = []
        sources: List[Any] = []
        notes: List[str] = []
        step_status: Dict[str, str] = {}
        step_results: Dict[str, Any] = {}
        risks: List[int] = []
        successes = 0

        for (name, tool_id), response in zip(steps, responses):
            if isinstance(response, Exception):
                step_status[name] = "error"
                notes.append(f"{tool_id}: {type(response).__name__}: {response}")
                continue
            step_status[name] = response.status
            step_results[name] = response.to_dict()
            if response.status in ("success", "degraded"):
                successes += 1
                findings.extend(response.findings)
                entities.extend(response.entities)
                iocs.extend(response.iocs)
                sources.extend(response.sources)
                risks.append(response.risk.score)
            else:
                notes.append(f"{tool_id}: {response.error or response.summary}")

        findings = dedupe_findings(findings)
        entities = dedupe_entities(entities)
        iocs = dedupe_iocs(iocs)
        unique_sources = merge_sources(sources)

        critical = sum(1 for finding in findings if finding.severity == "critical")
        high = sum(1 for finding in findings if finding.severity == "high")
        risk = aggregate_risk(risks, critical, high)
        status = "success" if successes == len(steps) else ("degraded" if successes else "error")
        summary = (
            f"Person investigation for {target} ({kind}): {successes}/{len(steps)} steps succeeded, "
            f"{len(findings)} finding(s) ({critical} critical, {high} high), "
            f"{len(entities)} entity/entities, risk {risk}/100."
        )
        return ResultEnvelope(
            status=status,
            tool=self.spec.id,
            target=target,
            risk=make_risk(risk, confidence=0.75),
            summary=summary,
            findings=findings,
            entities=entities,
            iocs=iocs,
            sources=unique_sources,
            data={
                "target": target,
                "type": kind,
                "steps": step_status,
                "step_results": step_results,
                "entity_count": len(entities),
                "ioc_count": len(iocs),
            },
            notes=notes,
        ).sort_findings()


_TOOL = PersonInvestigationTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
