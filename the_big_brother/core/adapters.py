"""Adapters that expose existing VX.1 engines through the VX.2 runtime.

This is deliberately non-invasive: the original functions keep running exactly
as before, and their VX.1 envelope is translated into the VX.2 contract. New
tools can be written directly against ``Tool`` and will gradually replace the
adapters, one pack at a time.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ..modules.arsenal.registry import RUNNERS, TOOLS
from .context import ToolContext
from .models import (
    IOC,
    Entity,
    Evidence,
    Finding,
    InputField,
    ResultEnvelope,
    Risk,
    SourceRef,
    ToolSpec,
    now_iso,
)
from .registry import ToolRegistry, normalize_tool_id

# Tools that actively probe the target or query sensitive paths. They require
# an explicit authorization confirmation before the runtime will run them.
INTRUSIVE_TOOLS = {
    "waf_fingerprint",
    "exposed_files",
    "attack_surface",
    "origin_unmasker",
    "graphql_inspector",
}

# Tools that have a native VX.2 plugin. The adapter must not overwrite them.
DEDICATED_TOOL_IDS = {"dns_intel"}

TIER_SCORE = {
    "CRITICAL": 90,
    "HIGH": 70,
    "ELEVATED": 50,
    "MEDIUM": 40,
    "GUARDED": 25,
    "LOW": 15,
    "NOMINAL": 5,
    "NOMINAL_CLEAN": 0,
    "CLEAN": 0,
    "UNKNOWN": 0,
}


def _mode_for(tag: str, tool_id: str) -> str:
    upper = (tag or "").upper()
    if "LOCAL ONLY" in upper:
        return "local"
    if tool_id in INTRUSIVE_TOOLS or "ACTIVE" in upper or "CDN BYPASS" in upper:
        return "active"
    return "passive"


def _inputs_from_metadata(fields: List[Dict[str, Any]]) -> List[InputField]:
    inputs: List[InputField] = []
    for item in fields or []:
        inputs.append(
            InputField(
                name=item.get("name", "target"),
                label=item.get("label", "TARGET"),
                placeholder=item.get("placeholder", ""),
                type=item.get("type", "text"),
                required=bool(item.get("required", True)),
                hint=item.get("hint", ""),
                monospace=bool(item.get("monospace", True)),
            )
        )
    if not inputs:
        inputs = [InputField("target", "TARGET")]
    return inputs


def _spec_from_metadata(meta: Dict[str, Any]) -> ToolSpec:
    tool_id = normalize_tool_id(meta.get("id", ""))
    tag = meta.get("tag", "")
    mode = _mode_for(tag, tool_id)
    tags = [tag.lower().replace(" ", "_")] if tag else []
    return ToolSpec(
        id=tool_id,
        name=meta.get("name", tool_id),
        pack=meta.get("category", "misc"),
        description=meta.get("description", ""),
        inputs=_inputs_from_metadata(meta.get("fields", [])),
        mode=mode,
        auth="none",
        risk="medium" if mode == "active" else "low",
        tags=tags,
        cache_ttl=300,
        timeout_seconds=120.0 if tool_id == "attack_surface" else 60.0,
        requires_authorization=tool_id in INTRUSIVE_TOOLS,
        sample=meta.get("sample", ""),
        sources=list(meta.get("sources", []) or []),
        version="10.1.0",
        legacy=True,
    )


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _finding_from_dict(item: Dict[str, Any]) -> Finding:
    return Finding(
        severity=str(item.get("severity", "info")).lower(),
        title=str(item.get("title", item.get("name", "Observation"))),
        detail=str(item.get("detail", item.get("description", ""))),
        recommendation=str(item.get("recommendation", item.get("fix", ""))),
        confidence=float(item.get("confidence", 0.6) or 0.6),
        tags=[str(t) for t in _as_list(item.get("tags"))],
    )


def _ioc_from_item(item: Any) -> Optional[IOC]:
    if isinstance(item, str):
        return IOC(type="unknown", value=item, confidence=0.5)
    if not isinstance(item, dict):
        return None
    value = item.get("value") or item.get("indicator") or item.get("ioc") or ""
    if not value:
        return None
    return IOC(
        type=str(item.get("type", "unknown")).lower(),
        value=str(value),
        confidence=float(item.get("confidence", 0.5) or 0.5),
        first_seen=item.get("first_seen"),
        tags=[str(t) for t in _as_list(item.get("tags"))],
    )


def _source_from_item(item: Any) -> Optional[SourceRef]:
    if isinstance(item, str):
        return SourceRef(name=item)
    if not isinstance(item, dict):
        return None
    return SourceRef(
        name=str(item.get("name", item.get("source", "unknown"))),
        url=str(item.get("url", "")),
        status=str(item.get("status", "ok")),
        latency_ms=int(item.get("latency_ms", 0) or 0),
        note=str(item.get("note", "")),
    )


def _entity_from_ioc(ioc: IOC) -> Entity:
    return Entity(
        type=ioc.type,
        value=ioc.value,
        label=ioc.value,
        confidence=ioc.confidence,
        attributes={"source": "ioc"},
    )


def envelope_from_legacy(
    result: Dict[str, Any],
    spec: ToolSpec,
    target: str,
    *,
    elapsed_ms: int = 0,
) -> ResultEnvelope:
    status = str(result.get("status", "success")).lower()
    if status in ("upstream_diagnostic", "partial", "degraded"):
        status = "degraded"
    elif status not in ("success", "error", "degraded"):
        status = "success"

    findings = [_finding_from_dict(item) for item in _as_list(result.get("findings")) if isinstance(item, dict)]
    score = int(
        result.get("risk_score", result.get("score", result.get("threat_score", 0))) or 0
    )
    tier_text = str(result.get("risk_tier", result.get("threat_level", "")) or "").upper()
    if score == 0 and tier_text:
        score = TIER_SCORE.get(tier_text, 0)
    if score == 0 and findings:
        severity_score = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}
        score = max(severity_score.get(finding.severity, 0) for finding in findings)
    score = max(0, min(100, score))
    risk = Risk(
        score=score,
        tier=tier_text if tier_text in TIER_SCORE else _tier(score),
        grade=str(result.get("grade", "")) or _grade(score),
        contributors=list(result.get("risk_contributors", []) or []),
        confidence=float(result.get("confidence", 0.6) or 0.6),
    )
    iocs = [ioc for ioc in (_ioc_from_item(item) for item in _as_list(result.get("iocs"))) if ioc]
    sources = [src for src in (_source_from_item(item) for item in _as_list(result.get("sources"))) if src]
    if not sources and spec.sources:
        sources = [SourceRef(name=str(name)) for name in spec.sources]
    entities = [_entity_from_ioc(ioc) for ioc in iocs]

    mapped = {
        "status",
        "tool",
        "target",
        "generated_at",
        "elapsed_ms",
        "risk_score",
        "score",
        "threat_score",
        "risk_tier",
        "threat_level",
        "grade",
        "summary",
        "diagnostic",
        "message",
        "findings",
        "iocs",
        "artifacts",
        "sources",
        "notes",
        "data",
        "error",
    }
    data = dict(result.get("data") or {})
    if not data:
        data = {key: value for key, value in result.items() if key not in mapped}
    artifacts = result.get("artifacts")
    if artifacts:
        data.setdefault("artifacts", artifacts)
    extra = {key: value for key, value in result.items() if key not in mapped}
    if extra:
        data.setdefault("_legacy_extra", extra)

    evidence: List[Evidence] = []
    if data.get("artifacts"):
        evidence.append(
            Evidence(
                kind="artifact",
                source=spec.id,
                summary=f"{len(_as_list(data.get('artifacts')))} artifact(s) returned by {spec.name}",
                data={"artifacts": data.get("artifacts")},
            )
        )

    return ResultEnvelope(
        status=status,
        tool=spec.id,
        target=str(result.get("target") or target),
        generated_at=str(result.get("generated_at") or now_iso()),
        elapsed_ms=int(result.get("elapsed_ms", elapsed_ms) or elapsed_ms),
        risk=risk,
        summary=str(
            result.get("summary")
            or result.get("diagnostic")
            or result.get("message")
            or result.get("error")
            or f"{spec.name} completed."
        ),
        findings=findings,
        iocs=iocs,
        entities=entities,
        evidence=evidence,
        sources=sources,
        data=data,
        notes=[str(n) for n in _as_list(result.get("notes"))],
        error=result.get("error"),
    )


def _tier(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "ELEVATED"
    if score >= 15:
        return "GUARDED"
    return "NOMINAL"


def _grade(score: int) -> str:
    if score >= 85:
        return "F"
    if score >= 70:
        return "E"
    if score >= 55:
        return "D"
    if score >= 35:
        return "C"
    if score >= 18:
        return "B"
    return "A"


class ArsenalToolAdapter:
    def __init__(self, spec: ToolSpec, runner) -> None:
        self.spec = spec
        self._runner = runner

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        first = self.spec.first_input()
        target = str(params.get("target") or params.get(first.name, "") or "")
        started = time.perf_counter()
        result = await self._runner(target)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        if not isinstance(result, dict):
            result = {
                "status": "error",
                "tool": self.spec.id,
                "target": target,
                "summary": f"Engine returned {type(result).__name__}",
                "findings": [],
                "iocs": [],
                "data": {},
            }
        return envelope_from_legacy(result, self.spec, target, elapsed_ms=elapsed_ms)


def register_arsenal_tools(target: Optional[ToolRegistry] = None) -> int:
    """Register every VX.1 Arsenal engine through the adapter."""
    reg = target or _default_registry()
    count = 0
    for meta in TOOLS:
        tool_id = normalize_tool_id(meta.get("id", ""))
        if tool_id in DEDICATED_TOOL_IDS:
            continue
        runner = RUNNERS.get(tool_id)
        if not runner:
            continue
        spec = _spec_from_metadata(meta)
        reg.register(ArsenalToolAdapter(spec, runner), replace=True)
        count += 1
    return count


def _default_registry() -> ToolRegistry:
    from .registry import registry

    return registry
