"""Shared merge helpers for workflow tools."""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.models import IOC, Entity, Finding, SourceRef

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def dedupe_findings(findings: List[Finding]) -> List[Finding]:
    seen = set()
    output = []
    for finding in findings:
        key = (finding.severity, finding.title, finding.detail[:120])
        if key in seen:
            continue
        seen.add(key)
        output.append(finding)
    output.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 9))
    return output


def dedupe_entities(entities: List[Entity]) -> List[Entity]:
    seen = set()
    output = []
    for entity in entities:
        key = (entity.type, entity.value)
        if key in seen:
            continue
        seen.add(key)
        output.append(entity)
    return output


def dedupe_iocs(iocs: List[IOC]) -> List[IOC]:
    seen = set()
    output = []
    for ioc in iocs:
        key = (ioc.type, ioc.value)
        if key in seen:
            continue
        seen.add(key)
        output.append(ioc)
    return output


def merge_sources(sources: List[Any]) -> List[SourceRef]:
    merged: Dict[str, SourceRef] = {}
    for source in sources:
        if isinstance(source, SourceRef):
            name, url, status = source.name, source.url, source.status
        elif isinstance(source, dict):
            name = str(source.get("name") or source.get("source") or "unknown")
            url = str(source.get("url") or "")
            status = str(source.get("status") or "ok")
        else:
            name, url, status = str(source), "", "ok"
        if name:
            merged.setdefault(name, SourceRef(name=name, url=url, status=status))
    return list(merged.values())


def aggregate_risk(risks: List[int], critical: int, high: int) -> int:
    score = max(risks) if risks else 0
    if score < 80:
        score = min(100, score + critical * 5 + high * 2)
    return score
