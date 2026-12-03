"""Structured diff between two result envelopes.

Used by watchlists to answer the only question that matters on a scheduled
rerun: *what changed since last time?*
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _entity_key(item: Dict[str, Any]) -> Tuple[str, str]:
    return (str(item.get("type", "")), str(item.get("value", "")))


def _finding_key(item: Dict[str, Any]) -> Tuple[str, str]:
    return (str(item.get("severity", "")), str(item.get("title", "")))


def _public(item: Dict[str, Any], keys: Tuple[str, ...]) -> Dict[str, Any]:
    return {key: item.get(key) for key in keys if key in item}


def _diff_items(
    old_items: List[Dict[str, Any]],
    new_items: List[Dict[str, Any]],
    key_fn,
    keys: Tuple[str, ...],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    old_map = {key_fn(item): item for item in old_items if isinstance(item, dict)}
    new_map = {key_fn(item): item for item in new_items if isinstance(item, dict)}
    added = [_public(new_map[key], keys) for key in new_map.keys() - old_map.keys()]
    removed = [_public(old_map[key], keys) for key in old_map.keys() - new_map.keys()]
    added.sort(key=lambda item: str(item))
    removed.sort(key=lambda item: str(item))
    return added, removed


def _severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def diff_envelopes(old: Optional[Dict[str, Any]], new: Dict[str, Any]) -> Dict[str, Any]:
    new_entities = list(new.get("entities") or [])
    new_iocs = list(new.get("iocs") or [])
    new_findings = list(new.get("findings") or [])
    new_risk = int((new.get("risk") or {}).get("score") or new.get("risk_score") or 0)
    new_counts = _severity_counts(new_findings)

    if old is None:
        return {
            "first_snapshot": True,
            "has_changes": bool(new_entities or new_iocs or new_findings),
            "risk_delta": new_risk,
            "risk_before": 0,
            "risk_after": new_risk,
            "severity_before": {severity: 0 for severity in SEVERITIES},
            "severity_after": new_counts,
            "added": {
                "entities": [_public(item, ("type", "value", "label", "confidence")) for item in new_entities],
                "iocs": [_public(item, ("type", "value", "confidence")) for item in new_iocs],
                "findings": [_public(item, ("severity", "title", "detail", "recommendation")) for item in new_findings],
            },
            "removed": {"entities": [], "iocs": [], "findings": []},
            "changed_data_keys": [],
            "summary": (
                f"First snapshot: {len(new_findings)} finding(s), "
                f"{len(new_entities)} entity/entities, {len(new_iocs)} IOC(s)."
            ),
        }

    old_entities = list(old.get("entities") or [])
    old_iocs = list(old.get("iocs") or [])
    old_findings = list(old.get("findings") or [])
    old_risk = int((old.get("risk") or {}).get("score") or old.get("risk_score") or 0)
    old_counts = _severity_counts(old_findings)

    added_entities, removed_entities = _diff_items(
        old_entities, new_entities, _entity_key, ("type", "value", "label", "confidence")
    )
    added_iocs, removed_iocs = _diff_items(
        old_iocs, new_iocs, _entity_key, ("type", "value", "confidence")
    )
    added_findings, removed_findings = _diff_items(
        old_findings,
        new_findings,
        _finding_key,
        ("severity", "title", "detail", "recommendation"),
    )

    old_data = old.get("data") if isinstance(old.get("data"), dict) else {}
    new_data = new.get("data") if isinstance(new.get("data"), dict) else {}
    changed_keys = sorted(
        key
        for key in set(old_data.keys()) | set(new_data.keys())
        if old_data.get(key) != new_data.get(key)
    )

    risk_delta = new_risk - old_risk
    has_changes = bool(
        added_entities or removed_entities or added_iocs or removed_iocs
        or added_findings or removed_findings or changed_keys or risk_delta
    )
    bits: List[str] = []
    if added_findings:
        bits.append(f"+{len(added_findings)} finding(s)")
    if removed_findings:
        bits.append(f"-{len(removed_findings)} finding(s)")
    if added_entities:
        bits.append(f"+{len(added_entities)} entit(y/ies)")
    if removed_entities:
        bits.append(f"-{len(removed_entities)} entit(y/ies)")
    if added_iocs:
        bits.append(f"+{len(added_iocs)} IOC(s)")
    if removed_iocs:
        bits.append(f"-{len(removed_iocs)} IOC(s)")
    if risk_delta:
        bits.append(f"risk {old_risk} -> {new_risk}")
    if changed_keys:
        bits.append(f"{len(changed_keys)} data field(s) changed")
    summary = ", ".join(bits) if bits else "No changes detected."

    return {
        "first_snapshot": False,
        "has_changes": has_changes,
        "risk_delta": risk_delta,
        "risk_before": old_risk,
        "risk_after": new_risk,
        "severity_before": old_counts,
        "severity_after": new_counts,
        "added": {
            "entities": added_entities,
            "iocs": added_iocs,
            "findings": added_findings,
        },
        "removed": {
            "entities": removed_entities,
            "iocs": removed_iocs,
            "findings": removed_findings,
        },
        "changed_data_keys": changed_keys,
        "summary": summary,
    }
