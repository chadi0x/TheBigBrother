"""Native VX.2 plugin: dependency vulnerability audit via OSV.dev.

Keyless, ecosystem-aware lookup for npm, PyPI, Go, Maven, NuGet, RubyGems and
more. Accepts ``npm:lodash@4.17.20`` or ``pypi:requests==2.31.0``.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Tuple

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

OSV_URL = "https://api.osv.dev/v1/query"
ECOSYSTEM_ALIASES = {
    "npm": "npm",
    "pypi": "PyPI",
    "pip": "PyPI",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "cargo": "crates.io",
    "crates": "crates.io",
    "composer": "Packagist",
    "packagist": "Packagist",
    "hex": "Hex",
    "pub": "Pub",
}
SEVERITY_SCORE = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}


def parse_package(value: str) -> Tuple[str, str, str]:
    text = (value or "").strip()
    ecosystem = "npm"
    if ":" in text.split("@", 1)[0]:
        prefix, text = text.split(":", 1)
        ecosystem = prefix.lower()
    # scoped npm packages: @scope/name@version
    version = ""
    if text.startswith("@"):
        parts = text.split("@")
        if len(parts) >= 3:
            version = parts[-1]
            text = "@".join(parts[:-1])
    else:
        if "@" in text:
            text, version = text.rsplit("@", 1)
        elif "==" in text:
            text, version = text.split("==", 1)
        elif "=" in text:
            text, version = text.split("=", 1)
    return ecosystem, text.strip(), version.strip()


def _severity(vuln: Dict[str, Any]) -> str:
    database = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    value = str(database.get("severity", "")).lower()
    if value in SEVERITY_SCORE:
        return value
    severities = vuln.get("severity") if isinstance(vuln.get("severity"), list) else []
    for item in severities:
        if isinstance(item, dict):
            score = str(item.get("score", ""))
            if "CVSS:3" in score:
                if "/AV:N/" in score and "/AC:L/" in score:
                    return "high"
                return "medium"
    return "medium"


def _fixed_versions(vuln: Dict[str, Any]) -> List[str]:
    fixed: List[str] = []
    for affected in vuln.get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        for range_item in affected.get("ranges", []) or []:
            if not isinstance(range_item, dict):
                continue
            for event in range_item.get("events", []) or []:
                if isinstance(event, dict) and event.get("fixed"):
                    value = str(event["fixed"])
                    if value not in fixed:
                        fixed.append(value)
    return fixed


class DependencyAuditTool:
    spec = ToolSpec(
        id="dependency_audit",
        name="Dependency Audit",
        pack="appsec",
        description=(
            "Look up known vulnerabilities for an npm, PyPI, Go, Maven, NuGet, "
            "RubyGems, crates.io, Composer or Hex package via OSV.dev."
        ),
        inputs=[
            InputField(
                name="target",
                label="PACKAGE",
                placeholder="npm:lodash@4.17.20  or  pypi:requests==2.31.0",
                hint="Include a version; the ecosystem defaults to npm.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["appsec", "dependencies", "osv", "supply-chain", "keyless"],
        cache_ttl=900,
        sample="npm:lodash@4.17.20",
        sources=["OSV.dev"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "")
        ecosystem, package, version = parse_package(raw)
        ecosystem = ECOSYSTEM_ALIASES.get(ecosystem, ecosystem)
        if not package or not version:
            return ResultEnvelope(
                tool=self.spec.id,
                target=raw,
                status="error",
                summary="Provide a package and version, e.g. npm:lodash@4.17.20 or pypi:requests==2.31.0",
                risk=make_risk(0),
            )
        if not re.match(r"^[A-Za-z0-9@/._+\-]+$", package):
            return ResultEnvelope(
                tool=self.spec.id,
                target=raw,
                status="error",
                summary="Package name contains unsupported characters.",
                risk=make_risk(0),
            )

        payload = {
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        }
        response = await asyncio.to_thread(ctx.http.post, OSV_URL, json_body=payload, timeout=20.0)
        data = response.json if isinstance(response.json, dict) else {}
        vulns = data.get("vulns") if isinstance(data.get("vulns"), list) else []

        findings: List[Finding] = []
        records: List[Dict[str, Any]] = []
        fixed_all: List[str] = []
        highest = 0
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            severity = _severity(vuln)
            score = SEVERITY_SCORE.get(severity, 5)
            highest = max(highest, score)
            fixed = _fixed_versions(vuln)
            for value in fixed:
                if value not in fixed_all:
                    fixed_all.append(value)
            vuln_id = str(vuln.get("id", "OSV"))
            summary = str(vuln.get("summary") or vuln.get("details") or "Known vulnerability")
            aliases = [str(alias) for alias in vuln.get("aliases", []) or []]
            records.append(
                {
                    "id": vuln_id,
                    "summary": summary[:500],
                    "severity": severity,
                    "aliases": aliases,
                    "published": vuln.get("published"),
                    "modified": vuln.get("modified"),
                    "fixed_versions": fixed,
                }
            )
            findings.append(
                Finding(
                    severity=severity,
                    title=f"{vuln_id} — {summary[:160]}",
                    detail="Aliases: " + ", ".join(aliases[:8]) if aliases else summary[:400],
                    recommendation=(
                        f"Upgrade {package} to {', '.join(fixed[:4])} or later."
                        if fixed
                        else "Check the advisory for a fixed version or mitigation."
                    ),
                    tags=["dependency", ecosystem, "vulnerability"],
                    confidence=0.9,
                )
            )

        findings.sort(key=lambda item: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item.severity, 9))
        summary = (
            f"{len(records)} known vulnerability/ies for {package}@{version} ({ecosystem})."
            if records
            else f"No known vulnerabilities for {package}@{version} ({ecosystem}) in OSV."
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{package}@{version}",
            risk=make_risk(highest, confidence=0.85),
            summary=summary,
            findings=findings,
            data={
                "package": package,
                "ecosystem": ecosystem,
                "version": version,
                "vuln_count": len(records),
                "vulns": records,
                "fixed_versions": fixed_all,
            },
            sources=[{"name": "OSV.dev", "url": OSV_URL, "status": "ok" if response.status == 200 else "degraded"}],
        )


_TOOL = DependencyAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
