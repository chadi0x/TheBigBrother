"""Native VX.2 plugin: package license audit.

Reads npm/PyPI metadata and flags copyleft, unknown or missing licenses.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from .dependency_audit import parse_package

COPYLEFT = ("gpl", "agpl", "lgpl", "mpl", "epl", "cddl")


class PackageLicenseAuditTool:
    spec = ToolSpec(
        id="package_license_audit",
        name="Package License Audit",
        pack="appsec",
        description="Read npm/PyPI package metadata and flag copyleft, unknown or missing licenses.",
        inputs=[InputField(name="target", label="PACKAGE", placeholder="npm:lodash@4.17.20 or pypi:requests==2.31.0")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["appsec", "supply-chain", "license", "npm", "pypi", "keyless"],
        cache_ttl=900,
        sample="npm:lodash@4.17.20",
        sources=["npm registry", "PyPI"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        ecosystem, package, version = parse_package(str(params.get("target") or ""))
        if not package:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Provide a package.", risk=make_risk(0))
        ecosystem = ecosystem.lower()
        if ecosystem in ("pypi", "pip"):
            url = f"https://pypi.org/pypi/{package}/{version or ''}/json".replace("//json", "/json")
            response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
            payload = response.json if isinstance(response.json, dict) else {}
            info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
            license_value = str(info.get("license") or "")
            classifiers = [str(item) for item in info.get("classifiers", []) or [] if "License" in str(item)]
            license_value = license_value or "; ".join(classifiers)
        else:
            url = f"https://registry.npmjs.org/{package}/{version or 'latest'}"
            response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
            payload = response.json if isinstance(response.json, dict) else {}
            license_value = str(payload.get("license") or "")

        normalized = license_value.lower()
        findings = []
        score = 0
        if not normalized.strip():
            score += 25
            findings.append(Finding(severity="medium", title="No license declared", detail=f"{package} metadata has no license field.", recommendation="Do not use without clarifying the license.", tags=["license"], confidence=0.8))
        elif any(item in normalized for item in COPYLEFT):
            score += 35
            findings.append(Finding(severity="high", title="Copyleft license", detail=license_value[:300], recommendation="Review distribution obligations before shipping.", tags=["license", "copyleft"], confidence=0.85))
        elif "unknown" in normalized:
            score += 15
            findings.append(Finding(severity="medium", title="Unknown license", detail=license_value[:300], recommendation="Clarify the license with the maintainer.", tags=["license"], confidence=0.8))
        else:
            findings.append(Finding(severity="info", title="License identified", detail=license_value[:300], confidence=0.8))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{package}@{version}" if version else package,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"License audit for {package}: {license_value[:120] or 'unknown'}.",
            findings=findings,
            data={"package": package, "version": version, "ecosystem": ecosystem, "license": license_value, "status": response.status},
            sources=[{"name": "Package registry", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = PackageLicenseAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
