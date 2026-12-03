"""Native VX.2 plugin: SBOM generator.

Builds a lightweight component inventory from requirements.txt or package.json
text. Local only.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class SbomGeneratorTool:
    spec = ToolSpec(
        id="sbom_generator",
        name="SBOM Generator",
        pack="appsec",
        description="Build a lightweight component inventory from requirements.txt or package.json.",
        inputs=[InputField(name="target", label="MANIFEST TEXT", placeholder="Paste requirements.txt or package.json…", type="textarea")],
        mode="local",
        auth="none",
        risk="low",
        tags=["appsec", "sbom", "supply-chain", "local"],
        cache_ttl=0,
        sample="requests==2.31.0\nflask>=3.0",
        sources=["Local manifest parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "")
        if not text.strip():
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Paste a manifest.", risk=make_risk(0))
        components: List[Dict[str, str]] = []
        ecosystem = "unknown"
        if text.lstrip().startswith("{"):
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                return ResultEnvelope(tool=self.spec.id, target="", status="error", summary=f"Invalid JSON: {exc}", risk=make_risk(0))
            ecosystem = "npm"
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for name, version in (payload.get(section) or {}).items():
                    components.append({"name": str(name), "version": str(version), "ecosystem": "npm", "scope": section})
        else:
            ecosystem = "pypi"
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:[=<>!~]=?|@)?\s*([^\s;#]*)?", line)
                if match and match.group(1):
                    components.append({"name": match.group(1), "version": match.group(2) or "unpinned", "ecosystem": "pypi", "scope": "runtime"})
        findings = []
        unpinned = [item["name"] for item in components if item["version"] in ("unpinned", "*", "latest", "")]
        if unpinned:
            findings.append(Finding(severity="low", title="Unpinned dependencies", detail=", ".join(unpinned[:20]), recommendation="Pin versions or lockfiles for reproducible builds.", tags=["sbom", "supply-chain"], confidence=0.8))
        if not components:
            findings.append(Finding(severity="info", title="No components parsed", detail="The manifest format was not recognized.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{ecosystem} manifest",
            risk=make_risk(10 if unpinned else 0, confidence=0.8),
            summary=f"SBOM: {len(components)} component(s) from a {ecosystem} manifest; {len(unpinned)} unpinned.",
            findings=findings,
            data={"ecosystem": ecosystem, "component_count": len(components), "components": components[:500], "unpinned": unpinned[:50]},
            sources=[{"name": "Local manifest parser", "status": "ok"}],
        ).sort_findings()


_TOOL = SbomGeneratorTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
