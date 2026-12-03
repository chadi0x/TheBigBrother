"""Native VX.2 plugin: sanctions and PEP screening.

Searches OpenSanctions for a name and reports matches with dataset and score
context. Keyless best-effort; may degrade when the API requires a key.
"""
from __future__ import annotations

import asyncio
import urllib.parse

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class SanctionsPepTool:
    spec = ToolSpec(
        id="sanctions_pep",
        name="Sanctions & PEP Screen",
        pack="identity",
        description="Search OpenSanctions for a name and surface matches, datasets and scores.",
        inputs=[InputField(name="target", label="NAME / COMPANY", placeholder="Vladimir Putin")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["identity", "sanctions", "pep", "compliance", "keyless"],
        cache_ttl=900,
        sample="Vladimir Putin",
        sources=["OpenSanctions"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope:
        name = str(params.get("target") or "").strip()
        if not name:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a name or company.", risk=make_risk(0))
        url = f"https://api.opensanctions.org/search/default?q={urllib.parse.quote(name)}&limit=10"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        payload = response.json if isinstance(response.json, dict) else {}
        results = [item for item in payload.get("results", []) or [] if isinstance(item, dict)]
        records = []
        for item in results:
            score = float(item.get("score") or 0)
            records.append(
                {
                    "caption": item.get("caption", ""),
                    "schema": item.get("schema", ""),
                    "score": round(score, 3),
                    "datasets": item.get("datasets", []),
                    "countries": item.get("countries", []),
                }
            )
        top = max((record["score"] for record in records), default=0)
        findings = []
        if top >= 0.8:
            findings.append(
                Finding(
                    severity="high",
                    title="Potential sanctions/PEP match",
                    detail="Top matches: " + ", ".join(record["caption"] for record in records[:5]),
                    recommendation="Verify identity with additional identifiers; do not treat a name match as conclusive.",
                    tags=["sanctions", "pep", "compliance"],
                    confidence=0.75,
                )
            )
        elif records:
            findings.append(
                Finding(
                    severity="low",
                    title="Possible low-confidence matches",
                    detail=", ".join(record["caption"] for record in records[:5]),
                    recommendation="Review the matches and add identifiers (DOB, country, ID) before acting.",
                    tags=["sanctions", "pep"],
                    confidence=0.5,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No OpenSanctions matches", detail="The search returned no records.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=name,
            risk=make_risk(80 if top >= 0.8 else 20 if records else 0, confidence=0.7),
            summary=f"Sanctions/PEP screen for {name}: {len(records)} result(s), top score {top:.2f}.",
            findings=findings,
            data={"name": name, "total": payload.get("total", len(records)), "results": records},
            sources=[{"name": "OpenSanctions", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = SanctionsPepTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
