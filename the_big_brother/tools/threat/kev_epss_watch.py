"""Native VX.2 plugin: KEV / EPSS watch.

Checks a CVE against CISA KEV and FIRST EPSS. Keyless.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


class KevEpssWatchTool:
    spec = ToolSpec(
        id="kev_epss_watch",
        name="KEV / EPSS Watch",
        pack="threat",
        description="Check a CVE against CISA KEV and FIRST EPSS exploitation probability.",
        inputs=[InputField(name="target", label="CVE ID", placeholder="CVE-2024-3400")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "cve", "kev", "epss", "keyless"],
        cache_ttl=1800,
        sample="CVE-2024-3400",
        sources=["CISA KEV", "FIRST EPSS"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        cve = str(params.get("target") or "").strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,7}$", cve):
            return ResultEnvelope(tool=self.spec.id, target=cve, status="error", summary="Provide a CVE id.", risk=make_risk(0))
        kev_response, epss_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, KEV_URL, timeout=30.0, max_bytes=6_000_000),
            asyncio.to_thread(ctx.http.get, f"{EPSS_URL}?cve={cve}", timeout=20.0),
        )
        kev_payload = kev_response.json if isinstance(kev_response.json, dict) else {}
        kev_match = next(
            (item for item in kev_payload.get("vulnerabilities", []) or [] if str(item.get("cveID", "")).upper() == cve),
            None,
        )
        epss_payload = epss_response.json if isinstance(epss_response.json, dict) else {}
        epss_data = [item for item in epss_payload.get("data", []) or [] if isinstance(item, dict)]
        epss = float(epss_data[0].get("epss") or 0) if epss_data else 0.0
        percentile = float(epss_data[0].get("percentile") or 0) if epss_data else 0.0
        findings = []
        score = 0
        if kev_match:
            score += 70
            findings.append(
                Finding(
                    severity="critical",
                    title="Listed in CISA KEV",
                    detail=f"Known exploited: {kev_match.get('vulnerabilityName', '')}; due date {kev_match.get('dueDate', '')}.",
                    recommendation="Prioritize remediation immediately; exploitation is confirmed in the wild.",
                    tags=["cve", "kev", "exploited"],
                    confidence=0.95,
                )
            )
        if epss >= 0.5:
            score += 25
            findings.append(Finding(severity="high", title="High EPSS score", detail=f"EPSS {epss:.3f} (percentile {percentile:.3f}).", recommendation="Treat as likely to be exploited.", tags=["cve", "epss"], confidence=0.85))
        elif epss >= 0.1:
            score += 12
            findings.append(Finding(severity="medium", title="Elevated EPSS score", detail=f"EPSS {epss:.3f}.", confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No KEV/EPSS priority signal", detail="Not in KEV; EPSS below 0.1.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=cve,
            risk=make_risk(min(100, score), confidence=0.9),
            summary=f"{cve}: KEV={'yes' if kev_match else 'no'}, EPSS={epss:.3f}.",
            findings=findings,
            data={"cve": cve, "kev": kev_match, "epss": epss, "percentile": percentile},
            sources=[{"name": "CISA KEV", "url": KEV_URL, "status": "ok" if kev_response.status == 200 else "degraded"}, {"name": "FIRST EPSS", "url": EPSS_URL, "status": "ok" if epss_response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = KevEpssWatchTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
