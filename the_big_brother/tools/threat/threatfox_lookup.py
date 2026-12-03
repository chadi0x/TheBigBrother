"""Native VX.2 plugin: ThreatFox lookup (abuse.ch).

Keyless search for an IOC in the ThreatFox database, including malware family,
threat type and confidence.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxTool:
    spec = ToolSpec(
        id="threatfox_lookup",
        name="ThreatFox Lookup",
        pack="threat",
        description="Search ThreatFox for an IP, domain, URL or hash and return malware/threat context.",
        inputs=[
            InputField(
                name="target",
                label="IOC",
                placeholder="45.155.205.233",
                hint="IP, domain, URL or file hash.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "threatfox", "malware", "ioc", "keyless"],
        cache_ttl=900,
        sample="45.155.205.233",
        sources=["ThreatFox (abuse.ch)"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide an IOC.",
                risk=make_risk(0),
            )

        response = await asyncio.to_thread(
            ctx.http.post,
            THREATFOX_URL,
            json_body={"query": "search_ioc", "search_term": target},
            timeout=20.0,
        )
        payload = response.json if isinstance(response.json, dict) else {}
        status = str(payload.get("query_status", ""))
        records = [item for item in payload.get("data", []) or [] if isinstance(item, dict)]

        findings: List[Finding] = []
        malware = sorted({str(item.get("malware", "")) for item in records if item.get("malware")})
        threat_types = sorted({str(item.get("threat_type", "")) for item in records if item.get("threat_type")})
        max_confidence = 0
        for item in records:
            try:
                confidence = int(item.get("confidence_level") or 0)
            except (TypeError, ValueError):
                confidence = 0
            max_confidence = max(max_confidence, confidence)

        if records:
            severity = "high" if max_confidence >= 75 or malware else "medium"
            findings.append(
                Finding(
                    severity=severity,
                    title="ThreatFox match",
                    detail=(
                        f"{len(records)} record(s); malware: {', '.join(malware[:6]) or 'unknown'}; "
                        f"threat types: {', '.join(threat_types[:6]) or 'unknown'}; "
                        f"max confidence: {max_confidence}."
                    ),
                    recommendation="Treat the indicator as malicious until independently verified; block and hunt.",
                    tags=["threatfox", "malware", "ioc"],
                    confidence=0.85,
                )
            )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="No ThreatFox records",
                    detail=f"No ThreatFox match for {target} (status: {status or 'unknown'}).",
                    confidence=0.6,
                )
            )

        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(75 if records else 0, confidence=0.85),
            summary=(
                f"ThreatFox returned {len(records)} record(s) for {target}"
                + (f" ({', '.join(malware[:4])})" if malware else "")
                + "."
                if records
                else f"No ThreatFox records for {target}."
            ),
            findings=findings,
            data={
                "target": target,
                "query_status": status,
                "record_count": len(records),
                "malware": malware,
                "threat_types": threat_types,
                "max_confidence": max_confidence,
                "records": records[:25],
            },
            sources=[{"name": "ThreatFox (abuse.ch)", "url": THREATFOX_URL, "status": "ok" if response.status == 200 else "degraded"}],
        )


_TOOL = ThreatFoxTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
