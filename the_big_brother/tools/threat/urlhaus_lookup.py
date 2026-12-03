"""Native VX.2 plugin: URLhaus lookup (abuse.ch).

Keyless lookup for malicious URLs and hosts. Uses the public URLhaus API.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST = "https://urlhaus-api.abuse.ch/v1/host/"


class URLhausTool:
    spec = ToolSpec(
        id="urlhaus_lookup",
        name="URLhaus Lookup",
        pack="threat",
        description="Check a URL, domain or IP against the URLhaus malware URL database.",
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN / IP",
                placeholder="http://malicious.example/payload.exe",
                hint="URLs use the URL endpoint; domains/IPs use the host endpoint.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "urlhaus", "malware", "ioc", "keyless"],
        cache_ttl=900,
        sample="http://example.com/payload.exe",
        sources=["URLhaus (abuse.ch)"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a URL, domain or IP.",
                risk=make_risk(0),
            )

        is_url = bool(re.match(r"^https?://", target, re.I))
        endpoint = URLHAUS_URL if is_url else URLHAUS_HOST
        key = "url" if is_url else "host"
        response = await asyncio.to_thread(
            ctx.http.post,
            endpoint,
            json_body={key: target},
            timeout=20.0,
        )
        payload = response.json if isinstance(response.json, dict) else {}
        status = str(payload.get("query_status", ""))
        records: List[Dict[str, Any]] = []
        if is_url:
            if status == "ok":
                records.append(payload)
        else:
            for item in payload.get("urls", []) or []:
                if isinstance(item, dict):
                    records.append(item)

        findings: List[Finding] = []
        tags = sorted(
            {
                str(tag)
                for record in records
                for tag in (record.get("tags") or [])
                if tag
            }
        )
        threats = sorted({str(record.get("threat", "")) for record in records if record.get("threat")})
        if records:
            findings.append(
                Finding(
                    severity="high",
                    title="URLhaus match",
                    detail=(
                        f"{len(records)} record(s) for {target}; threat: "
                        + (", ".join(threats) if threats else "unspecified")
                        + (f"; tags: {', '.join(tags[:12])}" if tags else "")
                    ),
                    recommendation="Block the indicator and investigate the payload/hosting infrastructure.",
                    tags=["urlhaus", "malware", "ioc"],
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="No URLhaus records",
                    detail=f"No URLhaus match for {target} (status: {status or 'unknown'}).",
                    confidence=0.6,
                )
            )

        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(80 if records else 0, confidence=0.85),
            summary=(
                f"URLhaus returned {len(records)} record(s) for {target}."
                if records
                else f"No URLhaus records for {target}."
            ),
            findings=findings,
            data={
                "target": target,
                "query_status": status,
                "record_count": len(records),
                "threats": threats,
                "tags": tags,
                "records": records[:25],
            },
            sources=[{"name": "URLhaus (abuse.ch)", "url": endpoint, "status": "ok" if response.status == 200 else "degraded"}],
        )


_TOOL = URLhausTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
