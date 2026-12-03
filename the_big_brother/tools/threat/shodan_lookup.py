"""Native VX.2 plugin: Shodan InternetDB lookup.

Keyless host intelligence: open ports, hostnames, CPEs, tags and known
vulnerabilities. No API key required.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class ShodanLookupTool:
    spec = ToolSpec(
        id="shodan_lookup",
        name="Shodan Lookup",
        pack="threat",
        description="Keyless Shodan InternetDB host lookup: ports, hostnames, CPEs, tags and known vulnerabilities.",
        inputs=[InputField(name="target", label="IP / DOMAIN", placeholder="8.8.8.8")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "shodan", "host", "exposure", "keyless"],
        cache_ttl=600,
        sample="8.8.8.8",
        sources=["Shodan InternetDB", "Google DoH"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        if not raw:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter an IP or domain.", risk=make_risk(0))
        host = raw
        try:
            ipaddress.ip_address(host)
        except ValueError:
            dns = await asyncio.to_thread(
                ctx.http.get,
                f"https://dns.google/resolve?name={raw}&type=A",
                timeout=15.0,
            )
            payload = dns.json if isinstance(dns.json, dict) else {}
            answers = [item.get("data") for item in payload.get("Answer", []) or [] if isinstance(item, dict)]
            hosts = [value for value in answers if value and re.match(r"^\d+\.\d+\.\d+\.\d+$", str(value))]
            if not hosts:
                return ResultEnvelope(tool=self.spec.id, target=raw, status="degraded", summary=f"Could not resolve {raw}.", risk=make_risk(0))
            host = str(hosts[0])
        url = f"https://internetdb.shodan.io/{host}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        payload = response.json if isinstance(response.json, dict) else {}
        ports = [int(item) for item in payload.get("ports", []) or [] if str(item).isdigit()]
        hostnames = [str(item) for item in payload.get("hostnames", []) or []]
        vulns = [str(item) for item in payload.get("vulns", []) or []]
        cpes = [str(item) for item in payload.get("cpes", []) or []]
        tags = [str(item) for item in payload.get("tags", []) or []]
        findings: List[Finding] = []
        score = 0
        if vulns:
            score += min(70, 20 + len(vulns) * 8)
            findings.append(
                Finding(
                    severity="high" if len(vulns) < 5 else "critical",
                    title=f"{len(vulns)} known vulnerability signal(s)",
                    detail=", ".join(vulns[:20]),
                    recommendation="Validate the CVEs against the exposed service and patch or isolate it.",
                    tags=["vulnerability", "shodan"],
                    confidence=0.8,
                )
            )
        dangerous = [port for port in ports if port in (21, 23, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017)]
        if dangerous:
            score += 25
            findings.append(Finding(severity="high", title="Sensitive ports exposed", detail=", ".join(str(port) for port in dangerous), recommendation="Restrict access and require authentication.", tags=["network", "exposure"], confidence=0.85))
        if ports:
            findings.append(Finding(severity="info", title="Observed open ports", detail=", ".join(str(port) for port in ports[:50]), confidence=0.8))
        if hostnames:
            findings.append(Finding(severity="info", title="Observed hostnames", detail=", ".join(hostnames[:20]), confidence=0.75))
        if not findings:
            findings.append(Finding(severity="info", title="No InternetDB records", detail=f"HTTP {response.status} for {host}.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=raw,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Shodan InternetDB {host}: {len(ports)} port(s), {len(hostnames)} hostname(s), {len(vulns)} vulnerability signal(s).",
            findings=findings,
            data={"ip": host, "ports": ports, "hostnames": hostnames, "vulns": vulns, "cpes": cpes, "tags": tags, "status": response.status},
            sources=[{"name": "Shodan InternetDB", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = ShodanLookupTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
