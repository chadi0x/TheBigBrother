"""Native VX.2 plugin: passive DNS history.

Combines AlienVault OTX passive DNS with HackerTarget host search and compares
the historical addresses with the current A records.
"""
from __future__ import annotations

import asyncio
import urllib.parse
from typing import Any, Dict, List, Set

from ...core.context import ToolContext
from ...core.dns import doh_a
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import is_domain, normalize_domain


def _as_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("false", "0", "no", "off", "")


def _otx_records(response) -> List[Dict[str, Any]]:
    records = []
    payload = response.json if response.status == 200 else None
    if not isinstance(payload, dict):
        return records
    for item in payload.get("passive_dns", []) or []:
        if not isinstance(item, dict):
            continue
        records.append(
            {
                "hostname": str(item.get("hostname", "")).lower().strip("."),
                "address": str(item.get("address", "")),
                "record_type": str(item.get("record_type", "")),
                "first": item.get("first", ""),
                "last": item.get("last", ""),
                "source": "OTX",
            }
        )
    return records


def _hackertarget_records(response) -> List[Dict[str, Any]]:
    records = []
    if response.status != 200:
        return records
    for line in response.text.splitlines():
        if "," not in line:
            continue
        host, address = line.split(",", 1)
        host = host.strip().lower().strip(".")
        address = address.strip()
        if host and address:
            records.append(
                {
                    "hostname": host,
                    "address": address,
                    "record_type": "A",
                    "first": "",
                    "last": "",
                    "source": "HackerTarget",
                }
            )
    return records


class DnsHistoryTool:
    spec = ToolSpec(
        id="dns_history",
        name="DNS History",
        pack="network",
        description=(
            "Historical hostname/address records from OTX passive DNS and "
            "HackerTarget, compared with the current A records."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOMAIN",
                placeholder="example.com",
                hint="Bare domain; no scheme required.",
            ),
            InputField(
                name="check_current",
                label="CHECK CURRENT DNS",
                placeholder="true",
                type="toggle",
                required=False,
                default=True,
                hint="Compare historical addresses with current A records.",
            ),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["dns", "passive-dns", "history", "infrastructure", "keyless"],
        cache_ttl=900,
        timeout_seconds=90.0,
        sample="example.com",
        sources=["AlienVault OTX", "HackerTarget", "Cloudflare DoH", "Google DoH"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        domain = normalize_domain(str(params.get("target") or ""))
        if not is_domain(domain):
            return ResultEnvelope(
                tool=self.spec.id,
                target=domain,
                status="error",
                summary="Enter a valid domain, e.g. example.com",
                risk=make_risk(0),
            )

        otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns"
        ht_url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}"
        otx_response, ht_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, otx_url, timeout=20.0),
            asyncio.to_thread(ctx.http.get, ht_url, timeout=20.0),
        )
        records = _otx_records(otx_response) + _hackertarget_records(ht_response)

        hosts: Set[str] = set()
        addresses: Set[str] = set()
        for record in records:
            if record["hostname"]:
                hosts.add(record["hostname"])
            if record["address"]:
                addresses.add(record["address"])

        check_current = _as_bool(params.get("check_current"), True)
        current: List[str] = []
        if check_current:
            try:
                current = await asyncio.to_thread(doh_a, ctx.http, domain, timeout=5.0)
            except Exception:
                current = []

        historical_only = sorted(addresses - set(current)) if current else []
        findings: List[Finding] = []
        score = 0
        if records:
            findings.append(
                Finding(
                    severity="info",
                    title="Historical DNS records found",
                    detail=f"{len(records)} record(s) across {len(hosts)} hostname(s) and {len(addresses)} address(es).",
                    recommendation="Review old addresses for abandoned infrastructure or origin exposure.",
                    tags=["dns", "history"],
                    confidence=0.7,
                )
            )
        if historical_only:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="Historical addresses not in current DNS",
                    detail="",  # filled below
                    recommendation="Check whether these addresses still serve the domain or expose origin infrastructure.",
                    tags=["dns", "history"],
                    confidence=0.65,
                )
            )
            findings[-1].detail = "Addresses previously associated with the domain: " + ", ".join(historical_only[:10])
        if not records:
            findings.append(
                Finding(
                    severity="info",
                    title="No passive DNS history returned",
                    detail="OTX and HackerTarget returned no records for this domain.",
                    confidence=0.5,
                )
            )

        summary = (
            f"Passive DNS history for {domain}: {len(records)} record(s), "
            f"{len(hosts)} hostname(s), {len(addresses)} address(es)"
            + (f", {len(historical_only)} historical-only" if historical_only else "")
            + "."
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=domain,
            risk=make_risk(score, confidence=0.7),
            summary=summary,
            findings=findings,
            data={
                "domain": domain,
                "record_count": len(records),
                "hostnames": sorted(hosts),
                "addresses": sorted(addresses),
                "current_addresses": current,
                "historical_only": historical_only,
                "records": records[:300],
            },
            sources=[
                {"name": "AlienVault OTX", "status": "ok" if otx_response.status == 200 else "degraded"},
                {"name": "HackerTarget", "status": "ok" if ht_response.status == 200 else "degraded"},
            ],
        ).sort_findings()


_TOOL = DnsHistoryTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
