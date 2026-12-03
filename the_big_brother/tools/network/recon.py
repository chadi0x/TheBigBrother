"""Native VX.2 network intelligence: ASN, reverse IP and DNS zone posture.

All lookups are read-only and use keyless public data sources.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import quote, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


async def _doh(ctx: ToolContext, name: str, record_type: str) -> Dict[str, Any]:
    url = f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={record_type}"
    response = await asyncio.to_thread(ctx.http.get, url, timeout=15.0, headers={"accept": "application/dns-json"})
    return response.json if isinstance(response.json, dict) else {}


def _answers(payload: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for answer in payload.get("Answer", []) or []:
        if isinstance(answer, dict) and answer.get("data"):
            values.append(str(answer["data"]))
    return values


class AsnIntelTool:
    spec = ToolSpec(
        id="asn_intel",
        name="ASN & BGP Intelligence",
        pack="network",
        description="Resolve an IP or ASN to prefixes, holder, country and announced address space via BGPView.",
        inputs=[InputField(name="target", label="IP / ASN", placeholder="8.8.8.8 or AS15169")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["network", "asn", "bgp", "routing", "keyless"],
        cache_ttl=900,
        sample="AS15169",
        sources=["BGPView", "Google DoH"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        if not raw:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter an IP or ASN.", risk=make_risk(0))
        asn = ""
        if re.match(r"^(AS)?\d+$", raw, re.I):
            asn = raw.upper().lstrip("AS") if raw.upper().startswith("AS") else raw
            url = f"https://api.bgpview.io/asn/{asn}"
            response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
            payload = response.json if isinstance(response.json, dict) else {}
            data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
            prefixes = data.get("prefixes") if isinstance(data.get("prefixes"), list) else []
            holder = data.get("name") or data.get("description_short") or ""
            country = data.get("country_code") or ""
        else:
            host = urlsplit(raw if "://" in raw else f"//{raw}").hostname or raw
            try:
                ipaddress.ip_address(host)
            except ValueError:
                dns = await _doh(ctx, host, "A")
                hosts = [value for value in _answers(dns) if re.match(r"^\d+\.\d+\.\d+\.\d+$", value)]
                if not hosts:
                    return ResultEnvelope(tool=self.spec.id, target=raw, status="degraded", summary=f"Could not resolve {host}.", risk=make_risk(0))
                host = hosts[0]
            url = f"https://api.bgpview.io/ip/{host}"
            response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
            payload = response.json if isinstance(response.json, dict) else {}
            data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
            prefixes = data.get("prefixes") if isinstance(data.get("prefixes"), list) else []
            holder = (prefixes[0].get("asn", {}) or {}).get("name", "") if prefixes else ""
            country = (prefixes[0].get("asn", {}) or {}).get("country_code", "") if prefixes else ""
            asn = str((prefixes[0].get("asn", {}) or {}).get("asn", "")) if prefixes else ""
        prefix_values = [str(item.get("prefix", "")) for item in prefixes if isinstance(item, dict) and item.get("prefix")]
        findings: List[Finding] = []
        if asn:
            findings.append(
                Finding(
                    severity="info",
                    title=f"AS{asn} {holder}".strip(),
                    detail=f"Country {country or 'unknown'}; {len(prefix_values)} prefix(es) announced.",
                    recommendation="Use the announced prefixes to scope authorized testing and asset inventory.",
                    tags=["asn", "routing"],
                    confidence=0.8,
                )
            )
        if len(prefix_values) >= 50:
            findings.append(Finding(severity="info", title="Large announced footprint", detail=f"{len(prefix_values)} prefixes returned.", confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="No BGP data returned", detail=f"HTTP {response.status}.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=raw,
            risk=make_risk(0, confidence=0.75),
            summary=f"ASN intelligence for {raw}: AS{asn or '?'} {holder}, {len(prefix_values)} prefix(es).",
            findings=findings,
            data={"asn": asn, "holder": holder, "country": country, "prefixes": prefix_values[:100], "source_status": response.status},
            sources=[{"name": "BGPView", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class ReverseIpTool:
    spec = ToolSpec(
        id="reverse_ip",
        name="Reverse IP / Co-hosting",
        pack="network",
        description="Find hostnames and exposed services sharing an IP via Shodan InternetDB and HackerTarget.",
        inputs=[InputField(name="target", label="IP ADDRESS", placeholder="93.184.216.34")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["network", "reverse-ip", "cohosting", "keyless"],
        cache_ttl=600,
        sample="93.184.216.34",
        sources=["Shodan InternetDB", "HackerTarget"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        host = str(params.get("target") or "").strip()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ResultEnvelope(tool=self.spec.id, target=host, status="error", summary="Enter a valid IP address.", risk=make_risk(0))
        idb_url = f"https://internetdb.shodan.io/{host}"
        ht_url = f"https://api.hackertarget.com/reverseiplookup/?q={host}"
        idb_response, ht_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, idb_url, timeout=15.0),
            asyncio.to_thread(ctx.http.get, ht_url, timeout=20.0),
        )
        idb = idb_response.json if isinstance(idb_response.json, dict) else {}
        hostnames = [str(item) for item in idb.get("hostnames", []) or [] if item]
        ht_hosts = [
            line.strip()
            for line in ht_response.text.splitlines()
            if line.strip() and "." in line and "error" not in line.lower() and "no records" not in line.lower()
        ]
        combined = sorted(set(hostnames + ht_hosts))
        ports = [int(item) for item in idb.get("ports", []) or [] if str(item).isdigit()]
        vulns = [str(item) for item in idb.get("vulns", []) or []]
        findings: List[Finding] = []
        score = 0
        if combined:
            findings.append(
                Finding(
                    severity="info",
                    title="Co-hosted hostnames",
                    detail=", ".join(combined[:20]),
                    recommendation="Review sibling hosts for shared ownership before scoping tests.",
                    tags=["reverse-ip", "cohosting"],
                    confidence=0.75,
                )
            )
        if vulns:
            score += 45
            findings.append(
                Finding(
                    severity="high",
                    title="Known vulnerabilities on the IP",
                    detail=", ".join(vulns[:20]),
                    recommendation="Validate and patch the exposed services; confirm ownership first.",
                    tags=["vulnerability", "exposure"],
                    confidence=0.8,
                )
            )
        if ports:
            findings.append(Finding(severity="info", title="Exposed ports", detail=", ".join(str(port) for port in ports[:30]), confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No reverse-IP records", detail="Neither source returned hostnames or services.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=host,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Reverse IP {host}: {len(combined)} hostname(s), {len(ports)} port(s), {len(vulns)} known vulnerability signal(s).",
            findings=findings,
            data={"ip": host, "hostnames": combined[:100], "ports": ports, "vulns": vulns, "tags": idb.get("tags", [])},
            sources=[
                {"name": "Shodan InternetDB", "url": idb_url, "status": "ok" if idb_response.status == 200 else "degraded"},
                {"name": "HackerTarget", "url": ht_url, "status": "ok" if ht_response.status == 200 else "degraded"},
            ],
        ).sort_findings()


class DnsZoneAuditTool:
    spec = ToolSpec(
        id="dns_zone_audit",
        name="DNS Zone Audit",
        pack="network",
        description="Check NS redundancy, DNSSEC DS, CAA, MX and SOA posture through DNS-over-HTTPS.",
        inputs=[InputField(name="target", label="DOMAIN", placeholder="example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["dns", "dnssec", "caa", "zone", "keyless"],
        cache_ttl=600,
        sample="example.com",
        sources=["Cloudflare DoH"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        domain = str(params.get("target") or "").strip().lower().lstrip("@")
        domain = re.sub(r"^https?://", "", domain).split("/")[0]
        if "." not in domain:
            return ResultEnvelope(tool=self.spec.id, target=domain, status="error", summary="Enter a domain.", risk=make_risk(0))
        ns, ds, caa, mx, soa = await asyncio.gather(
            _doh(ctx, domain, "NS"),
            _doh(ctx, domain, "DS"),
            _doh(ctx, domain, "CAA"),
            _doh(ctx, domain, "MX"),
            _doh(ctx, domain, "SOA"),
        )
        ns_values = [value.rstrip(".") for value in _answers(ns)]
        ds_values = _answers(ds)
        caa_values = _answers(caa)
        mx_values = _answers(mx)
        soa_values = _answers(soa)
        findings: List[Finding] = []
        score = 0
        if len(ns_values) == 1:
            score += 10
            findings.append(Finding(severity="low", title="Single authoritative nameserver", detail=ns_values[0], recommendation="Use at least two nameservers in separate networks.", tags=["dns", "redundancy"], confidence=0.85))
        if not ns_values:
            score += 25
            findings.append(Finding(severity="medium", title="No NS records returned", detail="The zone may not exist or may be misconfigured.", tags=["dns"], confidence=0.7))
        if not ds_values:
            score += 15
            findings.append(Finding(severity="medium", title="DNSSEC not signed", detail="No DS record was returned for the zone.", recommendation="Enable DNSSEC at the registrar and DNS provider.", tags=["dns", "dnssec"], confidence=0.8))
        if not caa_values:
            score += 15
            findings.append(Finding(severity="medium", title="No CAA records", detail="Any CA may issue certificates for this domain.", recommendation="Publish CAA records restricting issuance to your CAs.", tags=["dns", "caa", "tls"], confidence=0.8))
        if not mx_values:
            findings.append(Finding(severity="info", title="No MX records", detail="The domain does not advertise mail delivery.", confidence=0.6))
        if ns_values:
            findings.append(Finding(severity="info", title="Authoritative nameservers", detail=", ".join(ns_values[:8]), confidence=0.85))
        return ResultEnvelope(
            tool=self.spec.id,
            target=domain,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"DNS zone audit for {domain}: {len(ns_values)} NS, DS={len(ds_values)}, CAA={len(caa_values)}, MX={len(mx_values)}.",
            findings=findings,
            data={"domain": domain, "ns": ns_values, "ds": ds_values, "caa": caa_values, "mx": mx_values, "soa": soa_values[:2]},
            sources=[{"name": "Cloudflare DoH", "url": "https://cloudflare-dns.com/dns-query", "status": "ok"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (AsnIntelTool(), ReverseIpTool(), DnsZoneAuditTool()):
        registry.register(tool, replace=True)
