"""Native VX.2 plugin: subdomain enumeration.

Passive sources first (crt.sh certificate transparency + HackerTarget), with
optional DNS resolution of the discovered names. The engine never brute-forces
and never sends traffic to the discovered hosts unless resolution is enabled.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse
from typing import Any, Dict, List, Set

from ...core.context import ToolContext
from ...core.dns import doh_a
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import is_domain, normalize_domain

SENSITIVE_LABELS = {
    "admin": "administrative",
    "api": "API",
    "app": "application",
    "backup": "backup",
    "billing": "billing",
    "dev": "development",
    "git": "source control",
    "internal": "internal",
    "jenkins": "CI/CD",
    "jira": "ticketing",
    "legacy": "legacy",
    "mail": "mail",
    "old": "old",
    "portal": "portal",
    "staging": "staging",
    "test": "test",
    "vpn": "VPN",
}


def _as_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("false", "0", "no", "off", "")


def _clean_name(value: str) -> str:
    name = value.strip().lower().strip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


def _collect_crtsh(response) -> tuple[Set[str], Set[str]]:
    names: Set[str] = set()
    wildcards: Set[str] = set()
    if response.status != 200 or not isinstance(response.json, list):
        return names, wildcards
    for entry in response.json:
        if not isinstance(entry, dict):
            continue
        for value in str(entry.get("name_value", "")).splitlines():
            raw = value.strip().lower().strip(".")
            if raw.startswith("*."):
                wildcards.add(raw[2:])
                continue
            name = _clean_name(raw)
            if name:
                names.add(name)
    return names, wildcards


def _collect_hackertarget(response) -> Set[str]:
    names: Set[str] = set()
    if response.status != 200:
        return names
    for line in response.text.splitlines():
        host = line.split(",")[0].strip().lower().strip(".")
        if host:
            names.add(host)
    return names


class SubdomainEnumTool:
    spec = ToolSpec(
        id="subdomain_enum",
        name="Subdomain Enumeration",
        pack="network",
        description=(
            "Enumerate subdomains from certificate transparency (crt.sh) and "
            "HackerTarget, optionally resolve live hosts, and flag sensitive "
            "labels such as admin, staging, vpn or jenkins."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOMAIN",
                placeholder="example.com",
                hint="Passive CT + host search; no brute force.",
            ),
            InputField(
                name="resolve",
                label="RESOLVE DNS",
                placeholder="true",
                type="toggle",
                required=False,
                default=True,
                hint="Resolve up to 40 discovered names (adds DNS queries).",
            ),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["dns", "subdomains", "ct", "passive", "keyless"],
        cache_ttl=900,
        timeout_seconds=90.0,
        sample="example.com",
        sources=["crt.sh", "HackerTarget", "Cloudflare DoH", "Google DoH"],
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

        ct_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
        ht_url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}"
        ct_response, ht_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, ct_url, timeout=45.0),
            asyncio.to_thread(ctx.http.get, ht_url, timeout=20.0),
        )

        found: Set[str] = set()
        wildcards: Set[str] = set()
        sources_used: List[str] = []
        if ct_response.status == 200:
            ct_names, ct_wildcards = _collect_crtsh(ct_response)
            wildcards |= ct_wildcards
            if ct_names:
                found |= ct_names
                sources_used.append("crt.sh")
        if ht_response.status == 200:
            ht_names = _collect_hackertarget(ht_response)
            if ht_names:
                found |= ht_names
                sources_used.append("HackerTarget")

        names = sorted(
            name
            for name in found
            if (name == domain or name.endswith("." + domain))
            and re.match(r"^[a-z0-9](?:[a-z0-9\-_.]*[a-z0-9])?$", name)
        )

        resolve = _as_bool(params.get("resolve"), True)
        entries: List[Dict[str, Any]] = []
        if resolve:
            for name in names[:40]:
                try:
                    ips = await asyncio.to_thread(doh_a, ctx.http, name, timeout=4.0)
                except Exception:
                    ips = []
                entries.append({"name": name, "ips": ips, "live": bool(ips)})
            for name in names[40:]:
                entries.append({"name": name, "ips": [], "live": False})
        else:
            entries = [{"name": name, "ips": [], "live": None} for name in names]

        sensitive = []
        for name in names:
            labels = name.split(".")[0].split("-")
            hits = sorted({SENSITIVE_LABELS[label] for label in labels if label in SENSITIVE_LABELS})
            if hits:
                sensitive.append({"name": name, "reasons": hits})

        findings: List[Finding] = []
        if sensitive:
            findings.append(
                Finding(
                    severity="medium",
                    title="Sensitive-looking subdomains exposed",
                    detail="Future or forgotten administrative surfaces: "
                    + ", ".join(item["name"] for item in sensitive[:12]),
                    recommendation="Review each host, require authentication and remove stale DNS records.",
                    tags=["subdomains", "attack-surface"],
                    confidence=0.8,
                )
            )
        if wildcards:
            findings.append(
                Finding(
                    severity="info",
                    title="Wildcard certificate observed",
                    detail="Certificate transparency contains wildcard names for: "
                    + ", ".join(sorted(wildcards)[:8]),
                    recommendation="Confirm every wildcard host is intentional and monitored.",
                    tags=["subdomains", "certificate"],
                    confidence=0.7,
                )
            )
        if len(names) > 100:
            findings.append(
                Finding(
                    severity="low",
                    title="Large subdomain footprint",
                    detail=f"{len(names)} unique names were observed in public sources.",
                    recommendation="Inventory the perimeter and monitor for new names.",
                    tags=["subdomains", "inventory"],
                    confidence=0.7,
                )
            )
        if not names:
            findings.append(
                Finding(
                    severity="info",
                    title="No subdomains returned",
                    detail="Public sources returned no names for this apex domain.",
                    recommendation="Try an apex with certificate history or add a passive DNS provider.",
                    tags=["subdomains", "coverage"],
                    confidence=0.5,
                )
            )

        risky = len(sensitive) * 8 + (10 if len(names) > 100 else 0)
        if not names:
            risky = 0
        summary = (
            f"{len(names)} unique subdomain(s) for {domain} from "
            + (", ".join(sources_used) if sources_used else "no reachable source")
            + (f"; {len(sensitive)} sensitive label(s)" if sensitive else "")
            + "."
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=domain,
            risk=make_risk(risky, confidence=0.75),
            summary=summary,
            findings=findings,
            data={
                "domain": domain,
                "count": len(names),
                "subdomains": entries,
                "sensitive": sensitive,
                "wildcards": sorted(wildcards),
                "sources_used": sources_used,
            },
            sources=[{"name": name, "status": "ok"} for name in sources_used],
        ).sort_findings()


_TOOL = SubdomainEnumTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
