"""Native VX.2 plugin: dork generator.

Builds an operator matrix for Google, GitHub, Shodan, Censys, FOFA, VirusTotal,
Pastebin and LinkedIn from one target. Local only.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class DorkGeneratorTool:
    spec = ToolSpec(
        id="dork_generator",
        name="Dork Studio",
        pack="web",
        description="Generate search-operator dorks across Google, GitHub, Shodan, Censys, FOFA, VirusTotal, Pastebin and LinkedIn.",
        inputs=[InputField(name="target", label="DOMAIN / BRAND / EMAIL", placeholder="example.com")],
        mode="local",
        auth="none",
        risk="low",
        tags=["web", "dork", "osint", "search", "local"],
        cache_ttl=0,
        sample="example.com",
        sources=["Local operator matrix"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        if not raw:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a domain, brand or email.", risk=make_risk(0))
        target = re.sub(r"^https?://", "", raw).split("/")[0]
        domain = target if "." in target else f"{target}.com"
        brand = domain.split(".")[0]
        dorks: Dict[str, List[Dict[str, str]]] = {
            "google": [
                {"label": "Indexed files", "query": f"site:{domain} (filetype:pdf OR filetype:xls OR filetype:doc OR filetype:csv)"},
                {"label": "Admin panels", "query": f"site:{domain} (inurl:admin OR inurl:login OR inurl:dashboard)"},
                {"label": "Directory listings", "query": f"site:{domain} intitle:\"index of\""},
                {"label": "Error pages", "query": f"site:{domain} (\"sql syntax\" OR \"stack trace\" OR \"fatal error\")"},
                {"label": "Cloud buckets", "query": f"site:s3.amazonaws.com \"{brand}\""},
                {"label": "Paste mentions", "query": f"\"{domain}\" (password OR token OR apikey)"},
                {"label": "Email exposure", "query": f"\"@{domain}\" (email OR contact OR mailto)"},
            ],
            "github": [
                {"label": "Org repositories", "query": f"org:{brand}"},
                {"label": "Leaked secrets", "query": f"\"{domain}\" (password OR secret OR token OR apikey)"},
                {"label": "Config files", "query": f"\"{domain}\" (filename:.env OR filename:config.json OR filename:docker-compose.yml)"},
                {"label": "CI workflows", "query": f"\"{domain}\" path:.github/workflows"},
            ],
            "shodan": [
                {"label": "Hostnames", "query": f"hostname:{domain}"},
                {"label": "TLS certificate", "query": f"ssl:\"{domain}\""},
                {"label": "Organization", "query": f"org:\"{brand}\""},
            ],
            "censys": [
                {"label": "Certificate names", "query": f"parsed.names: {domain}"},
                {"label": "Services", "query": f"services.tls.certificates.leaf_data.subject.common_name: {domain}"},
            ],
            "fofa": [
                {"label": "Domain assets", "query": f"domain=\"{domain}\""},
                {"label": "Certificate assets", "query": f"cert=\"{domain}\""},
            ],
            "virustotal": [
                {"label": "Domain report", "query": f"https://www.virustotal.com/gui/domain/{domain}"},
                {"label": "URL search", "query": f"https://www.virustotal.com/gui/search/{domain}"},
            ],
            "pastebin": [
                {"label": "Paste search", "query": f"https://psbdmp.ws/api/v3/search/{domain}"},
                {"label": "Google paste index", "query": f"site:pastebin.com \"{domain}\""},
            ],
            "linkedin": [
                {"label": "Employees", "query": f"site:linkedin.com/in \"{brand}\""},
                {"label": "Company page", "query": f"site:linkedin.com/company \"{brand}\""},
            ],
        }
        total = sum(len(items) for items in dorks.values())
        findings: List[Finding] = []
        if total:
            findings.append(
                Finding(
                    severity="info",
                    title="Dork matrix generated",
                    detail=f"{total} dork(s) across {len(dorks)} platforms for {domain}.",
                    recommendation="Run only against assets you are authorized to assess and respect each platform's terms.",
                    tags=["dork", "osint"],
                    confidence=0.9,
                )
            )
        return ResultEnvelope(
            tool=self.spec.id,
            target=domain,
            risk=make_risk(0, confidence=0.8),
            summary=f"Dork Studio for {domain}: {total} queries across {len(dorks)} platforms.",
            findings=findings,
            data={"domain": domain, "brand": brand, "total": total, "dorks": dorks},
            sources=[{"name": "Local operator matrix", "status": "ok"}],
        ).sort_findings()


_TOOL = DorkGeneratorTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
