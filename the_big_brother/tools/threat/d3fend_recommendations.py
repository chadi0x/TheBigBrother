"""Native VX.2 plugin: D3FEND recommendations.

Maps ATT&CK technique IDs or keywords to D3FEND defensive countermeasures. Local
and deterministic.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

MAPPING = {
    "T1566": [("D3-ET", "Email Filtering"), ("D3-MFA", "Multi-factor Authentication"), ("D3-AL", "Account Locking")],
    "T1059": [("D3-EAL", "Executable Allowlisting"), ("D3-PSA", "Process Spawn Analysis"), ("D3-SICA", "System Call Analysis")],
    "T1059.001": [("D3-PSA", "Process Spawn Analysis"), ("D3-EAL", "Executable Allowlisting")],
    "T1003": [("D3-CSPP", "Credential Store Process Protection"), ("D3-PLA", "Process Lineage Analysis")],
    "T1486": [("D3-BAN", "Backup"), ("D3-RAPA", "Restore Access Policy"), ("D3-FH", "File Hashing")],
    "T1071": [("D3-NTA", "Network Traffic Analysis"), ("D3-DNSAL", "DNS Allowlisting")],
    "T1071.004": [("D3-DNSAL", "DNS Allowlisting"), ("D3-NTA", "Network Traffic Analysis")],
    "T1110": [("D3-AL", "Account Locking"), ("D3-MFA", "Multi-factor Authentication"), ("D3-ANET", "Authentication Event Thresholding")],
    "T1021": [("D3-RS", "Remote Service Access Control"), ("D3-NI", "Network Isolation")],
    "T1505.003": [("D3-FCA", "File Content Analysis"), ("D3-WSAA", "Web Server Authentication")],
    "T1190": [("D3-PV", "Patch Validation"), ("D3-WAF", "Web Application Firewall"), ("D3-SU", "Software Update")],
    "T1078": [("D3-MFA", "Multi-factor Authentication"), ("D3-AL", "Account Locking"), ("D3-ANET", "Authentication Event Thresholding")],
}
KEYWORDS = {
    "phishing": "T1566",
    "powershell": "T1059.001",
    "credential dumping": "T1003",
    "ransomware": "T1486",
    "dns c2": "T1071.004",
    "brute force": "T1110",
    "rdp": "T1021",
    "webshell": "T1505.003",
    "cve-": "T1190",
    "valid account": "T1078",
}


class D3fendRecommendationsTool:
    spec = ToolSpec(
        id="d3fend_recommendations",
        name="D3FEND Recommendations",
        pack="threat",
        description="Map ATT&CK techniques or keywords to D3FEND defensive countermeasures.",
        inputs=[InputField(name="target", label="ATT&CK IDs / FINDINGS", placeholder="T1566, T1059.001, ransomware", type="textarea")],
        mode="local",
        auth="none",
        risk="low",
        tags=["threat", "d3fend", "defense", "mitre", "local"],
        cache_ttl=0,
        sample="T1566 T1059.001",
        sources=["Local D3FEND map"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "")
        upper = text.upper()
        techniques: List[str] = [item for item in MAPPING if item in upper]
        lower = text.lower()
        for keyword, technique in KEYWORDS.items():
            if keyword in lower and technique not in techniques:
                techniques.append(technique)
        recommendations: List[Dict[str, Any]] = []
        seen = set()
        for technique in techniques:
            for d3_id, name in MAPPING.get(technique, []):
                if d3_id in seen:
                    continue
                seen.add(d3_id)
                recommendations.append({"id": d3_id, "name": name, "for_technique": technique})
        findings = []
        if recommendations:
            findings.append(
                Finding(
                    severity="info",
                    title="Defensive countermeasures",
                    detail=", ".join(f"{item['id']} {item['name']}" for item in recommendations[:12]),
                    recommendation="Prioritize the countermeasures that map to your detected techniques.",
                    tags=["d3fend", "defense"],
                    confidence=0.7,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No D3FEND mapping", detail="No known technique keywords were found.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"text ({len(text)} chars)",
            risk=make_risk(0),
            summary=f"D3FEND recommendations: {len(recommendations)} countermeasure(s) for {len(techniques)} technique(s).",
            findings=findings,
            data={"techniques": techniques, "recommendations": recommendations},
            sources=[{"name": "Local D3FEND map", "status": "ok"}],
        )


_TOOL = D3fendRecommendationsTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
