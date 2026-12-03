"""Native VX.2 plugin: MITRE ATT&CK mapping.

Maps keywords in findings/notes to ATT&CK techniques. Local, deterministic
lookup; it is a triage aid, not an authoritative mapping.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

MAPPING = (
    ("T1566", "Phishing", "Initial Access", ("phishing", "spearphish", "email lure", "attachment")),
    ("T1059.001", "PowerShell", "Execution", ("powershell", "frombase64string", "invoke-expression", "iex")),
    ("T1059.003", "Windows Command Shell", "Execution", ("cmd.exe", "command shell", "batch")),
    ("T1204", "User Execution", "Execution", ("enable macro", "enable content", "run the file", "user execution")),
    ("T1053", "Scheduled Task/Job", "Persistence", ("schtasks", "cron", "scheduled task", "systemd timer")),
    ("T1547", "Boot or Logon Autostart", "Persistence", ("run key", "currentversion\\\\run", "launchagent", "startup")),
    ("T1078", "Valid Accounts", "Defense Evasion", ("valid account", "stolen credential", "default password")),
    ("T1003", "OS Credential Dumping", "Credential Access", ("credential dumping", "lsass", "mimikatz", "sam database")),
    ("T1110", "Brute Force", "Credential Access", ("brute force", "password spraying", "credential stuffing")),
    ("T1552", "Unsecured Credentials", "Credential Access", ("wallet.dat", "login data", "secrets", "api key")),
    ("T1021", "Remote Services", "Lateral Movement", ("rdp", "ssh", "smb", "winrm", "remote service")),
    ("T1505.003", "Web Shell", "Persistence", ("webshell", "web shell", "eval($_post", "shell_exec")),
    ("T1071.004", "DNS", "Command and Control", ("dns tunneling", "dns c2", "dns beacon")),
    ("T1071.001", "Web Protocols", "Command and Control", ("http c2", "https c2", "beacon", "cobaltstrike")),
    ("T1041", "Exfiltration Over C2", "Exfiltration", ("exfiltration", "exfiltrate", "data theft")),
    ("T1486", "Data Encrypted for Impact", "Impact", ("ransomware", "encrypted files", "decrypt", "bitcoin")),
    ("T1490", "Inhibit System Recovery", "Impact", ("delete shadow copies", "vssadmin", "recovery disabled")),
    ("T1190", "Exploit Public-Facing Application", "Initial Access", ("public-facing", "cve-", "exploit", "rce")),
)


class MitreAttackMapperTool:
    spec = ToolSpec(
        id="mitre_attack_mapper",
        name="MITRE ATT&CK Mapper",
        pack="threat",
        description="Map keywords from findings or notes to MITRE ATT&CK techniques and tactics.",
        inputs=[InputField(name="target", label="FINDINGS / NOTES", placeholder="Paste findings, alerts, or analyst notes…", type="textarea")],
        mode="local",
        auth="none",
        risk="low",
        tags=["threat", "mitre", "attack", "mapping", "local"],
        cache_ttl=0,
        sample="PowerShell encoded command and ransomware note",
        sources=["Local ATT&CK keyword map"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "").lower()
        if not text.strip():
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Paste findings or notes.", risk=make_risk(0))
        techniques: List[Dict[str, Any]] = []
        for technique_id, name, tactic, keywords in MAPPING:
            hits = [keyword for keyword in keywords if keyword in text]
            if hits:
                techniques.append({"id": technique_id, "name": name, "tactic": tactic, "matched": hits})
        findings: List[Finding] = []
        if techniques:
            findings.append(
                Finding(
                    severity="info",
                    title="ATT&CK techniques mapped",
                    detail=", ".join(f"{item['id']} {item['name']}" for item in techniques[:12]),
                    recommendation="Use the mapped techniques to guide detection and response coverage.",
                    tags=["mitre", "attack"],
                    confidence=0.7,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No ATT&CK keywords matched", detail="The local map found no technique keywords.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"text ({len(text)} chars)",
            risk=make_risk(0, confidence=0.7),
            summary=f"ATT&CK mapping: {len(techniques)} technique(s) matched.",
            findings=findings,
            data={"techniques": techniques, "count": len(techniques)},
            sources=[{"name": "Local ATT&CK keyword map", "status": "ok"}],
        )


_TOOL = MitreAttackMapperTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
