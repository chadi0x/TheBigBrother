"""Native VX.2 plugin: malware signature scan.

A small, transparent rule set for common malware, persistence, credential
access, C2 frameworks, miners and obfuscation patterns. This is a triage aid,
not a replacement for a real AV/YARA engine. Local only.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, extract_strings, hashes
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

RULES = (
    ("critical", "Ransomware note language", r"(your files (have been|are) encrypted|all your files|decrypt.*bitcoin|readme.*decrypt)", "Classic ransomware note wording.", "Isolate the host and preserve evidence; do not pay."),
    ("high", "Webshell primitive", r"(eval\s*\(\s*\$_POST|base64_decode\s*\(|passthru\s*\(|shell_exec\s*\(|cmd\.exe\s*/c|powershell\s+-enc)", "Server-side code execution primitive.", "Quarantine the file and review web logs."),
    ("high", "Credential/wallet access", r"(login data|wallet\.dat|metamask|electrum|passwords\.txt|discord.*token|browser.*cookies)", "References credential or wallet stores.", "Treat as a stealer; rotate credentials from a clean device."),
    ("high", "C2 / post-exploitation framework", r"(cobaltstrike|cobalt strike|meterpreter|metasploit|sliver|beacon\.dll|empire)", "Known C2 or post-exploitation marker.", "Block the indicator and hunt for the associated infrastructure."),
    ("medium", "Persistence mechanism", r"(currentversion\\run|schtasks\s+/create|crontab\s+-e|systemd.*\.service|launchagent)", "Persistence-style command or registry path.", "Review the persistence location and remove unauthorized entries."),
    ("medium", "PowerShell obfuscation", r"(frombase64string|invoke-expression|\biex\b|-windowstyle hidden|-nop\b)", "Obfuscated PowerShell execution pattern.", "Decode in a sandbox and inspect the payload."),
    ("medium", "Crypto miner", r"(stratum\+tcp|xmrig|minerd|cpuminer|monero.*pool)", "Cryptomining indicator.", "Remove the miner and review resource usage/billing."),
    ("low", "Packer marker", r"(upx!|mpress|themida|vmprotect)", "Executable packer marker.", "Unpack or detonate in a sandbox before deeper analysis."),
    ("low", "Suspicious archive/dual extension", r"(\.pdf\.exe|\.docx\.exe|\.jpg\.js|\.txt\.scr|\.zip\.js)", "Dual extension disguises an executable.", "Block the file and warn the recipient."),
)


class SignatureScanTool:
    spec = ToolSpec(
        id="signature_scan",
        name="Malware Signature Scan",
        pack="forensics",
        description=(
            "Transparent rule scan for ransomware, webshells, stealers, C2 "
            "frameworks, persistence, obfuscation, miners and packers. Local only."
        ),
        inputs=[
            InputField(
                name="target",
                label="FILE",
                placeholder="Choose a file…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="sample.bin",
                required=False,
                default="sample.bin",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "malware", "signatures", "yara-like", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local signature rules"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a file.",
                risk=make_risk(0),
            )
        text = data.decode("latin-1", errors="ignore")
        strings = "\n".join(extract_strings(data))
        haystack = text + "\n" + strings
        findings: List[Finding] = []
        matches: List[Dict[str, Any]] = []
        score = 0
        severity_score = {"critical": 85, "high": 65, "medium": 40, "low": 20}
        for severity, title, pattern, detail, recommendation in RULES:
            import re

            found = re.findall(pattern, haystack, re.I)
            if not found:
                continue
            matches.append({"rule": title, "severity": severity, "matches": len(found)})
            score = max(score, severity_score[severity])
            findings.append(
                Finding(
                    severity=severity,
                    title=title,
                    detail=f"{detail} Matched {len(found)} occurrence(s).",
                    recommendation=recommendation,
                    tags=["malware", "signature"],
                    confidence=0.8,
                )
            )
        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No signature matches",
                    detail="The local rule set found nothing. This is not a malware verdict.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "sample.bin"),
            risk=make_risk(score, confidence=0.75),
            summary=f"Signature scan: {len(matches)} rule(s) matched for {params.get('filename') or 'file'}.",
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "size": len(data),
                "hashes": hashes(data),
                "matches": matches,
            },
            sources=[{"name": "Local signature rules", "status": "ok"}],
        ).sort_findings()


_TOOL = SignatureScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
