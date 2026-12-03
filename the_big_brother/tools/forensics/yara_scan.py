"""Native VX.2 plugin: YARA scanning.

Runs built-in triage rules plus optional user-supplied YARA rules against a
base64 file. Uses `yara-python`; degrades cleanly if the engine is unavailable.
Local only.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

BUILTIN_RULES = r"""
rule Suspicious_PowerShell {
  meta:
    severity = "high"
    description = "PowerShell obfuscation or encoded execution marker"
  strings:
    $a = "FromBase64String" ascii wide
    $b = "Invoke-Expression" ascii wide
    $c = "-EncodedCommand" ascii wide
    $d = "IEX" ascii wide
  condition:
    any of them
}

rule Ransomware_Note {
  meta:
    severity = "critical"
    description = "Ransomware note or extortion wording"
  strings:
    $a = "your files have been encrypted" ascii wide nocase
    $b = "all your files are encrypted" ascii wide nocase
    $c = "decrypt" ascii wide nocase
    $d = "bitcoin" ascii wide nocase
  condition:
    any of them
}

rule Webshell_PHP {
  meta:
    severity = "high"
    description = "PHP webshell or command execution primitive"
  strings:
    $a = "eval($_POST" ascii
    $b = "base64_decode(" ascii
    $c = "shell_exec(" ascii
    $d = "passthru(" ascii
  condition:
    any of them
}

rule Credential_Stealer {
  meta:
    severity = "high"
    description = "Credential, cookie or wallet store access"
  strings:
    $a = "Login Data" ascii wide
    $b = "wallet.dat" ascii wide
    $c = "Cookies" ascii wide
    $d = "Discord" ascii wide
  condition:
    any of them
}

rule CobaltStrike_Meterpreter {
  meta:
    severity = "critical"
    description = "C2 or post-exploitation framework marker"
  strings:
    $a = "CobaltStrike" ascii wide
    $b = "beacon.dll" ascii wide
    $c = "Meterpreter" ascii wide
    $d = "meterpreter" ascii
  condition:
    any of them
}

rule Crypto_Miner {
  meta:
    severity = "medium"
    description = "Cryptomining pool or miner marker"
  strings:
    $a = "stratum+tcp" ascii wide
    $b = "xmrig" ascii wide nocase
    $c = "minerd" ascii wide nocase
    $d = "cpuminer" ascii wide nocase
  condition:
    any of them
}

rule UPX_Packer {
  meta:
    severity = "low"
    description = "UPX packer marker"
  strings:
    $a = "UPX!" ascii
  condition:
    $a
}
"""

SEVERITY_SCORE = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}


class YaraScanTool:
    spec = ToolSpec(
        id="yara_scan",
        name="YARA Scan",
        pack="forensics",
        description=(
            "Run built-in triage YARA rules plus optional custom rules against a "
            "file. Local only; requires yara-python for the engine."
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
            InputField(
                name="rules",
                label="CUSTOM YARA RULES (OPTIONAL)",
                placeholder="rule MyRule { strings: $a = \"marker\" condition: $a }",
                type="textarea",
                required=False,
                hint="Appended to the built-in triage rules.",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "yara", "malware", "signatures", "local"],
        cache_ttl=0,
        sample="",
        sources=["Built-in YARA rules", "yara-python"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        try:
            import yara  # type: ignore
        except ImportError:
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="degraded",
                summary="YARA engine not installed. Install it with: pip install 'yara-python>=4.5,<5'",
                risk=make_risk(0),
            )
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a file.",
                risk=make_risk(0),
            )
        custom = str(params.get("rules") or "").strip()
        source = BUILTIN_RULES + ("\n" + custom if custom else "")
        rule_count = sum(1 for line in source.splitlines() if line.strip().startswith("rule "))
        try:
            compiled = yara.compile(source=source, includes=False)
            matches = compiled.match(data=data, timeout=10)
        except Exception as exc:  # noqa: BLE001 - surface compiler errors
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary=f"YARA compile/scan failed: {type(exc).__name__}: {exc}",
                risk=make_risk(0),
            )

        findings: List[Finding] = []
        records: List[Dict[str, Any]] = []
        score = 0
        for match in matches:
            meta = match.meta or {}
            severity = str(meta.get("severity", "medium")).lower()
            if severity not in SEVERITY_SCORE:
                severity = "medium"
            score = max(score, SEVERITY_SCORE[severity])
            string_hits: List[Dict[str, Any]] = []
            for string in match.strings:
                identifier = getattr(string, "identifier", "")
                instances = getattr(string, "instances", []) or []
                for instance in instances[:10]:
                    string_hits.append(
                        {
                            "identifier": identifier,
                            "offset": getattr(instance, "offset", 0),
                            "length": getattr(instance, "matched_length", 0),
                        }
                    )
            record = {
                "rule": match.rule,
                "namespace": getattr(match, "namespace", ""),
                "tags": list(getattr(match, "tags", []) or []),
                "meta": meta,
                "strings": string_hits[:20],
            }
            records.append(record)
            findings.append(
                Finding(
                    severity=severity,
                    title=f"YARA match: {match.rule}",
                    detail=str(meta.get("description") or f"{len(string_hits)} string hit(s)."),
                    recommendation="Treat the file as suspicious; correlate with other detections and detonate in a sandbox.",
                    tags=["yara", "malware"] + list(getattr(match, "tags", []) or []),
                    confidence=0.9,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No YARA matches",
                    detail=f"{rule_count} rule(s) were evaluated; no rule matched.",
                    confidence=0.6,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "sample.bin"),
            risk=make_risk(score, confidence=0.9),
            summary=f"YARA scan of {params.get('filename') or 'file'}: {len(records)} match(es) across {rule_count} rule(s).",
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "size": len(data),
                "hashes": hashes(data),
                "rule_count": rule_count,
                "custom_rules": bool(custom),
                "matches": records,
                "yara_version": getattr(yara, "__version__", ""),
            },
            sources=[{"name": "Built-in YARA rules", "status": "ok"}, {"name": "yara-python", "status": "ok"}],
        ).sort_findings()


_TOOL = YaraScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
