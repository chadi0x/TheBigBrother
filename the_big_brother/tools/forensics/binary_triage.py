"""Native VX.2 plugin: binary triage.

Hashes, type detection, entropy, printable strings and suspicious indicators
for a file supplied as base64. Local only; the file never leaves the process.
"""
from __future__ import annotations

from typing import Any, Dict

from ...core.context import ToolContext
from ...core.files import (
    decode_file_input,
    detect_type,
    extract_indicators,
    extract_strings,
    hashes,
    shannon_entropy,
    suspicious_hits,
)
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class BinaryTriageTool:
    spec = ToolSpec(
        id="binary_triage",
        name="Binary Triage",
        pack="forensics",
        description=(
            "Identify a file, compute hashes and entropy, extract strings and "
            "flag suspicious APIs, URLs and script patterns. Local only."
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
                default="upload.bin",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "malware", "binary", "hash", "strings", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local file analysis"],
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
        kind = detect_type(data)
        digest = hashes(data)
        entropy = shannon_entropy(data)
        strings = extract_strings(data)
        indicators = extract_indicators(strings)
        suspicious = suspicious_hits(strings)

        findings: list[Finding] = []
        score = 0
        if entropy >= 7.2 and len(data) > 4096:
            score += 25
            findings.append(
                Finding(
                    severity="medium",
                    title="High entropy / likely packed or encrypted",
                    detail=f"Shannon entropy {entropy} over {len(data)} bytes.",
                    recommendation="Inspect with a sandbox or unpacker; do not execute on a workstation.",
                    tags=["binary", "entropy", "packing"],
                    confidence=0.75,
                )
            )
        if suspicious:
            score += 45
            findings.append(
                Finding(
                    severity="high",
                    title="Suspicious strings and API references",
                    detail="Matched: " + ", ".join(suspicious[:12]),
                    recommendation="Treat the file as potentially malicious; detonate in an isolated sandbox.",
                    tags=["binary", "malware", "strings"],
                    confidence=0.8,
                )
            )
        if indicators["urls"]:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="Embedded URLs",
                    detail=", ".join(indicators["urls"][:8]),
                    recommendation="Review the destinations and block them if the file is untrusted.",
                    tags=["binary", "network"],
                    confidence=0.7,
                )
            )
        if kind["category"] in ("executable", "script"):
            score += 10
            findings.append(
                Finding(
                    severity="medium",
                    title=f"Executable content: {kind['type']}",
                    detail=f"Detected {kind['type']} ({kind['category']}).",
                    recommendation="Verify provenance and signature before execution.",
                    tags=["binary", "executable"],
                    confidence=0.9,
                )
            )
        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No suspicious indicators in the local triage",
                    detail="This is not a malware verdict; it only reflects the checks above.",
                    confidence=0.5,
                )
            )

        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or kind["type"]),
            risk=make_risk(score, confidence=0.75),
            summary=(
                f"{kind['type']} file, {len(data)} bytes, entropy {entropy}, "
                f"sha256 {digest['sha256'][:16]}…, {len(strings)} string(s), "
                f"{len(suspicious)} suspicious pattern(s)."
            ),
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "type": kind,
                "size": len(data),
                "hashes": digest,
                "entropy": entropy,
                "strings": strings[:100],
                "indicators": indicators,
                "suspicious": suspicious,
            },
            sources=[{"name": "Local file analysis", "status": "ok"}],
        ).sort_findings()


_TOOL = BinaryTriageTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
