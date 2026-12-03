"""Native VX.2 plugin: PDF forensics.

Local static inspection for JavaScript, auto-actions, launch actions, embedded
files, encryption and metadata. Accepts a PDF as base64.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _metadata(raw: str, key: str) -> str:
    match = re.search(r"/" + re.escape(key) + r"\s*\(([^)]*)\)", raw, re.I)
    return match.group(1)[:300] if match else ""


class PdfForensicsTool:
    spec = ToolSpec(
        id="pdf_forensics",
        name="PDF Forensics",
        pack="forensics",
        description=(
            "Inspect a PDF for JavaScript, auto-actions, launch actions, embedded "
            "files, encryption, metadata and incremental updates. Local only."
        ),
        inputs=[
            InputField(
                name="target",
                label="PDF FILE",
                placeholder="Choose a PDF…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="document.pdf",
                required=False,
                default="document.pdf",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "pdf", "malware", "document", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local PDF parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a PDF file.",
                risk=make_risk(0),
            )
        raw = data.decode("latin-1", errors="ignore")
        if not raw.lstrip().startswith("%PDF"):
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="The supplied file is not a PDF (%PDF header missing).",
                risk=make_risk(0),
            )

        flags = {
            "javascript": bool(re.search(r"/(JavaScript|JS)\b", raw, re.I)),
            "open_action": bool(re.search(r"/OpenAction\b", raw, re.I)),
            "additional_action": bool(re.search(r"/AA\b", raw)),
            "launch_action": bool(re.search(r"/Launch\b", raw, re.I)),
            "embedded_file": bool(re.search(r"/EmbeddedFile\b", raw, re.I)),
            "encrypt": bool(re.search(r"/Encrypt\b", raw, re.I)),
            "uri": bool(re.search(r"/URI\b", raw, re.I)),
        }
        version = ""
        match = re.search(r"%PDF-(\d\.\d)", raw)
        if match:
            version = match.group(1)
        objects = len(re.findall(r"\bobj\b", raw))
        streams = len(re.findall(r"\bstream\b", raw))
        eofs = len(re.findall(r"%%EOF", raw))

        findings: List[Finding] = []
        score = 0
        if flags["launch_action"]:
            score += 60
            findings.append(
                Finding(
                    severity="critical",
                    title="PDF contains a Launch action",
                    detail="A /Launch action can execute an external program when the PDF is opened.",
                    recommendation="Treat as malicious unless the origin is fully trusted; detonate in a sandbox.",
                    tags=["pdf", "malware", "launch"],
                    confidence=0.9,
                )
            )
        if flags["javascript"]:
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="PDF contains JavaScript",
                    detail=" /JavaScript or /JS objects are present.",
                    recommendation="Disable PDF JavaScript in readers and inspect the script in a sandbox.",
                    tags=["pdf", "javascript"],
                    confidence=0.9,
                )
            )
        if flags["open_action"] or flags["additional_action"]:
            score += 25
            findings.append(
                Finding(
                    severity="high",
                    title="PDF has an automatic action",
                    detail=" /OpenAction or /AA can trigger behaviour on open.",
                    recommendation="Review the action target before opening the document.",
                    tags=["pdf", "action"],
                    confidence=0.85,
                )
            )
        if flags["embedded_file"]:
            score += 25
            findings.append(
                Finding(
                    severity="high",
                    title="PDF embeds another file",
                    detail="An /EmbeddedFile object is present.",
                    recommendation="Extract and scan the embedded payload separately.",
                    tags=["pdf", "embedded"],
                    confidence=0.85,
                )
            )
        if flags["encrypt"]:
            score += 8
            findings.append(
                Finding(
                    severity="low",
                    title="PDF is encrypted",
                    detail=" /Encrypt is present; content may be partially unreadable.",
                    recommendation="Obtain the password through an authorized channel if needed.",
                    tags=["pdf", "encryption"],
                    confidence=0.8,
                )
            )
        if flags["uri"]:
            score += 5
            findings.append(
                Finding(
                    severity="low",
                    title="PDF contains URI actions",
                    detail="Links to external resources are present.",
                    recommendation="Review outbound links before opening.",
                    tags=["pdf", "links"],
                    confidence=0.7,
                )
            )
        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No active-content indicators",
                    detail="The local parser found no JavaScript, launch/auto actions or embedded files.",
                    confidence=0.6,
                )
            )

        score = min(100, score)
        metadata = {
            key: _metadata(raw, key)
            for key in ("Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate")
        }
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "document.pdf"),
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"PDF {version or 'unknown version'}: {objects} object(s), {streams} stream(s), "
                f"{eofs} EOF marker(s); JavaScript={flags['javascript']}, "
                f"launch={flags['launch_action']}, embedded={flags['embedded_file']}."
            ),
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "version": version,
                "size": len(data),
                "hashes": hashes(data),
                "objects": objects,
                "streams": streams,
                "incremental_updates": max(0, eofs - 1),
                "flags": flags,
                "metadata": {key: value for key, value in metadata.items() if value},
            },
            sources=[{"name": "Local PDF parser", "status": "ok"}],
        ).sort_findings()


_TOOL = PdfForensicsTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
