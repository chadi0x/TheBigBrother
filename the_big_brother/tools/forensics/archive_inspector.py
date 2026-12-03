"""Native VX.2 plugin: archive inspector.

Lists archive contents and flags path traversal, executables, nested archives,
encrypted entries and suspicious compression ratios. Local only.
"""
from __future__ import annotations

import io
import tarfile
import zipfile
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

EXECUTABLE_EXTS = (".exe", ".dll", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".jar", ".sh", ".elf")
ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz")


class ArchiveInspectorTool:
    spec = ToolSpec(
        id="archive_inspector",
        name="Archive Inspector",
        pack="forensics",
        description=(
            "List archive entries and flag path traversal, executables, nested "
            "archives, encrypted entries and zip-bomb ratios. Local only."
        ),
        inputs=[
            InputField(
                name="target",
                label="ARCHIVE FILE",
                placeholder="Choose a .zip/.tar/.gz…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="archive.zip",
                required=False,
                default="archive.zip",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "archive", "zip", "phishing", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local archive parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide an archive.",
                risk=make_risk(0),
            )
        filename = str(params.get("filename") or "archive")
        entries: List[Dict[str, Any]] = []
        encrypted = False
        if zipfile.is_zipfile(io.BytesIO(data)):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for info in zf.infolist():
                        entries.append(
                            {
                                "name": info.filename,
                                "size": info.file_size,
                                "compressed": info.compress_size,
                                "encrypted": bool(info.flag_bits & 0x1),
                            }
                        )
                        encrypted = encrypted or bool(info.flag_bits & 0x1)
            except Exception as exc:
                return ResultEnvelope(
                    tool=self.spec.id,
                    target=filename,
                    status="error",
                    summary=f"Could not read the zip: {type(exc).__name__}: {exc}",
                    risk=make_risk(0),
                )
        else:
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    for member in tf.getmembers():
                        entries.append(
                            {
                                "name": member.name,
                                "size": member.size,
                                "compressed": 0,
                                "encrypted": False,
                            }
                        )
            except Exception:
                return ResultEnvelope(
                    tool=self.spec.id,
                    target=filename,
                    status="error",
                    summary="The file is not a supported zip or tar archive.",
                    risk=make_risk(0),
                )

        traversal = [entry["name"] for entry in entries if ".." in entry["name"] or entry["name"].startswith(("/", "\\"))]
        executables = [entry["name"] for entry in entries if entry["name"].lower().endswith(EXECUTABLE_EXTS)]
        nested = [entry["name"] for entry in entries if entry["name"].lower().endswith(ARCHIVE_EXTS)]
        total = sum(entry["size"] for entry in entries)
        compressed = sum(max(1, entry["compressed"]) for entry in entries)
        ratio = total / max(1, compressed) if compressed else 0

        findings: List[Finding] = []
        score = 0
        if traversal:
            score += 45
            findings.append(
                Finding(
                    severity="high",
                    title="Archive contains path traversal",
                    detail=", ".join(traversal[:8]),
                    recommendation="Do not extract blindly; use a sandbox and validate entry paths.",
                    tags=["archive", "traversal"],
                    confidence=0.9,
                )
            )
        if executables:
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="Archive contains executable content",
                    detail=", ".join(executables[:10]),
                    recommendation="Treat the archive as potentially malicious and scan the payloads.",
                    tags=["archive", "executable"],
                    confidence=0.9,
                )
            )
        if ratio > 100 and total > 10_000_000:
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="High compression ratio",
                    detail=f"{total} bytes uncompressed from {compressed} compressed ({ratio:.0f}x).",
                    recommendation="Inspect for a zip bomb before extraction.",
                    tags=["archive", "bomb"],
                    confidence=0.8,
                )
            )
        if encrypted:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="Encrypted archive entries",
                    detail="At least one entry is encrypted.",
                    recommendation="Obtain the password through an authorized channel and scan after extraction.",
                    tags=["archive", "encryption"],
                    confidence=0.8,
                )
            )
        if nested:
            score += 8
            findings.append(
                Finding(
                    severity="low",
                    title="Nested archives",
                    detail=", ".join(nested[:10]),
                    recommendation="Inspect nested archives recursively in a sandbox.",
                    tags=["archive", "nested"],
                    confidence=0.7,
                )
            )
        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No archive red flags",
                    detail="No traversal, executables, nested archives or bomb ratios were found.",
                    confidence=0.6,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=filename,
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"Archive {filename}: {len(entries)} entry/entries, {total} bytes uncompressed, "
                f"{len(executables)} executable(s), {len(traversal)} traversal path(s), risk {score}/100."
            ),
            findings=findings,
            data={
                "filename": filename,
                "size": len(data),
                "hashes": hashes(data),
                "entry_count": len(entries),
                "total_uncompressed": total,
                "compression_ratio": round(ratio, 2),
                "traversal": traversal[:30],
                "executables": executables[:30],
                "nested": nested[:30],
                "encrypted": encrypted,
                "entries": entries[:100],
            },
            sources=[{"name": "Local archive parser", "status": "ok"}],
        ).sort_findings()


_TOOL = ArchiveInspectorTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
