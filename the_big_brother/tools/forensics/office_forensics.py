"""Native VX.2 plugin: Office document forensics.

Inspects OOXML (docx/xlsx/pptx) and legacy OLE documents for macros, external
relationships, remote templates, DDE, embedded executables, URLs and metadata.
Local only.
"""
from __future__ import annotations

import io
import re
import zipfile
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
SUSPICIOUS_EXTS = (".exe", ".dll", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".jar", ".lnk")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
EXTERNAL_REL_RE = re.compile(r"Target=\"([^\"]+)\"[^>]*TargetMode=\"External\"", re.I)


def _core_metadata(zf: zipfile.ZipFile) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    try:
        core = zf.read("docProps/core.xml").decode("utf-8", errors="ignore")
    except KeyError:
        core = ""
    for key, tag in (
        ("creator", "dc:creator"),
        ("last_modified_by", "cp:lastModifiedBy"),
        ("created", "dcterms:created"),
        ("modified", "dcterms:modified"),
        ("title", "dc:title"),
    ):
        match = re.search(rf"<{re.escape(tag)}[^>]*>([^<]*)</{re.escape(tag)}>", core, re.I)
        if match:
            metadata[key] = match.group(1)[:300]
    try:
        app = zf.read("docProps/app.xml").decode("utf-8", errors="ignore")
    except KeyError:
        app = ""
    for key, tag in (("application", "Application"), ("company", "Company")):
        match = re.search(rf"<{tag}>([^<]*)</{tag}>", app, re.I)
        if match:
            metadata[key] = match.group(1)[:300]
    return metadata


class OfficeForensicsTool:
    spec = ToolSpec(
        id="office_forensics",
        name="Office Document Forensics",
        pack="forensics",
        description=(
            "Inspect OOXML/OLE documents for macros, external relationships, "
            "remote templates, DDE, embedded executables, URLs and metadata."
        ),
        inputs=[
            InputField(
                name="target",
                label="OFFICE FILE",
                placeholder="Choose a .docx/.xlsx/.pptx/.doc…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="document.docx",
                required=False,
                default="document.docx",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "office", "document", "macro", "phishing", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local OOXML/OLE parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide an Office document.",
                risk=make_risk(0),
            )
        filename = str(params.get("filename") or "document")
        digest = hashes(data)
        findings: List[Finding] = []
        score = 0
        metadata: Dict[str, str] = {}
        entries: List[Dict[str, Any]] = []
        external_targets: List[str] = []
        urls: List[str] = []
        embedded: List[str] = []
        macros = False
        legacy_ole = data.startswith(OLE_MAGIC)

        if zipfile.is_zipfile(io.BytesIO(data)):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    names = zf.namelist()
                    metadata = _core_metadata(zf)
                    macros = any(name.lower().endswith("vbaproject.bin") for name in names)
                    documents = [
                        name
                        for name in names
                        if name.startswith(("word/document", "word/settings", "xl/workbook", "xl/sharedStrings", "ppt/slides/"))
                        and name.endswith(".xml")
                    ]
                    document_text = ""
                    for name in documents:
                        try:
                            document_text += "\n" + zf.read(name).decode("utf-8", errors="ignore")
                        except Exception:
                            continue
                    urls = sorted(set(URL_RE.findall(document_text)))[:30]
                    for name in names:
                        info = zf.getinfo(name)
                        entries.append({"name": name, "size": info.file_size, "compressed": info.compress_size})
                        lower = name.lower()
                        if "embeddings/" in lower or lower.endswith(SUSPICIOUS_EXTS):
                            embedded.append(name)
                        if lower.endswith(".rels"):
                            try:
                                rels = zf.read(name).decode("utf-8", errors="ignore")
                            except Exception:
                                continue
                            external_targets.extend(EXTERNAL_REL_RE.findall(rels))
                    dde = bool(re.search(r"\bDDEAUTO\b|\bDDE\b", document_text, re.I))
                    template = bool(re.search(r"attachedTemplate|remoteTemplate", document_text, re.I))
                    total_size = sum(item["size"] for item in entries)
                    total_compressed = sum(max(1, item["compressed"]) for item in entries)
                    ratio = total_size / max(1, total_compressed)
            except Exception as exc:
                return ResultEnvelope(
                    tool=self.spec.id,
                    target=filename,
                    status="error",
                    summary=f"Could not parse the archive: {type(exc).__name__}: {exc}",
                    risk=make_risk(0),
                )
            if macros:
                score += 45
                findings.append(
                    Finding(
                        severity="high",
                        title="VBA macros present",
                        detail="A vbaProject.bin was found in the document package.",
                        recommendation="Do not enable macros; inspect the macro source in an isolated environment.",
                        tags=["office", "macro"],
                        confidence=0.95,
                    )
                )
            if external_targets:
                score += 30
                findings.append(
                    Finding(
                        severity="high",
                        title="External relationships in document",
                        detail="External targets: " + ", ".join(sorted(set(external_targets))[:8]),
                        recommendation="Block the external targets and treat the document as potentially malicious.",
                        tags=["office", "external"],
                        confidence=0.9,
                    )
                )
            if template:
                score += 25
                findings.append(
                    Finding(
                        severity="high",
                        title="Remote template reference",
                        detail="attachedTemplate/remoteTemplate indicates remote template injection.",
                        recommendation="Do not open the document until the template URL is verified.",
                        tags=["office", "template"],
                        confidence=0.85,
                    )
                )
            if dde:
                score += 30
                findings.append(
                    Finding(
                        severity="high",
                        title="DDE field detected",
                        detail="DDE/DDEAUTO can execute commands without macros.",
                        recommendation="Block DDE in Office policy and treat the document as malicious.",
                        tags=["office", "dde"],
                        confidence=0.9,
                    )
                )
            if embedded:
                score += 35
                findings.append(
                    Finding(
                        severity="critical",
                        title="Embedded executable or object",
                        detail=", ".join(embedded[:10]),
                        recommendation="Extract and scan the embedded payload separately.",
                        tags=["office", "embedded"],
                        confidence=0.9,
                    )
                )
            if urls:
                score += 8
                findings.append(
                    Finding(
                        severity="low",
                        title="URLs inside document content",
                        detail=", ".join(urls[:8]),
                        recommendation="Review the destinations before opening.",
                        tags=["office", "links"],
                        confidence=0.7,
                    )
                )
            if ratio > 100 and total_size > 10_000_000:
                score += 15
                findings.append(
                    Finding(
                        severity="medium",
                        title="High compression ratio",
                        detail=f"{total_size} bytes uncompressed from {total_compressed} compressed ({ratio:.0f}x).",
                        recommendation="Inspect for a zip bomb before extracting.",
                        tags=["office", "archive"],
                        confidence=0.8,
                    )
                )
        elif legacy_ole:
            text = data.decode("latin-1", errors="ignore")
            macros = bool(re.search(r"VBA|AutoOpen|Document_Open|Workbook_Open", text, re.I))
            findings.append(
                Finding(
                    severity="medium" if macros else "info",
                    title="Legacy OLE compound document",
                    detail="The file is a legacy binary Office document; macro indicators "
                    + ("were found." if macros else "were not found by string scan."),
                    recommendation="Prefer OOXML and inspect with a dedicated OLE parser.",
                    tags=["office", "ole"],
                    confidence=0.7,
                )
            )
            if macros:
                score += 30
        else:
            return ResultEnvelope(
                tool=self.spec.id,
                target=filename,
                status="error",
                summary="The file is not a recognized OOXML zip or legacy OLE document.",
                risk=make_risk(0),
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No active-content indicators",
                    detail="No macros, external relationships, DDE, remote templates or embedded payloads were found.",
                    confidence=0.6,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=filename,
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"Office analysis for {filename}: macros={macros}, "
                f"external-relationships={len(set(external_targets))}, embedded={len(embedded)}, "
                f"urls={len(urls)}, risk {score}/100."
            ),
            findings=findings,
            data={
                "filename": filename,
                "size": len(data),
                "hashes": digest,
                "legacy_ole": legacy_ole,
                "macros": macros,
                "external_targets": sorted(set(external_targets))[:30],
                "embedded": embedded[:30],
                "urls": urls,
                "metadata": metadata,
                "entries": entries[:100],
            },
            sources=[{"name": "Local OOXML/OLE parser", "status": "ok"}],
        ).sort_findings()


_TOOL = OfficeForensicsTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
