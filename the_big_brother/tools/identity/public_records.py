"""Native VX.2 public-records tools: GLEIF legal entities and resume forensics."""
from __future__ import annotations

import asyncio
import io
import re
import zipfile
from typing import Any, Dict, List
from urllib.parse import quote

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class PublicRecordsTool:
    spec = ToolSpec(
        id="public_records",
        name="Public Records Pivot",
        pack="identity",
        description="Resolve a company name to GLEIF legal-entity records, jurisdiction, status and addresses.",
        inputs=[InputField(name="target", label="COMPANY / NAME", placeholder="Acme Corporation")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["identity", "company", "gleif", "records", "keyless"],
        cache_ttl=900,
        sample="Acme Corporation",
        sources=["GLEIF"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        name = str(params.get("target") or "").strip()
        if not name:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a company or person name.", risk=make_risk(0))
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={quote(name)}&page[size]=10"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=25.0)
        payload = response.json if isinstance(response.json, dict) else {}
        records: List[Dict[str, Any]] = []
        for item in payload.get("data", []) or []:
            if not isinstance(item, dict):
                continue
            attributes = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
            entity = attributes.get("entity") if isinstance(attributes.get("entity"), dict) else {}
            registration = attributes.get("registration") if isinstance(attributes.get("registration"), dict) else {}
            legal_address = entity.get("legalAddress") if isinstance(entity.get("legalAddress"), dict) else {}
            records.append(
                {
                    "lei": item.get("id", ""),
                    "legal_name": entity.get("legalName", ""),
                    "status": entity.get("status", ""),
                    "jurisdiction": entity.get("jurisdiction", ""),
                    "legal_form": (entity.get("legalForm") or {}).get("id", "") if isinstance(entity.get("legalForm"), dict) else "",
                    "registration_status": registration.get("status", ""),
                    "city": legal_address.get("city", ""),
                    "country": legal_address.get("country", ""),
                    "address": ", ".join(str(part) for part in (legal_address.get("addressLines") or []) if part),
                }
            )
        findings: List[Finding] = []
        if records:
            active = [record for record in records if str(record.get("status", "")).upper() == "ACTIVE"]
            findings.append(
                Finding(
                    severity="info",
                    title="GLEIF legal-entity records",
                    detail=", ".join(f"{record['legal_name']} ({record['lei']}, {record['jurisdiction']})" for record in records[:8]),
                    recommendation="Confirm the LEI and jurisdiction against the official registry before relying on it.",
                    tags=["gleif", "company"],
                    confidence=0.85,
                )
            )
            if not active:
                findings.append(Finding(severity="low", title="No active LEI status", detail="All returned records are inactive or lapsed.", confidence=0.7))
        else:
            findings.append(Finding(severity="info", title="No GLEIF records", detail=f"HTTP {response.status}.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=name,
            risk=make_risk(0, confidence=0.75),
            summary=f"Public records for {name}: {len(records)} GLEIF legal-entity record(s).",
            findings=findings,
            entities=[Entity(type="organization", value=record["legal_name"], label=record["lei"], confidence=0.8, attributes={"jurisdiction": record["jurisdiction"]}) for record in records[:10]],
            data={"name": name, "records": records, "total": (payload.get("meta") or {}).get("pagination", {}).get("total", len(records)) if isinstance(payload.get("meta"), dict) else len(records), "opencorporates_url": f"https://opencorporates.com/companies?q={quote(name)}"},
            sources=[{"name": "GLEIF", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class ResumeForensicsTool:
    spec = ToolSpec(
        id="resume_forensics",
        name="Resume / CV Forensics",
        pack="identity",
        description="Extract metadata, authors, emails, hidden text and tracked changes from a PDF or DOCX resume.",
        inputs=[InputField(name="target", label="RESUME FILE", placeholder="Choose a PDF or DOCX…", type="file")],
        mode="local",
        auth="none",
        risk="low",
        tags=["identity", "resume", "document", "metadata", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local document parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Provide a PDF or DOCX file.", risk=make_risk(0))
        text = ""
        metadata: Dict[str, str] = {}
        tracked = False
        comments = False
        hidden = False
        if data.startswith(b"%PDF"):
            raw = data.decode("latin-1", errors="ignore")
            for key in ("Author", "Creator", "Producer", "CreationDate", "ModDate", "Title"):
                match = re.search(r"/" + key + r"\s*\(([^)]*)\)", raw)
                if match:
                    metadata[key] = match.group(1)[:300]
            text = "\n".join(re.findall(r"\(([^)]{4,})\)", raw))[:20000]
        elif data.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    names = set(archive.namelist())
                    for name in ("docProps/core.xml", "docProps/app.xml"):
                        if name in names:
                            xml = archive.read(name).decode("utf-8", errors="ignore")
                            for key in ("creator", "lastModifiedBy", "created", "modified", "Application"):
                                match = re.search(rf"<{key}>([^<]*)</{key}>", xml)
                                if match:
                                    metadata[key] = match.group(1)[:300]
                    if "word/document.xml" in names:
                        xml = archive.read("word/document.xml").decode("utf-8", errors="ignore")
                        text = re.sub(r"<[^>]+>", " ", xml)
                        tracked = bool(re.search(r"<w:(ins|del)\b", xml))
                        hidden = "w:vanish" in xml
                    comments = "word/comments.xml" in names
            except Exception as exc:
                return ResultEnvelope(tool=self.spec.id, target="", status="error", summary=f"Could not read the DOCX: {type(exc).__name__}: {exc}", risk=make_risk(0))
        else:
            text = data.decode("utf-8", errors="ignore")[:20000]
        emails = sorted(set(re.findall(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", text)))[:30]
        phones = sorted(set(re.findall(r"\+?\d[\d ()\-]{7,}\d", text)))[:20]
        urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", text)))[:30]
        findings: List[Finding] = []
        score = 0
        if tracked:
            score += 20
            findings.append(Finding(severity="medium", title="Tracked changes present", detail="The DOCX contains w:ins/w:del revision markup.", recommendation="Review the revision history for removed or altered claims.", tags=["document", "revisions"], confidence=0.85))
        if comments:
            score += 12
            findings.append(Finding(severity="low", title="Comments present", detail="word/comments.xml is included.", recommendation="Review comments for internal notes not meant for the recipient.", tags=["document", "comments"], confidence=0.8))
        if hidden:
            score += 20
            findings.append(Finding(severity="medium", title="Hidden text formatting", detail="w:vanish is used in the document.", recommendation="Reveal hidden text and review it.", tags=["document", "hidden"], confidence=0.8))
        if metadata.get("Author") or metadata.get("creator"):
            findings.append(Finding(severity="info", title="Document author metadata", detail=metadata.get("Author") or metadata.get("creator", ""), confidence=0.85))
        if emails:
            findings.append(Finding(severity="info", title="Email addresses in the document", detail=", ".join(emails[:10]), confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No document anomalies", detail=f"{len(text)} character(s) parsed.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "resume"),
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Resume forensics: {len(emails)} email(s), {len(urls)} URL(s), tracked={tracked}, comments={comments}, hidden={hidden}.",
            findings=findings,
            data={"metadata": metadata, "emails": emails, "phones": phones, "urls": urls, "tracked_changes": tracked, "comments": comments, "hidden_text": hidden, "text_sample": text[:2000], "hashes": hashes(data)},
            sources=[{"name": "Local document parser", "status": "ok"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (PublicRecordsTool(), ResumeForensicsTool()):
        registry.register(tool, replace=True)
