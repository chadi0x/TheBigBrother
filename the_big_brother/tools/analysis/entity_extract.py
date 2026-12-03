"""Native VX.2 plugin: entity extraction from free text.

Paste a note, email body, paste dump, or chat log and get typed entities and
IOCs ready for the evidence graph. Purely local; no network calls.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import IOC, Entity, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}\b")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ASN_RE = re.compile(r"\bAS\d{1,6}\b", re.IGNORECASE)
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})\b",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"(?<![\w.])\+?[1-9]\d{7,14}(?![\w.])")

FILE_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "tiff",
    "css", "js", "mjs", "map", "html", "htm", "xml", "json", "yaml", "yml",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "gz", "tar",
    "exe", "dll", "so", "dylib", "bin", "py", "rb", "go", "rs", "java",
}


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_domain(value: str) -> bool:
    if "." not in value:
        return False
    tld = value.rsplit(".", 1)[-1].lower()
    if tld in FILE_EXTENSIONS:
        return False
    return len(value) <= 253


def _add(bucket: Dict[str, List[str]], key: str, value: str) -> None:
    value = value.strip().strip(".,;:)]}\"'")
    if value and value not in bucket.setdefault(key, []):
        bucket[key].append(value)


def extract_entities(text: str) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}

    emails = EMAIL_RE.findall(text)
    for value in emails:
        _add(found, "email", value.lower())

    urls = URL_RE.findall(text)
    for value in urls:
        _add(found, "url", value)

    for value in IPV4_RE.findall(text):
        if _valid_ip(value):
            _add(found, "ip", value)
    for value in IPV6_RE.findall(text):
        if _valid_ip(value):
            _add(found, "ip", value)

    for value in HASH_RE.findall(text):
        length = len(value)
        if length == 32:
            _add(found, "hash_md5", value.lower())
        elif length == 40:
            _add(found, "hash_sha1", value.lower())
        elif length == 64:
            _add(found, "hash_sha256", value.lower())

    for value in CVE_RE.findall(text):
        _add(found, "cve", value.upper())

    for value in ETH_RE.findall(text):
        _add(found, "wallet_evm", value)
    for value in BTC_RE.findall(text):
        _add(found, "wallet_btc", value)

    for value in ASN_RE.findall(text):
        _add(found, "asn", value.upper())
    for value in ONION_RE.findall(text):
        _add(found, "onion", value.lower())
    for value in PHONE_RE.findall(text):
        digits = re.sub(r"\D", "", value)
        if 8 <= len(digits) <= 15:
            _add(found, "phone", value)

    for value in DOMAIN_RE.findall(text):
        candidate = value.lower().strip(".")
        if _is_domain(candidate):
            _add(found, "domain", candidate)

    return found


class EntityExtractTool:
    spec = ToolSpec(
        id="entity_extract",
        name="Entity Extractor",
        pack="analysis",
        description=(
            "Extract emails, domains, URLs, IPs, hashes, CVEs, wallets, ASNs, "
            "onion addresses and phone numbers from free text. Local only."
        ),
        inputs=[
            InputField(
                name="target",
                label="TEXT",
                placeholder="Paste a note, email body, paste dump or chat log…",
                type="textarea",
                hint="Extraction is local; nothing is transmitted.",
            )
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["local", "entities", "iocs", "analysis"],
        cache_ttl=0,
        sample="Contact john.doe@example.com, 8.8.8.8, CVE-2021-44228",
        sources=["Local regex + validation"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "")
        found = extract_entities(text)
        entities: List[Entity] = []
        iocs: List[IOC] = []
        for entity_type, values in found.items():
            for value in values:
                entities.append(
                    Entity(
                        type=entity_type,
                        value=value,
                        label=value,
                        confidence=0.9 if entity_type in ("email", "ip", "cve") else 0.7,
                        attributes={"source": "text"},
                    )
                )
                iocs.append(
                    IOC(
                        type=entity_type,
                        value=value,
                        confidence=0.9 if entity_type in ("email", "ip", "cve") else 0.7,
                        tags=["extracted"],
                    )
                )
        counts = {key: len(values) for key, values in sorted(found.items())}
        total = sum(counts.values())
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"text:{digest}",
            risk=make_risk(0),
            summary=f"Extracted {total} entities across {len(counts)} types from {len(text)} characters.",
            entities=entities,
            iocs=iocs,
            data={
                "counts": counts,
                "total": total,
                "characters": len(text),
                "preview": re.sub(r"\s+", " ", text).strip()[:240],
            },
            notes=["Extraction is heuristic. Validate before acting on an indicator."],
        )


_TOOL = EntityExtractTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
