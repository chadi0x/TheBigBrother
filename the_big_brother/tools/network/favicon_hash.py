"""Native VX.2 plugin: favicon fingerprinting.

Computes SHA-256 and the Shodan-compatible MurmurHash3 favicon hash, plus ready
pivot queries for Shodan and Censys. Useful for grouping hosts that share an
application or origin.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.hashing import sha256_hex, shodan_favicon_hash
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

CANDIDATES = ("/favicon.ico", "/favicon.png", "/apple-touch-icon.png")


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


class FaviconHashTool:
    spec = ToolSpec(
        id="favicon_hash",
        name="Favicon Fingerprint",
        pack="network",
        description=(
            "Fetch the site favicon and compute SHA-256 plus the Shodan-compatible "
            "MurmurHash3 hash, with ready Shodan/Censys pivot queries."
        ),
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN",
                placeholder="https://example.com",
                hint="Scheme optional; https is assumed.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "favicon", "fingerprint", "pivot", "passive", "keyless"],
        cache_ttl=3600,
        sample="https://example.com",
        sources=["Live HTTP favicon"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = _base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid URL or domain.",
                risk=make_risk(0),
            )

        icon = b""
        icon_url = ""
        content_type = ""
        for path in CANDIDATES:
            url = urljoin(base + "/", path.lstrip("/"))
            response = await asyncio.to_thread(ctx.http.get, url, timeout=10.0)
            if response.status == 200 and response.body:
                if len(response.body) > 262144:
                    continue
                icon = response.body
                icon_url = response.final_url or url
                content_type = response.headers.get("content-type", "")
                break

        if not icon:
            return ResultEnvelope(
                tool=self.spec.id,
                target=base,
                risk=make_risk(0),
                summary=f"No favicon found at {base}.",
                findings=[
                    Finding(
                        severity="info",
                        title="No favicon",
                        detail="The common favicon paths returned no usable icon.",
                        confidence=0.7,
                    )
                ],
                data={"base": base, "found": False},
                sources=[{"name": "Live HTTP favicon", "status": "degraded"}],
            )

        favicon_hash = shodan_favicon_hash(icon)
        digest = sha256_hex(icon)
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(0),
            summary=(
                f"Favicon fingerprint for {base}: {len(icon)} bytes, "
                f"mmh3 {favicon_hash}, sha256 {digest[:16]}…"
            ),
            findings=[
                Finding(
                    severity="info",
                    title="Favicon fingerprint",
                    detail=f"Shodan hash {favicon_hash}; SHA-256 {digest}.",
                    recommendation="Pivot on the hash to find hosts sharing this application.",
                    tags=["favicon", "pivot"],
                    confidence=0.9,
                )
            ],
            data={
                "base": base,
                "found": True,
                "favicon_url": icon_url,
                "content_type": content_type,
                "size": len(icon),
                "sha256": digest,
                "mmh3": favicon_hash,
                "shodan_query": f"http.favicon.hash:{favicon_hash}",
                "censys_query": f"services.http.response.favicons.md5_hash:{digest}",
            },
            sources=[{"name": "Live HTTP favicon", "url": icon_url, "status": "ok"}],
        )


_TOOL = FaviconHashTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
