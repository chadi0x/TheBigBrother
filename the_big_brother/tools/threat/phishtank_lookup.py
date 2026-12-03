"""Native VX.2 plugin: PhishTank / OpenPhish lookup.

Checks a URL or domain against the OpenPhish feed and returns the PhishTank
verification link. Keyless and read-only.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import quote, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

FEED_URL = "https://openphish.com/feed.txt"


class PhishtankLookupTool:
    spec = ToolSpec(
        id="phishtank_lookup",
        name="PhishTank / OpenPhish",
        pack="threat",
        description="Check a URL or domain against the OpenPhish feed and surface a PhishTank verification link.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com/login")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "phishing", "openphish", "phishtank", "keyless"],
        cache_ttl=600,
        sample="https://example.com/login",
        sources=["OpenPhish", "PhishTank"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        if not raw:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a URL or domain.", risk=make_risk(0))
        target = raw if "://" in raw else f"https://{raw}"
        host = (urlsplit(target).hostname or "").lower()
        response = await asyncio.to_thread(ctx.http.get, FEED_URL, timeout=25.0)
        feed = [line.strip() for line in response.text.splitlines() if line.strip()]
        host_hits = [url for url in feed if (urlsplit(url).hostname or "").lower() == host]
        exact = target.rstrip("/") in {url.rstrip("/") for url in feed}
        findings: List[Finding] = []
        if exact or host_hits:
            findings.append(
                Finding(
                    severity="high",
                    title="Phishing feed match",
                    detail=f"{len(host_hits)} OpenPhish entr(y/ies) for {host}.",
                    recommendation="Block the URL/domain, hunt for clicks, and preserve the feed evidence.",
                    tags=["phishing", "feed"],
                    confidence=0.9,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No OpenPhish feed match", detail=f"Checked {host} against {len(feed)} active entries.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=raw,
            risk=make_risk(80 if (exact or host_hits) else 0, confidence=0.85),
            summary=f"Phishing lookup for {host}: {'match' if (exact or host_hits) else 'no match'} in {len(feed)} OpenPhish entries.",
            findings=findings,
            data={"target": raw, "host": host, "exact_match": exact, "host_matches": host_hits[:20], "feed_size": len(feed), "phishtank_url": f"https://www.phishtank.com/checkurl.php?url={quote(target)}"},
            sources=[{"name": "OpenPhish", "url": FEED_URL, "status": "ok" if response.status == 200 else "degraded"}, {"name": "PhishTank", "url": "https://www.phishtank.com/", "status": "skipped"}],
        ).sort_findings()


_TOOL = PhishtankLookupTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
