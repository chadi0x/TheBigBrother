"""Native VX.2 plugin: OpenPhish feed lookup.

Checks a URL against the public OpenPhish feed. Keyless and read-only.
"""
from __future__ import annotations

import asyncio
import urllib.parse
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

FEED = "https://openphish.com/feed.txt"


def _normalize(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.rstrip("/")


class OpenPhishTool:
    spec = ToolSpec(
        id="openphish_lookup",
        name="OpenPhish Lookup",
        pack="threat",
        description="Check whether a URL appears in the public OpenPhish phishing feed.",
        inputs=[
            InputField(
                name="target",
                label="URL",
                placeholder="https://login.example-verify.com/",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "phishing", "openphish", "ioc", "keyless"],
        cache_ttl=600,
        sample="https://example.com/",
        sources=["OpenPhish feed"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a URL.",
                risk=make_risk(0),
            )
        response = await asyncio.to_thread(ctx.http.get, FEED, timeout=25.0)
        lines = [line.strip() for line in response.text.splitlines() if line.strip()] if response.status == 200 else []
        normalized = _normalize(target)
        matches = [line for line in lines if _normalize(line) == normalized]
        host = (urllib.parse.urlsplit(target if "://" in target else "https://" + target).hostname or "").lower()
        host_matches = [line for line in lines if host and host in _normalize(line)] if host else []

        findings: List[Finding] = []
        if matches:
            findings.append(
                Finding(
                    severity="high",
                    title="URL is in the OpenPhish feed",
                    detail=f"Exact match: {matches[0][:300]}",
                    recommendation="Block the URL and treat any credentials entered as compromised.",
                    tags=["phishing", "openphish"],
                    confidence=0.9,
                )
            )
        elif host_matches:
            findings.append(
                Finding(
                    severity="medium",
                    title="Host appears in the OpenPhish feed",
                    detail="Related feed entries: " + ", ".join(item[:180] for item in host_matches[:5]),
                    recommendation="Review the related phishing URLs and block the host if appropriate.",
                    tags=["phishing", "openphish"],
                    confidence=0.75,
                )
            )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="No OpenPhish match",
                    detail=f"The URL was not found in the current feed ({len(lines)} entries).",
                    confidence=0.6,
                )
            )

        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(80 if matches else 45 if host_matches else 0, confidence=0.85),
            summary=(
                f"OpenPhish: exact match for {target}."
                if matches
                else f"OpenPhish: host-level match found for {target}."
                if host_matches
                else f"OpenPhish: no match for {target}."
            ),
            findings=findings,
            data={
                "feed_size": len(lines),
                "exact_match": matches[:5],
                "host_matches": host_matches[:10],
            },
            sources=[{"name": "OpenPhish feed", "url": FEED, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = OpenPhishTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
