"""Native VX.2 plugin: YouTube channel intelligence.

Fetches a public channel page and extracts channel id, title, subscriber/video
counts, links and description. Keyless HTML parsing.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _url(value: str) -> str:
    text = (value or "").strip()
    if text.startswith("http"):
        return text
    if text.startswith("@"):
        return f"https://www.youtube.com/{text}"
    return f"https://www.youtube.com/@{text}"


class YoutubeIntelTool:
    spec = ToolSpec(
        id="youtube_intel",
        name="YouTube Channel Intel",
        pack="social",
        description="Fetch a public YouTube channel page and extract id, title, subscriber/video counts, links and description.",
        inputs=[InputField(name="target", label="CHANNEL / URL", placeholder="@handle or https://youtube.com/@handle")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "youtube", "profile", "keyless"],
        cache_ttl=600,
        sample="@YouTube",
        sources=["YouTube public page"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = _url(str(params.get("target") or ""))
        response = await asyncio.to_thread(ctx.http.get, target, timeout=20.0)
        html = response.text if response.status == 200 else ""
        channel_id = re.search(r'"channelId":"(UC[\w-]{20,})"', html)
        title = re.search(r"<title>([^<]+)</title>", html)
        subs = re.search(r'"subscriberCountText":\{"simpleText":"([^"]+)"', html)
        videos = re.search(r'"videoCountText":\{"simpleText":"([^"]+)"', html)
        description = re.search(r'"description":"([^"]{0,500})"', html)
        links = sorted(set(re.findall(r'https?://[^\s"<>]+', html)))[:30]
        findings: List[Finding] = []
        if not channel_id and not title:
            findings.append(Finding(severity="info", title="No YouTube channel data", detail=f"HTTP {response.status}", confidence=0.6))
        else:
            findings.append(Finding(severity="info", title="YouTube channel resolved", detail=f"{subs.group(1) if subs else 'subscriber count unknown'}; {videos.group(1) if videos else 'video count unknown'}.", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(0),
            summary=f"YouTube channel: {title.group(1) if title else target}; {subs.group(1) if subs else 'unknown subscribers'}.",
            findings=findings,
            entities=[Entity(type="url", value=target, label=title.group(1) if title else target, confidence=0.9)],
            data={
                "url": target,
                "channel_id": channel_id.group(1) if channel_id else "",
                "title": title.group(1).strip() if title else "",
                "subscribers": subs.group(1) if subs else "",
                "videos": videos.group(1) if videos else "",
                "description": description.group(1) if description else "",
                "links": links,
                "status": response.status,
            },
            sources=[{"name": "YouTube public page", "url": target, "status": "ok" if response.status == 200 else "degraded"}],
        )


_TOOL = YoutubeIntelTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
