"""Native VX.2 plugin: Hacker News intelligence.

Resolves a public Hacker News user profile via the Firebase API.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class HackerNewsIntelTool:
    spec = ToolSpec(
        id="hackernews_intel",
        name="Hacker News Intel",
        pack="social",
        description="Resolve a public Hacker News profile: karma, account age, about text and submission count.",
        inputs=[InputField(name="target", label="HN USERNAME", placeholder="pg")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "hackernews", "profile", "keyless"],
        cache_ttl=600,
        sample="pg",
        sources=["Hacker News Firebase API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        username = str(params.get("target") or "").strip()
        if not username:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a Hacker News username.", risk=make_risk(0))
        url = f"https://hacker-news.firebaseio.com/v0/user/{username}.json"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=15.0)
        profile = response.json if isinstance(response.json, dict) else {}
        if not profile:
            return ResultEnvelope(
                tool=self.spec.id,
                target=username,
                risk=make_risk(0),
                summary=f"Hacker News user '{username}' not found.",
                findings=[Finding(severity="info", title="User not found", confidence=0.6)],
                data={"username": username},
            )
        created = profile.get("created")
        age = 0
        if isinstance(created, (int, float)):
            age = max(0, int((datetime.now(timezone.utc).timestamp() - created) / 86400))
        submitted = profile.get("submitted") or []
        findings = []
        if age and age < 30:
            findings.append(Finding(severity="medium", title="Recently created Hacker News account", detail=f"{age} day(s) old.", confidence=0.8))
        if not submitted:
            findings.append(Finding(severity="low", title="No submissions", detail="The account has no visible submitted items.", confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="Hacker News profile resolved", detail=f"{profile.get('karma', 0)} karma.", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=username,
            risk=make_risk(10 if age and age < 30 else 0, confidence=0.75),
            summary=f"Hacker News {username}: {profile.get('karma', 0)} karma, {len(submitted)} submitted item(s), account age {age} day(s).",
            findings=findings,
            entities=[Entity(type="username", value=username, confidence=1.0, attributes={"platform": "hackernews"}), Entity(type="url", value=f"https://news.ycombinator.com/user?id={username}", confidence=1.0)],
            data={"profile": profile, "submitted_count": len(submitted), "account_age_days": age},
            sources=[{"name": "Hacker News Firebase API", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = HackerNewsIntelTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
