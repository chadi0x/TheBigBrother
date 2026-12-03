"""Native VX.2 plugin: Mastodon profile intelligence.

Looks up a public Mastodon account by handle via the instance API.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Dict
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _handle(value: str) -> tuple[str, str]:
    text = (value or "").strip()
    if "://" in text:
        parsed = urlsplit(text)
        host = parsed.hostname or ""
        user = parsed.path.strip("/").split("/")[0].lstrip("@")
        return user, host
    text = text.lstrip("@")
    if "@" in text:
        user, host = text.rsplit("@", 1)
        return user, host
    return text, "mastodon.social"


def _age(value: str) -> int:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return max(0, (datetime.now(timezone.utc) - parsed).days)


class MastodonIntelTool:
    spec = ToolSpec(
        id="mastodon_intel",
        name="Mastodon Intelligence",
        pack="social",
        description="Resolve a public Mastodon profile: display name, bio, followers, posts, account age and bot flag.",
        inputs=[InputField(name="target", label="HANDLE", placeholder="@user@mastodon.social")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "mastodon", "fediverse", "profile", "keyless"],
        cache_ttl=600,
        sample="@Gargron@mastodon.social",
        sources=["Mastodon public API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        user, instance = _handle(str(params.get("target") or ""))
        user = re.sub(r"[^A-Za-z0-9_.-]", "", user)
        if not user or not instance:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a Mastodon handle like @user@instance.", risk=make_risk(0))
        url = f"https://{instance}/api/v1/accounts/lookup?acct={user}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=15.0)
        profile = response.json if isinstance(response.json, dict) else {}
        if not profile:
            return ResultEnvelope(
                tool=self.spec.id,
                target=f"{user}@{instance}",
                risk=make_risk(0),
                summary=f"Mastodon account not found: {user}@{instance}.",
                findings=[Finding(severity="info", title="Account not found", confidence=0.6)],
                data={"handle": f"{user}@{instance}"},
            )
        age = _age(profile.get("created_at", ""))
        findings = []
        score = 0
        if age and age < 30:
            score += 12
            findings.append(Finding(severity="medium", title="Recently created Mastodon account", detail=f"{age} day(s) old.", confidence=0.8))
        if profile.get("bot"):
            findings.append(Finding(severity="info", title="Bot account", detail="The profile is marked as a bot.", confidence=0.9))
        if profile.get("locked"):
            findings.append(Finding(severity="info", title="Locked account", detail="Posts require approval to follow.", confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="Mastodon profile resolved", detail=f"{profile.get('followers_count', 0)} follower(s).", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{user}@{instance}",
            risk=make_risk(min(100, score), confidence=0.75),
            summary=f"Mastodon {user}@{instance}: {profile.get('display_name', '')}, {profile.get('followers_count', 0)} follower(s), {profile.get('statuses_count', 0)} post(s).",
            findings=findings,
            entities=[
                Entity(type="username", value=f"{user}@{instance}", label=profile.get("display_name") or user, confidence=1.0, attributes={"platform": "mastodon"}),
                Entity(type="url", value=profile.get("url", f"https://{instance}/@{user}"), confidence=1.0),
            ],
            data={"profile": profile, "account_age_days": age},
            sources=[{"name": "Mastodon public API", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = MastodonIntelTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
