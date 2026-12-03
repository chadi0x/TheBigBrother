"""Native VX.2 plugin: GitLab identity.

Public GitLab profile, account age, projects and sensitive project names via the
GitLab API. Keyless for public data.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

API = "https://gitlab.com/api/v4"
SENSITIVE = re.compile(r"(secret|token|key|credential|internal|private|backup|admin)", re.I)


def _age(value: str) -> int:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return max(0, (datetime.now(timezone.utc) - parsed).days)


class GitlabIdentityTool:
    spec = ToolSpec(
        id="gitlab_identity",
        name="GitLab Identity",
        pack="identity",
        description="Public GitLab profile, account age, projects, languages and sensitive project names.",
        inputs=[InputField(name="target", label="GITLAB USERNAME", placeholder="gitlab-user")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["identity", "gitlab", "code", "keyless"],
        cache_ttl=600,
        sample="gitlab-org",
        sources=["GitLab API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope:
        username = str(params.get("target") or "").strip().lstrip("@")
        if not username:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a GitLab username.", risk=make_risk(0))
        users_url = f"{API}/users?username={username}"
        response = await asyncio.to_thread(ctx.http.get, users_url, timeout=20.0)
        users = response.json if isinstance(response.json, list) else []
        if not users:
            return ResultEnvelope(
                tool=self.spec.id,
                target=username,
                risk=make_risk(0),
                summary=f"GitLab user '{username}' not found.",
                findings=[Finding(severity="info", title="User not found", confidence=0.6)],
                data={"username": username},
            )
        profile = users[0] if isinstance(users[0], dict) else {}
        projects_url = f"{API}/users/{profile.get('id')}/projects?per_page=50"
        projects_response = await asyncio.to_thread(ctx.http.get, projects_url, timeout=20.0)
        projects = projects_response.json if isinstance(projects_response.json, list) else []
        projects = [item for item in projects if isinstance(item, dict)]
        sensitive = [item.get("name") for item in projects if SENSITIVE.search(str(item.get("name", "")))]
        age = _age(profile.get("created_at", ""))
        findings = []
        score = 0
        if age and age < 30:
            score += 15
            findings.append(Finding(severity="medium", title="Recently created GitLab account", detail=f"{age} day(s) old.", confidence=0.8))
        if profile.get("public_email"):
            score += 10
            findings.append(Finding(severity="low", title="Public email on GitLab profile", detail=profile.get("public_email"), confidence=0.9))
        if sensitive:
            score += 8
            findings.append(Finding(severity="medium", title="Sensitive-looking GitLab projects", detail=", ".join(sensitive[:10]), confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="GitLab identity resolved", detail=f"{len(projects)} public project(s).", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=username,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"GitLab identity {username}: {profile.get('public_repos', len(projects))} project(s), account age {age} day(s).",
            findings=findings,
            entities=[
                Entity(type="username", value=username, label=username, confidence=1.0, attributes={"platform": "gitlab"}),
                Entity(type="url", value=profile.get("web_url", f"https://gitlab.com/{username}"), confidence=1.0),
            ],
            data={
                "profile": {
                    "username": profile.get("username"),
                    "name": profile.get("name"),
                    "bio": profile.get("bio"),
                    "location": profile.get("location"),
                    "public_email": profile.get("public_email"),
                    "created_at": profile.get("created_at"),
                    "account_age_days": age,
                    "web_url": profile.get("web_url"),
                },
                "projects": [
                    {"name": item.get("name"), "url": item.get("web_url"), "stars": item.get("star_count"), "forks": item.get("forks_count"), "visibility": item.get("visibility")}
                    for item in projects[:50]
                ],
                "sensitive_projects": sensitive,
            },
            sources=[{"name": "GitLab API", "url": API, "status": "ok"}],
        ).sort_findings()


_TOOL = GitlabIdentityTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
