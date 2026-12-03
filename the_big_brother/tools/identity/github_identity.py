"""Native VX.2 plugin: GitHub identity and repository exposure.

Uses the public GitHub REST API (keyless, 60 requests/hour unauthenticated).
Optional ``deep`` mode reads commit metadata from the top repositories to find
developer email exposure.
"""
from __future__ import annotations

import asyncio
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

API = "https://api.github.com"
HEADERS = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "TheBigBrother-VX2/11.0",
}
SENSITIVE_REPO_RE = re.compile(r"(secret|token|key|credential|password|internal|private|backup|dump|admin)", re.I)
BOT_EMAILS = {"noreply@github.com", "github-actions[bot]@users.noreply.github.com"}


def _username(value: str) -> str:
    text = (value or "").strip()
    text = re.sub(r"^https?://(www\.)?github\.com/", "", text, flags=re.I)
    return text.strip("/@ ").split("/")[0]


def _age_days(value: str) -> int:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - parsed).days)


def _safe_json(response) -> Any:
    return response.json if response.status == 200 else None


class GitHubIdentityTool:
    spec = ToolSpec(
        id="github_identity",
        name="GitHub Identity",
        pack="identity",
        description=(
            "Profile, account age, orgs, repositories, languages, stars, sensitive "
            "repo names and (optional) developer email exposure from public commits."
        ),
        inputs=[
            InputField(
                name="target",
                label="GITHUB USERNAME",
                placeholder="octocat",
                hint="Username or profile URL.",
            ),
            InputField(
                name="deep",
                label="DEEP COMMIT SCAN",
                placeholder="false",
                type="toggle",
                required=False,
                default=False,
                hint="Read commit metadata from the top 5 repos to find public emails.",
            ),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["identity", "github", "code", "passive", "keyless"],
        cache_ttl=600,
        timeout_seconds=90.0,
        sample="octocat",
        sources=["GitHub REST API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        username = _username(str(params.get("target") or ""))
        if not username or not re.match(r"^[A-Za-z0-9-]{1,39}$", username):
            return ResultEnvelope(
                tool=self.spec.id,
                target=username,
                status="error",
                summary="Enter a valid GitHub username.",
                risk=make_risk(0),
            )

        profile_resp, repos_resp, orgs_resp = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, f"{API}/users/{username}", headers=HEADERS, timeout=15.0),
            asyncio.to_thread(
                ctx.http.get,
                f"{API}/users/{username}/repos?per_page=100&sort=updated",
                headers=HEADERS,
                timeout=20.0,
            ),
            asyncio.to_thread(ctx.http.get, f"{API}/users/{username}/orgs", headers=HEADERS, timeout=15.0),
        )
        profile = _safe_json(profile_resp)
        if not isinstance(profile, dict):
            return ResultEnvelope(
                tool=self.spec.id,
                target=username,
                status="error",
                summary=f"GitHub user '{username}' was not found (HTTP {profile_resp.status}).",
                risk=make_risk(0),
            )

        repos = _safe_json(repos_resp) or []
        orgs = _safe_json(orgs_resp) or []
        repos = [repo for repo in repos if isinstance(repo, dict)] if isinstance(repos, list) else []
        orgs = [org for org in orgs if isinstance(org, dict)] if isinstance(orgs, list) else []

        languages = Counter(str(repo.get("language")) for repo in repos if repo.get("language"))
        total_stars = sum(int(repo.get("stargazers_count") or 0) for repo in repos)
        total_forks = sum(int(repo.get("forks_count") or 0) for repo in repos)
        age_days = _age_days(profile.get("created_at", ""))
        sensitive_repos = [repo.get("name") for repo in repos if SENSITIVE_REPO_RE.search(str(repo.get("name", "")))]

        findings: List[Finding] = []
        score = 0
        if age_days and age_days < 30:
            score += 15
            findings.append(
                Finding(
                    severity="medium",
                    title="Recently created GitHub account",
                    detail=f"The account is {age_days} day(s) old.",
                    recommendation="Treat very new accounts as lower-confidence identities.",
                    confidence=0.8,
                )
            )
        if profile.get("email"):
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="Public email on GitHub profile",
                    detail=f"Profile exposes {profile.get('email')}.",
                    recommendation="If this is your account, move contact details off the public profile.",
                    confidence=0.9,
                )
            )
        if sensitive_repos:
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="Sensitive-looking repository names",
                    detail="Repository names suggest secrets, backups or internal systems: "
                    + ", ".join(sensitive_repos[:10]),
                    recommendation="Confirm these repositories are intentionally public and contain no secrets.",
                    tags=["github", "repositories"],
                    confidence=0.7,
                )
            )

        deep = str(params.get("deep", "false")).strip().lower() in ("1", "true", "yes", "on")
        commit_emails: List[str] = []
        if deep:
            top_repos = sorted(repos, key=lambda repo: int(repo.get("stargazers_count") or 0), reverse=True)[:5]
            commit_responses = await asyncio.gather(
                *[
                    asyncio.to_thread(
                        ctx.http.get,
                        f"{API}/repos/{repo.get('full_name')}/commits?per_page=100",
                        headers=HEADERS,
                        timeout=20.0,
                    )
                    for repo in top_repos
                    if repo.get("full_name")
                ]
            )
            seen = set()
            for response in commit_responses:
                payload = _safe_json(response)
                if not isinstance(payload, list):
                    continue
                for commit in payload:
                    if not isinstance(commit, dict):
                        continue
                    email = str(((commit.get("commit") or {}).get("author") or {}).get("email") or "").lower()
                    if email and email not in seen and email not in BOT_EMAILS and "@users.noreply.github.com" not in email:
                        seen.add(email)
                        commit_emails.append(email)
            if commit_emails:
                score += 10
                findings.append(
                    Finding(
                        severity="medium",
                        title="Developer emails exposed in public commits",
                        detail=f"{len(commit_emails)} distinct non-noreply email(s) found in recent commits.",
                        recommendation="Use noreply addresses or scrub commit metadata for public repositories.",
                        tags=["github", "email", "exposure"],
                        confidence=0.85,
                    )
                )

        score = min(100, score)
        entities = [
            Entity(type="username", value=username, label=username, confidence=1.0, attributes={"platform": "github"}),
            Entity(
                type="url",
                value=f"https://github.com/{username}",
                label=f"github.com/{username}",
                confidence=1.0,
            ),
        ]
        for email in commit_emails:
            entities.append(Entity(type="email", value=email, label=email, confidence=0.8, attributes={"source": "git_commit"}))

        summary = (
            f"GitHub identity {username}: {profile.get('public_repos', len(repos))} public repo(s), "
            f"{profile.get('followers', 0)} follower(s), account age {age_days} day(s), "
            f"{len(orgs)} org(s), {total_stars} star(s)"
            + (f", {len(commit_emails)} commit email(s) exposed" if commit_emails else "")
            + "."
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=username,
            risk=make_risk(score, confidence=0.8),
            summary=summary,
            findings=findings,
            entities=entities,
            data={
                "profile": {
                    "login": profile.get("login"),
                    "name": profile.get("name"),
                    "company": profile.get("company"),
                    "location": profile.get("location"),
                    "blog": profile.get("blog"),
                    "email": profile.get("email"),
                    "bio": profile.get("bio"),
                    "twitter_username": profile.get("twitter_username"),
                    "public_repos": profile.get("public_repos"),
                    "followers": profile.get("followers"),
                    "following": profile.get("following"),
                    "created_at": profile.get("created_at"),
                    "updated_at": profile.get("updated_at"),
                    "account_age_days": age_days,
                },
                "repositories": [
                    {
                        "name": repo.get("name"),
                        "full_name": repo.get("full_name"),
                        "description": repo.get("description"),
                        "language": repo.get("language"),
                        "stars": repo.get("stargazers_count"),
                        "forks": repo.get("forks_count"),
                        "archived": repo.get("archived"),
                        "fork": repo.get("fork"),
                        "homepage": repo.get("homepage"),
                        "updated_at": repo.get("updated_at"),
                        "topics": repo.get("topics", []),
                    }
                    for repo in repos[:50]
                ],
                "languages": dict(languages.most_common()),
                "organizations": [
                    {"login": org.get("login"), "description": org.get("description")}
                    for org in orgs
                ],
                "total_stars": total_stars,
                "total_forks": total_forks,
                "sensitive_repositories": sensitive_repos,
                "commit_emails": commit_emails,
            },
            sources=[{"name": "GitHub REST API", "url": API, "status": "ok"}],
        ).sort_findings()


_TOOL = GitHubIdentityTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
