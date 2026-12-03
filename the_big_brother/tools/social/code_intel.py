"""Native VX.2 code-host and social-link intelligence."""
from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import quote, urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

SOCIAL_PATTERNS = {
    "github": r"github\.com/([A-Za-z0-9_.-]+)",
    "gitlab": r"gitlab\.com/([A-Za-z0-9_.-]+)",
    "x": r"(?:twitter|x)\.com/([A-Za-z0-9_]{2,})",
    "linkedin": r"linkedin\.com/(?:in|company)/([A-Za-z0-9_-]+)",
    "mastodon": r"([A-Za-z0-9_.-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    "youtube": r"youtube\.com/(@[A-Za-z0-9_.-]+)",
    "telegram": r"t\.me/([A-Za-z0-9_]+)",
    "reddit": r"reddit\.com/(?:u|user)/([A-Za-z0-9_-]+)",
}


def _headers() -> Dict[str, str]:
    headers = {"accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["authorization"] = f"Bearer {token}"
    return headers


def _age_days(value: str) -> int:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return max(0, (datetime.now(timezone.utc) - parsed).days)


class GithubCodeSearchTool:
    spec = ToolSpec(
        id="github_code_search",
        name="GitHub Code Search",
        pack="social",
        description="Search GitHub code and repositories for a query; uses GITHUB_TOKEN when present for higher limits.",
        inputs=[InputField(name="target", label="QUERY", placeholder="org:example password")],
        mode="passive",
        auth="byok",
        risk="low",
        tags=["social", "github", "code", "search", "byok"],
        cache_ttl=300,
        sample="org:example secret",
        sources=["GitHub Search API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        query = str(params.get("target") or "").strip()
        if not query:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a search query.", risk=make_risk(0))
        code_url = f"https://api.github.com/search/code?q={quote(query)}&per_page=20"
        repo_url = f"https://api.github.com/search/repositories?q={quote(query)}&per_page=10"
        code_response, repo_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, code_url, timeout=25.0, headers=_headers()),
            asyncio.to_thread(ctx.http.get, repo_url, timeout=25.0, headers=_headers()),
        )
        code_payload = code_response.json if isinstance(code_response.json, dict) else {}
        repo_payload = repo_response.json if isinstance(repo_response.json, dict) else {}
        code_items = [item for item in code_payload.get("items", []) or [] if isinstance(item, dict)]
        repo_items = [item for item in repo_payload.get("items", []) or [] if isinstance(item, dict)]
        findings: List[Finding] = []
        if code_items:
            findings.append(
                Finding(
                    severity="info",
                    title="GitHub code matches",
                    detail=", ".join(f"{item.get('repository', {}).get('full_name', '')}/{item.get('path', '')}" for item in code_items[:10]),
                    recommendation="Review matches for secrets or proprietary code before reporting.",
                    tags=["github", "code"],
                    confidence=0.75,
                )
            )
        if not findings and repo_items:
            findings.append(Finding(severity="info", title="GitHub repository matches", detail=", ".join(str(item.get("full_name", "")) for item in repo_items[:10]), confidence=0.7))
        if not findings:
            detail = f"HTTP {code_response.status}/{repo_response.status}"
            if code_response.status in (401, 403):
                detail += "; code search needs a token, set GITHUB_TOKEN"
            findings.append(Finding(severity="info", title="No GitHub matches", detail=detail, confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=query,
            risk=make_risk(0, confidence=0.7),
            summary=f"GitHub search for '{query}': {len(code_items)} code hit(s), {len(repo_items)} repository hit(s).",
            findings=findings,
            data={
                "query": query,
                "code_hits": [
                    {"repo": (item.get("repository") or {}).get("full_name", ""), "path": item.get("path", ""), "url": item.get("html_url", "")}
                    for item in code_items[:20]
                ],
                "repo_hits": [{"name": item.get("full_name", ""), "stars": item.get("stargazers_count", 0), "url": item.get("html_url", "")} for item in repo_items[:10]],
                "search_url": f"https://github.com/search?q={quote(query)}&type=code",
            },
            sources=[{"name": "GitHub Search API", "url": "https://api.github.com", "status": "ok" if code_response.status == 200 else "degraded"}],
        ).sort_findings()


class RepoAnomalyTool:
    spec = ToolSpec(
        id="repo_anomaly",
        name="Repo Star Anomaly",
        pack="social",
        description="Score a GitHub repository for star/age anomalies, fork ratio, archive status and engagement mismatch.",
        inputs=[InputField(name="target", label="OWNER/REPO", placeholder="torvalds/linux")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "github", "stars", "anomaly", "keyless"],
        cache_ttl=600,
        sample="torvalds/linux",
        sources=["GitHub API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        match = re.search(r"github\.com/([^/]+/[^/#?]+)", raw)
        slug = match.group(1) if match else raw.strip("/")
        if slug.count("/") != 1:
            return ResultEnvelope(tool=self.spec.id, target=raw, status="error", summary="Enter owner/repo.", risk=make_risk(0))
        url = f"https://api.github.com/repos/{slug}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0, headers={"accept": "application/vnd.github+json"})
        repo = response.json if isinstance(response.json, dict) else {}
        if not repo or repo.get("message"):
            return ResultEnvelope(tool=self.spec.id, target=slug, status="degraded", summary=f"Repository not found or API limited: {repo.get('message', response.status)}", risk=make_risk(0))
        stars = int(repo.get("stargazers_count") or 0)
        forks = int(repo.get("forks_count") or 0)
        watchers = int(repo.get("subscribers_count") or repo.get("watchers_count") or 0)
        issues = int(repo.get("open_issues_count") or 0)
        age = max(1, _age_days(repo.get("created_at", "")))
        stars_per_day = round(stars / age, 2)
        fork_ratio = round(forks / stars, 3) if stars else 0.0
        findings: List[Finding] = []
        score = 0
        if age < 90 and stars >= 500:
            score += 35
            findings.append(Finding(severity="medium", title="Very fast star growth", detail=f"{stars} stars in {age} day(s), {stars_per_day}/day.", recommendation="Inspect star history and referrers for coordinated boosting.", tags=["github", "anomaly"], confidence=0.75))
        if stars >= 100 and fork_ratio < 0.01:
            score += 20
            findings.append(Finding(severity="low", title="Low fork-to-star ratio", detail=f"{stars} stars, {forks} forks (ratio {fork_ratio}).", recommendation="Compare stars with forks, contributors and issue activity.", tags=["github", "engagement"], confidence=0.6))
        if repo.get("archived"):
            score += 15
            findings.append(Finding(severity="medium", title="Repository is archived", detail="No further maintenance is expected.", recommendation="Prefer a maintained fork or dependency alternative.", tags=["github", "maintenance"], confidence=0.9))
        if watchers and stars >= 1000 and watchers / stars < 0.01:
            findings.append(Finding(severity="low", title="Watcher/star mismatch", detail=f"{watchers} watchers for {stars} stars.", confidence=0.55))
        if not findings:
            findings.append(Finding(severity="info", title="No star anomaly detected", detail=f"{stars} stars, {forks} forks, age {age} day(s).", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=slug,
            risk=make_risk(min(100, score), confidence=0.7),
            summary=f"Repo {slug}: {stars} stars, {forks} forks, {issues} open issues, age {age} day(s), {stars_per_day} stars/day.",
            findings=findings,
            data={"repo": slug, "stars": stars, "forks": forks, "watchers": watchers, "open_issues": issues, "age_days": age, "stars_per_day": stars_per_day, "fork_ratio": fork_ratio, "archived": bool(repo.get("archived")), "url": repo.get("html_url", "")},
            sources=[{"name": "GitHub API", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class SocialLinkGraphTool:
    spec = ToolSpec(
        id="social_link_graph",
        name="Social Link Graph",
        pack="social",
        description="Extract outbound domains, social handles, emails and phone numbers from a public page.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "links", "graph", "osint", "keyless"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live page"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a URL or domain.", risk=make_risk(0))
        if not target.startswith("http"):
            target = "https://" + target
        response = await asyncio.to_thread(ctx.http.get, target, timeout=20.0)
        html = response.text
        base_host = (urlsplit(target).hostname or "").lower()
        hrefs = re.findall(r"""href=["']([^"'#]+)["']""", html, re.I)
        links = []
        for href in hrefs:
            url = urljoin(target, href)
            if url.startswith("http"):
                links.append(url)
        external = sorted({(urlsplit(url).hostname or "").lower() for url in links if (urlsplit(url).hostname or "").lower() not in ("", base_host)})
        handles: Dict[str, List[str]] = {}
        for platform, pattern in SOCIAL_PATTERNS.items():
            found = sorted(set(match.group(1) for match in re.finditer(pattern, html, re.I)))
            if found:
                handles[platform] = found[:20]
        emails = sorted(set(re.findall(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", html)))[:30]
        phones = sorted(set(re.findall(r"\+?\d[\d ()\-]{7,}\d", html)))[:20]
        findings: List[Finding] = []
        if handles:
            findings.append(Finding(severity="info", title="Social profiles linked", detail=", ".join(f"{key}: {', '.join(value[:3])}" for key, value in handles.items()), confidence=0.8))
        if len(external) >= 15:
            findings.append(Finding(severity="low", title="Large outbound domain footprint", detail=f"{len(external)} external domains.", recommendation="Review third-party embeds and trackers.", tags=["links", "privacy"], confidence=0.65))
        if not findings:
            findings.append(Finding(severity="info", title="No social links found", detail=f"{len(links)} link(s), {len(external)} external domain(s).", confidence=0.5))
        entities = [Entity(type="url", value=target, confidence=1.0)]
        for platform, values in handles.items():
            for value in values[:5]:
                entities.append(Entity(type="username", value=value, label=platform, confidence=0.8, attributes={"platform": platform}))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(10 if len(external) >= 15 else 0, confidence=0.7),
            summary=f"Link graph for {base_host}: {len(links)} link(s), {len(external)} external domain(s), {sum(len(value) for value in handles.values())} social handle(s).",
            findings=findings,
            entities=entities[:50],
            data={"target": target, "host": base_host, "external_domains": external[:100], "social": handles, "emails": emails, "phones": phones, "link_count": len(links)},
            sources=[{"name": "Live page", "url": target, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class CodeHostIdentityTool:
    spec = ToolSpec(
        id="code_host_identity",
        name="Code Host Pivot",
        pack="social",
        description="Pivot from an email to public GitHub and GitLab accounts that expose it.",
        inputs=[InputField(name="target", label="EMAIL", placeholder="user@example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["social", "github", "gitlab", "email", "identity", "keyless"],
        cache_ttl=600,
        sample="user@example.com",
        sources=["GitHub API", "GitLab API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        email = str(params.get("target") or "").strip().lower()
        if "@" not in email:
            return ResultEnvelope(tool=self.spec.id, target=email, status="error", summary="Enter an email address.", risk=make_risk(0))
        github_url = f"https://api.github.com/search/users?q={quote(email)}+in:email&per_page=20"
        gitlab_url = f"https://gitlab.com/api/v4/users?search={quote(email)}&per_page=20"
        github_response, gitlab_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, github_url, timeout=20.0, headers=_headers()),
            asyncio.to_thread(ctx.http.get, gitlab_url, timeout=20.0),
        )
        github_payload = github_response.json if isinstance(github_response.json, dict) else {}
        github_users = [item for item in github_payload.get("items", []) or [] if isinstance(item, dict)]
        gitlab_users = [item for item in (gitlab_response.json if isinstance(gitlab_response.json, list) else []) if isinstance(item, dict)]
        findings: List[Finding] = []
        if github_users:
            findings.append(Finding(severity="medium", title="Email exposed on GitHub", detail=", ".join(str(item.get("login", "")) for item in github_users[:10]), recommendation="Review the profiles and confirm ownership before contacting.", tags=["github", "email"], confidence=0.75))
        if gitlab_users:
            findings.append(Finding(severity="medium", title="Email exposed on GitLab", detail=", ".join(str(item.get("username", "")) for item in gitlab_users[:10]), recommendation="Review the profiles and confirm ownership before contacting.", tags=["gitlab", "email"], confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="No code-host email match", detail=f"GitHub HTTP {github_response.status}; GitLab HTTP {gitlab_response.status}.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=email,
            risk=make_risk(35 if github_users or gitlab_users else 0, confidence=0.7),
            summary=f"Code-host pivot for {email}: {len(github_users)} GitHub, {len(gitlab_users)} GitLab account(s).",
            findings=findings,
            entities=[Entity(type="email", value=email, confidence=1.0)] + [Entity(type="username", value=str(item.get("login", "")), label="github", confidence=0.8, attributes={"platform": "github"}) for item in github_users[:10]],
            data={
                "email": email,
                "github": [{"login": item.get("login"), "url": item.get("html_url"), "score": item.get("score")} for item in github_users[:20]],
                "gitlab": [{"username": item.get("username"), "name": item.get("name"), "url": item.get("web_url")} for item in gitlab_users[:20]],
            },
            sources=[
                {"name": "GitHub API", "url": github_url, "status": "ok" if github_response.status == 200 else "degraded"},
                {"name": "GitLab API", "url": gitlab_url, "status": "ok" if gitlab_response.status == 200 else "degraded"},
            ],
        ).sort_findings()


def register_tools() -> None:
    for tool in (GithubCodeSearchTool(), RepoAnomalyTool(), SocialLinkGraphTool(), CodeHostIdentityTool()):
        registry.register(tool, replace=True)
