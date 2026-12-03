"""Native VX.2 plugin: GitHub Actions / CI-CD posture audit.

Reads public workflow files via the GitHub API and checks token permissions,
pull_request_target, unpinned actions and curl-pipe-shell patterns.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

API = "https://api.github.com"
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "TheBigBrother-VX2/11.0"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
USES_RE = re.compile(r"uses:\s*([^\s#]+)@([^\s#]+)", re.I)
CURL_PIPE_RE = re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh", re.I)


def _repo(value: str) -> str:
    text = (value or "").strip()
    text = re.sub(r"^https?://(www\.)?github\.com/", "", text, flags=re.I)
    return text.strip("/")


class CiCdPostureTool:
    spec = ToolSpec(
        id="ci_cd_posture",
        name="CI/CD Posture Audit",
        pack="appsec",
        description=(
            "Audit public GitHub Actions workflows: token permissions, "
            "pull_request_target, unpinned actions and curl-pipe-shell."
        ),
        inputs=[
            InputField(
                name="target",
                label="OWNER/REPO",
                placeholder="chadi0x/TheBigBrother",
                hint="Public repository; the GitHub API is keyless but rate-limited.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["appsec", "github", "ci-cd", "supply-chain", "keyless"],
        cache_ttl=900,
        sample="chadi0x/TheBigBrother",
        sources=["GitHub REST API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        repo = _repo(str(params.get("target") or ""))
        if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
            return ResultEnvelope(
                tool=self.spec.id,
                target=repo,
                status="error",
                summary="Enter a repository as owner/repo.",
                risk=make_risk(0),
            )

        listing_url = f"{API}/repos/{repo}/contents/.github/workflows"
        listing = await asyncio.to_thread(ctx.http.get, listing_url, headers=HEADERS, timeout=20.0)
        entries = listing.json if isinstance(listing.json, list) else []
        workflows = [entry for entry in entries if isinstance(entry, dict) and entry.get("download_url")][:8]

        if not workflows:
            return ResultEnvelope(
                tool=self.spec.id,
                target=repo,
                risk=make_risk(0),
                summary=f"No public GitHub Actions workflows found for {repo}.",
                findings=[
                    Finding(
                        severity="info",
                        title="No public workflows",
                        detail="The repository has no readable .github/workflows entries.",
                        confidence=0.6,
                    )
                ],
                data={"repo": repo, "workflows": []},
            )

        contents = await asyncio.gather(
            *[
                asyncio.to_thread(ctx.http.get, entry["download_url"], timeout=20.0)
                for entry in workflows
            ]
        )
        findings: List[Finding] = []
        records: List[Dict[str, Any]] = []
        score = 0
        for entry, response in zip(workflows, contents):
            name = str(entry.get("name", "workflow"))
            text = response.text if response.status == 200 else ""
            if not text:
                records.append({"name": name, "status": response.status, "issues": []})
                continue
            issues: List[str] = []
            if "permissions: write-all" in text.lower():
                score += 30
                issues.append("write-all permissions")
                findings.append(
                    Finding(
                        severity="high",
                        title=f"Workflow grants write-all permissions: {name}",
                        detail="The workflow token can write to the repository.",
                        recommendation="Set least-privilege permissions (contents: read, etc.) per job.",
                        tags=["github-actions", "permissions"],
                        confidence=0.9,
                    )
                )
            elif "permissions:" not in text.lower():
                score += 12
                issues.append("no explicit permissions")
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"Workflow has no explicit permissions: {name}",
                        detail="The default token permissions may be broader than needed.",
                        recommendation="Declare an explicit top-level permissions block.",
                        tags=["github-actions", "permissions"],
                        confidence=0.8,
                    )
                )
            if "pull_request_target" in text.lower():
                score += 25
                issues.append("pull_request_target")
                findings.append(
                    Finding(
                        severity="high",
                        title=f"pull_request_target used: {name}",
                        detail="This trigger runs with repository secrets and can be abused by fork PRs.",
                        recommendation="Avoid pull_request_target; use pull_request with no secrets or require approval.",
                        tags=["github-actions", "trigger"],
                        confidence=0.9,
                    )
                )
            if CURL_PIPE_RE.search(text):
                score += 25
                issues.append("curl/wget piped to shell")
                findings.append(
                    Finding(
                        severity="high",
                        title=f"Remote script piped to shell: {name}",
                        detail="A workflow downloads and executes a remote script.",
                        recommendation="Pin and verify the script, or use a trusted action pinned to a SHA.",
                        tags=["github-actions", "supply-chain"],
                        confidence=0.9,
                    )
                )
            for action, ref in USES_RE.findall(text):
                if action.startswith("./") or action.startswith("docker://"):
                    continue
                if ref in ("main", "master"):
                    score += 10
                    issues.append(f"mutable action ref {action}@{ref}")
                    findings.append(
                        Finding(
                            severity="medium",
                            title=f"Action pinned to a mutable branch: {action}@{ref}",
                            detail="Branch refs can change under the workflow.",
                            recommendation="Pin third-party actions to a full commit SHA.",
                            tags=["github-actions", "supply-chain"],
                            confidence=0.85,
                        )
                    )
                elif not SHA_RE.match(ref):
                    score += 4
                    issues.append(f"tag action ref {action}@{ref}")
                    findings.append(
                        Finding(
                            severity="low",
                            title=f"Action not pinned to a SHA: {action}@{ref}",
                            detail="Tags are mutable; a compromised action can change behaviour.",
                            recommendation="Pin the action to a full commit SHA.",
                            tags=["github-actions", "supply-chain"],
                            confidence=0.8,
                        )
                    )
            records.append({"name": name, "status": response.status, "issues": issues})

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No common CI/CD weaknesses detected",
                    detail="Workflow files passed the checks implemented here.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=repo,
            risk=make_risk(score, confidence=0.8),
            summary=f"CI/CD audit for {repo}: {len(workflows)} workflow(s), {len(findings)} finding(s), risk {score}/100.",
            findings=findings,
            data={"repo": repo, "workflow_count": len(workflows), "workflows": records},
            sources=[{"name": "GitHub REST API", "url": API, "status": "ok" if listing.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = CiCdPostureTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
