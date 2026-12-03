"""Native VX.2 plugin: exposed .git directory.

Checks for a publicly readable .git directory and validates content signatures
before reporting.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


class GitExposureTool:
    spec = ToolSpec(
        id="git_exposure",
        name="Git Exposure",
        pack="web",
        description="Check for a publicly readable .git directory: config, HEAD and branch refs.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "git", "exposure", "source-code", "passive"],
        cache_ttl=300,
        sample="https://example.com",
        sources=["Live HTTP paths"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        paths = {
            "config": ".git/config",
            "head": ".git/HEAD",
            "main": ".git/refs/heads/main",
            "master": ".git/refs/heads/master",
        }
        responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, urljoin(base, path), timeout=10.0) for path in paths.values()])
        by_key = dict(zip(paths.keys(), responses))
        config_ok = by_key["config"].status == 200 and "[core]" in by_key["config"].text.lower() and "repositoryformatversion" in by_key["config"].text.lower()
        head_ok = by_key["head"].status == 200 and "ref: refs/" in by_key["head"].text.lower()
        refs = [key for key in ("main", "master") if by_key[key].status == 200 and len(by_key[key].text.strip()) >= 40]
        findings: List[Finding] = []
        score = 0
        if config_ok:
            score += 70
            findings.append(
                Finding(
                    severity="critical",
                    title="Exposed .git configuration",
                    detail=f"{urljoin(base, '.git/config')} returned a Git repository config.",
                    recommendation="Block /.git at the web server and rebuild the deployment without the repository history.",
                    tags=["git", "source-code", "exposure"],
                    confidence=0.95,
                )
            )
        if head_ok or refs:
            score += 55
            findings.append(
                Finding(
                    severity="high",
                    title="Exposed .git metadata",
                    detail=", ".join([".git/HEAD" if head_ok else ""] + [f".git/refs/heads/{ref}" for ref in refs]).strip(", "),
                    recommendation="Block /.git and rotate any secrets that may be in the repository history.",
                    tags=["git", "source-code"],
                    confidence=0.9,
                )
            )
        if not findings:
            findings.append(Finding(severity="info", title="No exposed .git directory", detail="The probed paths did not return valid Git metadata.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.9),
            summary=f"Git exposure for {urlsplit(target).hostname}: config={'yes' if config_ok else 'no'}, metadata={'yes' if head_ok or refs else 'no'}.",
            findings=findings,
            data={"target": target, "probes": {key: response.status for key, response in by_key.items()}, "config_exposed": config_ok, "metadata_exposed": head_ok or bool(refs)},
            sources=[{"name": "Live HTTP paths", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = GitExposureTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
