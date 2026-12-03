"""Native VX.2 plugin: Dockerfile audit.

Local static review for common container hardening mistakes: root user,
unpinned bases, curl-pipe-shell, secrets in ENV/ARG, broad permissions and
missing healthchecks.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

SECRET_RE = re.compile(r"(AWS_|AZURE_|GCP_|GOOGLE_|STRIPE_|GITHUB_|SLACK_|TOKEN|SECRET|PASSWORD|PRIVATE_KEY)", re.I)
VALUE_RE = re.compile(r"=\s*['\"]?([A-Za-z0-9_\-/+.]{8,})['\"]?")
CURL_PIPE_RE = re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh", re.I)


class DockerfileAuditTool:
    spec = ToolSpec(
        id="dockerfile_audit",
        name="Dockerfile Audit",
        pack="appsec",
        description=(
            "Static container hardening review: root user, unpinned bases, "
            "curl-pipe-shell, secrets in ENV/ARG, broad permissions and healthchecks."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOCKERFILE",
                placeholder="Paste the Dockerfile…",
                type="textarea",
                hint="Local only; nothing is transmitted.",
            )
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["appsec", "container", "docker", "iac", "local"],
        cache_ttl=0,
        sample="FROM ubuntu:latest\nUSER root",
        sources=["Local rule engine"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "")
        if not text.strip():
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Paste a Dockerfile.",
                risk=make_risk(0),
            )
        lines = text.splitlines()
        findings: List[Finding] = []
        score = 0
        froms: List[str] = []
        user_seen = False
        healthcheck = False
        has_secret = False

        for number, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()
            if upper.startswith("FROM "):
                image = line.split(None, 1)[1].split()[0]
                froms.append(image)
                if image.endswith(":latest") or ":" not in image:
                    score += 6
                    findings.append(
                        Finding(
                            severity="low",
                            title=f"Unpinned base image (line {number})",
                            detail=f"{image} is not pinned to an immutable tag or digest.",
                            recommendation="Pin the base image to a specific version or digest.",
                            tags=["docker", "supply-chain"],
                            confidence=0.85,
                        )
                    )
            elif upper.startswith("USER "):
                user_seen = True
                user = line.split(None, 1)[1].strip()
                if user in ("root", "0"):
                    score += 30
                    findings.append(
                        Finding(
                            severity="high",
                            title=f"Container runs as root (line {number})",
                            detail="USER root (or UID 0) leaves the container privileged.",
                            recommendation="Create an unprivileged user and switch to it before CMD/ENTRYPOINT.",
                            tags=["docker", "privilege"],
                            confidence=0.95,
                        )
                    )
            elif upper.startswith("ADD "):
                if "http://" in line.lower() or "https://" in line.lower():
                    score += 15
                    findings.append(
                        Finding(
                            severity="medium",
                            title=f"ADD from a remote URL (line {number})",
                            detail="Remote ADD can hide supply-chain changes and does not verify integrity.",
                            recommendation="Use COPY with a pinned artifact or verify checksums explicitly.",
                            tags=["docker", "supply-chain"],
                            confidence=0.9,
                        )
                    )
            elif upper.startswith("HEALTHCHECK"):
                healthcheck = True
            if CURL_PIPE_RE.search(line):
                score += 30
                findings.append(
                    Finding(
                        severity="high",
                        title=f"curl/wget piped to shell (line {number})",
                        detail="Remote scripts are executed without an integrity check.",
                        recommendation="Download, verify a checksum/signature, then execute.",
                        tags=["docker", "supply-chain"],
                        confidence=0.9,
                    )
                )
            if re.search(r"chmod\s+777", line, re.I):
                score += 15
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"World-writable permissions (line {number})",
                        detail="chmod 777 grants every user write access.",
                        recommendation="Use the least privilege required (e.g. 750/755 for directories).",
                        tags=["docker", "permissions"],
                        confidence=0.9,
                    )
                )
            if re.search(r"\bsudo\b", line, re.I):
                score += 10
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"sudo in build/run step (line {number})",
                        detail="sudo is usually unnecessary in a container and weakens the least-privilege model.",
                        recommendation="Run as the target user and install packages as root only in the build stage.",
                        tags=["docker", "privilege"],
                        confidence=0.8,
                    )
                )
            if re.search(r"EXPOSE\s+22\b", line, re.I):
                score += 15
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"SSH port exposed (line {number})",
                        detail="EXPOSE 22 suggests SSH may be running in the container.",
                        recommendation="Avoid SSH in containers; use exec/debug tooling instead.",
                        tags=["docker", "network"],
                        confidence=0.8,
                    )
                )
            if upper.startswith(("ENV ", "ARG ")):
                if SECRET_RE.search(line) and VALUE_RE.search(line):
                    has_secret = True
                    score += 35
                    findings.append(
                        Finding(
                            severity="high",
                            title=f"Secret-like value in build metadata (line {number})",
                            detail="ENV/ARG values are stored in image metadata and can leak.",
                            recommendation="Use BuildKit secrets or runtime secret injection instead.",
                            tags=["docker", "secrets"],
                            confidence=0.8,
                        )
                    )

        if not user_seen:
            score += 20
            findings.append(
                Finding(
                    severity="high",
                    title="No USER instruction",
                    detail="The image will run as root unless a base image changes the user.",
                    recommendation="Add a dedicated unprivileged USER before the runtime command.",
                    tags=["docker", "privilege"],
                    confidence=0.9,
                )
            )
        if not healthcheck:
            score += 5
            findings.append(
                Finding(
                    severity="low",
                    title="No HEALTHCHECK",
                    detail="The image does not define a healthcheck.",
                    recommendation="Add a HEALTHCHECK so orchestrators can detect unhealthy containers.",
                    tags=["docker", "operations"],
                    confidence=0.7,
                )
            )
        if not froms:
            findings.append(
                Finding(
                    severity="info",
                    title="No FROM instruction found",
                    detail="The input does not look like a Dockerfile.",
                    confidence=0.6,
                )
            )

        # Collapse duplicate secret findings.
        if has_secret:
            findings = [finding for finding in findings if "Secret-like" not in finding.title or finding is findings[-1]]
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"dockerfile ({len(lines)} lines)",
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"Dockerfile audit: {len(findings)} finding(s), {len(froms)} base image(s), "
                f"root-user={'no USER' if not user_seen else 'USER present'}, risk {score}/100."
            ),
            findings=findings,
            data={
                "line_count": len(lines),
                "base_images": froms,
                "user_instruction": user_seen,
                "healthcheck": healthcheck,
                "secret_like_metadata": has_secret,
            },
            sources=[{"name": "Local rule engine", "status": "ok"}],
        ).sort_findings()


_TOOL = DockerfileAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
