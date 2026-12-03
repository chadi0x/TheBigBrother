"""Native VX.2 plugin: package typosquatting check.

Compares a package name against popular npm/PyPI packages and flags likely
typosquats or brand impersonation. Local only.
"""
from __future__ import annotations

import difflib
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

NPM_POPULAR = [
    "lodash", "react", "express", "axios", "chalk", "commander", "debug", "dotenv",
    "eslint", "jest", "moment", "mongoose", "next", "node-fetch", "npm", "prettier",
    "request", "socket.io", "typescript", "uuid", "webpack", "yargs", "zod", "vitest",
    "tailwindcss", "vite", "vue", "angular", "rxjs", "passport", "jsonwebtoken", "bcrypt",
]
PYPI_POPULAR = [
    "requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi", "pydantic",
    "setuptools", "pip", "wheel", "boto3", "botocore", "cryptography", "pyyaml", "jinja2",
    "click", "rich", "pytest", "black", "ruff", "mypy", "aiohttp", "httpx", "sqlalchemy",
    "celery", "redis", "psycopg2", "pillow", "scipy", "matplotlib", "tensorflow", "torch",
]


class PackageTyposquatTool:
    spec = ToolSpec(
        id="package_typosquat",
        name="Package Typosquat Check",
        pack="appsec",
        description="Compare an npm/PyPI package name with popular packages and flag likely typosquats.",
        inputs=[
            InputField(name="target", label="PACKAGE NAME", placeholder="loadsh"),
            InputField(
                name="ecosystem",
                label="ECOSYSTEM",
                placeholder="npm",
                type="select",
                required=False,
                default="npm",
                options=["npm", "pypi"],
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["appsec", "supply-chain", "typosquat", "npm", "pypi", "local"],
        cache_ttl=0,
        sample="loadsh",
        sources=["Local popular-package list"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        name = str(params.get("target") or "").strip().lower()
        ecosystem = str(params.get("ecosystem") or "npm").lower()
        if not name:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a package name.",
                risk=make_risk(0),
            )
        popular = NPM_POPULAR if ecosystem == "npm" else PYPI_POPULAR
        if name in popular:
            return ResultEnvelope(
                tool=self.spec.id,
                target=name,
                risk=make_risk(0),
                summary=f"{name} is a known popular {ecosystem} package.",
                findings=[
                    Finding(
                        severity="info",
                        title="Known popular package",
                        detail=f"{name} is in the local popular {ecosystem} list.",
                        confidence=0.9,
                    )
                ],
                data={"package": name, "ecosystem": ecosystem, "matches": []},
                sources=[{"name": "Local popular-package list", "status": "ok"}],
            )

        matches = difflib.get_close_matches(name, popular, n=3, cutoff=0.72)
        findings: List[Finding] = []
        score = 0
        if matches:
            score = 70
            findings.append(
                Finding(
                    severity="high",
                    title="Likely typosquat",
                    detail=f"{name} is very close to: {', '.join(matches)}.",
                    recommendation="Verify the package owner and repository; install only the verified package.",
                    tags=["supply-chain", "typosquat"],
                    confidence=0.8,
                )
            )
            for match in matches:
                if name.replace("-", "").replace("_", "") == match.replace("-", "").replace("_", ""):
                    findings.append(
                        Finding(
                            severity="medium",
                            title="Separator-only variation",
                            detail=f"{name} differs from {match} only by separators.",
                            recommendation="Confirm this is not a dependency-confusion or impersonation package.",
                            tags=["supply-chain", "typosquat"],
                            confidence=0.85,
                        )
                    )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="No close popular-package match",
                    detail=f"{name} is not close to the local popular {ecosystem} list.",
                    confidence=0.5,
                )
            )

        return ResultEnvelope(
            tool=self.spec.id,
            target=name,
            risk=make_risk(score, confidence=0.7),
            summary=(
                f"{name} ({ecosystem}) resembles {', '.join(matches)}."
                if matches
                else f"{name} ({ecosystem}) has no close popular-package match."
            ),
            findings=findings,
            data={"package": name, "ecosystem": ecosystem, "matches": matches},
            sources=[{"name": "Local popular-package list", "status": "ok"}],
        )


_TOOL = PackageTyposquatTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
