"""Native VX.2 plugin: backup and sensitive-file hunter.

Probes common backup/config paths and validates content signatures to suppress
soft-404 noise.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url

PATHS = (
    ".env", ".env.bak", ".env.production", "backup.zip", "www.zip", "site.zip",
    "backup.tar.gz", "db.sql", "database.sql", "dump.sql", "config.php.bak",
    ".DS_Store", "web.config.bak", "appsettings.json.bak",
)


def _detect(path: str, body: bytes, text: str) -> str:
    lower = path.lower()
    if lower.endswith(".env") or ".env." in lower:
        if any(marker in text for marker in ("APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "AWS_SECRET_ACCESS_KEY=")):
            return "environment file"
    if lower.endswith((".zip", ".tar.gz")):
        if body.startswith(b"PK\x03\x04") or body.startswith(b"\x1f\x8b"):
            return "archive"
    if lower.endswith(".sql"):
        if "CREATE TABLE" in text.upper() or "INSERT INTO" in text.upper():
            return "SQL dump"
    if lower.endswith(".ds_store"):
        if body.startswith(b"\x00\x00\x00\x01Bud1"):
            return "macOS metadata"
    if lower.endswith((".bak", ".old")) and len(text) > 100:
        return "backup file"
    return ""


class BackupHunterTool:
    spec = ToolSpec(
        id="backup_hunter",
        name="Backup File Hunter",
        pack="web",
        description="Probe common backup/config paths and validate content signatures before reporting.",
        inputs=[InputField(name="target", label="URL / DOMAIN", placeholder="https://example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "backup", "exposure", "config", "passive"],
        cache_ttl=300,
        sample="https://example.com",
        sources=["Live HTTP path probes"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter a valid URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, urljoin(base, path), timeout=10.0) for path in PATHS])
        hits: List[Dict[str, Any]] = []
        findings: List[Finding] = []
        score = 0
        for path, response in zip(PATHS, responses):
            if response.status != 200 or not response.body:
                continue
            kind = _detect(path, response.body, response.text)
            if not kind:
                continue
            hits.append({"path": path, "kind": kind, "size": len(response.body), "url": urljoin(base, path)})
            severity = "critical" if kind == "environment file" else "high" if kind in ("SQL dump", "archive") else "medium"
            score += {"critical": 40, "high": 25, "medium": 12}[severity]
            findings.append(
                Finding(
                    severity=severity,
                    title=f"Exposed {kind}",
                    detail=f"{urljoin(base, path)} returned {len(response.body)} bytes.",
                    recommendation="Remove the file from the web root, rotate any secrets and review access logs.",
                    tags=["backup", "exposure"],
                    confidence=0.9,
                )
            )
        if not findings:
            findings.append(Finding(severity="info", title="No exposed backup/config files", detail=f"{len(PATHS)} path(s) probed with signature validation.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Backup hunt for {urlsplit(target).hostname}: {len(hits)} exposed file(s) across {len(PATHS)} probes.",
            findings=findings,
            data={"target": target, "hits": hits, "probes": {path: response.status for path, response in zip(PATHS, responses)}},
            sources=[{"name": "Live HTTP path probes", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = BackupHunterTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
