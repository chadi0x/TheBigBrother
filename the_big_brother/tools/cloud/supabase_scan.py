"""Native VX.2 plugin: Supabase exposure checks.

Probes the public auth settings and REST root of a derived Supabase project.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _project(value: str) -> str:
    raw = (value or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw).split("/")[0]
    return re.sub(r"[^a-z0-9-]", "-", raw.split(".")[0]).strip("-")


class SupabaseScanTool:
    spec = ToolSpec(
        id="supabase_scan",
        name="Supabase Exposure",
        pack="cloud",
        description="Check derived Supabase project auth settings and public REST root.",
        inputs=[InputField(name="target", label="PROJECT / DOMAIN", placeholder="myapp")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "supabase", "exposure", "keyless"],
        cache_ttl=600,
        sample="myapp",
        sources=["Supabase auth settings", "Supabase REST"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        project = _project(str(params.get("target") or ""))
        if not project:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a Supabase project id or domain.", risk=make_risk(0))
        auth_url = f"https://{project}.supabase.co/auth/v1/settings"
        rest_url = f"https://{project}.supabase.co/rest/v1/"
        auth_response, rest_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, auth_url, timeout=12.0),
            asyncio.to_thread(ctx.http.get, rest_url, timeout=12.0),
        )
        settings = auth_response.json if isinstance(auth_response.json, dict) else {}
        findings = []
        score = 0
        if auth_response.status == 200:
            findings.append(Finding(severity="info", title="Supabase auth settings reachable", detail=f"Project {project} responded.", confidence=0.8))
            if settings.get("disable_signup") is False:
                score += 10
                findings.append(Finding(severity="low", title="Supabase signup is enabled", detail="disable_signup=false", recommendation="Disable public signup if the app does not need it.", tags=["supabase", "auth"], confidence=0.8))
            if settings.get("mailer_autoconfirm") is True:
                score += 15
                findings.append(Finding(severity="medium", title="Supabase email auto-confirm is enabled", detail="mailer_autoconfirm=true", recommendation="Require email confirmation for new accounts.", tags=["supabase", "auth"], confidence=0.85))
            external = settings.get("external") if isinstance(settings.get("external"), dict) else {}
            if external:
                findings.append(Finding(severity="info", title="Supabase external providers", detail=", ".join(external.keys()), confidence=0.7))
        else:
            findings.append(Finding(severity="info", title="Supabase auth settings not reachable", detail=f"HTTP {auth_response.status}", confidence=0.5))
        if rest_response.status == 200:
            findings.append(Finding(severity="info", title="Supabase REST root reachable", detail="HTTP 200", confidence=0.7))
        return ResultEnvelope(
            tool=self.spec.id,
            target=project,
            risk=make_risk(min(100, score), confidence=0.75),
            summary=f"Supabase scan for {project}: auth={auth_response.status}, rest={rest_response.status}.",
            findings=findings,
            data={"project": project, "auth_status": auth_response.status, "rest_status": rest_response.status, "settings": settings},
            sources=[{"name": "Supabase", "url": auth_url, "status": "ok" if auth_response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = SupabaseScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
