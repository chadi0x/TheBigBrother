"""Native VX.2 plugin: urlscan.io lookup.

Searches public urlscan results for a URL, domain, IP or hash and surfaces
verdicts, countries, servers and scan links. Keyless.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import quote

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

URLSCAN = "https://urlscan.io/api/v1/search/"


class UrlscanLookupTool:
    spec = ToolSpec(
        id="urlscan_lookup",
        name="urlscan Lookup",
        pack="threat",
        description="Search public urlscan.io results for a URL, domain, IP or hash.",
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN / IP / HASH",
                placeholder="example.com",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["threat", "urlscan", "web", "ioc", "keyless"],
        cache_ttl=900,
        sample="example.com",
        sources=["urlscan.io public search"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Provide a URL, domain, IP or hash.",
                risk=make_risk(0),
            )
        if re.match(r"^https?://", target, re.I):
            query = f'page.url:"{target}"'
        elif re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", target):
            query = f"ip:{target}"
        elif re.match(r"^[a-f0-9]{32,64}$", target, re.I):
            query = f'hash:{target}'
        else:
            query = f"domain:{target}"
        url = f"{URLSCAN}?q={quote(query)}&size=20"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        payload = response.json if isinstance(response.json, dict) else {}
        results = [item for item in payload.get("results", []) or [] if isinstance(item, dict)]
        records: List[Dict[str, Any]] = []
        malicious = False
        for item in results:
            task = item.get("task") if isinstance(item.get("task"), dict) else {}
            page = item.get("page") if isinstance(item.get("page"), dict) else {}
            stats = item.get("stats") if isinstance(item.get("stats"), dict) else {}
            verdicts = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else {}
            overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
            is_malicious = bool(overall.get("malicious") or stats.get("malicious"))
            malicious = malicious or is_malicious
            records.append(
                {
                    "time": task.get("time", ""),
                    "url": task.get("url", ""),
                    "domain": page.get("domain", ""),
                    "ip": page.get("ip", ""),
                    "country": page.get("country", ""),
                    "server": page.get("server", ""),
                    "malicious": is_malicious,
                    "result": item.get("result", ""),
                    "screenshot": task.get("screenshotURL", ""),
                }
            )

        findings: List[Finding] = []
        if malicious:
            findings.append(
                Finding(
                    severity="high",
                    title="urlscan reports malicious activity",
                    detail=f"{sum(1 for r in records if r['malicious'])} malicious scan(s) across {len(records)} result(s).",
                    recommendation="Review the scans and block the associated infrastructure.",
                    tags=["urlscan", "malicious"],
                    confidence=0.85,
                )
            )
        elif records:
            findings.append(
                Finding(
                    severity="info",
                    title="Public urlscan results found",
                    detail=f"{len(records)} scan(s) matched the query.",
                    confidence=0.7,
                )
            )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="No urlscan results",
                    detail=f"No public scans matched {target}.",
                    confidence=0.6,
                )
            )

        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(75 if malicious else 10 if records else 0, confidence=0.8),
            summary=(
                f"urlscan: {len(records)} result(s) for {target}"
                + (", malicious activity present." if malicious else ".")
            ),
            findings=findings,
            data={"query": query, "total": payload.get("total", len(records)), "results": records[:20]},
            sources=[{"name": "urlscan.io public search", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = UrlscanLookupTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
