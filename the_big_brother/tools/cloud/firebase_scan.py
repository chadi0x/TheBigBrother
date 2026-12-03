"""Native VX.2 plugin: Firebase exposure checks.

Probes common Firebase project surfaces for public Realtime Database,
Firestore documents and Hosting. Read-only and keyless.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _candidates(value: str) -> List[str]:
    raw = (value or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw).split("/")[0]
    base = raw.split(".")[0]
    first = re.sub(r"[^a-z0-9-]", "-", base).strip("-")
    full = re.sub(r"[^a-z0-9-]", "-", raw.replace(".", "-")).strip("-")
    output = []
    for candidate in (first, full):
        if candidate and candidate not in output:
            output.append(candidate)
    return output[:2]


class FirebaseScanTool:
    spec = ToolSpec(
        id="firebase_scan",
        name="Firebase Exposure",
        pack="cloud",
        description=(
            "Check derived Firebase project ids for public Realtime Database, "
            "Firestore documents and Hosting."
        ),
        inputs=[
            InputField(
                name="target",
                label="PROJECT / DOMAIN",
                placeholder="myapp",
                hint="A Firebase project id or a domain whose first label matches it.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "firebase", "exposure", "keyless"],
        cache_ttl=600,
        sample="myapp",
        sources=["Firebase Realtime Database", "Firestore REST", "Firebase Hosting"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        value = str(params.get("target") or "")
        candidates = _candidates(value)
        if not candidates:
            return ResultEnvelope(
                tool=self.spec.id,
                target=value,
                status="error",
                summary="Enter a Firebase project id or domain.",
                risk=make_risk(0),
            )

        results: List[Dict[str, Any]] = []
        findings: List[Finding] = []
        score = 0
        for project in candidates:
            urls = {
                "realtime": f"https://{project}.firebaseio.com/.json?shallow=true",
                "firestore": f"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents",
                "hosting": f"https://{project}.web.app",
            }
            responses = await asyncio.gather(
                *[asyncio.to_thread(ctx.http.get, url, timeout=10.0) for url in urls.values()]
            )
            for (surface, url), response in zip(urls.items(), responses):
                record = {"project": project, "surface": surface, "url": url, "status": response.status, "exposed": False}
                if surface == "realtime":
                    if response.status == 200 and isinstance(response.json, (dict, list)):
                        record["exposed"] = True
                        score += 35
                        findings.append(
                            Finding(
                                severity="critical",
                                title="Public Firebase Realtime Database",
                                detail=f"{project} returned readable data at {url}.",
                                recommendation="Set database rules to deny public reads and audit the exposed data.",
                                tags=["firebase", "cloud", "exposure"],
                                confidence=0.9,
                            )
                        )
                elif surface == "firestore":
                    payload = response.json if isinstance(response.json, dict) else {}
                    if response.status == 200 and "documents" in payload:
                        record["exposed"] = True
                        score += 35
                        findings.append(
                            Finding(
                                severity="critical",
                                title="Public Firestore documents",
                                detail=f"{project} returned document data without authentication.",
                                recommendation="Tighten Firestore security rules and audit the exposed collections.",
                                tags=["firebase", "firestore", "exposure"],
                                confidence=0.9,
                            )
                        )
                else:
                    if response.status == 200:
                        record["exposed"] = True
                        findings.append(
                            Finding(
                                severity="info",
                                title="Firebase Hosting project exists",
                                detail=f"{project}.web.app responds.",
                                confidence=0.7,
                            )
                        )
                results.append(record)

        if not any(item["exposed"] for item in results):
            findings.append(
                Finding(
                    severity="info",
                    title="No public Firebase surfaces detected",
                    detail="Derived project ids did not return public data.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=value,
            risk=make_risk(score, confidence=0.8),
            summary=(
                f"Firebase scan for {value}: {len([r for r in results if r['exposed']])} exposed surface(s) "
                f"across {len(candidates)} candidate(s)."
            ),
            findings=findings,
            data={"input": value, "candidates": candidates, "results": results},
            sources=[{"name": "Firebase surfaces", "status": "ok"}],
        ).sort_findings()


_TOOL = FirebaseScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
