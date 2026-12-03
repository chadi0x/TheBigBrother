"""Native VX.2 plugin: Azure Blob Storage exposure audit.

Checks public container listing, container metadata and account-level
container enumeration. Keyless and read-only.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _parse(value: str) -> tuple[str, str]:
    text = (value or "").strip()
    if not text:
        return "", ""
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        host = parsed.hostname or ""
        account = host.split(".")[0].lower()
        container = parsed.path.strip("/").split("/")[0].lower()
        return account, container
    bits = text.strip("/").split("/")
    if len(bits) >= 2:
        return bits[0].strip().lower(), bits[1].strip().lower()
    return bits[0].strip().lower(), ""


class AzureBlobAuditTool:
    spec = ToolSpec(
        id="azure_blob_audit",
        name="Azure Blob Audit",
        pack="cloud",
        description=(
            "Audit an Azure Blob container/account for public listing and "
            "container enumeration. Keyless and read-only."
        ),
        inputs=[
            InputField(
                name="target",
                label="ACCOUNT / CONTAINER",
                placeholder="myaccount/mycontainer or https://myaccount.blob.core.windows.net/mycontainer",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "azure", "blob", "storage", "exposure", "keyless"],
        cache_ttl=600,
        sample="myaccount/mycontainer",
        sources=["Azure Blob REST endpoints"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        account, container = _parse(str(params.get("target") or ""))
        if not account or not re.match(r"^[a-z0-9]{3,24}$", account):
            return ResultEnvelope(
                tool=self.spec.id,
                target=account,
                status="error",
                summary="Enter an Azure storage account, optionally with a container.",
                risk=make_risk(0),
            )
        base = f"https://{account}.blob.core.windows.net"
        probes = {
            "account_list": f"{base}/?comp=list",
        }
        if container:
            probes["container_list"] = f"{base}/{container}?restype=container&comp=list&maxresults=5"
            probes["container_meta"] = f"{base}/{container}?restype=container"
        responses = await asyncio.gather(
            *[asyncio.to_thread(ctx.http.get, url, timeout=12.0) for url in probes.values()]
        )
        by_key = dict(zip(probes.keys(), responses))
        account_list = by_key["account_list"].status == 200 and "EnumerationResults" in by_key["account_list"].text and "<Container>" in by_key["account_list"].text
        container_list = False
        if "container_list" in by_key:
            response = by_key["container_list"]
            container_list = response.status == 200 and "EnumerationResults" in response.text and "<Blob>" in response.text

        findings: List[Finding] = []
        score = 0
        if container_list:
            score += 50
            findings.append(
                Finding(
                    severity="critical",
                    title="Azure Blob container allows public listing",
                    detail=f"{account}/{container} returned a blob enumeration.",
                    recommendation="Set the container access level to private and review stored data.",
                    tags=["azure", "blob", "exposure"],
                    confidence=0.95,
                )
            )
        if account_list:
            score += 40
            findings.append(
                Finding(
                    severity="critical",
                    title="Azure storage account allows public container enumeration",
                    detail=f"{account} returned a container list.",
                    recommendation="Disable anonymous account-level listing and audit container access levels.",
                    tags=["azure", "storage", "exposure"],
                    confidence=0.9,
                )
            )
        if not any((container_list, account_list)):
            findings.append(
                Finding(
                    severity="info",
                    title="No public Azure Blob listing detected",
                    detail="Account and container listing probes did not return public data.",
                    confidence=0.6,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{account}/{container}" if container else account,
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"Azure Blob audit for {account}"
                + (f"/{container}" if container else "")
                + f": public-container-list={'yes' if container_list else 'no'}, "
                f"public-account-list={'yes' if account_list else 'no'}."
            ),
            findings=findings,
            data={
                "account": account,
                "container": container,
                "public_container_listing": container_list,
                "public_account_listing": account_list,
                "probes": {key: response.status for key, response in by_key.items()},
            },
            sources=[{"name": "Azure Blob REST endpoints", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = AzureBlobAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
