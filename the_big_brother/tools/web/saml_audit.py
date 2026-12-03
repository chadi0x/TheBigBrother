"""Native VX.2 plugin: SAML metadata audit.

Fetches SAML metadata and checks signing certificates, assertion signing,
request signing and HTTP bindings.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


class SamlAuditTool:
    spec = ToolSpec(
        id="saml_audit",
        name="SAML Metadata Audit",
        pack="web",
        description="Check SAML metadata for signing certificates, assertion/request signing and HTTP bindings.",
        inputs=[InputField(name="target", label="METADATA URL", placeholder="https://idp.example.com/metadata")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "saml", "sso", "appsec", "passive"],
        cache_ttl=600,
        sample="https://idp.example.com/metadata",
        sources=["SAML metadata"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=SamlAuditTool.spec.id, target=target, status="error", summary="Enter a metadata URL.", risk=make_risk(0))
        response = await asyncio.to_thread(ctx.http.get, target, timeout=15.0)
        xml = response.text if response.status == 200 else ""
        if "<EntityDescriptor" not in xml and "<EntitiesDescriptor" not in xml:
            return ResultEnvelope(
                tool=SamlAuditTool.spec.id,
                target=target,
                risk=make_risk(0),
                summary="No SAML metadata document found.",
                findings=[Finding(severity="info", title="Not SAML metadata", detail="The response did not contain EntityDescriptor.", confidence=0.6)],
                data={"target": target, "status": response.status},
            )
        entity_id = re.search(r'entityID="([^"]+)"', xml)
        certs = re.findall(r"<ds:X509Certificate>|<X509Certificate>", xml)
        assertions_signed = not re.search(r'WantAssertionsSigned="false"', xml, re.I)
        requests_signed = not re.search(r'AuthnRequestsSigned="false"', xml, re.I)
        http_redirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" in xml
        http_post = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" in xml
        findings: List[Finding] = []
        score = 0
        if not certs:
            score += 35
            findings.append(Finding(severity="high", title="No signing certificate in SAML metadata", detail="No X509Certificate element found.", recommendation="Publish the IdP signing certificate and pin it in the SP.", tags=["saml", "signing"], confidence=0.85))
        if not assertions_signed:
            score += 30
            findings.append(Finding(severity="high", title="SAML assertions are not required to be signed", detail='WantAssertionsSigned="false".', recommendation="Require signed assertions.", tags=["saml", "signing"], confidence=0.85))
        if not requests_signed:
            score += 15
            findings.append(Finding(severity="medium", title="SAML requests are not required to be signed", detail='AuthnRequestsSigned="false".', recommendation="Sign authentication requests where supported.", tags=["saml"], confidence=0.8))
        if http_redirect and not http_post:
            score += 5
            findings.append(Finding(severity="low", title="Only HTTP-Redirect binding advertised", detail="Some clients require HTTP-POST.", confidence=0.6))
        if not findings:
            findings.append(Finding(severity="info", title="No common SAML metadata weaknesses", detail=f"Entity {entity_id.group(1) if entity_id else 'unknown'}.", confidence=0.6))
        return ResultEnvelope(
            tool=SamlAuditTool.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"SAML metadata: entity={entity_id.group(1) if entity_id else 'unknown'}, certs={len(certs)}, assertions_signed={assertions_signed}, requests_signed={requests_signed}.",
            findings=findings,
            data={"target": target, "entity_id": entity_id.group(1) if entity_id else "", "certificates": len(certs), "want_assertions_signed": assertions_signed, "authn_requests_signed": requests_signed, "http_redirect": http_redirect, "http_post": http_post},
            sources=[{"name": "SAML metadata", "url": target, "status": "ok"}],
        ).sort_findings()


_TOOL = SamlAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
