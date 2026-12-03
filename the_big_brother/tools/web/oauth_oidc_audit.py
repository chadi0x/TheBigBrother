"""Native VX.2 plugin: OAuth / OIDC discovery audit.

Fetches the OpenID Connect discovery document and checks endpoint transport,
PKCE support, implicit flows and token endpoint authentication methods.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


class OauthOidcAuditTool:
    spec = ToolSpec(
        id="oauth_oidc_audit",
        name="OAuth / OIDC Audit",
        pack="web",
        description=(
            "Fetch the OIDC discovery document and check endpoint transport, "
            "PKCE/S256 support, implicit flows and token endpoint auth methods."
        ),
        inputs=[
            InputField(
                name="target",
                label="ISSUER URL",
                placeholder="https://accounts.example.com",
                hint="The issuer origin; the tool fetches /.well-known/openid-configuration.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "oauth", "oidc", "appsec", "passive", "keyless"],
        cache_ttl=600,
        sample="https://accounts.google.com",
        sources=["OIDC discovery document"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = _base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid issuer URL.",
                risk=make_risk(0),
            )
        url = urljoin(base + "/", ".well-known/openid-configuration")
        response = await asyncio.to_thread(ctx.http.get, url, timeout=15.0)
        config = response.json if isinstance(response.json, dict) else None
        if not config:
            return ResultEnvelope(
                tool=self.spec.id,
                target=base,
                risk=make_risk(0),
                summary=f"No OIDC discovery document found at {url}.",
                findings=[
                    Finding(
                        severity="info",
                        title="No OIDC discovery document",
                        detail="The well-known endpoint did not return a JSON document.",
                        confidence=0.6,
                    )
                ],
                data={"issuer": base, "configuration_url": url, "found": False},
            )

        findings: List[Finding] = []
        score = 0
        issuer = str(config.get("issuer") or "")
        if not issuer:
            score += 8
            findings.append(
                Finding(
                    severity="low",
                    title="Discovery document has no issuer",
                    detail="Consumers cannot validate the issuer value.",
                    recommendation="Publish an issuer that exactly matches the expected origin.",
                    tags=["oidc"],
                    confidence=0.8,
                )
            )
        endpoints = {
            "authorization_endpoint": config.get("authorization_endpoint"),
            "token_endpoint": config.get("token_endpoint"),
            "jwks_uri": config.get("jwks_uri"),
            "userinfo_endpoint": config.get("userinfo_endpoint"),
        }
        insecure = [name for name, value in endpoints.items() if value and str(value).startswith("http://")]
        if insecure:
            score += 45
            findings.append(
                Finding(
                    severity="high",
                    title="OIDC endpoint uses HTTP",
                    detail="Insecure endpoints: " + ", ".join(insecure),
                    recommendation="Serve every OAuth/OIDC endpoint over HTTPS.",
                    tags=["oidc", "tls"],
                    confidence=0.95,
                )
            )
        if not endpoints["jwks_uri"]:
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="No jwks_uri",
                    detail="Token signature verification keys are not discoverable.",
                    recommendation="Publish a jwks_uri with the signing keys.",
                    tags=["oidc"],
                    confidence=0.9,
                )
            )

        pkce = [str(item) for item in config.get("code_challenge_methods_supported", []) or []]
        if "S256" not in pkce:
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="PKCE S256 not advertised",
                    detail=f"code_challenge_methods_supported: {pkce or 'missing'}",
                    recommendation="Advertise and require S256 PKCE for public clients.",
                    tags=["oauth", "pkce"],
                    confidence=0.85,
                )
            )
        response_types = [str(item).lower() for item in config.get("response_types_supported", []) or []]
        if any("token" in item for item in response_types):
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="Implicit flow advertised",
                    detail="Response types include token-based implicit flow.",
                    recommendation="Prefer authorization code + PKCE and disable implicit grants.",
                    tags=["oauth", "implicit"],
                    confidence=0.9,
                )
            )
        grant_types = [str(item).lower() for item in config.get("grant_types_supported", []) or []]
        if "implicit" in grant_types:
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="Implicit grant enabled",
                    detail="The server advertises the implicit grant type.",
                    recommendation="Disable implicit and use authorization code + PKCE.",
                    tags=["oauth", "implicit"],
                    confidence=0.9,
                )
            )
        auth_methods = [
            str(item).lower()
            for item in config.get("token_endpoint_auth_methods_supported", []) or []
        ]
        if "none" in auth_methods:
            score += 25
            findings.append(
                Finding(
                    severity="high",
                    title="Token endpoint allows 'none' client authentication",
                    detail="Public clients can call the token endpoint without client authentication.",
                    recommendation="Require client authentication for confidential clients; restrict public clients carefully.",
                    tags=["oauth", "auth"],
                    confidence=0.85,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No common OIDC weaknesses detected",
                    detail="The discovery document passed the checks implemented here.",
                    confidence=0.5,
                )
            )

        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.85),
            summary=f"OIDC audit for {base}: {len(findings)} finding(s), risk {score}/100.",
            findings=findings,
            data={
                "issuer": issuer or base,
                "configuration_url": url,
                "found": True,
                "authorization_endpoint": endpoints["authorization_endpoint"],
                "token_endpoint": endpoints["token_endpoint"],
                "jwks_uri": endpoints["jwks_uri"],
                "code_challenge_methods_supported": pkce,
                "response_types_supported": response_types,
                "grant_types_supported": grant_types,
                "token_endpoint_auth_methods_supported": auth_methods,
                "scopes_supported": config.get("scopes_supported", []),
            },
            sources=[{"name": "OIDC discovery document", "url": url, "status": "ok"}],
        ).sort_findings()


_TOOL = OauthOidcAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
