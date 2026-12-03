"""Native VX.2 plugin: PGP public key lookup.

Checks keys.openpgp.org for an email-address key and reports whether a public
key is published.
"""
from __future__ import annotations

import asyncio
import urllib.parse

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class PgpKeyLookupTool:
    spec = ToolSpec(
        id="pgp_key_lookup",
        name="PGP Key Lookup",
        pack="email",
        description="Check keys.openpgp.org for a public PGP key associated with an email address.",
        inputs=[InputField(name="target", label="EMAIL", placeholder="user@example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["email", "pgp", "keys", "identity", "keyless"],
        cache_ttl=900,
        sample="user@example.com",
        sources=["keys.openpgp.org"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope:
        email = str(params.get("target") or "").strip().lower()
        if "@" not in email:
            return ResultEnvelope(tool=self.spec.id, target=email, status="error", summary="Enter an email address.", risk=make_risk(0))
        url = f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(email)}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        armor = response.status == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in response.text
        findings = []
        if armor:
            findings.append(
                Finding(
                    severity="info",
                    title="Public PGP key found",
                    detail=f"keys.openpgp.org returned a public key for {email}.",
                    recommendation="Verify the fingerprint through a second channel before encrypting.",
                    tags=["pgp", "identity"],
                    confidence=0.85,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No public PGP key", detail=f"No key returned for {email}.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=email,
            risk=make_risk(0),
            summary=f"PGP key lookup for {email}: {'found' if armor else 'not found'}.",
            findings=findings,
            data={"email": email, "found": armor, "status": response.status, "size": len(response.body)},
            sources=[{"name": "keys.openpgp.org", "url": url, "status": "ok" if response.status in (200, 404) else "degraded"}],
        )


_TOOL = PgpKeyLookupTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
