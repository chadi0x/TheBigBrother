"""Reference VX.2 plugin: DNS Intelligence.

This is the template every new tool follows. It declares a ``ToolSpec``, uses
the shared execution context, and returns a ``ResultEnvelope``. It currently
delegates to the hardened VX.1 engine so behaviour is preserved while the
platform surface is rebuilt around it.
"""
from __future__ import annotations

from typing import Any, Dict

from ...core.adapters import envelope_from_legacy
from ...core.context import ToolContext
from ...core.models import InputField, ResultEnvelope, ToolSpec
from ...core.registry import registry
from ...modules.arsenal.network import run_dns_intel


class DNSIntelTool:
    spec = ToolSpec(
        id="dns_intel",
        name="DNS Intelligence",
        pack="network",
        description=(
            "Full DNS matrix (A/AAAA/MX/NS/TXT/SOA/CAA/SRV), email authentication "
            "(SPF/DKIM/DMARC/MTA-STS/BIMI), DNSSEC signals, wildcard detection and "
            "provider attribution."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOMAIN",
                placeholder="example.com",
                hint="Bare domain; no scheme required.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["dns", "email-auth", "passive", "keyless"],
        cache_ttl=300,
        sample="example.com",
        sources=["Cloudflare DoH", "Google DoH", "Public DNS"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "")
        result = await run_dns_intel(target)
        return envelope_from_legacy(result, self.spec, target)


_TOOL = DNSIntelTool()


def register_tool() -> None:
    """Register the native plugin (idempotent; used by bootstrap)."""
    registry.register(_TOOL, replace=True)


register_tool()
