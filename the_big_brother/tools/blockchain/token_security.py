"""Native VX.2 plugin: token security (EVM).

Uses GoPlus to check honeypot, tax, mint/owner privileges, proxy and open-source
status for a token contract. Keyless.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class TokenSecurityTool:
    spec = ToolSpec(
        id="token_security",
        name="Token Security",
        pack="blockchain",
        description="Check an EVM token for honeypot, tax, mint, owner privileges, proxy and source status via GoPlus.",
        inputs=[InputField(name="target", label="CONTRACT ADDRESS", placeholder="0x...")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["blockchain", "token", "defi", "security", "keyless"],
        cache_ttl=600,
        sample="0x0000000000000000000000000000000000000000",
        sources=["GoPlus token security"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        address = str(params.get("target") or "").strip()
        if not re.match(r"^0x[a-fA-F0-9]{40}$", address):
            return ResultEnvelope(tool=self.spec.id, target=address, status="error", summary="Enter an EVM contract address.", risk=make_risk(0))
        url = f"https://api.gopluslabs.io/api/v1/token_security/1?contract_addresses={address}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=25.0)
        payload = response.json if isinstance(response.json, dict) else {}
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        token = result.get(address.lower()) or result.get(address) or {}
        if not isinstance(token, dict) or not token:
            return ResultEnvelope(
                tool=self.spec.id,
                target=address,
                status="degraded",
                summary="No token security record returned.",
                findings=[Finding(severity="info", title="No GoPlus record", confidence=0.5)],
                data={"address": address, "status": payload.get("code")},
            )
        def flag(name: str) -> bool:
            return str(token.get(name, "0")) in ("1", "true", "True")
        buy_tax = float(token.get("buy_tax") or 0)
        sell_tax = float(token.get("sell_tax") or 0)
        findings = []
        score = 0
        if flag("is_honeypot"):
            score += 80
            findings.append(Finding(severity="critical", title="Honeypot detected", detail="Sells are blocked or heavily restricted.", recommendation="Do not interact with the token.", tags=["token", "honeypot"], confidence=0.9))
        if flag("hidden_owner") or flag("owner_change_balance") or flag("can_take_back_ownership"):
            score += 45
            findings.append(Finding(severity="high", title="Owner can modify balances or reclaim ownership", detail="Owner privileges are dangerous.", recommendation="Avoid tokens with balance-changing owner functions.", tags=["token", "owner"], confidence=0.85))
        if max(buy_tax, sell_tax) >= 0.10:
            score += 30
            findings.append(Finding(severity="high", title="High buy/sell tax", detail=f"buy={buy_tax:.2%}, sell={sell_tax:.2%}", recommendation="Treat as high-risk unless the tax model is understood.", tags=["token", "tax"], confidence=0.85))
        if flag("is_mintable"):
            score += 15
            findings.append(Finding(severity="medium", title="Token is mintable", detail="Supply can be increased by the owner.", confidence=0.8))
        if flag("is_proxy"):
            score += 10
            findings.append(Finding(severity="medium", title="Upgradeable proxy", detail="Contract logic can change.", confidence=0.8))
        if not flag("is_open_source"):
            score += 10
            findings.append(Finding(severity="medium", title="Contract source is not verified", detail="Source code is unavailable.", confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No token red flags in GoPlus", detail="This is not an investment endorsement.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=address,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Token security for {address}: honeypot={flag('is_honeypot')}, tax={max(buy_tax, sell_tax):.2%}, risk {min(100, score)}/100.",
            findings=findings,
            data={"address": address, "token": token, "buy_tax": buy_tax, "sell_tax": sell_tax},
            sources=[{"name": "GoPlus token security", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = TokenSecurityTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
