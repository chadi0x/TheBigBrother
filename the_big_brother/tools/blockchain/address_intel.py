"""Native VX.2 blockchain intelligence.

Address risk, ENS resolution, Bitcoin tracing and wallet counterparty
clustering using keyless public APIs.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import quote

from ...core.context import ToolContext
from ...core.models import Entity, Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


class CryptoSanctionsTool:
    spec = ToolSpec(
        id="crypto_sanctions",
        name="Crypto Sanctions Screen",
        pack="blockchain",
        description="Screen a wallet address against OpenSanctions crypto-wallet records.",
        inputs=[InputField(name="target", label="WALLET ADDRESS", placeholder="0x… or BTC address")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["blockchain", "sanctions", "compliance", "wallet", "keyless"],
        cache_ttl=900,
        sample="0x0000000000000000000000000000000000000000",
        sources=["OpenSanctions"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        address = str(params.get("target") or "").strip()
        if len(address) < 16:
            return ResultEnvelope(tool=self.spec.id, target=address, status="error", summary="Enter a wallet address.", risk=make_risk(0))
        url = f"https://api.opensanctions.org/search/default?q={quote(address)}&schema=CryptoWallet&limit=10"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        payload = response.json if isinstance(response.json, dict) else {}
        records = [item for item in payload.get("results", []) or [] if isinstance(item, dict)]
        top = max((float(item.get("score") or 0) for item in records), default=0.0)
        findings: List[Finding] = []
        if records and top >= 0.7:
            findings.append(
                Finding(
                    severity="high",
                    title="Wallet matches a sanctions record",
                    detail=", ".join(str(item.get("caption", "")) for item in records[:5]),
                    recommendation="Escalate to compliance; verify the address and chain before freezing or reporting.",
                    tags=["sanctions", "wallet"],
                    confidence=0.8,
                )
            )
        elif records:
            findings.append(Finding(severity="low", title="Possible low-confidence wallet match", detail=", ".join(str(item.get("caption", "")) for item in records[:5]), confidence=0.5))
        else:
            findings.append(Finding(severity="info", title="No crypto-wallet sanctions match", detail="OpenSanctions returned no records for this address.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=address,
            risk=make_risk(85 if top >= 0.7 else 20 if records else 0, confidence=0.75),
            summary=f"Crypto sanctions screen for {address}: {len(records)} record(s), top score {top:.2f}.",
            findings=findings,
            data={"address": address, "results": records, "top_score": round(top, 3)},
            sources=[{"name": "OpenSanctions", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class EnsLookupTool:
    spec = ToolSpec(
        id="ens_lookup",
        name="ENS / Name Service",
        pack="blockchain",
        description="Resolve an ENS name to an address, or reverse-resolve an address to its primary ENS name.",
        inputs=[InputField(name="target", label="ENS NAME / ADDRESS", placeholder="vitalik.eth")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["blockchain", "ens", "ethereum", "identity", "keyless"],
        cache_ttl=600,
        sample="vitalik.eth",
        sources=["ENS Ideas"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter an ENS name or address.", risk=make_risk(0))
        reverse = bool(re.match(r"^0x[a-fA-F0-9]{40}$", target))
        url = f"https://api.ensideas.com/ens/reverse/{target}" if reverse else f"https://api.ensideas.com/ens/resolve/{quote(target)}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=15.0)
        payload = response.json if isinstance(response.json, dict) else {}
        name = str(payload.get("name") or payload.get("displayName") or "")
        address = str(payload.get("address") or (target if reverse else ""))
        findings: List[Finding] = []
        if name or address:
            findings.append(Finding(severity="info", title="ENS record resolved", detail=f"{name or '(no primary name)'} → {address or '(no address)'}", confidence=0.85))
        else:
            findings.append(Finding(severity="info", title="No ENS record", detail=f"HTTP {response.status}.", confidence=0.5))
        entities = []
        if address:
            entities.append(Entity(type="wallet", value=address, label=name, confidence=0.9, attributes={"chain": "ethereum"}))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(0, confidence=0.75),
            summary=f"ENS lookup {target}: {name or 'not found'}{(' → ' + address) if address else ''}.",
            findings=findings,
            entities=entities,
            data={"target": target, "name": name, "address": address, "avatar": payload.get("avatar", ""), "description": payload.get("description", ""), "twitter": payload.get("twitter", ""), "github": payload.get("github", ""), "url": payload.get("url", "")},
            sources=[{"name": "ENS Ideas", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class BtcTraceTool:
    spec = ToolSpec(
        id="btc_trace",
        name="Bitcoin Tracer",
        pack="blockchain",
        description="Bitcoin address balance, transaction counts and activity from Blockstream.",
        inputs=[InputField(name="target", label="BTC ADDRESS", placeholder="bc1…")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["blockchain", "bitcoin", "wallet", "tracing", "keyless"],
        cache_ttl=300,
        sample="1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        sources=["Blockstream Esplora"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        address = str(params.get("target") or "").strip()
        if not re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{20,80}$", address):
            return ResultEnvelope(tool=self.spec.id, target=address, status="error", summary="Enter a Bitcoin address.", risk=make_risk(0))
        url = f"https://blockstream.info/api/address/{address}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=20.0)
        payload = response.json if isinstance(response.json, dict) else {}
        chain = payload.get("chain_stats") if isinstance(payload.get("chain_stats"), dict) else {}
        mempool = payload.get("mempool_stats") if isinstance(payload.get("mempool_stats"), dict) else {}
        funded = int(chain.get("funded_txo_sum") or 0)
        spent = int(chain.get("spent_txo_sum") or 0)
        balance = max(0, funded - spent)
        tx_count = int(chain.get("tx_count") or 0) + int(mempool.get("tx_count") or 0)
        btc = round(balance / 100_000_000, 8)
        findings: List[Finding] = []
        score = 0
        if btc >= 10:
            score += 25
            findings.append(Finding(severity="medium", title="Large Bitcoin balance", detail=f"{btc} BTC at the address.", recommendation="Verify ownership and source of funds before acting.", tags=["bitcoin", "balance"], confidence=0.8))
        if tx_count >= 1000:
            score += 20
            findings.append(Finding(severity="medium", title="High-transaction address", detail=f"{tx_count} transaction(s); possible service or mixer wallet.", recommendation="Cluster counterparties before attributing ownership.", tags=["bitcoin", "clustering"], confidence=0.7))
        if not findings:
            findings.append(Finding(severity="info", title="Bitcoin address activity", detail=f"{btc} BTC, {tx_count} transaction(s).", confidence=0.8))
        return ResultEnvelope(
            tool=self.spec.id,
            target=address,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Bitcoin {address}: {btc} BTC, {tx_count} tx(s), funded {round(funded / 100_000_000, 8)} BTC.",
            findings=findings,
            entities=[Entity(type="wallet", value=address, confidence=0.9, attributes={"chain": "bitcoin"})],
            data={"address": address, "balance_btc": btc, "balance_sats": balance, "tx_count": tx_count, "chain_stats": chain, "mempool_stats": mempool},
            sources=[{"name": "Blockstream Esplora", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class WalletClusteringTool:
    spec = ToolSpec(
        id="wallet_clustering",
        name="Wallet Clustering",
        pack="blockchain",
        description="Cluster an EVM wallet's recent counterparties and activity using Blockscout.",
        inputs=[
            InputField(name="target", label="EVM ADDRESS", placeholder="0x…"),
            InputField(name="chain", label="CHAIN", placeholder="eth", required=False, default="eth", options=["eth", "polygon", "base", "arbitrum", "optimism"]),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["blockchain", "wallet", "clustering", "evm", "keyless"],
        cache_ttl=300,
        sample="0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        sources=["Blockscout"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        address = str(params.get("target") or "").strip()
        if not re.match(r"^0x[a-fA-F0-9]{40}$", address):
            return ResultEnvelope(tool=self.spec.id, target=address, status="error", summary="Enter an EVM address.", risk=make_risk(0))
        chain = str(params.get("chain") or "eth").strip().lower()
        hosts = {
            "eth": "eth.blockscout.com",
            "polygon": "polygon.blockscout.com",
            "base": "base.blockscout.com",
            "arbitrum": "arbitrum.blockscout.com",
            "optimism": "optimism.blockscout.com",
        }
        host = hosts.get(chain, hosts["eth"])
        base = f"https://{host}/api/v2/addresses/{address}"
        info_response, tx_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, base, timeout=20.0),
            asyncio.to_thread(ctx.http.get, f"{base}/transactions?filter=to", timeout=20.0),
        )
        info = info_response.json if isinstance(info_response.json, dict) else {}
        tx_payload = tx_response.json if isinstance(tx_response.json, dict) else {}
        items = [item for item in tx_payload.get("items", []) or [] if isinstance(item, dict)]
        counterparties: Dict[str, Dict[str, Any]] = {}
        for item in items:
            for role in ("from", "to"):
                party = item.get(role) if isinstance(item.get(role), dict) else {}
                value = str(party.get("hash") or "").lower()
                if not value or value == address.lower():
                    continue
                record = counterparties.setdefault(value, {"address": value, "count": 0, "name": party.get("name") or "", "is_contract": bool(party.get("is_contract"))})
                record["count"] += 1
        ranked = sorted(counterparties.values(), key=lambda item: item["count"], reverse=True)[:50]
        balance = int(info.get("coin_balance") or 0) / 1e18
        findings: List[Finding] = []
        score = 0
        if len(ranked) >= 20:
            score += 15
            findings.append(Finding(severity="medium", title="High counterparty fan-out", detail=f"{len(ranked)} unique counterpart(ies) in recent transactions.", recommendation="Review the top counterparties for exchange, mixer or service patterns.", tags=["wallet", "clustering"], confidence=0.75))
        if info.get("is_scam"):
            score += 60
            findings.append(Finding(severity="high", title="Address flagged as scam", detail="Blockscout marks the address as a scam.", recommendation="Do not transact; preserve evidence.", tags=["wallet", "scam"], confidence=0.9))
        if info.get("public_tags"):
            tags = ", ".join(str(item) for item in info.get("public_tags", []) or [])
            findings.append(Finding(severity="info", title="Public address tags", detail=tags[:300], confidence=0.85))
        if not findings:
            findings.append(Finding(severity="info", title="Wallet activity summarized", detail=f"{balance:.4f} native balance, {len(ranked)} counterpart(ies).", confidence=0.75))
        return ResultEnvelope(
            tool=self.spec.id,
            target=address,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Wallet {address} on {chain}: {balance:.4f} native, {len(items)} recent inbound tx(s), {len(ranked)} counterpart(ies).",
            findings=findings,
            entities=[Entity(type="wallet", value=address, confidence=0.9, attributes={"chain": chain})],
            data={"address": address, "chain": chain, "balance": round(balance, 6), "is_contract": info.get("is_contract"), "is_scam": info.get("is_scam"), "ens": info.get("ens_domain_name", ""), "counterparties": ranked, "transaction_sample": [item.get("hash") for item in items[:20]]},
            sources=[{"name": "Blockscout", "url": base, "status": "ok" if info_response.status == 200 else "degraded"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (CryptoSanctionsTool(), EnsLookupTool(), BtcTraceTool(), WalletClusteringTool()):
        registry.register(tool, replace=True)
