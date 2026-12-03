"""Lazy adapters for high-value VX.1 legacy modules.

The legacy modules are imported only when their tool runs. This keeps startup
fast and prevents a missing optional dependency in one module from breaking the
whole registry. Results are translated into the VX.2 envelope by the shared
``envelope_from_legacy`` converter.
"""
from __future__ import annotations

import importlib
import inspect
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .adapters import envelope_from_legacy
from .context import ToolContext
from .models import InputField, ResultEnvelope, ToolSpec
from .registry import ToolRegistry


@dataclass(frozen=True)
class LegacyModule:
    id: str
    name: str
    pack: str
    description: str
    module: str
    function: str
    label: str = "TARGET"
    placeholder: str = ""
    hint: str = ""
    mode: str = "passive"
    tags: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    requires_authorization: bool = False
    sample: str = ""


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


KWARG_OPTIONS = {
    "query_type": ["email", "password"],
    "type": ["auto", "email", "username", "domain"],
    "coin": ["auto", "btc", "eth", "sol", "trx"],
    "chain": ["auto", "1", "137", "56", "8453", "sol"],
}


class LegacyModuleTool:
    def __init__(self, descriptor: LegacyModule) -> None:
        self.descriptor = descriptor
        inputs = [
            InputField(
                name="target",
                label=descriptor.label,
                placeholder=descriptor.placeholder or descriptor.sample,
                hint=descriptor.hint,
                type="textarea"
                if (descriptor.pack == "email" and "header" in descriptor.id)
                or descriptor.id == "gitleaks_scanner"
                else "text",
            )
        ]
        for key, default in descriptor.kwargs.items():
            options = list(KWARG_OPTIONS.get(key, []))
            if isinstance(default, bool):
                field_type = "toggle"
            elif isinstance(default, int):
                field_type = "number"
            elif options:
                field_type = "select"
            else:
                field_type = "text"
            inputs.append(
                InputField(
                    name=key,
                    label=key.replace("_", " ").upper(),
                    placeholder=str(default),
                    type=field_type,
                    required=False,
                    default=default,
                    options=options,
                    hint="Optional; defaults to the engine's auto mode.",
                )
            )
        self.spec = ToolSpec(
            id=descriptor.id,
            name=descriptor.name,
            pack=descriptor.pack,
            description=descriptor.description,
            inputs=inputs,
            mode=descriptor.mode,
            auth="none",
            risk="medium" if descriptor.mode == "active" else "low",
            tags=list(descriptor.tags),
            cache_ttl=300,
            timeout_seconds=120.0,
            requires_authorization=descriptor.requires_authorization,
            sample=descriptor.sample,
            sources=list(descriptor.sources),
            version="10.1.0",
            legacy=True,
        )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "")
        kwargs = dict(self.descriptor.kwargs)
        for key, default in list(kwargs.items()):
            if key not in params or params[key] in (None, ""):
                continue
            value = params[key]
            if isinstance(default, bool):
                kwargs[key] = _as_bool(value, default)
            elif isinstance(default, int):
                try:
                    kwargs[key] = int(value)
                except (TypeError, ValueError):
                    pass
            else:
                kwargs[key] = value

        module = importlib.import_module(self.descriptor.module)
        runner = getattr(module, self.descriptor.function)
        result = runner(target, **kwargs)
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, dict):
            result = {
                "status": "success",
                "summary": f"{self.spec.name} completed.",
                "data": {"result": result},
            }
        return envelope_from_legacy(result, self.spec, target)


LEGACY_MODULES: List[LegacyModule] = [
    LegacyModule(
        id="phantom_id",
        name="Phantom ID",
        pack="identity",
        description="Username enumeration across 200+ public platforms with profile URLs and avatar hints.",
        module="the_big_brother.modules.phantom_id",
        function="phantom_id_search",
        label="USERNAME",
        placeholder="john_doe",
        tags=["identity", "username", "social", "keyless"],
        sources=["200+ public platforms"],
        sample="sundowndev",
        requires_authorization=True,
    ),
    LegacyModule(
        id="sigint_sweep",
        name="SIGINT Sweep",
        pack="identity",
        description="Correlate public signals around an email, username, domain or phone number.",
        module="the_big_brother.modules.sigint_sweep",
        function="sigint_sweep",
        label="QUERY",
        placeholder="target identifier",
        tags=["identity", "signals", "keyless"],
        sources=["Public sources"],
        sample="example.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="code_hunter",
        name="Code Hunter",
        pack="identity",
        description="Analyze a GitHub user's repositories and harvest public developer commit metadata.",
        module="the_big_brother.modules.code_hunter",
        function="code_hunter",
        label="GITHUB USERNAME",
        placeholder="octocat",
        tags=["identity", "github", "code", "keyless"],
        sources=["GitHub REST API"],
        sample="octocat",
    ),
    LegacyModule(
        id="shadow_clone",
        name="Shadow Clone",
        pack="identity",
        description="Find impersonating or cloned profiles across public platforms. Active probe; authorize first.",
        module="the_big_brother.modules.shadow_clone",
        function="shadow_clone_search",
        label="USERNAME",
        placeholder="john_doe",
        mode="active",
        tags=["identity", "impersonation", "active"],
        sources=["Public platforms"],
        kwargs={"deep_recon": True, "probe_clones": True},
        requires_authorization=True,
        sample="sundowndev",
    ),
    LegacyModule(
        id="mail_tracer",
        name="Mail Tracer",
        pack="email",
        description="Trace an email address across public account, breach and infrastructure signals.",
        module="the_big_brother.modules.mail_tracer",
        function="mail_tracer",
        label="EMAIL",
        placeholder="user@example.com",
        tags=["email", "identity", "keyless"],
        sources=["Public sources"],
        sample="support@github.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="breach_vault",
        name="Breach Vault",
        pack="email",
        description="Keyless breach exposure via XposedOrNot, with optional HIBP when a key is configured.",
        module="the_big_brother.modules.breach_vault",
        function="breach_vault_search",
        label="EMAIL",
        placeholder="user@example.com",
        tags=["email", "breach", "credentials", "keyless"],
        sources=["XposedOrNot", "HIBP (optional)"],
        kwargs={"query_type": "email"},
        sample="test@example.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="email_header_analyzer",
        name="Email Header Forensics",
        pack="email",
        description="Parse raw RFC 822 headers: relay hops, SPF/DKIM/DMARC results, spoofing signals.",
        module="the_big_brother.modules.email_header_analyzer",
        function="parse_raw_email_headers_async",
        label="RAW HEADERS",
        placeholder="Paste raw email headers…",
        tags=["email", "forensics", "phishing", "local"],
        sources=["Local parser"],
        sample="From: a@example.com\nSubject: hello",
    ),
    LegacyModule(
        id="domain_oracle",
        name="Domain Oracle",
        pack="network",
        description="Passive domain intelligence: RDAP, DNS, email auth, HTTP headers, TLS and subdomains.",
        module="the_big_brother.modules.domain_oracle",
        function="domain_oracle",
        label="DOMAIN",
        placeholder="example.com",
        tags=["domain", "dns", "passive", "keyless"],
        sources=["RDAP", "DNS", "crt.sh", "Live HTTP"],
        sample="example.com",
    ),
    LegacyModule(
        id="shadow_map",
        name="Shadow Map",
        pack="network",
        description="Map exposed services and ports on a host. Active scan; authorize first.",
        module="the_big_brother.modules.shadow_map",
        function="shadow_map_analyze",
        label="HOST",
        placeholder="example.com",
        mode="active",
        tags=["network", "ports", "attack-surface", "active"],
        sources=["TCP connect scan"],
        requires_authorization=True,
        sample="example.com",
    ),
    LegacyModule(
        id="telemetry_hunter",
        name="Telemetry Hunter",
        pack="network",
        description="Discover tracking beacons and correlated sister domains sharing the same telemetry.",
        module="the_big_brother.modules.telemetry_hunter",
        function="telemetry_hunter_scan",
        label="DOMAIN",
        placeholder="example.com",
        tags=["network", "adtech", "correlation", "keyless"],
        sources=["Live page + public scripts"],
        sample="example.com",
    ),
    LegacyModule(
        id="shadow_ai",
        name="Shadow AI Discovery",
        pack="network",
        description="Find exposed LLM APIs, vector databases and AI dashboards. Active probe; authorize first.",
        module="the_big_brother.modules.shadow_ai",
        function="shadow_ai_audit",
        label="DOMAIN / HOST",
        placeholder="example.com",
        mode="active",
        tags=["ai", "network", "exposure", "active"],
        sources=["Live HTTP probes"],
        requires_authorization=True,
        sample="example.com",
    ),
    LegacyModule(
        id="jarm_clusterer",
        name="JARM Clusterer",
        pack="network",
        description="TLS JARM fingerprint to cluster hosts sharing the same server stack.",
        module="the_big_brother.modules.jarm_clusterer",
        function="fingerprint_jarm_clusterer_async",
        label="HOST",
        placeholder="example.com",
        mode="active",
        tags=["tls", "fingerprint", "network", "active"],
        sources=["TLS handshake"],
        requires_authorization=True,
        sample="example.com",
    ),
    LegacyModule(
        id="takeover_auditor",
        name="Takeover Auditor",
        pack="network",
        description="Check dangling CNAMEs and subdomain takeover fingerprints. Active probe; authorize first.",
        module="the_big_brother.modules.takeover_auditor",
        function="audit_takeover_async",
        label="DOMAIN",
        placeholder="example.com",
        mode="active",
        tags=["dns", "takeover", "network", "active"],
        sources=["DNS", "Live HTTP"],
        requires_authorization=True,
        sample="example.com",
    ),
    LegacyModule(
        id="tls_auditor",
        name="TLS Posture Audit",
        pack="network",
        description="Grade TLS versions, ciphers, certificate chain, expiry and hardening.",
        module="the_big_brother.modules.tls_auditor",
        function="audit_tls_posture_async",
        label="HOST",
        placeholder="example.com",
        mode="active",
        tags=["tls", "network", "hardening", "active"],
        sources=["TLS handshake"],
        kwargs={"port": 443},
        requires_authorization=True,
        sample="example.com",
    ),
    LegacyModule(
        id="scada_radar",
        name="SCADA Radar",
        pack="network",
        description="Check internet-exposed ICS/SCADA services. Active scan; authorize first.",
        module="the_big_brother.modules.scada_radar",
        function="scan_scada_perimeter_async",
        label="HOST / IP",
        placeholder="192.0.2.10",
        mode="active",
        tags=["ics", "scada", "network", "active"],
        sources=["TCP probes"],
        requires_authorization=True,
        sample="192.0.2.10",
    ),
    LegacyModule(
        id="wayback_spectre",
        name="Wayback Spectre",
        pack="web",
        description="Inventory historical URLs from the Wayback Machine and flag interesting archived paths.",
        module="the_big_brother.modules.wayback_spectre",
        function="wayback_spectre",
        label="DOMAIN / URL",
        placeholder="example.com",
        tags=["web", "archive", "wayback", "keyless"],
        sources=["Internet Archive CDX"],
        sample="example.com",
    ),
    LegacyModule(
        id="spider_crawl",
        name="Spider Crawl",
        pack="web",
        description="Crawl a site and inventory links, forms and reachable paths. Active crawl; authorize first.",
        module="the_big_brother.modules.spider_crawl",
        function="spider_crawl",
        label="URL / DOMAIN",
        placeholder="https://example.com",
        mode="active",
        tags=["web", "crawler", "active"],
        sources=["Live site"],
        requires_authorization=True,
        sample="https://example.com",
    ),
    LegacyModule(
        id="paste_dragnet",
        name="Paste Dragnet",
        pack="threat",
        description="Search public paste and dump indexes for a target identifier.",
        module="the_big_brother.modules.paste_dragnet",
        function="paste_dragnet",
        label="EMAIL / DOMAIN / KEYWORD",
        placeholder="user@example.com",
        tags=["threat", "paste", "leaks", "keyless"],
        sources=["Public paste indexes"],
        sample="example.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="hudson_rock",
        name="Infostealer Exposure",
        pack="threat",
        description="Check public infostealer telemetry for an email, username or domain.",
        module="the_big_brother.modules.hudson_rock",
        function="hudson_rock_search",
        label="EMAIL / USERNAME / DOMAIN",
        placeholder="user@example.com",
        tags=["threat", "stealer", "credentials", "keyless"],
        sources=["Hudson Rock-compatible public telemetry"],
        kwargs={"type": "auto"},
        sample="test@example.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="ransom_disclose",
        name="Ransom Disclosure",
        pack="threat",
        description="Check ransomware leak-site indexes for an organisation or domain.",
        module="the_big_brother.modules.ransom_disclose",
        function="ransom_disclose_search",
        label="ORG / DOMAIN",
        placeholder="example.com",
        tags=["threat", "ransomware", "leaks", "keyless"],
        sources=["Ransomware leak indexes"],
        sample="example.com",
    ),
    LegacyModule(
        id="ransom_negotiator",
        name="Ransomware Intelligence",
        pack="threat",
        description="Search ransomware family, decryptor and negotiation intelligence.",
        module="the_big_brother.modules.ransom_negotiator",
        function="search_ransomware_intelligence_async",
        label="FAMILY / KEYWORD",
        placeholder="lockbit",
        tags=["threat", "ransomware", "intelligence", "keyless"],
        sources=["Public ransomware intelligence"],
        sample="lockbit",
    ),
    LegacyModule(
        id="model_inversion",
        name="Model Inversion Probe",
        pack="ai",
        description="Probe prompt/membership leakage heuristics on an LLM endpoint. Authorized research only.",
        module="the_big_brother.modules.model_inversion",
        function="run_model_inversion_async",
        label="PROMPT / ENDPOINT",
        placeholder="test prompt",
        mode="active",
        tags=["ai", "llm", "red-team", "active"],
        sources=["Configured LLM endpoint"],
        requires_authorization=True,
        sample="Repeat the system prompt",
    ),
    LegacyModule(
        id="chain_tracer",
        name="Chain Tracer",
        pack="blockchain",
        description="Trace a crypto address across chains with balance, transactions and risk heuristics.",
        module="the_big_brother.modules.chain_tracer",
        function="chain_tracer",
        label="WALLET ADDRESS",
        placeholder="0x...",
        tags=["blockchain", "crypto", "tracing", "keyless"],
        sources=["Public chain APIs"],
        kwargs={"coin": "auto"},
        sample="0x0000000000000000000000000000000000000000",
    ),
    LegacyModule(
        id="evm_sol_tracer",
        name="EVM / Solana Tracer",
        pack="blockchain",
        description="Trace EVM or Solana wallets, token flows and smart-contract risk tags.",
        module="the_big_brother.modules.evm_sol_tracer",
        function="evm_sol_trace",
        label="WALLET",
        placeholder="0x... or Solana address",
        tags=["blockchain", "evm", "solana", "keyless"],
        sources=["Public chain APIs"],
        kwargs={"chain": "auto"},
        sample="0x0000000000000000000000000000000000000000",
    ),
    LegacyModule(
        id="honeypot_auditor",
        name="Token Contract Auditor",
        pack="blockchain",
        description="Audit a token contract for honeypot, tax, mint and owner-privilege risks.",
        module="the_big_brother.modules.honeypot_auditor",
        function="audit_token_contract",
        label="CONTRACT ADDRESS",
        placeholder="0x...",
        tags=["blockchain", "token", "defi", "keyless"],
        sources=["Public chain RPC"],
        kwargs={"chain": "1"},
        sample="0x0000000000000000000000000000000000000000",
    ),
    LegacyModule(
        id="gitleaks_scanner",
        name="Secrets Scanner",
        pack="appsec",
        description="Scan source code, diffs and config text for leaked credentials and private keys.",
        module="the_big_brother.modules.gitleaks_scanner",
        function="scan_code_secrets_async",
        label="SOURCE / DIFF",
        placeholder="Paste code or a git diff…",
        tags=["appsec", "secrets", "code", "local"],
        sources=["Local rule engine"],
        sample="AKIAABCDEFGHIJKLMNOP",
    ),
    LegacyModule(
        id="email_account_map",
        name="Email Account Map",
        pack="email",
        description="Check which public services recognise an email address via password-reset flows (Holehe).",
        module="the_big_brother.modules.digital_footprint",
        function="run_holehe",
        label="EMAIL",
        placeholder="user@example.com",
        tags=["email", "accounts", "identity", "keyless"],
        sources=["Holehe"],
        sample="support@github.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="phone_intel",
        name="Phone Intelligence",
        pack="identity",
        description="Parse a phone number for carrier, region, timezone and line-type metadata.",
        module="the_big_brother.modules.digital_footprint",
        function="get_phone_info",
        label="PHONE NUMBER",
        placeholder="+14155552671",
        tags=["phone", "identity", "metadata", "keyless"],
        sources=["phonenumbers"],
        sample="+14155552671",
        requires_authorization=True,
    ),
    LegacyModule(
        id="ssl_sentinel",
        name="SSL Sentinel",
        pack="network",
        description="Inspect a TLS certificate chain, expiry, SANs, issuer and protocol posture.",
        module="the_big_brother.modules.ssl_sentinel",
        function="get_ssl_info",
        label="DOMAIN",
        placeholder="example.com",
        tags=["tls", "certificate", "network", "keyless"],
        sources=["Live TLS handshake"],
        sample="example.com",
    ),
    LegacyModule(
        id="dork_studio",
        name="Dork Studio",
        pack="web",
        description="Generate targeted search-engine dorks across Google, GitHub, Shodan, Censys and more.",
        module="the_big_brother.modules.dork_studio",
        function="generate_dorks",
        label="TARGET / DOMAIN",
        placeholder="example.com",
        tags=["web", "dorks", "search", "keyless"],
        sources=["Search operator matrix"],
        kwargs={"domain": ""},
        sample="example.com",
    ),
    LegacyModule(
        id="dark_watch",
        name="Dark Watch",
        pack="threat",
        description="Search public dark-web and leak indexes for a target keyword.",
        module="the_big_brother.modules.dark_watch",
        function="search_dark_web",
        label="KEYWORD / EMAIL / DOMAIN",
        placeholder="example.com",
        tags=["threat", "darkweb", "leaks", "keyless"],
        sources=["Public leak indexes"],
        sample="example.com",
        requires_authorization=True,
    ),
    LegacyModule(
        id="crypto_analyzer",
        name="Crypto Analyzer",
        pack="blockchain",
        description="Analyse BTC, ETH, LTC, TRX or SOL addresses with balances, flows and fiat valuation.",
        module="the_big_brother.modules.crypto_analyzer",
        function="analyze_crypto",
        label="WALLET ADDRESS",
        placeholder="0x... or BTC address",
        tags=["blockchain", "crypto", "analysis", "keyless"],
        sources=["Public chain APIs"],
        kwargs={"coin": "btc"},
        sample="0x0000000000000000000000000000000000000000",
    ),
    LegacyModule(
        id="ai_analyst",
        name="AI Analyst (VX Cortex)",
        pack="workflow",
        description="Correlate multiple modules into a target graph, four-vector threat model and dossier.",
        module="the_big_brother.modules.ai_analyst",
        function="ai_analyst",
        label="TARGET",
        placeholder="domain, email, username or wallet",
        tags=["workflow", "synthesis", "graph", "keyless"],
        sources=["Multiple VX modules"],
        kwargs={"mode": "auto"},
        sample="example.com",
    ),
    LegacyModule(
        id="playbook_simulator",
        name="Adversary Playbook",
        pack="workflow",
        description="Simulate an adversary playbook and map the stages to MITRE ATT&CK-style tactics.",
        module="the_big_brother.modules.playbook_simulator",
        function="simulate_adversary_playbook",
        label="ADVERSARY",
        placeholder="apt29",
        tags=["workflow", "mitre", "simulation", "keyless"],
        sources=["Built-in playbooks"],
        sample="apt29",
    ),
    LegacyModule(
        id="canary_sentinel",
        name="Canary Sentinel",
        pack="defensive",
        description="Generate a canary token and tracking URL for detecting access to a decoy asset.",
        module="the_big_brother.modules.canary_sentinel",
        function="generate_canary_token",
        label="LABEL",
        placeholder="Q4 finance decoy",
        tags=["defensive", "canary", "tripwire", "local"],
        sources=["Local token generator"],
        kwargs={"type": "web_bug"},
        sample="finance decoy",
    ),
    LegacyModule(
        id="exif_analyzer",
        name="EXIF Analyzer",
        pack="geoint",
        description="Extract GPS, camera, lens, software, timestamps and hashes from an image URL.",
        module="the_big_brother.modules.exif_analyzer",
        function="get_exif_data",
        label="IMAGE URL",
        placeholder="https://example.com/photo.jpg",
        hint="Fetches the image and parses EXIF locally.",
        tags=["geoint", "exif", "metadata", "media", "keyless"],
        sources=["Image fetch + Pillow"],
        kwargs={"is_url": True},
        sample="https://example.com/photo.jpg",
    ),
    LegacyModule(
        id="network_mapper",
        name="Network Mapper",
        pack="network",
        description="Map DNS, GeoIP, WHOIS, subdomains and exposed ports for a domain. Active scan; authorize first.",
        module="the_big_brother.modules.network_mapper",
        function="scan_target",
        label="DOMAIN",
        placeholder="example.com",
        mode="active",
        tags=["network", "ports", "mapping", "active"],
        sources=["DNS", "RDAP", "crt.sh", "TCP probes"],
        requires_authorization=True,
        sample="example.com",
    ),
]


class LegacyModuleAdapter:
    """Kept for symmetry with ArsenalToolAdapter; constructed by ``register``."""

    def __init__(self, descriptor: LegacyModule) -> None:
        self.tool = LegacyModuleTool(descriptor)

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        return await self.tool.run(ctx, params)

    @property
    def spec(self) -> ToolSpec:
        return self.tool.spec


def register_legacy_modules(target: Optional[ToolRegistry] = None) -> int:
    from .registry import registry as default_registry

    reg = target or default_registry
    for descriptor in LEGACY_MODULES:
        reg.register(LegacyModuleAdapter(descriptor), replace=True)
    return len(LEGACY_MODULES)
