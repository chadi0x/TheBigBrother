"""Populate the VX.2 registry.

Called once by the CLI, API, SDK and MCP server. It registers every VX.1
Arsenal engine through the adapter, then loads dedicated VX.2 plugins (which
may replace an adapter with a richer implementation).
"""
from __future__ import annotations

from typing import Optional

from .adapters import register_arsenal_tools
from .legacy_adapters import register_legacy_modules
from .registry import ToolRegistry

_BOOTSTRAPPED = False


def bootstrap(registry: Optional[ToolRegistry] = None, *, force: bool = False):
    global _BOOTSTRAPPED
    from .registry import registry as default_registry

    target = registry or default_registry
    if _BOOTSTRAPPED and not force:
        return target

    register_arsenal_tools(target)
    register_legacy_modules(target)

    # Dedicated VX.2 plugins (replace their adapters when the id matches).
    from ..tools.ai import llm_endpoint_audit, prompt_injection_scan
    from ..tools.analysis import entity_extract
    from ..tools.appsec import (
        ci_cd_posture,
        dependency_audit,
        dockerfile_audit,
        iac_scan,
        package_license_audit,
        package_typosquat,
        sbom_generator,
    )
    from ..tools.blockchain import address_intel, token_security
    from ..tools.cloud import (
        azure_blob_audit,
        exposed_services,
        firebase_scan,
        gcs_bucket_audit,
        s3_bucket_audit,
        services_exposure,
        supabase_scan,
    )
    from ..tools.email import email_auth_audit, pgp_key_lookup, phishing_email_analyzer
    from ..tools.forensics import (
        archive_inspector,
        binary_triage,
        elf_analysis,
        office_forensics,
        pdf_forensics,
        pe_analysis,
        signature_scan,
        yara_scan,
    )
    from ..tools.geoint import geo_live, geoint_investigation, media_forensics
    from ..tools.identity import (
        disposable_email,
        email_pattern_guess,
        github_identity,
        gitlab_identity,
        public_records,
        sanctions_pep,
    )
    from ..tools.network import dns_history, favicon_hash, ports, recon, subdomain_enum
    from ..tools.network import dns_intel as dns_plugin
    from ..tools.social import code_intel, hackernews_intel, mastodon_intel, youtube_intel
    from ..tools.threat import (
        cve_exploit_radar,
        d3fend_recommendations,
        kev_epss_watch,
        malwarebazaar_lookup,
        mitre_attack_mapper,
        openphish_lookup,
        phishtank_lookup,
        shodan_lookup,
        threatfox_lookup,
        urlhaus_lookup,
        urlscan_lookup,
    )
    from ..tools.web import (
        api_discovery,
        backup_hunter,
        cms_audit,
        cookie_audit,
        cors_csp_audit,
        dork_generator,
        git_exposure,
        http_methods_audit,
        js_recon,
        oauth_oidc_audit,
        open_redirect_scan,
        openapi_audit,
        saml_audit,
        security_txt,
        source_map_hunter,
        tech_fingerprint,
    )
    from ..tools.workflow import domain_investigation, person_investigation

    dns_plugin.register_tool()
    subdomain_enum.register_tool()
    favicon_hash.register_tool()
    dns_history.register_tool()
    recon.register_tools()
    ports.register_tools()
    entity_extract.register_tool()
    email_pattern_guess.register_tool()
    disposable_email.register_tool()
    github_identity.register_tool()
    gitlab_identity.register_tool()
    sanctions_pep.register_tool()
    public_records.register_tools()
    email_auth_audit.register_tool()
    phishing_email_analyzer.register_tool()
    pgp_key_lookup.register_tool()
    security_txt.register_tool()
    tech_fingerprint.register_tool()
    cookie_audit.register_tool()
    source_map_hunter.register_tool()
    git_exposure.register_tool()
    backup_hunter.register_tool()
    api_discovery.register_tool()
    http_methods_audit.register_tool()
    open_redirect_scan.register_tool()
    saml_audit.register_tool()
    dork_generator.register_tool()
    js_recon.register_tool()
    openapi_audit.register_tool()
    cms_audit.register_tool()
    cors_csp_audit.register_tool()
    oauth_oidc_audit.register_tool()
    dependency_audit.register_tool()
    dockerfile_audit.register_tool()
    iac_scan.register_tool()
    package_typosquat.register_tool()
    package_license_audit.register_tool()
    sbom_generator.register_tool()
    ci_cd_posture.register_tool()
    exposed_services.register_tool()
    firebase_scan.register_tool()
    supabase_scan.register_tool()
    services_exposure.register_tools()
    binary_triage.register_tool()
    pdf_forensics.register_tool()
    office_forensics.register_tool()
    signature_scan.register_tool()
    archive_inspector.register_tool()
    pe_analysis.register_tool()
    elf_analysis.register_tool()
    yara_scan.register_tool()
    s3_bucket_audit.register_tool()
    gcs_bucket_audit.register_tool()
    azure_blob_audit.register_tool()
    geoint_investigation.register_tool()
    media_forensics.register_tools()
    geo_live.register_tools()
    urlhaus_lookup.register_tool()
    threatfox_lookup.register_tool()
    urlscan_lookup.register_tool()
    openphish_lookup.register_tool()
    cve_exploit_radar.register_tool()
    mitre_attack_mapper.register_tool()
    d3fend_recommendations.register_tool()
    malwarebazaar_lookup.register_tool()
    kev_epss_watch.register_tool()
    shodan_lookup.register_tool()
    phishtank_lookup.register_tool()
    prompt_injection_scan.register_tool()
    llm_endpoint_audit.register_tool()
    token_security.register_tool()
    address_intel.register_tools()
    code_intel.register_tools()
    mastodon_intel.register_tool()
    hackernews_intel.register_tool()
    youtube_intel.register_tool()
    domain_investigation.register_tool()
    person_investigation.register_tool()

    _BOOTSTRAPPED = True
    return target
