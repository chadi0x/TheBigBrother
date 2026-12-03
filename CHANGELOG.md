# Changelog

All notable changes to The Big Brother are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the
project uses semantic versioning with an alpha suffix for VX.2.

## [11.0.0a1] — 2026-12-02

### Added

- **VX.2 core runtime**: typed `ToolSpec` / `ResultEnvelope` contracts, tool
  registry, TTL cache, token-bucket rate limiter, SSRF/egress guard, JSON-safe
  envelopes, runtime health counters.
- **CLI (`bb`)**: `tools`, `run`, `cases`, `watch`, `sources`, `mcp`, `serve`.
- **MCP server**: stdio JSON-RPC and `/api/v2/mcp` HTTP JSON-RPC, with JSON
  Schema per tool and authorization gates.
- **API v2**: `/api/v2/tools`, `/cases`, `/watchlists`, `/sources`, `/mcp`,
  `/health`; optional `X-API-Key` auth and per-client rate limits.
- **Cases + evidence graph**: SQLite storage for cases, runs, entities, edges,
  findings, IOCs and notes.
- **Watchlists**: snapshots, structured diffs, webhook alerts, due-run API and
  `bb watch daemon`.
- **Reports**: Markdown, HTML, JSON, CSV, STIX 2.1, MISP and PDF with a
  SHA-256 evidence seal.
- **AppSec/cloud tools**: `dependency_audit` (OSV.dev) and
  `exposed_services` (Kubernetes, Docker, Elasticsearch, Jenkins, Grafana,
  Actuator, Prometheus, RabbitMQ, Kibana, Jupyter, MinIO).
- **VX.2 console**: dependency-free UI at `/v2/` for tools, cases, graphs,
  watchlists and source health.
- **React console source**: Vite + React + TypeScript source in `web/`, built
  in CI and in the Docker image. The final VX.2 alpha ships a unified premium Command Center: 158-tool catalog with pack filters, live search, a ⌘K command palette,
  smart target routing, sticky tool inspector, cases, graphs and source health.
  The final unified build merges the full VX.2 catalog into the legacy dashboard
  at `/`, with a dedicated **NEW VX.2 TOOLS** tab for the 97 native VX.2 engines.
  `/v2/` and `/v3/` are redirects, so there is only one console to maintain.
- **Native tools**: `dns_intel`, `dns_history`, `subdomain_enum`,
  `favicon_hash`, `entity_extract`, `email_pattern_guess`, `disposable_email`,
  `email_auth_audit`, `security_txt`, `js_recon`, `openapi_audit`,
  `dependency_audit`, `exposed_services`, `cms_audit`, `cors_csp_audit`,
  `geoint_investigation`, `urlhaus_lookup`, `threatfox_lookup`,
  `github_identity`, `domain_investigation`, `person_investigation`,
  `dockerfile_audit`, `iac_scan`, `package_typosquat`, `oauth_oidc_audit`,
  `firebase_scan`, `ci_cd_posture`, `s3_bucket_audit`, `gcs_bucket_audit`,
  `azure_blob_audit`, `binary_triage`, `pdf_forensics`, `office_forensics`,
  `signature_scan`, `archive_inspector`, `pe_analysis`, `elf_analysis`,
  `urlscan_lookup`, `openphish_lookup`, `cve_exploit_radar`, `yara_scan`,
  `phishing_email_analyzer`, `tech_fingerprint`, `cookie_audit`,
  `source_map_hunter`, `git_exposure`, `backup_hunter`,
  `prompt_injection_scan`, `mitre_attack_mapper`, `pgp_key_lookup`,
  `sanctions_pep`, `gitlab_identity`, `package_license_audit`,
  `supabase_scan`, `malwarebazaar_lookup`, `kev_epss_watch`,
  `token_security`, `llm_endpoint_audit`, `d3fend_recommendations`,
  `api_discovery`, `http_methods_audit`, `open_redirect_scan`, `saml_audit`,
  `sbom_generator`, `mastodon_intel`, `hackernews_intel`, `youtube_intel`,
  `asn_intel`, `reverse_ip`, `dns_zone_audit`, `tls_audit`, `port_scan`,
  `service_fingerprint`, `shodan_lookup`, `k8s_api_exposure`,
  `docker_api_exposure`, `elasticsearch_exposure`, `redis_exposure`,
  `jenkins_exposure`, `grafana_exposure`, `cloud_metadata_probe`,
  `phishtank_lookup`, `crypto_sanctions`, `ens_lookup`, `btc_trace`,
  `wallet_clustering`, `image_forensics`, `steg_hunter`, `ocr_extract`,
  `overpass_poi`, `flight_radar`, `github_code_search`, `repo_anomaly`,
  `social_link_graph`, `code_host_identity`, `public_records`,
  `resume_forensics`, `dork_generator`.
- **Legacy adapters**: 36 VX.1 modules exposed through lazy adapters, bringing
  the VX.2 registry to **158 tools across 16 packs** (98 native, 60 adapted).
- **Production deployment**: non-root Docker image, healthcheck, persistent
  `data/` volume, `docker-compose.prod.yml`.
- **Docs**: VX.2 alpha guide, roadmap, tool catalog, architecture, launch
  playbook, MkDocs Material site and GitHub Pages workflow.
- **CI**: ruff, pytest, compileall, JS syntax check and API smoke test on
  Python 3.9/3.11/3.12.

### Changed

- Package version to `11.0.0a1`.
- README hero now leads with the VX.2 platform.
- Dev Compose stack uses a persistent data volume.

### Fixed

- Legacy engines without an explicit risk score now derive risk from finding
  severity.
- Non-JSON values in legacy results are made JSON-safe.
- `/v2` redirects to `/v2/`.

### Known limitations

- The VX.2 console is a dependency-free vanilla app; a React rebuild is future.
- PDF and MISP exports are planned.
- Runtime health counters are in-process.
- The scheduler is a foreground poller; run it under a process supervisor or
  call `/api/v2/watchlists/run-due` from cron.
- Some legacy modules require the full `requirements.txt` (Playwright, pandas,
  etc.) and are only exercised in the Docker image.

## [10.1.0] — 2025-11-14

VX.1 SOVEREIGN: 24-engine keyless Arsenal, unified result surface, NEXUS graph,
Obsidian UI, hardened legacy engines. See the git history for details.
