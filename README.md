<div align="center">

<img src="docs/assets/banner.png" alt="The Big Brother VX.2" width="100%" />

<br />

<img src="docs/assets/dashboard.jpeg" alt="The Big Brother VX.2 dashboard" width="100%" />

<sub>Premium VX.2 dashboard · 158 engines · one surface</sub>

<br />

# THE BIG BROTHER <sup>VX.2</sup>

### One dashboard. 158 engines. Zero required API keys.

**A self-hosted OSINT, cyber-threat and exposure platform with a premium dashboard, CLI, REST API, MCP server, evidence graph, watchlists and reports.**

[![GitHub](https://img.shields.io/badge/GitHub-chadi0x%2FTheBigBrother-181717?logo=github)](https://github.com/chadi0x/TheBigBrother)
[![Python](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![MCP](https://img.shields.io/badge/MCP-native-5EEAD4)](https://modelcontextprotocol.io/)
[![Tools](https://img.shields.io/badge/tools-158-0A84FF)](#tool-catalog)
[![Keyless](https://img.shields.io/badge/keyless-157-30D158)](#tool-catalog)
[![Tests](https://img.shields.io/badge/tests-176%20passing-5EEAD4)](#testing)
[![License](https://img.shields.io/badge/license-MIT-E8C87A)](LICENSE)

[Quickstart](#quickstart) · [Dashboard](#dashboard) · [Tool catalog](#tool-catalog) · [Architecture](#architecture) · [API](#rest-api-v2) · [MCP](#mcp-server) · [Security](#security-and-authorized-use) · [Docs](docs/)

</div>

---

## At a glance

<table>
<tr>
<td align="center" width="25%"><h2>158</h2><sub>TOOLS</sub></td>
<td align="center" width="25%"><h2>16</h2><sub>PACKS</sub></td>
<td align="center" width="25%"><h2>157</h2><sub>KEYLESS</sub></td>
<td align="center" width="25%"><h2>0</h2><sub>REQUIRED API KEYS</sub></td>
</tr>
</table>

| | |
|---|---|
| **Dashboard** | One Apple-inspired console at `/` with catalog tabs, search, sort, generated runners and result explorer |
| **Tool registry** | 158 tools · 98 native plugins · 60 adapted modules · one `ResultEnvelope` contract |
| **Surfaces** | Dashboard · CLI · REST API v2 · MCP (stdio + HTTP) |
| **Evidence** | SQLite cases, runs, findings, IOCs, entities, edges, notes and a SHA-256 seal |
| **Monitoring** | Watchlists, snapshots, structured diffs, webhooks and a scheduler |
| **Reports** | Markdown · HTML · JSON · CSV · STIX 2.1 · MISP · PDF |
| **Deployment** | Multi-stage Docker image, non-root user, healthcheck and persistent `data/` volume |

---

## What is The Big Brother?

The Big Brother is a **single-surface intelligence workspace** for defensive security research, passive reconnaissance, exposure validation and lawful investigations. It combines:

- **158 tools** across 16 packs behind one registry and one result envelope.
- A **premium self-hosted dashboard** with a unified catalog, dedicated **NEW VX.2 TOOLS** tab, pack filters, search, sort and generated runners.
- A **CLI (`bb`)** for automation and repeatable evidence collection.
- A **REST API v2** for integration with your own workflows.
- A **native MCP server** so Claude, Cursor, Codex, Ollama and other agents can call every tool.
- **SQLite cases**, an evidence graph, watchlists with diffs and webhooks, and **Markdown / HTML / JSON / CSV / STIX 2.1 / MISP / PDF** reports.

The platform is **keyless-first**: 157 of the 158 tools work without an API key for their baseline path. Optional BYOK providers add depth, but never block the first run.

> [!IMPORTANT]
> Use this software only on assets you own or have explicit permission to test. Active and person-targeting tools are gated behind `authorized=true` and are intended for authorized security testing, defensive exposure checks and lawful investigations.

---

## Why this project exists

Most OSINT tooling is a pile of scripts with incompatible outputs. The Big Brother gives every engine the same contract:

```text
ToolSpec → typed inputs → rate limit + SSRF guard → run → ResultEnvelope
         → findings + IOCs + entities + evidence + sources + risk score
```

That same envelope is rendered by the dashboard, returned by the API, printed by the CLI and exposed through MCP. One tool, one contract, every surface.

---

## Highlights

| Area | What you get |
|---|---|
| **Dashboard** | One Apple-inspired premium console at `/`: pure black surface, glass navigation, segmented catalog tabs, pack filters, search, sort, generated runners and result explorer |
| **Catalog tabs** | `ALL TOOLS` (158), `NEW VX.2` (97 native engines), `LEGACY ADAPTERS` (37), `VX.1 ARSENAL` (24) |
| **Tool registry** | 158 tools · 16 packs · 98 native plugins · 60 adapted modules · 157 keyless |
| **CLI** | `bb tools`, `bb run`, `bb cases`, `bb watch`, `bb mcp`, `bb serve` |
| **API v2** | Typed tools, JSON Schema, auth, per-client rate limits, cases, watchlists, reports, MCP JSON-RPC |
| **MCP** | Native stdio server and HTTP JSON-RPC; every tool exposed with a JSON Schema |
| **Cases** | SQLite storage, runs, findings, IOCs, entities, edges, notes and SHA-256 evidence seals |
| **Watchlists** | Snapshots, structured diffs, webhook alerts, scheduler and `bb watch daemon` |
| **Reports** | Markdown, HTML, JSON, CSV, STIX 2.1, MISP and PDF |
| **Safety** | SSRF/egress guard, rate limiter, authorization gates, no telemetry |
| **Deployment** | Multi-stage Docker image, non-root user, healthcheck, persistent `data/` volume |

---

## Dashboard

The dashboard is the primary interface. Open **http://localhost:8000/** after starting the app.

The VX.2 rebrand is intentionally restrained: pure black surfaces, SF-style system typography, glass navigation, electric-blue accents, segmented tabs and generous spacing. The aim is a product surface that feels calm and premium while still exposing a deep 158-tool catalog.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  THE BIG BROTHER · VX.2 // COMMAND          Search · ⌘K · Operator          │
├──────────────────────┬───────────────────────────────────────────────────────┤
│  UNIFIED ENGINE      │  NEW VX.2 TOOLS                                      │
│  CATALOG             │  ┌─────────────┬─────────────┬─────────────┐          │
│                      │  │ ALL TOOLS   │ NEW VX.2    │ ADAPTERS    │          │
│  ALL TOOLS     158   │  │ 158         │ 97          │ 37          │          │
│  NEW VX.2       97   │  └─────────────┴─────────────┴─────────────┘          │
│                      │  PACKS: Network · Web · Threat · Identity · Cloud …    │
│  SYNTHESIS           │  ┌───────────────────────┐  ┌───────────────────────┐  │
│  COMMAND CENTER      │  │ LLM Endpoint Audit    │  │ Prompt Injection Scan │  │
│  AI ANALYST          │  │ PASSIVE · AI & AGENT  │  │ LOCAL · AI & AGENT    │  │
│                      │  └───────────────────────┘  └───────────────────────┘  │
│  ADVANCED LABS       │  Search · sort · open runner · inspect findings       │
└──────────────────────┴───────────────────────────────────────────────────────┘
```

### Catalog tabs

| Tab | Count | What it shows |
|---|---:|---|
| **ALL TOOLS** | 158 | The complete merged catalog |
| **NEW VX.2** | 97 | Native VX.2 engines added in the new platform |
| **LEGACY ADAPTERS** | 37 | VX.1 modules exposed through the VX.2 contract |
| **VX.1 ARSENAL** | 24 | Original VX.1 reference engines |

Every tool card opens a generated runner. VX.2 tools support text, textarea, select, number, toggle and file inputs, including base64 file uploads and authorization gates.

### Performance

The VX.2 dashboard is optimized for a fast first impression:

- The hidden WebGL backdrop animation was removed.
- The 158-tool registry is pre-warmed at startup.
- JSON responses are gzip-compressed (`/api/v2/tools`: ~110 KB → ~19 KB).
- Catalog cards use `content-visibility` so off-screen cards do not block paint.
- The dashboard loads the merged registry in one pass with no duplicate tool fetches.

Warm local measurement: **FCP ~0.65s · DOMContentLoaded ~0.77s · `/api/v2/tools` ~64ms**.

---

## Quickstart

### Option 1 — Docker (recommended)

```bash
git clone https://github.com/chadi0x/TheBigBrother.git
cd the-big-brother

docker build -t the-big-brother .
docker run -d --name the-big-brother -p 8000:8000 the-big-brother
```

Open **http://localhost:8000/**.

Health check:

```bash
curl http://localhost:8000/api/v2/health
```

Expected shape:

```json
{
  "status": "ok",
  "core_version": "11.0.0a1",
  "tools": {"total": 158, "packs": 16, "keyless": 157, "active": 23, "local": 25, "legacy": 60}
}
```

### Option 2 — Local Python

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m the_big_brother.cli.main serve --host 0.0.0.0 --port 8000
```

Or:

```bash
make run
```

### Option 3 — CLI only

```bash
python3 -m the_big_brother.cli.main version
python3 -m the_big_brother.cli.main tools list --pack network
python3 -m the_big_brother.cli.main run dns_intel example.com
```

### React source (optional development)

The React source lives in `web/`. The shipped dashboard is the unified legacy shell at `/`; `/v2/` and `/v3/` redirect there.

```bash
cd web
npm install
npm run dev        # Vite dev server
npm run typecheck
npm run build
```

---

## Tool catalog

### Summary by pack

| Pack | Tools | Native | Adapted | Focus |
|---|---:|---:|---:|---|
| Workflows | 4 | 2 | 2 | Composite investigations across packs |
| Network & DNS | 29 | 10 | 19 | DNS, ASN, TLS, ports, service posture |
| Web & AppSec | 19 | 16 | 3 | APIs, auth, headers, source maps, exposure |
| Threat Intel | 18 | 11 | 7 | Phishing, malware, CVE, ATT&CK, D3FEND |
| Identity | 14 | 7 | 7 | People, companies, sanctions, records |
| Cloud & Exposure | 13 | 13 | 0 | Buckets, Firebase, Supabase, service APIs |
| Social & Code | 11 | 7 | 4 | Profiles, repos, links, code hosts |
| AppSec & Supply Chain | 10 | 7 | 3 | Dependencies, IaC, CI/CD, SBOM, licenses |
| Forensics | 10 | 8 | 2 | PE/ELF, documents, archives, YARA |
| Blockchain | 9 | 5 | 4 | Wallets, tokens, ENS, sanctions |
| Email | 7 | 3 | 4 | Auth, phishing, PGP, email exposure |
| GEOINT & Media | 7 | 6 | 1 | Images, POIs, flights, live geography |
| AI & Agent | 3 | 2 | 1 | LLM exposure, prompt injection, agent safety |
| Assets | 2 | 0 | 2 | Attack surface and assets |
| Analysis | 1 | 1 | 0 | Entity extraction |
| Defensive | 1 | 0 | 1 | Defensive controls |
| **Total** | **158** | **98** | **60** | **One registry, one envelope** |

### Old vs new

<details><summary><strong>NEW IN VX.2 — NATIVE ENGINES</strong> — 97 tools</summary>

The 97 native VX.2 plugins added in this release, grouped by pack.

**Workflows**

`Domain Investigation`, `Person Investigation`

**Network & DNS**

`ASN & BGP Intelligence`, `DNS History`, `DNS Zone Audit`, `Favicon Fingerprint`, `Port & Service Scan`, `Reverse IP / Co-hosting`, `Service Fingerprint`, `Subdomain Enumeration`, `TLS Posture Audit`

**Web & AppSec**

`API Discovery`, `Backup File Hunter`, `CMS Audit`, `CORS & CSP Audit`, `Cookie Security Audit`, `Dork Studio`, `Git Exposure`, `HTTP Methods Audit`, `JavaScript Recon`, `OAuth / OIDC Audit`, `Open Redirect Scan`, `OpenAPI / Swagger Audit`, `SAML Metadata Audit`, `Source Map Hunter`, `Technology Fingerprint`, `security.txt & Well-Known Audit`

**Threat Intel**

`CVE Exploit Radar`, `D3FEND Recommendations`, `KEV / EPSS Watch`, `MITRE ATT&CK Mapper`, `MalwareBazaar Lookup`, `OpenPhish Lookup`, `PhishTank / OpenPhish`, `Shodan Lookup`, `ThreatFox Lookup`, `URLhaus Lookup`, `urlscan Lookup`

**Identity**

`Disposable / Role Email Check`, `Email Pattern Generator`, `GitHub Identity`, `GitLab Identity`, `Public Records Pivot`, `Resume / CV Forensics`, `Sanctions & PEP Screen`

**Cloud & Exposure**

`Azure Blob Audit`, `Cloud Metadata Probe`, `Docker API Exposure`, `Elasticsearch Exposure`, `Exposed Service Discovery`, `Firebase Exposure`, `GCS Bucket Audit`, `Grafana Exposure`, `Jenkins Exposure`, `Kubernetes API Exposure`, `Redis Exposure`, `S3 Bucket Audit`, `Supabase Exposure`

**Social & Code**

`Code Host Pivot`, `GitHub Code Search`, `Hacker News Intel`, `Mastodon Intelligence`, `Repo Star Anomaly`, `Social Link Graph`, `YouTube Channel Intel`

**AppSec & Supply Chain**

`CI/CD Posture Audit`, `Dependency Audit`, `Dockerfile Audit`, `IaC Misconfiguration Scan`, `Package License Audit`, `Package Typosquat Check`, `SBOM Generator`

**Forensics**

`Archive Inspector`, `Binary Triage`, `ELF Analysis`, `Malware Signature Scan`, `Office Document Forensics`, `PDF Forensics`, `PE Analysis`, `YARA Scan`

**Blockchain**

`Bitcoin Tracer`, `Crypto Sanctions Screen`, `ENS / Name Service`, `Token Security`, `Wallet Clustering`

**Email**

`Email Authentication Audit`, `PGP Key Lookup`, `Phishing Email Analyzer`

**GEOINT & Media**

`Flight Radar`, `GEOINT Investigation`, `Image Forensics`, `OCR Extract`, `Overpass POI`, `Steganography Hunter`

**AI & Agent**

`LLM Endpoint Audit`, `Prompt Injection Scan`

**Analysis**

`Entity Extractor`

</details>

<details><summary><strong>LEGACY ADAPTERS</strong> — 37 tools</summary>

Existing VX.1 modules exposed through the VX.2 registry without a rewrite.

**Workflows**

`AI Analyst (VX Cortex)`, `Adversary Playbook`

**Network & DNS**

`Domain Oracle`, `JARM Clusterer`, `Network Mapper`, `SCADA Radar`, `SSL Sentinel`, `Shadow AI Discovery`, `Shadow Map`, `TLS Posture Audit`, `Takeover Auditor`, `Telemetry Hunter`

**Web & AppSec**

`Dork Studio`, `Spider Crawl`, `Wayback Spectre`

**Threat Intel**

`Dark Watch`, `Infostealer Exposure`, `Paste Dragnet`, `Ransom Disclosure`, `Ransomware Intelligence`

**Identity**

`Code Hunter`, `Phantom ID`, `Phone Intelligence`, `SIGINT Sweep`, `Shadow Clone`

**AppSec & Supply Chain**

`Secrets Scanner`

**Blockchain**

`Chain Tracer`, `Crypto Analyzer`, `EVM / Solana Tracer`, `Token Contract Auditor`

**Email**

`Breach Vault`, `Email Account Map`, `Email Header Forensics`, `Mail Tracer`

**GEOINT & Media**

`EXIF Analyzer`

**AI & Agent**

`Model Inversion Probe`

**Defensive**

`Canary Sentinel`

</details>

<details><summary><strong>VX.1 ARSENAL — REFERENCE PACK</strong> — 24 tools</summary>

The original 24 keyless reference engines, preserved behind the same result envelope.

**Network & DNS**

`Attack Surface Scorecard`, `Certificate Transparency`, `Cloud Bucket Hunter`, `DNS Intelligence`, `Exposed Files Hunter`, `HTTP Security Audit`, `IP Intelligence`, `Origin IP Unmasker`, `Typosquat Radar`, `WAF & CDN Fingerprint`

**Threat Intel**

`CVE Intelligence`, `IOC Enrichment`

**Identity**

`Gravatar Surface`, `Pwned Password Audit`

**Social & Code**

`Bluesky Intelligence`, `Discord Invite Intel`, `Reddit Intelligence`, `Telegram Intelligence`

**AppSec & Supply Chain**

`GraphQL Inspector`, `Supply Chain Auditor`

**Forensics**

`JWT Analyzer`, `Link Forensics`

**Assets**

`Card BIN Intelligence`, `VIN Provenance`

</details>


### Full catalog

<details>
<summary><strong>Open the complete 158-tool catalog</strong></summary>

<details><summary><strong>Workflows</strong> — 4 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| AI Analyst (VX Cortex) | `ai_analyst` | passive | keyless |
| Adversary Playbook | `playbook_simulator` | passive | keyless |
| Domain Investigation | `domain_investigation` | passive | keyless |
| Person Investigation | `person_investigation` | passive | keyless |

</details>

<details><summary><strong>Network & DNS</strong> — 29 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| ASN & BGP Intelligence | `asn_intel` | passive | keyless |
| Attack Surface Scorecard | `attack_surface` | active | keyless |
| Certificate Transparency | `cert_transparency` | passive | keyless |
| Cloud Bucket Hunter | `bucket_hunter` | passive | keyless |
| DNS History | `dns_history` | passive | keyless |
| DNS Intelligence | `dns_intel` | passive | keyless |
| DNS Zone Audit | `dns_zone_audit` | passive | keyless |
| Domain Oracle | `domain_oracle` | passive | keyless |
| Exposed Files Hunter | `exposed_files` | active | keyless |
| Favicon Fingerprint | `favicon_hash` | passive | keyless |
| HTTP Security Audit | `http_audit` | passive | keyless |
| IP Intelligence | `ip_intel` | passive | keyless |
| JARM Clusterer | `jarm_clusterer` | active | keyless |
| Network Mapper | `network_mapper` | active | keyless |
| Origin IP Unmasker | `origin_unmasker` | active | keyless |
| Port & Service Scan | `port_scan` | active | keyless |
| Reverse IP / Co-hosting | `reverse_ip` | passive | keyless |
| SCADA Radar | `scada_radar` | active | keyless |
| SSL Sentinel | `ssl_sentinel` | passive | keyless |
| Service Fingerprint | `service_fingerprint` | active | keyless |
| Shadow AI Discovery | `shadow_ai` | active | keyless |
| Shadow Map | `shadow_map` | active | keyless |
| Subdomain Enumeration | `subdomain_enum` | passive | keyless |
| TLS Posture Audit | `tls_auditor` | active | keyless |
| TLS Posture Audit | `tls_audit` | active | keyless |
| Takeover Auditor | `takeover_auditor` | active | keyless |
| Telemetry Hunter | `telemetry_hunter` | passive | keyless |
| Typosquat Radar | `typosquat_radar` | passive | keyless |
| WAF & CDN Fingerprint | `waf_fingerprint` | active | keyless |

</details>

<details><summary><strong>Web & AppSec</strong> — 19 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| API Discovery | `api_discovery` | passive | keyless |
| Backup File Hunter | `backup_hunter` | passive | keyless |
| CMS Audit | `cms_audit` | passive | keyless |
| CORS & CSP Audit | `cors_csp_audit` | passive | keyless |
| Cookie Security Audit | `cookie_audit` | passive | keyless |
| Dork Studio | `dork_studio` | passive | keyless |
| Dork Studio | `dork_generator` | local | keyless |
| Git Exposure | `git_exposure` | passive | keyless |
| HTTP Methods Audit | `http_methods_audit` | active | keyless |
| JavaScript Recon | `js_recon` | passive | keyless |
| OAuth / OIDC Audit | `oauth_oidc_audit` | passive | keyless |
| Open Redirect Scan | `open_redirect_scan` | active | keyless |
| OpenAPI / Swagger Audit | `openapi_audit` | passive | keyless |
| SAML Metadata Audit | `saml_audit` | passive | keyless |
| Source Map Hunter | `source_map_hunter` | passive | keyless |
| Spider Crawl | `spider_crawl` | active | keyless |
| Technology Fingerprint | `tech_fingerprint` | passive | keyless |
| Wayback Spectre | `wayback_spectre` | passive | keyless |
| security.txt & Well-Known Audit | `security_txt` | passive | keyless |

</details>

<details><summary><strong>Threat Intel</strong> — 18 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| CVE Exploit Radar | `cve_exploit_radar` | passive | keyless |
| CVE Intelligence | `cve_intel` | passive | keyless |
| D3FEND Recommendations | `d3fend_recommendations` | local | keyless |
| Dark Watch | `dark_watch` | passive | keyless |
| IOC Enrichment | `ioc_enrich` | passive | keyless |
| Infostealer Exposure | `hudson_rock` | passive | keyless |
| KEV / EPSS Watch | `kev_epss_watch` | passive | keyless |
| MITRE ATT&CK Mapper | `mitre_attack_mapper` | local | keyless |
| MalwareBazaar Lookup | `malwarebazaar_lookup` | passive | keyless |
| OpenPhish Lookup | `openphish_lookup` | passive | keyless |
| Paste Dragnet | `paste_dragnet` | passive | keyless |
| PhishTank / OpenPhish | `phishtank_lookup` | passive | keyless |
| Ransom Disclosure | `ransom_disclose` | passive | keyless |
| Ransomware Intelligence | `ransom_negotiator` | passive | keyless |
| Shodan Lookup | `shodan_lookup` | passive | keyless |
| ThreatFox Lookup | `threatfox_lookup` | passive | keyless |
| URLhaus Lookup | `urlhaus_lookup` | passive | keyless |
| urlscan Lookup | `urlscan_lookup` | passive | keyless |

</details>

<details><summary><strong>Identity</strong> — 14 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Code Hunter | `code_hunter` | passive | keyless |
| Disposable / Role Email Check | `disposable_email` | local | keyless |
| Email Pattern Generator | `email_pattern_guess` | local | keyless |
| GitHub Identity | `github_identity` | passive | keyless |
| GitLab Identity | `gitlab_identity` | passive | keyless |
| Gravatar Surface | `gravatar_intel` | passive | keyless |
| Phantom ID | `phantom_id` | passive | keyless |
| Phone Intelligence | `phone_intel` | passive | keyless |
| Public Records Pivot | `public_records` | passive | keyless |
| Pwned Password Audit | `password_pwned` | passive | keyless |
| Resume / CV Forensics | `resume_forensics` | local | keyless |
| SIGINT Sweep | `sigint_sweep` | passive | keyless |
| Sanctions & PEP Screen | `sanctions_pep` | passive | keyless |
| Shadow Clone | `shadow_clone` | active | keyless |

</details>

<details><summary><strong>Cloud & Exposure</strong> — 13 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Azure Blob Audit | `azure_blob_audit` | passive | keyless |
| Cloud Metadata Probe | `cloud_metadata_probe` | active | keyless |
| Docker API Exposure | `docker_api_exposure` | passive | keyless |
| Elasticsearch Exposure | `elasticsearch_exposure` | passive | keyless |
| Exposed Service Discovery | `exposed_services` | active | keyless |
| Firebase Exposure | `firebase_scan` | passive | keyless |
| GCS Bucket Audit | `gcs_bucket_audit` | passive | keyless |
| Grafana Exposure | `grafana_exposure` | passive | keyless |
| Jenkins Exposure | `jenkins_exposure` | passive | keyless |
| Kubernetes API Exposure | `k8s_api_exposure` | passive | keyless |
| Redis Exposure | `redis_exposure` | active | keyless |
| S3 Bucket Audit | `s3_bucket_audit` | passive | keyless |
| Supabase Exposure | `supabase_scan` | passive | keyless |

</details>

<details><summary><strong>Social & Code</strong> — 11 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Bluesky Intelligence | `bluesky_intel` | passive | keyless |
| Code Host Pivot | `code_host_identity` | passive | keyless |
| Discord Invite Intel | `discord_intel` | passive | keyless |
| GitHub Code Search | `github_code_search` | passive | byok |
| Hacker News Intel | `hackernews_intel` | passive | keyless |
| Mastodon Intelligence | `mastodon_intel` | passive | keyless |
| Reddit Intelligence | `reddit_intel` | passive | keyless |
| Repo Star Anomaly | `repo_anomaly` | passive | keyless |
| Social Link Graph | `social_link_graph` | passive | keyless |
| Telegram Intelligence | `telegram_intel` | passive | keyless |
| YouTube Channel Intel | `youtube_intel` | passive | keyless |

</details>

<details><summary><strong>AppSec & Supply Chain</strong> — 10 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| CI/CD Posture Audit | `ci_cd_posture` | passive | keyless |
| Dependency Audit | `dependency_audit` | passive | keyless |
| Dockerfile Audit | `dockerfile_audit` | local | keyless |
| GraphQL Inspector | `graphql_inspector` | active | keyless |
| IaC Misconfiguration Scan | `iac_scan` | local | keyless |
| Package License Audit | `package_license_audit` | passive | keyless |
| Package Typosquat Check | `package_typosquat` | local | keyless |
| SBOM Generator | `sbom_generator` | local | keyless |
| Secrets Scanner | `gitleaks_scanner` | passive | keyless |
| Supply Chain Auditor | `supply_chain_audit` | passive | keyless |

</details>

<details><summary><strong>Forensics</strong> — 10 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Archive Inspector | `archive_inspector` | local | keyless |
| Binary Triage | `binary_triage` | local | keyless |
| ELF Analysis | `elf_analysis` | local | keyless |
| JWT Analyzer | `jwt_analyzer` | local | keyless |
| Link Forensics | `link_forensics` | passive | keyless |
| Malware Signature Scan | `signature_scan` | local | keyless |
| Office Document Forensics | `office_forensics` | local | keyless |
| PDF Forensics | `pdf_forensics` | local | keyless |
| PE Analysis | `pe_analysis` | local | keyless |
| YARA Scan | `yara_scan` | local | keyless |

</details>

<details><summary><strong>Blockchain</strong> — 9 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Bitcoin Tracer | `btc_trace` | passive | keyless |
| Chain Tracer | `chain_tracer` | passive | keyless |
| Crypto Analyzer | `crypto_analyzer` | passive | keyless |
| Crypto Sanctions Screen | `crypto_sanctions` | passive | keyless |
| ENS / Name Service | `ens_lookup` | passive | keyless |
| EVM / Solana Tracer | `evm_sol_tracer` | passive | keyless |
| Token Contract Auditor | `honeypot_auditor` | passive | keyless |
| Token Security | `token_security` | passive | keyless |
| Wallet Clustering | `wallet_clustering` | passive | keyless |

</details>

<details><summary><strong>Email</strong> — 7 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Breach Vault | `breach_vault` | passive | keyless |
| Email Account Map | `email_account_map` | passive | keyless |
| Email Authentication Audit | `email_auth_audit` | passive | keyless |
| Email Header Forensics | `email_header_analyzer` | passive | keyless |
| Mail Tracer | `mail_tracer` | passive | keyless |
| PGP Key Lookup | `pgp_key_lookup` | passive | keyless |
| Phishing Email Analyzer | `phishing_email_analyzer` | local | keyless |

</details>

<details><summary><strong>GEOINT & Media</strong> — 7 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| EXIF Analyzer | `exif_analyzer` | passive | keyless |
| Flight Radar | `flight_radar` | passive | keyless |
| GEOINT Investigation | `geoint_investigation` | passive | keyless |
| Image Forensics | `image_forensics` | local | keyless |
| OCR Extract | `ocr_extract` | local | keyless |
| Overpass POI | `overpass_poi` | passive | keyless |
| Steganography Hunter | `steg_hunter` | local | keyless |

</details>

<details><summary><strong>AI & Agent</strong> — 3 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| LLM Endpoint Audit | `llm_endpoint_audit` | passive | keyless |
| Model Inversion Probe | `model_inversion` | active | keyless |
| Prompt Injection Scan | `prompt_injection_scan` | local | keyless |

</details>

<details><summary><strong>Assets</strong> — 2 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Card BIN Intelligence | `bin_lookup` | passive | keyless |
| VIN Provenance | `vin_decoder` | passive | keyless |

</details>

<details><summary><strong>Analysis</strong> — 1 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Entity Extractor | `entity_extract` | local | keyless |

</details>

<details><summary><strong>Defensive</strong> — 1 tools</summary>

| Tool | ID | Mode | Key |
|---|---|---|---|
| Canary Sentinel | `canary_sentinel` | passive | keyless |

</details>

</details>

> The machine-readable source of truth is `the_big_brother/core/bootstrap.py` and the API at `/api/v2/tools`. The roadmap/spec catalog lives in `docs/TOOL_CATALOG_VX2.md`.

---

## Architecture

<img src="docs/assets/architecture.png" alt="The Big Brother VX.2 backend architecture" width="100%" />

The platform is built around one central contract:

```text
ToolSpec → typed inputs → cache · rate limit · SSRF guard → run
         → ResultEnvelope 2.0 → findings · IOCs · entities · evidence
         → dashboard · CLI · API v2 · MCP · SQLite cases · reports
```

Every surface calls the same `ToolRegistry`. Native VX.2 plugins, legacy
adapters and the VX.1 arsenal all return the same result envelope, so a tool
only has to be written once.

### Core runtime

| Component | Responsibility |
|---|---|
| `core/models.py` | `ToolSpec`, `InputField`, `ResultEnvelope`, `Finding`, `IOC`, `Entity`, `Evidence`, `Risk` |
| `core/registry.py` | Registration, authorization gates, rate limits, timeouts, health tracking |
| `core/bootstrap.py` | Registers Arsenal adapters, legacy modules and native VX.2 plugins |
| `core/http.py` | Dependency-free HTTP client with SSRF-safe redirects |
| `core/egress.py` | Private-address and unsafe-URL guard |
| `core/cache.py` | TTL cache keyed by tool + target + params |
| `core/ratelimit.py` | Token-bucket limiter |
| `core/files.py` | Base64 file decoding, hashes, entropy, type detection, string extraction |
| `api/v2.py` | REST API, auth, cases, watchlists, reports, MCP JSON-RPC |
| `cli/main.py` | `bb` command surface |
| `mcp/server.py` | MCP stdio + HTTP transport |
| `gui/static/` | Unified dashboard, legacy shell, modules and result renderer |

---

## Project structure

```text
the-big-brother/
├── the_big_brother/
│   ├── api/v2.py                 # REST API v2 + MCP HTTP
│   ├── cli/main.py               # `bb` CLI
│   ├── core/                     # registry, models, HTTP, cache, egress, files
│   ├── mcp/server.py             # MCP stdio/HTTP server
│   ├── modules/                  # VX.1 modules + Arsenal engines
│   ├── tools/                    # Native VX.2 plugins, grouped by pack
│   │   ├── ai/                   # LLM endpoint, prompt injection
│   │   ├── appsec/               # dependencies, IaC, CI/CD, SBOM, licenses
│   │   ├── blockchain/           # wallets, tokens, ENS, sanctions
│   │   ├── cloud/                # buckets, Firebase, Supabase, services
│   │   ├── email/                # auth, phishing, PGP
│   │   ├── forensics/            # binaries, documents, archives, YARA
│   │   ├── geoint/               # images, POIs, flights, media
│   │   ├── identity/             # people, companies, sanctions
│   │   ├── network/              # DNS, ASN, TLS, ports, services
│   │   ├── social/               # profiles, repos, links, code hosts
│   │   ├── threat/               # phishing, malware, CVE, ATT&CK
│   │   ├── web/                  # APIs, auth, headers, exposure
│   │   └── workflow/             # composite investigations
│   ├── gui/                      # FastAPI app + unified dashboard
│   └── resources/sources.json    # source registry
├── web/                          # React/Vite source (optional)
├── tests/test_core.py            # 176 tests
├── docs/                         # architecture, API, catalog, recipes, launch
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── README.md
```

---

## CLI

```bash
# Version + registry stats
python3 -m the_big_brother.cli.main version --json

# Browse packs and tools
python3 -m the_big_brother.cli.main packs
python3 -m the_big_brother.cli.main tools list --pack network
python3 -m the_big_brother.cli.main tools show dns_intel

# Run a tool
python3 -m the_big_brother.cli.main run dns_intel example.com --json
python3 -m the_big_brother.cli.main run domain_investigation example.com
python3 -m the_big_brother.cli.main run port_scan 127.0.0.1 --param ports=80,443 --authorized

# File-based tools
python3 -m the_big_brother.cli.main run binary_triage --file sample.bin
python3 -m the_big_brother.cli.main run image_forensics --file image.png

# Cases, watchlists and reports
python3 -m the_big_brother.cli.main cases create ACME --target acme.com
python3 -m the_big_brother.cli.main cases add-run CASE_ID --tool dns_intel --target acme.com
python3 -m the_big_brother.cli.main cases report CASE_ID --format pdf
python3 -m the_big_brother.cli.main watch create "ACME DNS" --tool dns_intel --target acme.com --interval 3600
python3 -m the_big_brother.cli.main watch daemon --once
```

---

## REST API v2

Base URL: `http://localhost:8000/api/v2`

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness, tool stats, runtime counters |
| `GET` | `/packs` | Packs and counts |
| `GET` | `/tools` | Registry (`?pack=`, `?mode=`) |
| `GET` | `/tools/{id}` | Tool spec |
| `GET` | `/tools/{id}/schema` | JSON Schema for inputs |
| `POST` | `/tools/{id}/run` | Run one tool |
| `GET` | `/cases` | List cases |
| `POST` | `/cases` | Create a case |
| `GET` | `/cases/{id}` | Case + notes |
| `GET` | `/cases/{id}/graph` | Evidence graph |
| `GET` | `/cases/{id}/report` | `?format=md|html|json|csv|stix|misp|pdf` |
| `GET` | `/watchlists` | List watchlists |
| `POST` | `/watchlists` | Create a watchlist |
| `POST` | `/watchlists/{id}/run` | Run now |
| `GET` | `/watchlists/{id}/history` | Snapshots + diffs |
| `GET` | `/sources` | Source registry |
| `POST` | `/mcp` | MCP JSON-RPC |

Example:

```bash
curl -X POST http://localhost:8000/api/v2/tools/dns_intel/run \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com"}'
```

Response (abridged):

```json
{
  "status": "success",
  "tool": "dns_intel",
  "target": "example.com",
  "risk": {"score": 0, "tier": "NOMINAL", "grade": "A"},
  "summary": "DNS intelligence for example.com…",
  "findings": [],
  "iocs": [],
  "entities": [],
  "sources": [],
  "data": {}
}
```

### Authentication

Optional in development, recommended in production:

```bash
export BB_REQUIRE_AUTH=true
export BB_API_KEYS="$(openssl rand -hex 32)"
```

Send `X-API-Key: <key>`. Health remains public for Docker healthchecks.

### Rate limits

`BB_RATE_LIMIT` defaults to `120` requests per minute per client.

---

## MCP server

The MCP server exposes every registered tool with a JSON Schema.

```bash
# stdio
python3 -m the_big_brother.cli.main mcp serve

# allow active tools (authorization still required per call)
python3 -m the_big_brother.cli.main mcp serve --allow-active

# HTTP JSON-RPC endpoint
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "the-big-brother": {
      "command": "python3",
      "args": ["-m", "the_big_brother.cli.main", "mcp", "serve"],
      "cwd": "/path/to/the-big-brother"
    }
  }
}
```

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `BB_ENV` | `development` | Environment label |
| `BB_DATABASE_PATH` | `data/bb.db` | SQLite cases/watchlists database |
| `BB_REQUIRE_AUTH` | `false` | Require `X-API-Key` on API v2 |
| `BB_API_KEYS` | empty | Comma-separated API keys |
| `BB_RATE_LIMIT` | `120` | Requests per minute per client |
| `BB_CORS_ORIGINS` | `*` | Comma-separated allowed origins |
| `BB_ALLOW_ACTIVE` | `false` | Allow active tools from MCP |
| `BB_MAX_SCAN_SECONDS` | `180` | Scan budget |
| `GITHUB_TOKEN` / `GH_TOKEN` | empty | Higher GitHub code-search limits |

---

## Security and authorized use

- **Authorization gates**: tools with `requires_authorization` refuse to run unless the caller passes `authorized=true`. The dashboard shows a confirmation checkbox; the CLI uses `--authorized`.
- **SSRF guard**: every HTTP request and redirect is checked against private/unsafe address ranges.
- **Rate limits**: per-tool and per-client controls reduce accidental abuse.
- **No telemetry**: the app does not call home.
- **Local-first storage**: cases, evidence and watchlists stay in your SQLite database.
- **Secrets**: never commit `.env` files, API keys or case databases.

Use the project only for lawful, authorized testing. You are responsible for complying with the laws and terms of service that apply to your targets and data sources.

---

## Testing

```bash
python3 -m pytest -q
python3 -m ruff check the_big_brother/core the_big_brother/cli the_big_brother/mcp the_big_brother/api the_big_brother/tools tests/test_core.py
python3 -m compileall -q the_big_brother
```

Expected:

- **176 tests passing**
- Ruff clean on the VX.2 core
- Byte-compile clean

The tests use mocked HTTP fixtures, so no live network is required.

---

## Documentation

| Document | Contents |
|---|---|
| [VX.2 Alpha](docs/VX2_ALPHA.md) | What works today, commands, limitations |
| [Architecture](docs/ARCHITECTURE_VX2.md) | Core design and extension points |
| [Tool Catalog](docs/TOOL_CATALOG_VX2.md) | Full 158-tool specification |
| [API](docs/API.md) | Endpoint reference and examples |
| [Recipes](docs/RECIPES.md) | Common workflows |
| [FAQ](docs/FAQ.md) | Common questions |
| [Benchmarks](docs/BENCHMARKS.md) | Reproducible numbers |
| [Roadmap](docs/ROADMAP_VX2.md) | Next phases |
| [Launch kit](launch/) | Show HN, Reddit, X and Product Hunt copy |

---

## Status

- **Version:** `11.0.0a1`
- **Tools:** 158 across 16 packs
- **Native / adapted:** 98 / 60
- **Keyless:** 157
- **Dashboard:** one unified console at `/`
- **Tests:** 176 passing
- **License:** MIT

This is an alpha. APIs and tool contracts may evolve between minor releases. Pin a tag for production use.

---

## Contributing

1. Fork the repository.
2. Create a branch: `git checkout -b feat/my-tool`.
3. Add a `ToolSpec` and async `run(ctx, params)` in the right `the_big_brother/tools/<pack>/` folder.
4. Register it in `the_big_brother/core/bootstrap.py`.
5. Add tests, update docs and run `make check`.
6. Open a pull request using the template.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## License

MIT — see [LICENSE](LICENSE).

The Big Brother is intended for authorized security testing, defensive research and lawful investigations. The authors are not responsible for misuse.

---

<div align="center">

## “The internet never forgets.<br/>Now neither do you.”

**Own the signal. Outpace the noise.**

The Big Brother is built for the operator who needs the truth before the noise catches up.

[⭐ Star the repository](https://github.com/chadi0x/TheBigBrother) · [Quickstart](#quickstart) · [Tool catalog](#tool-catalog)

<sub>Self-hosted · keyless-first · no telemetry · MIT</sub>

</div>
