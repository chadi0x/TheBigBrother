# VX.2 Tool Catalog — 158 Tools

> Every tool below is proposed for the plugin platform described in [`ROADMAP_VX2.md`](./ROADMAP_VX2.md).
> **Legend:** `NEW` = not in the repo · `UP` = upgrade an existing module · `PORT` = move an existing Arsenal tool to the new plugin protocol.
> **Mode:** `P` passive · `A` active (touches target) · `L` local-only.
> **Key:** `K` keyless · `B` BYOK optional · `A` account/API key required.
> **Priority:** `P0` VX.2 launch · `P1` VX.2.x · `P2` VX.3.
> **Effort:** `S` ≤ 1 day · `M` 2–4 days · `L` 1–2 weeks.

> [!CAUTION]
> Tools marked `A` (active) or covering people (phone, face, voice, breach, stealer logs) must ship with an explicit `authorized=true` gate, an audit record, and a scope notice. They are intended for authorized security testing, defensive exposure checks, and lawful investigations only. Never ship a person-targeting tool enabled by default.

> [!NOTE]
> **Status: complete.** The registry now exposes **158 tools across 16 packs**
> (98 native VX.2 plugins + 60 adapted VX.1 modules), with 176 tests. Some
> catalog entries map to an existing tool under a different id (for example
> `takeover_auditor`, `graphql_inspector`, `http_audit`); the platform tools
> (`mcp_server`, `report_generator`, `audit_log`, `source_health`,
> `watchlist_monitor`, `change_diff`, `stix_export`, `misp_export`) are
> implemented in the API/CLI rather than as standalone registry entries.

---

## Pack 1 — Identity & People (15)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `username_enum` | Username Enumerator | username | 500+ site registry (Sherlock/Maigret-class), confidence scoring, profile metadata, avatar hash, cross-links. | P | K | P0 | L |
| `email_account_map` | Email Account Map | email | Holehe-class reset-flow checks across 120+ services; Gravatar/Epieos-style artifacts; confidence tiers. | P | K | P0 | L |
| `google_account_osint` | Google Account OSINT | email / GAIA ID | Public Google profile artifacts: maps reviews, photos, calendar exposure, YouTube channel (GHunt-class; public only). | P | K | P1 | L |
| `github_identity` | GitHub Identity | username | Profile, orgs, repos, languages, commit emails, SSH/GPG keys, contribution graph, star anomaly, leaked secrets. | P | K/B | P0 | M |
| `gitlab_identity` | GitLab Identity | username | Profile, projects, groups, commit emails, CI config exposure. | P | K/B | P1 | M |
| `code_host_identity` | Code Host Pivot | email | Search GitHub/GitLab/Gitea for commits, gists, issues, and package ownership. | P | K/B | P1 | M |
| `person_dossier` | Person Dossier | name/email/username/phone | Correlates all identity tools into one confidence-scored dossier + graph. | P | K | P0 | L |
| `phone_intel` | Phone Intelligence | E.164 number | libphonenumber parse, carrier, region, timezone, line type, social presence checks (opt-in). | P | K | P0 | M |
| `phone_breach` | Phone Exposure | phone | Breach/stealer exposure metadata, carrier leak signals, public paste mentions. | P | K/B | P1 | M |
| `public_records` | Public Records Pivot | name/company | OpenCorporates, SEC EDGAR, ICIJ Offshore Leaks, UK Companies House, GLEIF links. | P | K/B | P1 | M |
| `sanctions_pep` | Sanctions & PEP Screen | name/company/wallet | OpenSanctions, OFAC SDN, EU/UK consolidated lists, PEP flags. | P | K | P0 | M |
| `avatar_fingerprint` | Avatar Fingerprint | image/URL | Perceptual hash, reverse-image links, cross-profile matching, AI-generation hints. | P | K | P1 | M |
| `face_match` | Face Match (consent gate) | 2 images | Local embedding similarity; requires `authorized=true`; never uploads. | L | K | P2 | L |
| `voice_print` | Voice Print (consent gate) | 2 audio files | Local speaker similarity + ENF; requires authorization. | L | K | P2 | L |
| `resume_forensics` | Resume / CV Forensics | PDF/DOCX | Metadata, authors, employers, emails, hidden text, revision history. | L | K | P1 | S |

---

## Pack 2 — Email & Credentials (12)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `email_auth_audit` | Email Authentication Audit | domain | SPF flattening, DKIM selector discovery, DMARC policy/alignment, BIMI, MTA-STS, TLS-RPT, CAA. | P | K | P0 | M |
| `email_breach` | Breach Exposure | email | XposedOrNot keyless + HIBP BYOK; data classes, timelines, severity, paste refs. | P | K/B | P0 | PORT |
| `stealer_log_lookup` | Infostealer Exposure | email/domain | Hudson Rock-compatible public telemetry; malware family, infection date, credentials count (metadata only). | P | K/B | P1 | UP |
| `password_audit` | Password Audit | password | Local entropy/pattern model + HIBP k-anonymity; plaintext never leaves process. | L | K | P0 | PORT |
| `email_header_forensics` | Email Header Forensics | raw headers | SPF/DKIM/DMARC results, relay hops, spoofing signals, phishing indicators, attachment hashes. | L | K | P0 | UP |
| `email_pattern_guess` | Email Pattern Generator | name + domain | Generates likely formats, validates MX, optionally SMTP RCPT (authorized only). | P/A | K | P1 | M |
| `disposable_email` | Disposable Email Check | email/domain | Detect throwaway providers, aliases, forwarding, role accounts. | P | K | P1 | S |
| `pgp_key_lookup` | PGP / WKD Lookup | email | keys.openpgp.org, WKD, Keybase; key age, UIDs, revocations. | P | K | P1 | S |
| `paste_search` | Paste & Dump Search | email/domain/username | psbdmp, Pastebin search links, DDoSecrets index metadata. | P | K | P1 | M |
| `credential_reuse_risk` | Credential Reuse Risk | domain | Aggregates breach + stealer signals per domain; ranks accounts by exposure. | P | K/B | P1 | M |
| `phishing_email_analyzer` | Phishing Email Analyzer | .eml | Header + URL + attachment analysis, brand impersonation, urgency language, auth failures. | L | K | P0 | M |
| `dork_generator` | Dork Studio | target/domain | Expanded operator matrix across Google, GitHub, Shodan, Censys, FOFA, VT, Pastebin, LinkedIn. | P | K | P0 | UP |

---

## Pack 3 — Network & DNS (19)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `dns_intel` | DNS Intelligence | domain | A/AAAA/MX/NS/TXT/SOA/CAA/SRV/CAA, DNSSEC, wildcard, provider attribution. | P | K | P0 | PORT |
| `subdomain_enum` | Subdomain Enumeration | domain | CT logs + passive DNS + optional wordlist/permutation; resolves live hosts; dedupe + diff. | P/A | K | P0 | L |
| `dns_history` | DNS History | domain | Historical A/MX/NS/TXT from OTX, HackerTarget, SecurityTrails BYOK; timeline. | P | K/B | P0 | M |
| `dns_zone_audit` | DNS Zone Audit | domain | AXFR attempt against authoritative NS, DNSSEC chain, CAA, NS redundancy, lame delegation. | A | K | P0 | M |
| `cert_transparency` | Certificate Transparency | domain | crt.sh + Cert Spotter; subdomains, wildcards, issuers, first/last seen, stale hosts. | P | K | P0 | PORT |
| `takeover_audit` | Subdomain Takeover | domain | 60+ fingerprints (GitHub, S3, Heroku, Azure, Shopify, Fastly, Ghost, Surge, Vercel, Netlify…). | P/A | K | P0 | UP |
| `origin_unmasker` | Origin IP Unmasker | domain | Historical DNS + CT + MX + Host-header validation; confidence scoring. | A | K | P0 | PORT |
| `reverse_ip` | Reverse IP / Co-hosting | IP | PTR, HackerTarget, OTX passive DNS, certificate SAN pivots to sibling domains. | P | K | P0 | M |
| `asn_intel` | ASN & BGP Intelligence | IP/ASN | BGPView/RIPEstat/PeeringDB; prefixes, peers, upstreams, IRR, RPKI validity. | P | K | P0 | M |
| `port_scan` | Port & Service Scan | host/IP | Configurable TCP connect scan, banner grab, service guess; authorized only. | A | K | P0 | L |
| `service_fingerprint` | Service Fingerprint | host | Banner, TLS, favicon, JARM, HTTP title, protocol hints. | A | K | P0 | M |
| `favicon_hash` | Favicon Hash Pivot | URL | mmh3 favicon hash; Shodan/Censys pivot links; shared infrastructure. | P | K | P1 | S |
| `jarm_fingerprint` | JARM Fingerprint | host | TLS server fingerprint; cluster hosts by JARM; known-malware JARM DB. | A | K | P1 | M |
| `tls_audit` | TLS Posture Audit | host:port | Protocol/cipher/key analysis, chain validation, expiry, HSTS preload, forward secrecy. | A | K | P0 | UP |
| `http_audit` | HTTP Security Audit | URL | Headers, CSP, cookies, CORS, redirects, server disclosure, tech hints. | A | K | P0 | PORT |
| `waf_fingerprint` | WAF & CDN Fingerprint | URL | Cloudflare/Akamai/Imperva/F5/Sucuri/AWS/Azure/Fastly/Vercel/Netlify/Bunny + canary. | A | K | P0 | PORT |
| `security_txt` | security.txt / Well-Known | domain | `/.well-known/security.txt`, `/.well-known/*`, `robots.txt`, sitemap, change detection. | P | K | P1 | S |
| `dns_reputation` | DNS Reputation | domain/IP | DNSBL, Spamhaus, SURBL, Tor exit, new-domain feeds, phishing feeds. | P | K | P1 | M |
| `brand_monitor` | Brand & Typosquat Monitor | brand/domain | Permutations, homographs, cert issuance, DNS resolution, screenshot diff, takedown pack. | P/A | K | P0 | L |

---

## Pack 4 — Web & AppSec (21)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `tech_fingerprint` | Technology Fingerprint | URL | CMS, frameworks, servers, analytics, CDN, JS libs, versions; Wappalyzer-style rules. | P | K | P0 | M |
| `js_recon` | JavaScript Recon | URL | Extract endpoints, API paths, secrets patterns, cloud keys, source maps, comments. | P | K | P0 | L |
| `source_map_hunter` | Source Map Hunter | URL | Discover `.map` files, reconstruct source tree, flag exposed credentials/comments. | P | K | P1 | M |
| `openapi_audit` | OpenAPI / Swagger Audit | URL | Discover specs, inventory endpoints/auth, flag unauthenticated admin and PII routes. | P | K | P0 | M |
| `api_discovery` | API Discovery | domain/URL | `/api`, GraphQL, gRPC-gateway, versioning, well-known paths, JS-derived routes. | P | K | P0 | M |
| `graphql_inspector` | GraphQL Inspector | URL | Introspection, schema inventory, sensitive fields, destructive mutations, batching/GET/GraphiQL. | A | K | P0 | PORT |
| `jwt_analyzer` | JWT Analyzer | token | Decode, exp/nbf, alg=none, jku/x5u, PII, HMAC dictionary audit (local). | L | K | P0 | PORT |
| `oauth_oidc_audit` | OAuth / OIDC Audit | URL/domain | Discovery doc, redirect URI checks, PKCE, token leakage, scope overreach, misconfig. | P | K | P1 | L |
| `saml_audit` | SAML Audit | URL/metadata | Metadata parsing, signature requirements, audience, ACS validation, XML wrapping signals. | P | K | P2 | L |
| `cors_csp_audit` | CORS & CSP Audit | URL | Wildcard origins, credentials, null origin, CSP bypass patterns, report-only. | A | K | P0 | S |
| `cookie_audit` | Cookie Audit | URL | Secure/HttpOnly/SameSite/prefixes/scope/expiry, session fixation hints. | A | K | P0 | S |
| `exposed_files` | Exposed Files Hunter | URL | 80+ high-signal paths (.git, .env, keys, dumps, actuators, maps, backups), content validated. | A | K | P0 | PORT |
| `git_exposure` | Git Exposure | URL | `.git/config`, HEAD, refs, pack files, reconstruct repo, secrets. | A | K | P0 | M |
| `backup_hunter` | Backup Hunter | URL | `.zip/.sql/.bak/.old`, config backups, directory listings, content signatures. | A | K | P1 | M |
| `cms_audit` | CMS Audit | URL | WordPress/Drupal/Joomla version, plugins, exposed admin, XML-RPC, user enumeration. | P/A | K | P1 | M |
| `dependency_audit` | Dependency Audit | manifest/lockfile | OSV.dev, GitHub Advisory, npm audit, PyPI; CVSS/EPSS/KEV, fix versions, reachability hints. | P | K | P0 | L |
| `sbom_generator` | SBOM Generator | repo/image | CycloneDX + SPDX from lockfiles/containers; license inventory. | L | K | P1 | M |
| `secrets_scan` | Secrets Scanner | repo/text | 100+ rules (AWS, GCP, Azure, Stripe, GitHub, Slack, private keys), entropy, allowlists. | L | K | P0 | UP |
| `ci_cd_posture` | CI/CD Posture | GitHub/GitLab repo | Workflow permissions, unpinned actions, secret exposure, PR-target risks, OIDC usage. | P | K/B | P1 | M |
| `iac_scan` | IaC Scan | Terraform/K8s/Docker | Misconfig rules: public buckets, open SGs, privileged pods, root containers, plaintext secrets. | L | K | P1 | M |
| `supply_chain_audit` | Supply Chain Auditor | npm/PyPI | Typosquat, install scripts, deprecation, provenance, sdist execution primitives. | P | K | P0 | PORT |

---

## Pack 5 — Cloud & Exposure (13)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `bucket_hunter` | Cloud Bucket Hunter | brand/domain | AWS S3, GCS, Azure Blob; public listing, private existence, region, permissions hints. | P | K | P0 | PORT |
| `firebase_scan` | Firebase Exposure | domain/brand | Realtime DB, Firestore, Storage rules, project IDs, public read/write checks. | P | K | P1 | M |
| `supabase_scan` | Supabase Exposure | domain/brand | Public anon key, RLS misconfig signals, storage buckets, auth settings. | P | K | P1 | M |
| `cloud_metadata_probe` | Cloud Metadata Probe | URL | SSRF-safe checks for metadata endpoints via authorized proxy; defensive only. | A | K | P2 | S |
| `k8s_api_exposure` | Kubernetes API Exposure | host | `/version`, `/api`, anonymous auth, dashboard, kubelet, metrics; read-only. | P | K | P1 | M |
| `docker_api_exposure` | Docker API Exposure | host | `/version`, `/containers/json`, `/info`; read-only detection. | P | K | P1 | S |
| `elasticsearch_exposure` | Elasticsearch Exposure | host | `_cat/indices`, cluster health, index names, doc counts; no data exfiltration. | P | K | P1 | S |
| `mongodb_exposure` | MongoDB Exposure | host | Handshake + `listDatabases` metadata only if unauthenticated; read-only. | P | K | P2 | M |
| `redis_exposure` | Redis Exposure | host | `PING`/`INFO` on unauthenticated Redis; no writes. | P | K | P2 | S |
| `jenkins_exposure` | Jenkins Exposure | host | `/api/json`, script console, anonymous read, job names. | P | K | P1 | S |
| `grafana_exposure` | Grafana Exposure | host | Version, anonymous access, dashboards, datasource leakage. | P | K | P1 | S |
| `cloud_asset_inventory` | Cloud Asset Inventory | domain/org | Merge DNS, CT, buckets, ASN, cloud ranges into one inventory with ownership confidence. | P | K | P0 | L |
| `attack_surface` | Attack Surface Scorecard | domain | Orchestrates DNS, CT, HTTP, WAF, exposed files, buckets into weighted index. | A | K | P0 | PORT |

---

## Pack 6 — Threat Intelligence & Malware (23)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `cve_intel` | CVE Intelligence | CVE/keyword | NVD, MITRE, CISA KEV, EPSS, ransomware use, CWE, affected products. | P | K | P0 | PORT |
| `cve_exploit_radar` | Exploit Radar | CVE | Exploit-DB, GitHub PoC search, Metasploit modules, Nuclei templates, patch diff links. | P | K | P0 | M |
| `kev_epss_watch` | KEV / EPSS Watch | — | Daily delta of newly exploited CVEs, top EPSS movers, watchlist matches. | P | K | P1 | S |
| `ioc_enrich` | IOC Enrichment | IP/domain/URL/hash | OTX, URLhaus, ThreatFox, MalwareBazaar, AbuseIPDB, GreyNoise, VT BYOK; verdict + confidence. | P | K/B | P0 | PORT |
| `urlhaus_lookup` | URLhaus Lookup | URL/domain | Malware URL records, tags, payload hashes, first/last seen. | P | K | P1 | S |
| `threatfox_lookup` | ThreatFox Lookup | IOC | Malware family, confidence, first seen, reporter. | P | K | P1 | S |
| `malwarebazaar_lookup` | MalwareBazaar Lookup | hash | Sample metadata, family, tags, YARA, delivery URLs. | P | K | P1 | S |
| `virustotal_lookup` | VirusTotal Lookup | IOC/file | 70+ engine verdicts, relations, behaviours (BYOK). | P | B | P1 | M |
| `shodan_lookup` | Shodan Lookup | IP/query | Ports, banners, vulns, hostnames (BYOK; InternetDB keyless fallback). | P | K/B | P1 | M |
| `censys_lookup` | Censys Lookup | IP/domain | Hosts, services, certificates (BYOK). | P | B | P2 | M |
| `urlscan_lookup` | urlscan Lookup | URL/domain | Public scans, DOM, requests, screenshots, verdicts. | P | K/B | P1 | M |
| `phishtank_lookup` | PhishTank / OpenPhish | URL | Phishing feed membership, brand, submission date. | P | K | P1 | S |
| `safe_browsing` | Safe Browsing Check | URL | Google Safe Browsing / Yandex (BYOK). | P | B | P2 | S |
| `ransomware_leak_tracker` | Ransomware Leak Tracker | org/domain | ransomware.live, leak-site index, group, claims, date, files. | P | K | P0 | UP |
| `mitre_attack_mapper` | MITRE ATT&CK Mapper | findings | Map techniques, tactics, detections, mitigations; export Navigator layer. | L | K | P1 | M |
| `d3fend_recommendations` | D3FEND Recommendations | findings | Defensive technique recommendations tied to findings. | L | K | P2 | M |
| `yara_scan` | YARA Scanner | file/hash | Local YARA rules (built-in + user), match metadata. | L | K | P1 | M |
| `pe_analysis` | PE Static Analysis | .exe/.dll | Headers, sections, imports, entropy, packer hints, signer, rich header. | L | K | P1 | M |
| `elf_analysis` | ELF Static Analysis | binary | Headers, symbols, imports, sections, hardening flags. | L | K | P2 | M |
| `office_macro_analysis` | Office Macro Analysis | doc/xls | VBA extraction, auto-exec, suspicious APIs, IOCs. | L | K | P1 | M |
| `pdf_forensics` | PDF Forensics | PDF | Objects, JS, launch actions, embedded files, metadata, incremental updates. | L | K | P1 | M |
| `stix_export` | STIX 2.1 Export | case | Bundles entities, indicators, relationships, sightings. | L | K | P0 | M |
| `misp_export` | MISP Export | case | Events, attributes, galaxies, tags. | L | K | P1 | M |

---

## Pack 7 — Blockchain & Financial (9)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `evm_trace` | EVM Tracer | address | Balances, txs, tokens, approvals, contracts, risk tags (Ethereum/Polygon/BSC/Base/Arbitrum). | P | K/B | P0 | UP |
| `sol_trace` | Solana Tracer | address | SOL/token flows, programs, NFT, risk tags. | P | K/B | P1 | UP |
| `btc_trace` | Bitcoin Tracer | address | UTXOs, txs, clustering, mixer proximity, sanctions. | P | K/B | P1 | UP |
| `crypto_sanctions` | Crypto Sanctions Screen | address | OFAC SDN crypto list, chain analytics labels. | P | K | P0 | M |
| `token_security` | Token Security | contract | Honeypot, buy/sell tax, mint, pause, blacklist, owner privileges, liquidity lock. | P | K | P1 | M |
| `wallet_clustering` | Wallet Clustering | address set | Common-input/output heuristics, funding source, exchange attribution. | P | K | P2 | L |
| `exchange_attribution` | Exchange Attribution | address | Known exchange/hot-wallet labels, deposit patterns. | P | K/B | P2 | M |
| `ens_lookup` | ENS / Name Service | name/address | ENS, Unstoppable, Lens; reverse resolution, records, socials. | P | K | P2 | S |
| `dex_arbitrage` | DEX / MEV Trace | tx/address | Swap paths, sandwich/MEV hints, profit estimate. | P | K | P2 | UP |

---

## Pack 8 — GEOINT & Media (15)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `exif_analyzer` | EXIF Analyzer | image/URL | GPS, camera, lens, software, timestamps, hashes, risk verdict. | L | K | P0 | UP |
| `image_forensics` | Image Forensics | image | ELA, noise, clone detection, JPEG ghosts, metadata consistency. | L | K | P1 | M |
| `reverse_image` | Reverse Image Search | image/URL | Google Lens, Yandex, Bing, TinEye links + result parsing where allowed. | P | K | P0 | UP |
| `deepfake_detect` | Deepfake / AI Image Detect | image | Frequency/artifact heuristics + optional model; confidence, not verdict. | L | K | P2 | L |
| `ocr_extract` | OCR Extract | image/PDF | Text, language, bounding boxes, entities. | L | K | P1 | S |
| `object_detect` | Object / Landmark Detect | image | Local model labels + landmark candidates; feeds geolocation. | L | K | P2 | L |
| `shadow_sun_solver` | Shadow & Sun Solver | image + time | Estimate location band from shadow length/azimuth and sun position. | L | K | P1 | M |
| `overpass_poi` | Overpass POI | lat/lon/name | Nearby POIs, businesses, infrastructure; corroborate geolocation. | P | K | P1 | S |
| `satellite_imagery` | Satellite Imagery | lat/lon/date | Sentinel/Landsat links, change detection, NDVI/NDBI hints. | P | K | P2 | M |
| `flight_radar` | Flight Radar | lat/lon/radius | ADS-B, aircraft metadata, emergency squawks, military/VIP heuristics. | P | K | P0 | UP |
| `ship_tracker` | AIS Ship Tracker | lat/lon/MMSI | AIS positions, vessel metadata, port calls, dark-ship gaps. | P | K/B | P2 | M |
| `webcam_discovery` | Webcam Discovery | lat/lon/domain | Public cam indexes, RTSP/MJPEG hints; authorized/defensive only. | P | K | P2 | M |
| `geoint_spy` | GEOINT Composite | lat/lon | Map, POIs, weather, flights, ships, imagery, timezone, elevation. | P | K | P0 | UP |
| `steg_hunter` | Steganography Hunter | image/audio | LSB, trailing data, zlib/zip signatures, entropy. | L | K | P1 | UP |
| `doc_autopsy` | Document Autopsy | PDF/DOCX/XLSX | Metadata, hidden sheets, macros, embedded objects, redaction failures. | L | K | P0 | UP |

---

## Pack 9 — Social & Code (12)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `bluesky_intel` | Bluesky Intelligence | handle/DID | Profile, age, follow ratio, posting rhythm, hashtags, labels, scam signals. | P | K | P0 | PORT |
| `reddit_intel` | Reddit Intelligence | username | Karma, age, posts/comments, subreddits, histogram, bot signals. | P | K | P0 | PORT |
| `discord_intel` | Discord Invite Intel | invite | Server identity, members/online, verification, features, inviter, scam signals. | P | K | P0 | PORT |
| `telegram_intel` | Telegram Intelligence | username/URL | Public channel/profile, subscribers, posts, links, scam signals. | P | K | P0 | PORT |
| `mastodon_intel` | Mastodon Intelligence | handle/instance | Profile, followers, posts, hashtags, instance reputation. | P | K | P1 | M |
| `hackernews_intel` | Hacker News Intel | username/keyword | Karma, submissions, comments, domains, sentiment. | P | K | P2 | S |
| `youtube_intel` | YouTube Channel Intel | channel/video | Metadata, upload cadence, links, transcript, entities. | P | K/B | P1 | M |
| `github_code_search` | GitHub Code Search | query/org | Code, commits, issues, gists; secret patterns; requires token for high volume. | P | K/B | P0 | M |
| `github_secret_scan` | GitHub Secret Scan | user/org/repo | Repo history, gists, actions logs hints; validated secret patterns. | P | K/B | P0 | M |
| `repo_anomaly` | Repo Star Anomaly | repo | Star history, fake-star signals, fork/contributor ratio, sudden bursts. | P | K/B | P2 | M |
| `forum_search` | Forum & Community Search | keyword | Stack Exchange, Reddit, HN, Discourse, security forums. | P | K | P2 | M |
| `social_link_graph` | Social Link Graph | profile/domain | Extract outbound links, shared domains, cross-platform handles. | P | K | P1 | M |

---

## Pack 10 — AI & Agent (8)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `mcp_server` | MCP Server | — | Exposes all tools + workflows over stdio/HTTP; typed schemas; registry-ready. | L | K | P0 | L |
| `agent_planner` | Investigation Planner | natural language | Plans tool DAG from target; executes; summarizes only from outputs. | L | K/B | P1 | L |
| `grounded_summarizer` | Grounded Summarizer | case/result | Cited executive summary; refuses unsupported claims. | L | K/B | P1 | M |
| `prompt_injection_scan` | Prompt Injection Scan | web content | Detect instruction-like text, hidden HTML, zero-width, tool-call bait. | L | K | P1 | M |
| `shadow_ai_discovery` | Shadow AI Discovery | domain | Exposed LLM APIs, vector DBs, Ollama, Gradio, Streamlit, LangServe. | P | K | P0 | UP |
| `llm_endpoint_audit` | LLM Endpoint Audit | URL | Auth, rate limits, model disclosure, prompt leakage, tool exposure. | P | K | P2 | M |
| `model_inversion` | Model Inversion Probe | prompt | Membership/leakage heuristics; authorized research only. | P | K | P2 | UP |
| `case_memory` | Case Memory (RAG) | case | Local embeddings over evidence; ask questions with citations. | L | K | P2 | L |

---

## Pack 11 — Defensive, Monitoring & Platform (11)

| ID | Tool | Input | What it does / sources | Mode | Key | Pri | Eff |
|---|---|---|---|---|---|---|---|
| `watchlist_monitor` | Watchlist Monitor | target + schedule | Runs DAG on interval; snapshots; diffs; alert routing. | P/A | K | P0 | L |
| `change_diff` | Change Diff | two snapshots | Structured diff of DNS, certs, ports, headers, CVEs, breach hits. | L | K | P0 | M |
| `alert_router` | Alert Router | event | Email, Slack, Discord, Telegram, generic webhook, RSS. | L | K | P0 | M |
| `asset_inventory` | Asset Inventory | org/domain | Deduplicated assets with ownership confidence and last-seen. | P | K | P0 | M |
| `risk_trend` | Risk Trend | case/watchlist | Score history, contributors, SLA status, regression alerts. | L | K | P1 | M |
| `report_generator` | Report Generator | case | MD/HTML/PDF/JSON/CSV/STIX/MISP; branded; chain-of-custody seal. | L | K | P0 | L |
| `canary_tokens` | Canary Tokens | label/type | Web bug, DNS, AWS key, document; hit tracking + alerts. | L | K | P1 | UP |
| `tripwire_vault` | Decoy Asset Vault | type | Honeytokens and decoy credentials with usage telemetry. | L | K | P2 | UP |
| `siem_export` | SIEM Export | case | CEF/LEEF/ECS JSON lines; webhook streaming. | L | K | P2 | M |
| `audit_log` | Audit Log | — | Every run: actor, tool, target hash, params hash, timestamp, result status. | L | K | P0 | S |
| `source_health` | Source Health Board | — | Success rate, p95, error classes, last failure, ToS links. | L | K | P0 | M |

---

## Existing tools to port/upgrade (mapping)

The current Arsenal (24) becomes the first **reference pack**; the legacy modules are adapted behind the same envelope.

| Existing | New home | Action |
|---|---|---|
| `dns_intel`, `cert_transparency`, `typosquat_radar`, `http_audit`, `waf_fingerprint`, `ip_intel`, `bucket_hunter`, `exposed_files`, `link_forensics` | `tools/network`, `tools/web`, `tools/cloud` | PORT + add tests |
| `jwt_analyzer`, `password_pwned`, `gravatar_intel`, `vin_decoder`, `bin_lookup` | `tools/identity` | PORT + consent gates |
| `cve_intel`, `ioc_enrich` | `tools/threat` | PORT + exploit radar + OSV |
| `bluesky_intel`, `reddit_intel`, `discord_intel`, `telegram_intel` | `tools/social` | PORT + rate limits |
| `attack_surface`, `origin_unmasker`, `graphql_inspector`, `supply_chain_audit` | `tools/network`, `tools/web`, `tools/appsec` | PORT + DAG |
| 36 legacy modules (`phantom_id`, `breach_vault`, `chain_tracer`, `exif_analyzer`, `flight_radar`, `doc_autopsy`, …) | matching packs | Adapter + envelope v2 |

---

## Tool count summary

| Pack | New | Port/Upgrade | Total |
|---|---:|---:|---:|
| Identity & People | 13 | 2 | 15 |
| Email & Credentials | 6 | 6 | 12 |
| Network & DNS | 12 | 7 | 19 |
| Web & AppSec | 16 | 5 | 21 |
| Cloud & Exposure | 11 | 2 | 13 |
| Threat & Malware | 20 | 3 | 23 |
| Blockchain | 6 | 3 | 9 |
| GEOINT & Media | 9 | 6 | 15 |
| Social & Code | 8 | 4 | 12 |
| AI & Agent | 6 | 2 | 8 |
| Defensive & Platform | 9 | 2 | 11 |
| **Total** | **116** | **42** | **158** |

> Goal: **150+ registered tools**, of which **90+ keyless**, each with spec, tests, docs, CLI, API, and MCP exposure.
