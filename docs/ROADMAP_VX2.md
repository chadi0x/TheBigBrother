# The Big Brother VX.2 — Master Upgrade Plan

> **Status:** VX.2 shipped · **Owner:** CHADI0X · **Next:** VX.3 research
>
> [!NOTE]
> This document preserves the original VX.2 engineering plan. The shipped release
> now contains **158 tools, 16 packs, 98 native plugins, 60 legacy adapters, 157
> keyless tools, a unified dashboard, CLI, API v2, MCP, cases, watchlists and reports**.
> Sections below are kept as roadmap history; future-looking items remain proposals.
> **Codename:** `NEXUS` (platform) → `ORACLE` (agent) → `CONSTELLATION` (cloud/community)
> **Companion docs:** [`TOOL_CATALOG_VX2.md`](./TOOL_CATALOG_VX2.md) · [`ARCHITECTURE_VX2.md`](./ARCHITECTURE_VX2.md) · [`LAUNCH_PLAYBOOK.md`](./LAUNCH_PLAYBOOK.md)

---

## 0. TL;DR

The Big Brother already has something most OSINT repos do not: **24 working keyless engines, a unified result envelope, a registry-driven UI, and a flagship orchestrator**. That is a real product skeleton.

What it does **not** have is the layer that turns a demo into a daily-driver platform:

| Missing layer | Why it matters |
|---|---|
| **MCP server** | In 2026 the fastest-growing distribution channel for security tooling is agent integration (Claude, Cursor, Codex, local Ollama). Competitors like `osint-mcp`, `OpenOSINT`, `HexStrike AI` are winning stars on exactly this. |
| **CLI + SDK** | Power users, CI pipelines, and bug-bounty workflows do not want to open a browser. |
| **Persistence + evidence graph** | Every serious investigation needs cases, timelines, notes, pivots, and export. In-memory-only is a toy constraint. |
| **Tests + CI + releases** | A security tool with no CI, no lockfile, and one test file is not trusted by contributors. |
| **Auth, rate limits, SSRF guard** | The current API is open, CORS `*`, in-memory, and accepts arbitrary URLs. That blocks any hosted/multi-user future. |
| **Honest evidence model** | "TOP SECRET" labels and unverified mock-like claims actively reduce trust with senior practitioners. Evidence, provenance, and confidence win. |

**The plan in one sentence:** rebuild the core into a typed, plugin-based engine platform; ship MCP + CLI + API v2; add **116 new tools in 11 packs**; add an evidence graph, monitoring, reports, and an optional local-AI analyst; then relaunch with a credibility-first README, demo, docs site, and a coordinated community launch.

**Target after 18 weeks**

- **150+ tools** (from 60 indexed / 24 arsenal)
- **MCP-native**, **CLI-first**, **Docker one-liner**, **PyPI package**
- **Persistent cases + evidence graph + PDF/Markdown/STIX export**
- **Watchlists + scheduled scans + diff alerts**
- **CI green, coverage > 70 %, signed releases, SBOM**
- **A launch kit that can realistically reach GitHub Trending**

---

## 1. Engineering Audit

### 1.1 What is genuinely strong

1. **Keyless-first Arsenal.** `the_big_brother/modules/arsenal/` is pure-stdlib transport (DoH, manual redirects, bounded bodies) and degrades gracefully. This is the right philosophy and a real differentiator against API-key graveyards like SpiderFoot.
2. **Unified result envelope.** `common.py::envelope()` already gives every tool a consistent contract: `risk_score`, `risk_tier`, `grade`, `findings`, `iocs`, `data`, `sources`. This is the seed of a real platform.
3. **Registry-driven UI.** `arsenal/registry.py` drives forms and cards from metadata. Adding a tool needs no HTML edit — excellent foundation for a plugin marketplace.
4. **Flagship orchestration.** `attack_surface` already runs six engines in parallel and merges findings. That is the correct product direction: **workflows, not isolated lookups**.
5. **Breadth of legacy modules.** 36 legacy modules cover identity, breach, crypto, GEOINT, media forensics, and threat intel. The raw material for a graph is already there.
6. **Visual ambition.** The UI is distinctive and screenshot-friendly — a real asset for GitHub traffic.

### 1.2 What blocks growth

| # | Gap | Evidence in repo | Impact | Fix |
|---|---|---|---|---|
| 1 | **No MCP server** | Nothing under `the_big_brother/` exposes MCP | Loses the dominant 2026 distribution channel | `the_big_brother/mcp/server.py` with every tool as an MCP tool |
| 2 | **No CLI for the platform** | `__main__.py` only launches the legacy username scanner | Power users cannot script it | `bb` CLI (Typer + Rich), JSON/JSONL output |
| 3 | **Monolithic API** | `gui/main.py` is 1,078 lines with ~60 hand-written routes and a 300-line `elif` dispatcher | Every new tool touches central code; easy to break | Routers + plugin `Tool.run()` dispatch |
| 4 | **No persistence** | `jobs: dict[str, JobState] = {}` | Results vanish on restart; no cases | SQLite/Postgres + evidence store |
| 5 | **No auth / rate limits / SSRF guard** | `allow_origins=["*"]`, arbitrary `target` URLs fetched | Cannot host safely; abuse risk | API keys, quotas, egress guard, private-IP block |
| 6 | **Inconsistent result contracts** | Legacy modules return ad-hoc dicts; Arsenal returns envelope | Graph/report code needs per-module hacks | Adapter layer + envelope v2 for all |
| 7 | **Tests/CI absent** | One `tests/test_arsenal.py`; no `.github/workflows` | Contributors cannot trust changes | Pytest, Ruff, MyPy, CodeQL, coverage, release workflow |
| 8 | **Fragile packaging** | No lockfile; Playwright pinned only in `requirements.txt`; Python version claims diverge (`>=3.9` vs README `3.10+`) | Install failures kill first impressions | `uv`/`pip-tools` lock, Python `>=3.10`, extras groups |
| 9 | **Dev Docker in prod** | `--reload`, bind mount `.` | Unsafe and slow | Multi-stage prod image, non-root, healthcheck |
| 10 | **Marketing > evidence** | "TOP SECRET // NOFORN", "military-grade", unverified "76 engines" in UI | Senior users discount the project | Evidence-first copy; every claim testable |
| 11 | **Legal/ethical ambiguity** | HLR/SIM, hash cracking, face matching, stealer parsing, breach data | GitHub/community risk; provider ToS risk | Scope gates, authorized-use flags, lab-only quarantine |
| 12 | **No docs site** | README only, no changelog | Poor discoverability/SEO | MkDocs Material site + recipes + API reference |
| 13 | **No release discipline** | `VERSION` file, no releases/changelog automation | No recurring launch moments | Semantic release + GitHub Releases + changelog |

### 1.3 Trust & safety risks to fix before launch

These are not optional if the goal is a credible, long-lived GitHub project:

- **Person-targeting tools** (phone/HLR, face match, voice print, breach lookup) must require an explicit `authorized=true` flag and display a scope notice.
- **Credential-adjacent tools** (hash cracking, stealer logs) must be local-only, rate-limited, and clearly framed as *defensive auditing of your own data*.
- **Network tools** must default to passive; active probes require a second confirmation and respect `robots.txt` where applicable.
- **No provider ToS violations** in default paths. Maintain a `sources.yaml` registry with auth model, rate limit, ToS URL, and attribution.
- **No fabricated results.** If a source is down, return `status: degraded` with the upstream error — never `clean`.
- **Privacy:** redact secrets/tokens from logs; never persist plaintext passwords; add data-retention controls.

### 1.4 Baseline metrics to measure before/after

| Metric | Current (est.) | VX.2 target |
|---|---|---|
| Indexed tools | 60 | 150+ |
| Keyless tools | 24 | 90+ |
| Tests | 10 assertions / 1 file | 300+ tests, >70 % coverage |
| Time to first result (Docker) | 3–10 min | < 90 s |
| API p95 for keyless tool | unknown | < 3 s (cached < 300 ms) |
| CI | none | required, green |
| MCP tools | 0 | 150+ |
| Stars | ~800 | 5k+ (stretch) |

---

## 2. Positioning

### 2.1 The one-liner

> **The Big Brother is the keyless-first OSINT & attack-surface platform that plugs into your terminal, your browser, and your AI agent.**

Alternative taglines to A/B test:

- "150+ OSINT tools. Zero API keys. One evidence graph. Works with Claude, Cursor, and Ollama."
- "From a domain to a dossier in one command — self-hosted, keyless, agent-native."
- "The open-source OSINT operating system."

### 2.2 Who it is for (in priority order)

1. **Bug-bounty hunters & pentesters** — fast recon, one-click ASM scorecard, CLI piping.
2. **SOC / CTI analysts** — IOC enrichment, CVE/KEV/EPSS, leak monitoring, reports.
3. **OSINT investigators & journalists** — identity graph, archives, media forensics, exports.
4. **Defenders / SMB IT** — external exposure checks, watchlists, hardening quick wins.
5. **AI builders** — MCP server + SDK to wire OSINT into agents.

### 2.3 Competitive matrix (2026)

| Capability | The Big Brother (target) | SpiderFoot | theHarvester | Sherlock/Maigret | Amass | OpenOSINT / osint-mcp |
|---|---|---|---|---|---|---|
| Keyless default | **Yes, 90+** | Partial | Partial | Yes | Partial | Partial |
| Web UI | **Yes, premium** | Basic | No | No | No | Basic |
| CLI | **Yes** | Yes | Yes | Yes | Yes | Yes |
| MCP / agent-native | **Yes, first-class** | No | No | No | No | Yes |
| Evidence graph | **Yes** | Partial | No | No | Graph | Partial |
| Attack-surface scorecard | **Yes** | Partial | No | No | No | No |
| Case management / reports | **Yes** | Partial | No | Dossier | No | Reports |
| Monitoring / diff alerts | **Yes** | Yes | No | No | No | No |
| Maintained in 2026 | **Yes** | Slow | Yes | Yes | Yes | Yes |
| Visual polish | **Best-in-class** | Dated | CLI | CLI | CLI | Basic |

**Wedge:** *the only project that combines a beautiful self-hosted console, keyless breadth, an evidence graph, and a first-class MCP server.*

### 2.4 Product principles

1. **Keyless first, BYOK second.** Every core workflow must work with zero keys.
2. **Evidence over adjectives.** Every claim links to a source, timestamp, and raw payload.
3. **No false all-clear.** `degraded` is a first-class status.
4. **Agent-native, not agent-dependent.** Works with no LLM; gets better with one.
5. **Local-first & private.** Self-host by default; no telemetry without opt-in.
6. **Authorized-use by design.** Scope gates on person-targeting tools.
7. **Beautiful by default.** The UI is part of the product, not an afterthought.
8. **Composable.** Every tool is callable from CLI, API, Python, and MCP with the same contract.

---

## 3. Target Architecture (VX.2)

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                              CLIENTS                                        │
│  Web Console (Vite/React)   CLI (`bb`)   Python SDK   MCP   REST/OpenAPI     │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────────────┐
│                         API GATEWAY (FastAPI)                                │
│  auth · quotas · validation · SSRF guard · idempotency · OpenAPI · events     │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────────────┐
│                         CORE RUNTIME                                         │
│  ToolRegistry · ToolContext · Orchestrator (DAG) · Cache · RateGovernor      │
│  SourceHealth · RiskEngine · EntityResolver · EvidenceGraph · Reporter        │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────┐      ┌────────────────┐      ┌──────────────────┐
│  10 TOOL PACKS │      │  STORAGE       │      │  INTEGRATIONS     │
│  150+ plugins  │      │ SQLite/Postgres│      │ Slack/Telegram    │
│  keyless+BYOK  │      │ Redis cache    │      │ Webhooks/Email    │
└───────────────┘      │ Evidence store │      │ STIX/MISP/SIEM    │
                       └────────────────┘      └──────────────────┘
```

### 3.1 Package layout (target)

```text
the_big_brother/
├── core/
│   ├── models.py          # ToolSpec, ResultEnvelope, Finding, IOC, Evidence
│   ├── registry.py        # decorator + entry-point plugin discovery
│   ├── context.py         # ToolContext (http, cache, limits, logger)
│   ├── orchestrator.py    # DAG runner, budgets, parallelism
│   ├── risk.py            # explainable scoring v2
│   ├── entities.py        # entity extraction + resolution
│   ├── evidence.py        # graph store + queries
│   ├── cache.py           # Redis/memory, ETag, TTL
│   ├── ratelimit.py       # per-source token buckets
│   ├── egress.py          # SSRF/private-IP/redirect guard
│   ├── sources.py         # source registry + health
│   └── reporting.py       # JSON/MD/HTML/PDF/STIX/MISP
├── tools/
│   ├── identity/          # username, email, phone, github, dossier
│   ├── network/           # dns, subdomains, takeover, asn, ports
│   ├── web/               # http, js, api, graphql, cms
│   ├── cloud/             # buckets, firebase, k8s, docker
│   ├── threat/            # cve, ioc, malware, ransomware
│   ├── appsec/            # deps, sbom, secrets, iac, ci
│   ├── blockchain/        # evm, sol, btc, sanctions
│   ├── geoint/            # exif, media, maps, flights, ships
│   ├── social/            # bsky, reddit, discord, telegram, hn
│   ├── defensive/         # watchlists, canaries, monitoring
│   └── ai/                # planner, summarizer, prompt-injection
├── api/
│   ├── app.py             # create_app()
│   ├── routers/           # tools, cases, scans, reports, watchlists
│   ├── auth.py
│   └── deps.py
├── cli/
│   └── main.py            # `bb`
├── mcp/
│   └── server.py          # stdio + streamable HTTP
├── sdk/
│   └── client.py          # Python client
├── web/                   # Vite + React + TS + Tailwind + shadcn/ui
├── resources/
│   ├── sources.yaml
│   ├── tools/*.yaml       # declarative tool manifests
│   └── data.json
└── legacy/                # quarantined old modules, adapted
```

### 3.2 Core contracts (sketch)

```python
class ToolSpec(BaseModel):
    id: str
    name: str
    pack: str
    description: str
    inputs: list[InputField]
    outputs: list[str]
    mode: Literal["passive", "active", "local"]
    auth: Literal["none", "byok", "account"]
    risk: Literal["low", "medium", "high"]
    cache_ttl: int = 300
    rate_limit: str | None = None
    requires_authorization: bool = False
    tags: list[str] = []

class ToolContext:
    http: AsyncClient
    cache: Cache
    limits: RateGovernor
    logger: Logger
    evidence: EvidenceSink
    secrets: SecretProvider
    authorized: bool

class Tool(Protocol):
    spec: ToolSpec
    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope: ...

class ResultEnvelope(BaseModel):
    status: Literal["success", "degraded", "error"]
    tool: str
    target: str
    generated_at: datetime
    elapsed_ms: int
    risk: Risk
    summary: str
    findings: list[Finding]
    iocs: list[IOC]
    entities: list[Entity]
    evidence: list[Evidence]
    sources: list[SourceRef]
    data: dict
    error: str | None
```

### 3.3 API v2 surface

```text
GET    /api/v2/tools                    # registry + JSON schema
POST   /api/v2/tools/{id}/run           # run one tool
POST   /api/v2/scans                    # orchestrated scan (DAG)
GET    /api/v2/scans/{id}               # status + events
GET    /api/v2/scans/{id}/stream        # SSE
POST   /api/v2/cases                    # create case
GET    /api/v2/cases/{id}/graph         # evidence graph
POST   /api/v2/cases/{id}/report        # md/html/pdf/stix/misp
GET    /api/v2/watchlists               # CRUD + history
POST   /api/v2/watchlists/{id}/run      # trigger + diff
GET    /api/v2/sources/health           # source status
GET    /api/v2/openapi.json             # typed spec
```

### 3.4 MCP surface

Expose every tool plus high-level workflows:

- `list_tools`, `describe_tool`, `run_tool`
- `investigate_domain`, `investigate_ip`, `investigate_email`, `investigate_username`, `investigate_person`
- `attack_surface_scorecard`, `find_origin`, `enumerate_subdomains`
- `enrich_ioc`, `lookup_cve`, `map_to_attack`
- `create_case`, `add_evidence`, `get_case_graph`, `generate_report`
- `watch_domain`, `diff_since`

Transport: stdio (default) + streamable HTTP. Publish to the MCP registry and PyPI.

---

## 4. New Logic Systems (the brain)

### 4.1 Plugin registry v2
Decorator + entry points + YAML manifests. A tool becomes a folder with `spec.yaml` and `tool.py`; `bb tools list` discovers it. No central `elif` chain.

### 4.2 Result envelope v2
Adds `confidence`, `provenance`, `entities`, `evidence`, `source_health`, and `partial` status. All legacy modules are wrapped by adapters so the graph and reporter work uniformly.

### 4.3 Source health & fallback chains
Every external source has a health record (success rate, p95, last error). Tools declare fallback chains, e.g. DNS: Cloudflare → Google → system. UI shows a **Source Health** board. If all fail: `degraded`, never `clean`.

### 4.4 Cache + rate governor
Redis (or in-memory) with per-tool TTL, ETag/If-None-Match, stale-while-revalidate. Per-host token buckets derived from each provider's published limits. A global scan budget prevents runaway fan-out.

### 4.5 Egress guard / SSRF protection
Resolve hostnames before connect; block private, loopback, link-local, multicast, and metadata ranges; re-check every redirect; cap body size and redirects; deny non-HTTP schemes. This is mandatory before any hosted deployment.

### 4.6 Orchestration DAG
Replace `asyncio.gather` blocks with a declarative DAG:

```yaml
id: full_domain_audit
steps:
  dns: { tool: dns_intel, input: "$target" }
  ct:  { tool: cert_transparency, input: "$target" }
  http:{ tool: http_audit, input: "$target", needs: [dns] }
  score:{ tool: risk_engine, needs: [dns, ct, http] }
```

Supports `needs`, `when`, `retry`, `timeout`, `budget`, and emits SSE events.

### 4.7 Evidence graph & entity resolution
Every result emits typed entities (`domain`, `ip`, `email`, `username`, `wallet`, `certificate`, `cve`, `phone`, `org`) and relations (`resolves_to`, `issued_by`, `mentions`, `owns`, `linked_to`). Store in SQLite/Kuzu/Neo4j. UI renders the graph and auto-suggests pivots.

### 4.8 Risk engine v2 (explainable)
Replace ad-hoc sums with a transparent model:

```text
risk = 100 * (1 - Π(1 - w_i * s_i))
```

- `s_i` = normalized signal strength (0–1)
- `w_i` = category weight (exposure, credential, threat, hygiene)
- Every point shows its contributor and evidence link.
- Grades map to actionable SLAs (e.g. F = fix within 24 h).

### 4.9 Watchlist & diff engine
Schedule any tool/DAG (hourly → weekly). Store snapshots; diff structured JSON; alert on new subdomains, certs, open ports, CVEs, breach hits, or score changes. Channels: email, Slack, Discord, Telegram, webhook, RSS.

### 4.10 Report engine
One evidence model → many outputs: Markdown, HTML, PDF (WeasyPrint), JSON, CSV, STIX 2.1, MISP, SARIF (for code findings). Branded templates, executive summary, appendix, SHA-256 chain-of-custody seal.

### 4.11 Agent planner (optional, local-first)
- Provider abstraction: Ollama (default local), OpenAI-compatible, Anthropic.
- Planner sees `list_tools` + schemas, emits a DAG, executes via orchestrator, then summarizes **only from tool outputs** with citations.
- Prompt-injection defense: treat all scraped content as untrusted; strip instructions; never let page content choose tools.
- "Explain this result" and "what should I pivot to?" actions in the UI.

### 4.12 BYOK vault
Encrypted local store (Fernet/OS keyring) for optional keys: Shodan, VirusTotal, Censys, HIBP, GitHub, AbuseIPDB, GreyNoise, SecurityTrails. Never logged; masked in UI.

### 4.13 Auth, RBAC, audit
API keys + optional OIDC; roles `viewer/analyst/admin`; per-key quotas; audit log of every tool run (who, what, when, target hash). Required for any hosted demo.

---

## 5. Tool Expansion Plan

Full catalog: [`TOOL_CATALOG_VX2.md`](./TOOL_CATALOG_VX2.md).

| Pack | Tools | Headline additions |
|---|---:|---|
| **Identity & People** | 15 | Username enumerator (500+ sites), email account map, GitHub/GitLab identity, person dossier, phone intel, sanctions/PEP |
| **Email & Credentials** | 12 | Email auth audit, PGP/WKD, breach catalog, credential-reuse risk, phishing email analyzer |
| **Network & DNS** | 19 | Subdomain enum, DNS history, ASN/BGP, port scan, favicon/JARM, RPKI, brand monitor |
| **Web & AppSec** | 21 | JS recon, source-map hunter, OpenAPI audit, OAuth/SAML audit, CMS audit, CI/CD posture |
| **Cloud & Exposure** | 13 | Firebase/Supabase, K8s/Docker/Elasticsearch/Redis exposure, cloud asset inventory |
| **Threat Intel & Malware** | 23 | CVE exploit radar, URLhaus/ThreatFox, VirusTotal/Shodan/Censys BYOK, YARA, PE/ELF/Office/PDF analysis, STIX/MISP |
| **Blockchain** | 9 | Multi-chain trace, sanctions screen, token security, wallet clustering, exchange attribution |
| **GEOINT & Media** | 15 | Image forensics, deepfake detect, OCR, shadow/sun solver, Overpass, AIS ships, satellite |
| **Social & Code** | 12 | Mastodon, Hacker News, GitHub code/secret search, repo anomaly, YouTube |
| **AI & Agent** | 8 | MCP, planner, grounded summarizer, prompt-injection scanner, shadow-AI discovery |
| **Defensive & Monitoring** | 11 | Watchlists, diff alerts, canaries, asset inventory, risk trends, SIEM export |
| **Total** | **158** | **116 new + 42 ported/upgraded** |

### 5.1 Priority tiers

- **P0 (ship in VX.2, weeks 1–10):** MCP, CLI, plugin core, subdomain enum, DNS history, email auth, username enum, email account map, GitHub identity, CVE exploit radar, IOC enrichment upgrade, JS recon, OpenAPI audit, dependency/SBOM, cloud exposure, watchlists, reports, evidence graph.
- **P1 (VX.2.x, weeks 11–18):** blockchain pack, GEOINT pack, malware static analysis, OAuth/SAML, CI/CD posture, agent planner, PDF/STIX exports.
- **P2 (VX.3):** deepfake/face/voice, satellite/AIS, social scrapers with ToS review, enterprise RBAC/OIDC, hosted multi-tenant.

### 5.2 Tool quality bar (definition of done)

Every new tool must ship with:

1. `spec.yaml` (inputs, mode, auth, risk, tags, sample).
2. `run()` returning envelope v2.
3. 3+ unit tests with recorded HTTP fixtures.
4. Graceful `degraded` path when upstream fails.
5. Source entry in `sources.yaml` with ToS + rate limit.
6. UI auto-render (no custom HTML).
7. CLI + MCP exposure for free.
8. One docs page + one example command.

---

## 6. Roadmap & Phases

### Phase 0 — Credibility & Safety (Week 0–1)
**Goal:** make the repo trustworthy before asking for attention.

- [ ] Add `ruff`, `mypy`, `pytest`, `pytest-asyncio`, `pytest-cov`, `respx`.
- [ ] Add CI: lint, type-check, tests, coverage gate, Docker build.
- [ ] Add `uv.lock`; set Python `>=3.10`; split deps into `[server]`, `[cli]`, `[mcp]`, `[media]`.
- [ ] Add `SECURITY.md` threat model, `CODEOWNERS`, `CHANGELOG.md`, issue templates.
- [ ] Add egress guard + private-IP block + body/redirect caps.
- [ ] Add `authorized=true` gate to person-targeting tools.
- [ ] Replace "TOP SECRET" UI labels with evidence-first labels (keep the aesthetic, drop the false classification).
- [ ] Fix `docker-compose` (no `--reload`, non-root, healthcheck) and add `docker-compose.prod.yml`.

**Exit:** `pytest` green in CI, Docker boots in < 90 s, no open SSRF, safety gates documented.

### Phase 1 — Platform Core (Week 2–5)
**Goal:** one runtime, three interfaces.

- [ ] Implement `core/models.py`, `core/registry.py`, `core/context.py`, `core/cache.py`, `core/ratelimit.py`, `core/egress.py`.
- [ ] Port all 24 Arsenal tools to the plugin protocol (behavior preserved).
- [ ] Add adapters for the 36 legacy modules.
- [ ] Build `api/v2` routers; keep `/api/arsenal/*` as a compatibility shim.
- [ ] Ship `bb` CLI: `bb tools`, `bb run`, `bb scan`, `bb case`, `bb report`.
- [ ] Ship Python SDK client.
- [ ] Ship MCP server (stdio + HTTP) with all tools and `investigate_*` workflows.
- [ ] Publish to PyPI (`the-big-brother`), Docker Hub/GHCR.
- [ ] Add OpenAPI docs + examples.

**Exit:** `pip install the-big-brother && bb run dns_intel example.com` works; MCP connects in Claude/Cursor; API v2 documented.

### Phase 2 — Evidence, Reports, Monitoring (Week 6–9)
**Goal:** turn lookups into investigations.

- [ ] SQLite schema for cases, runs, entities, edges, evidence, watchlists.
- [ ] Evidence graph store + `/cases/{id}/graph`.
- [ ] Entity extraction/resolution across all tools.
- [ ] Risk engine v2 with contributor breakdown.
- [ ] Report engine: MD/HTML/PDF/JSON/CSV/STIX.
- [ ] Watchlists + scheduler + diff engine + alerts (email/webhook/Slack/Telegram).
- [ ] SSE scan stream + job progress.
- [ ] Redis cache + source health dashboard.

**Exit:** A user can run a scan, open a case, see a graph, schedule monitoring, and export a PDF.

### Phase 3 — Tool Explosion (Week 8–14, parallel)
**Goal:** 116 new tools, 90+ keyless.

Ship P0/P1 packs in this order: Network → Identity → Web/AppSec → Cloud → Threat → Defensive → Blockchain → GEOINT → Social → AI. Each pack has its own milestone and tests.

**Exit:** 150+ registered tools, 90+ keyless, all with tests and docs.

### Phase 4 — Frontend & UX (Week 10–15)
**Goal:** a console that converts visitors into users.

- [ ] New `web/` app: Vite + React + TS + Tailwind + shadcn/ui.
- [ ] Layouts: Command Center, Tools, Case Workspace, Graph, Watchlists, Sources, Reports, Settings.
- [ ] Command palette (`⌘K`), global target input with type detection, recent runs.
- [ ] Tool catalog with filters (pack, mode, keyless, risk) and instant forms from schema.
- [ ] Result view: summary, risk ring, findings, entities, IOCs, evidence, raw JSON, pivots.
- [ ] Graph canvas (Cytoscape) + map (MapLibre) + timeline.
- [ ] Dark/light, mobile/PWA, keyboard-first.
- [ ] Keep the current UI as `/legacy` during migration.

**Exit:** Lighthouse > 90, mobile usable, every tool runnable in ≤ 3 clicks.

### Phase 5 — Agent & Intelligence (Week 14–18)
**Goal:** the "wow" layer.

- [ ] Ollama/OpenAI/Anthropic provider abstraction.
- [ ] Planner → DAG → executor → grounded summary with citations.
- [ ] `investigate <target>` natural-language workflow in CLI + web + MCP.
- [ ] Prompt-injection scanner for scraped content.
- [ ] "Explain / pivot / report" actions on every result.
- [ ] Optional AI red-team pack (LLM endpoint audit).

**Exit:** Local agent investigates a domain end-to-end and produces a cited report without cloud keys.

### Phase 6 — Scale & Community (Week 16–24)
- [ ] Helm chart, Terraform module, one-click deploy buttons.
- [ ] Hosted read-only demo with quotas.
- [ ] Plugin marketplace + `bb plugin install`.
- [ ] Benchmark suite + public leaderboard of source reliability.
- [ ] Contributor program, good-first-issues, monthly releases.
- [ ] VX.3 `ORACLE` release.

---

## 7. Frontend Plan (detail)

**VX.2:** keep the current visual DNA (obsidian, champagne/jade, mono telemetry) but rebuild in React for maintainability.

| Page | Purpose | Key components |
|---|---|---|
| Command Center | Overview, vitals, recent runs, threat wire | Hero, stat cards, activity feed, quick launch |
| Tools | Browse/run 150+ tools | Pack filters, search, schema forms, favorites |
| Case Workspace | Investigation home | Entities, evidence, timeline, notes, graph, report |
| Graph | Relationship canvas | Cytoscape, layouts, filters, pivot menu |
| Watchlists | Monitoring | Schedules, diffs, alert channels, history |
| Sources | Reliability | Health, latency, error rates, ToS |
| Reports | Export center | Templates, preview, download, share link |
| Settings | Keys, auth, retention, theme | BYOK vault, API keys, audit log |

UX rules: one global target bar; every result has "pivot", "add to case", "export"; never show a dead end; empty states teach the next step.

---

## 8. GitHub Growth Plan (summary)

Full playbook: [`LAUNCH_PLAYBOOK.md`](./LAUNCH_PLAYBOOK.md).

The short version:

1. **Repo is the landing page.** One-line pitch, demo GIF above the fold, 60-second quickstart, real screenshots, comparison table, legal section, star CTA.
2. **Ship the MCP server early.** Submit to MCP registries and awesome-MCP lists; publish "Use The Big Brother from Claude/Cursor" tutorials.
3. **Win the comparison keywords.** Publish honest pages: "vs SpiderFoot", "vs theHarvester", "vs Sherlock", "SpiderFoot alternative", "keyless OSINT".
4. **Docs site** (MkDocs Material) with recipes and an API reference — ranks in search and feeds AI answers.
5. **Coordinated launch week:** Show HN, r/OSINT, r/cybersecurity, r/netsec, r/selfhosted, r/Python, Product Hunt, X/Bluesky/LinkedIn, dev.to — same day, founder present in comments.
6. **Awesome lists:** `awesome-osint`, `awesome-security`, `awesome-selfhosted`, `awesome-mcp-servers`, `awesome-pentest`.
7. **Recurring releases:** monthly, with a changelog and a demo GIF. Each release is a new launch moment.
8. **Community:** Discussions, good-first-issues, contributor shoutouts, public roadmap.
9. **Credibility signals:** CI badge, coverage, OpenSSF Scorecard, signed releases, SBOM, security policy.
10. **Measure:** GitHub Traffic → referrers; PyPI downloads; MCP installs; weekly active cases.

---

## 9. Metrics

**North star:** weekly *investigations completed* (a scan/case that produces a report), not stars.

| Funnel | Metric | Target |
|---|---|---|
| Discover | repo views, referrers | 50k/mo |
| Try | Docker pulls + PyPI installs | 10k/mo |
| Activate | first successful tool run | 60 % of installs |
| Retain | weekly returning users | 25 % |
| Expand | MCP/agent installs | 2k/mo |
| Community | contributors / month | 10+ |

Guardrails: p95 latency, error rate, source degradation rate, abuse reports, security findings.

---

## 10. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Scope creep across 150 tools | High | High | Pack-based milestones, definition of done, P0 only for VX.2 |
| Upstream APIs break/rate-limit | High | Medium | Source health, fallbacks, caching, degraded status |
| Legal/ToS complaints | Medium | High | Authorized-use gates, source registry, passive defaults, takedown process |
| Security vuln in the app | Medium | High | SSRF guard, auth, dependency scanning, pen-test before hosted demo |
| Solo-maintainer burnout | High | High | Template-driven tools, codegen, contributors, narrow MVP |
| "Just another OSINT list" perception | Medium | High | MCP + graph + monitoring + polish; ship workflows, not lists |
| GitHub policy flags | Low | High | Remove surveillance/abuse framing; keep defensive/authorized language |
| UI rewrite delays launch | Medium | Medium | Keep legacy UI; ship React incrementally behind a flag |

---

## 11. First 10 Actions (this week)

1. `git init` + push a clean history; add branch protection.
2. Add `.github/workflows/ci.yml` (ruff, mypy, pytest, docker build).
3. Add `core/models.py` + `core/registry.py` and port `dns_intel` as the reference plugin.
4. Add `bb` CLI skeleton with `bb tools` and `bb run dns_intel`.
5. Add `mcp/server.py` exposing the existing 24 tools.
6. Add egress guard and wire it into `common.http_request`.
7. Add `sources.yaml` for the 24 Arsenal sources.
8. Rewrite README hero: one-liner, GIF, 60-second quickstart, MCP section.
9. Create `docs/` site skeleton + 5 recipes.
10. Tag `v10.2.0-alpha.1` and publish a PyPI pre-release.

---

## Appendix A — File-level work breakdown (first sprint)

| File | Change |
|---|---|
| `pyproject.toml` | version `11.0.0a1`, Python `>=3.10`, extras, entry points `bb`, `the-big-brother-mcp` |
| `the_big_brother/core/models.py` | New: ToolSpec, envelope v2, Finding, IOC, Entity, Evidence |
| `the_big_brother/core/registry.py` | New: decorator + discovery + YAML manifests |
| `the_big_brother/core/context.py` | New: http/cache/limits/logger/evidence |
| `the_big_brother/core/egress.py` | New: SSRF guard |
| `the_big_brother/tools/network/dns_intel.py` | Port of Arsenal DNS as reference plugin |
| `the_big_brother/api/app.py` | New `create_app()`; mount v2 + legacy |
| `the_big_brother/api/routers/tools.py` | New: list/describe/run |
| `the_big_brother/cli/main.py` | New: Typer CLI |
| `the_big_brother/mcp/server.py` | New: MCP stdio/HTTP |
| `the_big_brother/sdk/client.py` | New: Python client |
| `tests/unit/test_registry.py` | New |
| `tests/unit/test_egress.py` | New |
| `.github/workflows/ci.yml` | New |
| `docs/` | New MkDocs site |

## Appendix B — Compatibility strategy

- Keep `/api/arsenal/{tool}` and `/api/modules/{id}` working through adapters for at least two minor releases.
- Keep the current UI at `/legacy` until the React console reaches feature parity.
- Deprecate with headers (`Sunset`, `Deprecation`) and a migration guide.
- Never break the envelope: add fields, don't remove them.

## Appendix C — Definition of "most advanced version"

A version is "most advanced" when:

1. A new user gets a real result in **under 90 seconds** with **zero keys**.
2. An analyst can go from **target → evidence graph → report** without leaving the app.
3. An AI agent can call **every tool** through MCP with typed schemas.
4. A defender can **schedule, diff, and alert** on their external surface.
5. Contributors can add a tool in **one folder + one YAML** and get tests, UI, CLI, and MCP for free.
6. Every claim in the README is **reproducible** and every failure is **honest**.

That is the bar. Build to it.
