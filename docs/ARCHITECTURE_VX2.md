# VX.2 Target Architecture

> Companion to [`ROADMAP_VX2.md`](./ROADMAP_VX2.md) and [`TOOL_CATALOG_VX2.md`](./TOOL_CATALOG_VX2.md).
> This document is the engineering blueprint: contracts, storage, security, testing, and migration.

---

## 1. Current vs target

### Today

```text
gui/main.py (1,078 LOC)
 ├─ ~60 hand-written routes
 ├─ 300-line elif dispatcher
 ├─ in-memory jobs{}
 ├─ CORS *
 └─ mounts static/
modules/*.py (36 legacy, ad-hoc dicts)
modules/arsenal/*.py (24 engines, unified envelope)
gui/static/*.js (9,387 LOC vanilla)
```

**Problems:** central coupling, no shared runtime, two result shapes, no persistence, no auth, no tests.

### Target

```text
api/app.py ──► core/runtime ──► tools/* (150+ plugins)
   │              │
   │              ├─ registry (decorator + YAML + entry points)
   │              ├─ orchestrator (DAG)
   │              ├─ cache + rate governor
   │              ├─ egress guard
   │              ├─ risk engine
   │              ├─ entity resolver + evidence graph
   │              ├─ reporter
   │              └─ source health
   │
   ├─ cli/ (bb)
   ├─ mcp/ (stdio + HTTP)
   ├─ sdk/
   └─ web/ (React)
```

**Properties:** one contract, many interfaces, plugin-first, persistent, safe, testable.

---

## 2. Repository layout

```text
the_big_brother/
├── __init__.py
├── core/
│   ├── __init__.py
│   ├── models.py
│   ├── registry.py
│   ├── context.py
│   ├── orchestrator.py
│   ├── risk.py
│   ├── entities.py
│   ├── evidence.py
│   ├── cache.py
│   ├── ratelimit.py
│   ├── egress.py
│   ├── sources.py
│   ├── reporting.py
│   ├── auth.py
│   └── storage.py
├── tools/
│   ├── __init__.py
│   ├── identity/
│   ├── email/
│   ├── network/
│   ├── web/
│   ├── cloud/
│   ├── threat/
│   ├── appsec/
│   ├── blockchain/
│   ├── geoint/
│   ├── social/
│   ├── ai/
│   └── defensive/
├── api/
│   ├── app.py
│   ├── deps.py
│   ├── auth.py
│   └── routers/
│       ├── tools.py
│       ├── scans.py
│       ├── cases.py
│       ├── watchlists.py
│       ├── reports.py
│       ├── sources.py
│       └── legacy.py
├── cli/
│   ├── main.py
│   └── commands/
├── mcp/
│   └── server.py
├── sdk/
│   └── client.py
├── resources/
│   ├── sources.yaml
│   ├── tools/
│   │   └── dns_intel.yaml
│   ├── rules/            # YARA, secret patterns, fingerprints
│   └── data.json
└── web/                  # separate build, served by FastAPI
    ├── package.json
    ├── vite.config.ts
    └── src/
```

---

## 3. Core contracts

### 3.1 Models (`core/models.py`)

```python
from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


class Status(str, Enum):
    SUCCESS = "success"
    DEGRADED = "degraded"   # partial data / upstream failure
    ERROR = "error"


class Mode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    LOCAL = "local"


class InputField(BaseModel):
    name: str
    label: str
    type: Literal["text", "textarea", "password", "number", "file", "select", "toggle"] = "text"
    placeholder: str = ""
    required: bool = True
    default: Any = None
    options: list[str] = []
    hint: str = ""
    monospace: bool = True


class ToolSpec(BaseModel):
    id: str
    name: str
    pack: str
    description: str
    inputs: list[InputField]
    mode: Mode = Mode.PASSIVE
    auth: Literal["none", "byok", "account"] = "none"
    risk: Literal["low", "medium", "high"] = "low"
    tags: list[str] = []
    cache_ttl: int = 300
    rate_limit: str | None = None
    requires_authorization: bool = False
    sample: str = ""
    sources: list[str] = []
    version: str = "1.0.0"


class SourceRef(BaseModel):
    name: str
    url: str = ""
    status: Literal["ok", "degraded", "error", "skipped"] = "ok"
    latency_ms: int = 0
    note: str = ""


class Evidence(BaseModel):
    id: str
    kind: str                    # http_response, dns_answer, cert, screenshot...
    source: str
    collected_at: datetime
    sha256: str
    summary: str
    raw_ref: str | None = None   # path/blob key, not inline if large
    data: dict[str, Any] = {}


class Finding(BaseModel):
    id: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    title: str
    detail: str = ""
    recommendation: str = ""
    confidence: float = 0.0      # 0..1
    evidence_ids: list[str] = []
    tags: list[str] = []


class IOC(BaseModel):
    type: str                    # ip, domain, url, email, hash, wallet, cve
    value: str
    confidence: float = 0.0
    first_seen: datetime | None = None
    tags: list[str] = []


class Entity(BaseModel):
    id: str
    type: str                    # domain, ip, email, username, org, cert...
    value: str
    label: str = ""
    confidence: float = 0.0
    attributes: dict[str, Any] = {}


class Risk(BaseModel):
    score: int = 0               # 0..100
    tier: str = "NOMINAL"
    grade: str = "A"
    contributors: list[dict[str, Any]] = []   # explainability
    confidence: float = 0.0


class ResultEnvelope(BaseModel):
    status: Status
    tool: str
    target: str
    generated_at: datetime
    elapsed_ms: int = 0
    risk: Risk = Risk()
    summary: str = ""
    findings: list[Finding] = []
    iocs: list[IOC] = []
    entities: list[Entity] = []
    evidence: list[Evidence] = []
    sources: list[SourceRef] = []
    data: dict[str, Any] = {}
    notes: list[str] = []
    error: str | None = None
```

### 3.2 Tool protocol (`core/registry.py`)

```python
from typing import Protocol
from .models import ToolSpec, ResultEnvelope
from .context import ToolContext


class Tool(Protocol):
    spec: ToolSpec
    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope: ...


_REGISTRY: dict[str, Tool] = {}


def register(tool: Tool) -> Tool:
    if tool.spec.id in _REGISTRY:
        raise ValueError(f"duplicate tool id: {tool.spec.id}")
    _REGISTRY[tool.spec.id] = tool
    return tool


def get(tool_id: str) -> Tool:
    return _REGISTRY[tool_id]


def all_tools() -> list[Tool]:
    return sorted(_REGISTRY.values(), key=lambda t: (t.spec.pack, t.spec.name))


def discover() -> None:
    """Import every module under tools/ so decorators run."""
    import importlib
    import pkgutil
    from the_big_brother import tools as tools_pkg
    for mod in pkgutil.walk_packages(tools_pkg.__path__, tools_pkg.__name__ + "."):
        importlib.import_module(mod.name)
```

### 3.3 Tool context (`core/context.py`)

```python
@dataclass
class ToolContext:
    http: httpx.AsyncClient
    cache: Cache
    limits: RateGovernor
    logger: structlog.BoundLogger
    evidence: EvidenceSink
    secrets: SecretProvider
    authorized: bool = False

    async def get_json(self, url: str, **kw) -> dict | None:
        return await self.http_json(url, **kw)

    async def get_text(self, url: str, **kw) -> str | None:
        return await self.http_text(url, **kw)

    def require_authorization(self) -> None:
        if not self.authorized:
            raise PermissionError(
                "This tool targets a person or an active service. "
                "Pass authorized=true and confirm you have permission."
            )
```

### 3.4 Reference plugin

```python
# tools/network/dns_intel.py
from the_big_brother.core.models import ToolSpec, InputField, ResultEnvelope, Status, Risk
from the_big_brother.core.registry import register

class DNSIntel:
    spec = ToolSpec(
        id="dns_intel",
        name="DNS Intelligence",
        pack="network",
        description="Full DNS matrix, email authentication, DNSSEC and provider attribution.",
        inputs=[InputField(name="target", label="DOMAIN", placeholder="example.com")],
        mode="passive",
        auth="none",
        cache_ttl=300,
        tags=["dns", "email-auth", "passive"],
        sample="example.com",
    )

    async def run(self, ctx, params):
        domain = normalize_domain(params["target"])
        answers = await ctx.get_json(f"https://cloudflare-dns.com/dns-query?name={domain}&type=A")
        ...
        return ResultEnvelope(
            status=Status.SUCCESS,
            tool=self.spec.id,
            target=domain,
            generated_at=utcnow(),
            risk=Risk(score=12, tier="GUARDED", grade="B"),
            summary="...",
            data={"records": ...},
        )

register(DNSIntel())
```

---

## 4. Storage model

SQLite for single-user/self-hosted; Postgres for teams. Same schema via SQLAlchemy/SQLModel.

```text
cases(id, name, description, created_at, updated_at, owner)
runs(id, case_id, tool_id, target, status, started_at, finished_at, envelope_json)
entities(id, type, value, label, confidence, first_seen, last_seen)
edges(id, src_entity, dst_entity, relation, confidence, run_id)
evidence(id, run_id, kind, source, sha256, summary, raw_key, data_json)
findings(id, run_id, severity, title, detail, recommendation, confidence)
iocs(id, run_id, type, value, confidence)
watchlists(id, name, target, dag_id, schedule, channels, enabled)
snapshots(id, watchlist_id, taken_at, envelope_json, diff_json)
sources(id, name, status, success_rate, p95_ms, last_error, tos_url)
audit(id, actor, action, tool_id, target_hash, ts, status)
```

**Evidence blobs:** large payloads (HTML, screenshots, PCAPs) go to `data/blobs/{sha256}` or S3-compatible storage; the DB stores the hash and metadata.

**Graph:** start with recursive SQL CTEs; adopt Kuzu (embedded graph DB) when edge count > 100k. Neo4j only for hosted enterprise.

---

## 5. Orchestration

### 5.1 DAG schema

```yaml
id: domain_full_audit
name: Full Domain Audit
version: 1
budget_seconds: 120
steps:
  dns:
    tool: dns_intel
    input: { target: "$target" }
  ct:
    tool: cert_transparency
    input: { target: "$target" }
  http:
    tool: http_audit
    input: { target: "$target" }
    needs: [dns]
  score:
    tool: attack_surface
    input: { target: "$target" }
    needs: [dns, ct, http]
```

### 5.2 Execution rules

- Run independent steps concurrently with a semaphore (default 8).
- `needs` creates dependencies; `when` supports conditions on prior results.
- Per-step timeout + total budget; cancellation propagates.
- Emit events: `step.started`, `step.finished`, `step.failed`, `scan.finished`.
- On partial failure, continue where possible and mark the run `degraded`.

### 5.3 SSE stream

```text
event: step.started
data: {"step":"dns","tool":"dns_intel","ts":"..."}

event: finding
data: {"severity":"high","title":"Missing DMARC enforcement"}

event: scan.finished
data: {"status":"success","risk":42,"report":"/api/v2/scans/abc/report"}
```

---

## 6. Security controls

### 6.1 Egress guard (`core/egress.py`)

```python
BLOCKED = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

async def assert_safe_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("only http/https allowed")
    infos = await asyncio.get_running_loop().getaddrinfo(parsed.hostname, parsed.port or 443)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in BLOCKED):
            raise ValueError(f"blocked destination: {ip}")
```

- Re-check on every redirect (the current `http_request` follows manually).
- Cap response size (default 256 KB), redirects (6), and total scan bytes.
- Deny `file://`, `gopher://`, `dict://`, `ftp://`.
- DNS rebinding defense: resolve, connect to the resolved IP with `Host` header preserved.

### 6.2 Auth & quotas

- API keys hashed with Argon2; prefix shown once.
- Roles: `viewer` (read runs), `analyst` (run tools, create cases), `admin` (keys, settings).
- Per-key quotas: requests/min, concurrent scans, daily budget.
- Optional OIDC for teams; local mode can disable auth.

### 6.3 Authorization gates

Tools with `requires_authorization=True` (phone, face, voice, breach, active scans) must receive:

```json
{"target": "...", "authorized": true, "scope_note": "client engagement #123"}
```

The API records the scope note in the audit log. The UI shows a modal with a checklist.

### 6.4 Secrets

- Never log request headers containing keys.
- Redact patterns: `Authorization`, `api-key`, `token=`, `password=`, JWT, AWS keys.
- BYOK vault encrypted at rest (Fernet key derived from OS keyring or `BB_MASTER_KEY`).

### 6.5 Supply chain

- `uv.lock` committed; Dependabot weekly.
- CodeQL + Trivy + `pip-audit` in CI.
- Signed commits/releases (Sigstore/cosign), SBOM attached to releases.
- OpenSSF Scorecard badge.

---

## 7. API v2

### 7.1 Routers

```text
api/routers/tools.py
  GET  /api/v2/tools
  GET  /api/v2/tools/{id}
  POST /api/v2/tools/{id}/run

api/routers/scans.py
  POST /api/v2/scans
  GET  /api/v2/scans/{id}
  GET  /api/v2/scans/{id}/stream
  POST /api/v2/scans/{id}/cancel

api/routers/cases.py
  POST /api/v2/cases
  GET  /api/v2/cases
  GET  /api/v2/cases/{id}
  GET  /api/v2/cases/{id}/graph
  POST /api/v2/cases/{id}/entities
  POST /api/v2/cases/{id}/report

api/routers/watchlists.py
  GET/POST /api/v2/watchlists
  PATCH/DELETE /api/v2/watchlists/{id}
  POST /api/v2/watchlists/{id}/run
  GET  /api/v2/watchlists/{id}/history

api/routers/sources.py
  GET /api/v2/sources
  GET /api/v2/sources/health

api/routers/reports.py
  GET /api/v2/reports/{id}
  GET /api/v2/reports/{id}.{fmt}
```

### 7.2 Run request

```json
{
  "target": "example.com",
  "params": {"depth": 2},
  "case_id": "case_123",
  "authorized": false,
  "options": {"cache": true, "timeout": 30}
}
```

### 7.3 Run response

```json
{
  "run_id": "run_01H...",
  "status": "success",
  "tool": "dns_intel",
  "target": "example.com",
  "elapsed_ms": 812,
  "risk": {"score": 23, "tier": "GUARDED", "grade": "B", "contributors": [...]},
  "summary": "...",
  "findings": [...],
  "iocs": [...],
  "entities": [...],
  "evidence": [...],
  "sources": [...],
  "data": {...}
}
```

### 7.4 Compatibility

- `/api/arsenal/{id}` and `/api/modules/{id}` map to `POST /api/v2/tools/{id}/run` and return the old shape.
- Add `Deprecation` + `Sunset` headers.
- Keep the old envelope fields (`risk_score`, `score`, `grade`, `iocs`) as aliases for two releases.

---

## 8. CLI (`bb`)

```bash
bb tools list --pack network --keyless
bb tools show dns_intel
bb run dns_intel example.com --json
bb scan domain example.com --dag full_domain_audit
bb scan status run_123
bb case create "ACME Q4" --target acme.com
bb case add run_123 --case case_123
bb case graph case_123 --format mermaid
bb report case_123 --format pdf -o acme.pdf
bb watch add acme.com --every 6h --alert telegram
bb sources health
bb mcp serve
```

Implementation: Typer + Rich. Output modes: `--json`, `--jsonl`, `--table`, `--quiet`. Exit codes: `0` success, `1` degraded, `2` error, `3` authorization required.

---

## 9. MCP server

### 9.1 Transports

- `stdio` (default): `bb mcp serve --stdio`
- HTTP: `bb mcp serve --http --port 8765` (streamable HTTP)

### 9.2 Tool exposure

Every registered tool becomes an MCP tool with a JSON schema generated from `ToolSpec.inputs`. High-level workflow tools are added manually:

```text
investigate_domain(domain, depth="standard", case_id=None)
investigate_ip(ip)
investigate_email(email, authorized=False)
investigate_username(username)
investigate_person(name=None, email=None, username=None, phone=None)
attack_surface_scorecard(domain)
find_origin(domain)
enumerate_subdomains(domain)
enrich_ioc(ioc)
lookup_cve(cve)
create_case(name)
add_to_case(case_id, run_id)
get_case_graph(case_id, format="json")
generate_report(case_id, format="markdown")
watch_domain(domain, every="6h")
```

### 9.3 Safety

- MCP clients must pass `authorized=true` for gated tools.
- The server refuses to run active scans unless the client sets `allow_active=true` at startup.
- All results include `sources` and `evidence` so the agent can cite.

---

## 10. Frontend architecture

### 10.1 Stack

- Vite + React 19 + TypeScript
- Tailwind CSS + shadcn/ui + Radix
- TanStack Query (server state) + Zustand (UI state)
- React Router
- Cytoscape.js (graph), MapLibre GL (maps), Recharts (trends)
- Monaco (JSON inspector), Framer Motion (subtle transitions)

### 10.2 Routes

```text
/                     Command Center
/tools                Tool catalog
/tools/:id            Tool runner
/scans/:id            Scan progress + result
/cases                Case list
/cases/:id            Case workspace (tabs: overview, entities, evidence, graph, timeline, report)
/graph                Global graph
/watchlists           Monitoring
/sources              Source health
/reports              Reports
/settings             Keys, auth, retention, theme
/legacy               Old console (temporary)
```

### 10.3 Design tokens

Keep the VX.1 DNA: obsidian background, champagne/jade/ice accents, mono telemetry. Replace "TOP SECRET" with honest labels: `PASSIVE`, `ACTIVE`, `DEGRADED`, `EVIDENCE`, `CONFIDENCE`.

### 10.4 Performance

- Route-level code splitting.
- Virtualize long tables.
- Stream scan events via SSE.
- Cache registry and source health.
- Target Lighthouse > 90.

---

## 11. Testing strategy

| Layer | Tool | Target |
|---|---|---|
| Unit | pytest | every parser, scorer, validator |
| Async | pytest-asyncio | tool runners |
| HTTP fixtures | respx / vcrpy | no live network in CI |
| Contract | pydantic validation | every envelope |
| Integration | testcontainers (Redis/Postgres) | orchestrator, storage |
| E2E | Playwright | 10 critical flows |
| Security | bandit, pip-audit, CodeQL, Trivy | CI gates |
| Performance | locust | p95 budgets |

**Golden fixtures:** record real responses for 20 representative tools; CI runs offline.

**Coverage gate:** 70 % on `core/`, 60 % overall. Every new tool ships 3+ tests.

---

## 12. Deployment

### 12.1 Docker (prod)

```dockerfile
FROM python:3.12-slim AS builder
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN pip install uv && uv sync --frozen --no-dev

FROM python:3.12-slim
RUN useradd -m bb
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY . .
USER bb
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
HEALTHCHECK CMD curl -f http://localhost:8000/api/v2/health || exit 1
CMD ["uvicorn", "the_big_brother.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
```

### 12.2 Compose

```yaml
services:
  bb:
    image: ghcr.io/chadi0x/the-big-brother:latest
    ports: ["8000:8000"]
    environment:
      BB_ENV: production
      BB_DATABASE_URL: sqlite:////data/bb.db
      BB_REDIS_URL: redis://redis:6379/0
    volumes: ["bb-data:/data"]
    depends_on: [redis]
  redis:
    image: redis:7-alpine
volumes: { bb-data: {} }
```

### 12.3 Hosted demo

- Read-only, 10 runs/day/IP, no person-targeting tools.
- Queue with hard timeouts.
- Prominent "self-host for full power" CTA.
- Separate deployment and database; no shared secrets.

### 12.4 One-click

- Railway / Render / Fly.io templates.
- GitHub Codespaces devcontainer.
- Helm chart for Kubernetes.

---

## 13. Migration plan (no big bang)

1. **Freeze** new features in `gui/main.py`; only bug fixes.
2. Add `core/` + `api/v2` alongside the old app.
3. Port Arsenal tools one by one; run old and new in parallel; compare envelopes in tests.
4. Add adapters for legacy modules.
5. Switch the React UI to v2; keep `/legacy` for one release.
6. Remove the old dispatcher after two minor releases.

**Compatibility guarantees:** old endpoints keep working; envelope only gains fields; tool IDs never change without an alias.

---

## 14. Performance budgets

| Operation | Budget |
|---|---|
| Registry load | < 100 ms |
| Cached tool run | < 300 ms |
| Keyless tool p95 | < 3 s |
| Full domain audit | < 60 s |
| Graph render (1k nodes) | < 500 ms |
| Report PDF (20 pages) | < 5 s |
| Cold Docker start | < 90 s |

Techniques: connection pooling, per-host limits, parallel DAG, Redis cache, ETag, streaming, lazy imports, SQLite WAL.

---

## 15. Observability

- **Logs:** structlog JSON, request/run IDs, secret redaction.
- **Metrics:** Prometheus `/metrics` — run counts, latency, source health, cache hit rate, error classes.
- **Tracing:** OpenTelemetry spans per tool and per HTTP call.
- **Dashboard:** Grafana JSON included in `deploy/grafana/`.
- **Audit:** append-only table + optional webhook.

---

## 16. Definition of done (architecture)

- [ ] All 150 tools implement `Tool` and return `ResultEnvelope`.
- [ ] No tool calls `urllib` directly; all HTTP goes through `ToolContext`.
- [ ] No route contains business logic; routers call the runtime.
- [ ] Every run persists a run + entities + evidence.
- [ ] Every gated tool checks `ctx.authorized`.
- [ ] Every external source is registered in `sources.yaml`.
- [ ] CI enforces lint, types, tests, coverage, security scans.
- [ ] Docker image runs as non-root with a healthcheck.
- [ ] MCP exposes 100 % of tools with valid schemas.
- [ ] OpenAPI is generated and published.
