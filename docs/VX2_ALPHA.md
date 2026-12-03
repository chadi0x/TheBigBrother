# VX.2 Alpha — What Works Today

This is the first implementation slice of the [VX.2 roadmap](./ROADMAP_VX2.md). It adds the new core runtime, CLI, MCP server, API v2, and a source registry **without changing the existing VX.1 engines or web console**.

---

## What is included

| Layer | Status | Notes |
|---|---|---|
| **Core runtime** | ✅ | Typed `ToolSpec`, `ResultEnvelope`, registry, cache, rate limiter, SSRF/egress guard |
| **Existing engines** | ✅ | All 24 VX.1 Arsenal tools are registered through a non-invasive adapter |
| **Legacy modules** | ✅ | 36 VX.1 tactical modules exposed via lazy adapters (identity, email, network, web, threat, blockchain, appsec, workflow, defensive) |
| **Native plugins** | ✅ | 98 native tools across DNS, identity, email, web, AppSec, cloud, threat, blockchain, AI, GEOINT and forensics — including the complete 158-tool catalog |
| **Total registry** | ✅ | **158 tools across 16 packs** |
| **CLI** | ✅ | `bb version`, `bb packs`, `bb sources`, `bb tools`, `bb run`, `bb mcp serve`, `bb serve` |
| **MCP server** | ✅ | stdio JSON-RPC; every tool exposed with a JSON Schema |
| **API v2** | ✅ | `/api/v2/health`, `/packs`, `/tools`, `/tools/{id}`, `/tools/{id}/run`, `/tools/{id}/schema`, `/sources`, `/cases`, `/mcp` |
| **Source registry** | ✅ | `the_big_brother/resources/sources.json` with auth, rate limit and usage |
| **Cases + evidence graph** | ✅ | SQLite cases, runs, entities, edges, findings, IOCs, notes |
| **Reports** | ✅ | Markdown, HTML, JSON, CSV, STIX 2.1, MISP, PDF with a SHA-256 evidence seal |
| **Watchlists** | ✅ | Snapshots, structured diffs, webhook alerts, manual runs, scheduler |
| **Unified dashboard** | ✅ | One premium console at `/` with all 158 tools merged into the legacy shell; cases, graphs, watchlists and sources. Old `/v2/` and `/v3/` URLs redirect here. |
| **Legacy console** | ✅ | The original VX.1 console remains at `/` |
| **Auth + quotas** | ✅ | Optional `X-API-Key` auth and per-client rate limiting |
| **Production Docker** | ✅ | Non-root, healthcheck, persistent `data/` volume, `docker-compose.prod.yml` |
| **Tests + CI** | ✅ | 176 tests, ruff, compileall, JS syntax check, React build, API smoke test |
| **New UI / scheduler daemon** | ⏳ | Next phases |

The legacy app at `/api/*`, `/api/arsenal/*`, `/api/modules/*` and the existing web console are untouched.

---

## 1. Run the CLI without installing anything

From the repository root:

```bash
python3 -m the_big_brother.cli.main version
python3 -m the_big_brother.cli.main tools list --pack network
python3 -m the_big_brother.cli.main tools show dns_intel
python3 -m the_big_brother.cli.main run jwt_analyzer "$(cat token.txt)" --json
```

After installing the package (or using the Docker image), the short form is:

```bash
bb version
bb tools list
bb run dns_intel example.com
bb run exposed_files https://example.com --authorized
```

The unified dashboard is at **`http://localhost:8000/`**. The old `/v2/` and
`/v3/` URLs redirect to it; every surface uses the same backend.

```bash
# Native local tools (no network)
bb run entity_extract 'Contact john.doe@example.com, 8.8.8.8, CVE-2021-44228'
bb run email_pattern_guess "John Doe" --param domain=example.com
bb run disposable_email test@mailinator.com

# Native passive tools (DNS/HTTP)
bb run email_auth_audit example.com
bb run security_txt https://example.com
bb run subdomain_enum example.com --param resolve=false
bb run dns_history example.com
bb run favicon_hash https://example.com
bb run js_recon https://example.com
bb run openapi_audit https://example.com
bb run cms_audit https://example.com
bb run cors_csp_audit https://example.com
bb run oauth_oidc_audit https://accounts.example.com
bb run dependency_audit npm:lodash@4.17.20
bb run package_typosquat loadsh
bb run dockerfile_audit "$(cat Dockerfile)"
bb run iac_scan "$(cat main.tf)"
bb run ci_cd_posture owner/repo
bb run exposed_services https://example.com --authorized
bb run firebase_scan myapp
bb run s3_bucket_audit my-bucket
bb run gcs_bucket_audit my-bucket
bb run azure_blob_audit myaccount/mycontainer
bb run urlhaus_lookup http://evil.example/payload.exe
bb run threatfox_lookup 1.2.3.4
bb run urlscan_lookup example.com
bb run openphish_lookup https://evil.example/login
bb run cve_exploit_radar CVE-2024-3400
bb run geoint_investigation 40.7128 --param lon=-74.0060
bb run exif_analyzer https://example.com/photo.jpg
bb run binary_triage --file sample.bin
bb run pdf_forensics --file document.pdf
bb run office_forensics --file macro.docm
bb run signature_scan --file sample.ps1
bb run archive_inspector --file attachment.zip
bb run pe_analysis --file sample.exe
bb run elf_analysis --file sample.elf
bb run yara_scan --file sample.bin

# Identity + code exposure
bb run github_identity octocat
bb run github_identity octocat --param deep=true

# Flagship: one command, five passive domain checks
bb run domain_investigation example.com

# Authorized person workflow (email, username or phone)
bb run person_investigation user@example.com --authorized

# Cases and the evidence graph
bb cases create "ACME Q4" --target acme.com
bb run dns_intel acme.com --case case_...
bb cases show case_...
bb cases graph case_...
bb cases note case_... "reviewed the DMARC gap"
bb cases list
bb cases report case_... --format md
bb cases report case_... --format html -o report.html
bb cases report case_... --format json -o report.json
bb cases report case_... --format stix -o report.stix.json
bb cases report case_... --format misp -o report.misp.json
bb cases report case_... --format pdf -o report.pdf

# Watchlists (monitoring + diffs)
bb watch create "ACME DNS watch" --tool dns_intel --target acme.com --interval 21600
bb watch run watch_...
bb watch history watch_...
bb watch list
bb watch daemon --once
bb watch daemon --poll 60
```

### Output modes

- default: human-readable summary with risk, grade, findings and data keys
- `--json`: the full VX.2 envelope (JSON)
- `--authorized`: required for active tools (`waf_fingerprint`, `exposed_files`, `attack_surface`, `origin_unmasker`, `graphql_inspector`)

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `2` | error / unknown tool / authorization required |
| `130` | interrupted |

---

## 2. Use it from an AI agent (MCP)

Start the server:

```bash
bb mcp serve
```

or without installing:

```bash
python3 -m the_big_brother.mcp.server
```

### Claude Desktop / Claude Code

Add this to your MCP config:

```json
{
  "mcpServers": {
    "the-big-brother": {
      "command": "bb",
      "args": ["mcp", "serve"]
    }
  }
}
```

If you have not installed the package, use:

```json
{
  "mcpServers": {
    "the-big-brother": {
      "command": "python3",
      "args": ["-m", "the_big_brother.mcp.server"],
      "cwd": "/absolute/path/to/TheBigBrother-main"
    }
  }
}
```

### Cursor

Use the same JSON under **Settings → MCP → Add server**.

### Active tools

Active tools are blocked by default. To allow them:

```bash
bb mcp serve --allow-active
```

The client must still pass `"authorized": true` in the tool arguments. Only do this on targets you own or have written permission to test.

### Example prompts

- "List the available OSINT tools."
- "Run `domain_investigation` on `example.com` and summarize the most important risks."
- "Run `dns_intel` on `example.com` and summarize the email-authentication posture."
- "Audit this JWT and explain the critical findings: `<token>`."
- "Check which CVE records mention `apache http server`."

---

## 3. API v2

The new router is mounted alongside the legacy API:

```bash
curl http://localhost:8000/api/v2/health
curl http://localhost:8000/api/v2/tools
curl http://localhost:8000/api/v2/tools/dns_intel
curl http://localhost:8000/api/v2/tools/dns_intel/schema
curl http://localhost:8000/api/v2/sources

curl -X POST http://localhost:8000/api/v2/tools/jwt_analyzer/run \
  -H 'Content-Type: application/json' \
  -d '{"target":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."}'

# Cases
curl -X POST http://localhost:8000/api/v2/cases \
  -H 'Content-Type: application/json' \
  -d '{"name":"ACME Q4","target":"acme.com"}'
curl http://localhost:8000/api/v2/cases
curl http://localhost:8000/api/v2/cases/case_.../graph
curl -X POST http://localhost:8000/api/v2/cases/case_.../notes \
  -H 'Content-Type: application/json' \
  -d '{"body":"reviewed the DMARC gap"}'
curl -O http://localhost:8000/api/v2/cases/case_.../report?format=md

# Watchlists
curl -X POST http://localhost:8000/api/v2/watchlists \
  -H 'Content-Type: application/json' \
  -d '{"name":"ACME DNS watch","target":"acme.com","tool":"dns_intel","interval_seconds":21600}'
curl -X POST http://localhost:8000/api/v2/watchlists/watch_.../run
curl http://localhost:8000/api/v2/watchlists/watch_.../history
curl http://localhost:8000/api/v2/watchlists/due
curl -X POST http://localhost:8000/api/v2/watchlists/run-due

# MCP over HTTP (JSON-RPC 2.0)
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Response shape (VX.2 envelope, with VX.1 aliases):

```json
{
  "status": "success",
  "tool": "jwt_analyzer",
  "target": "…",
  "risk": {"score": 72, "tier": "HIGH", "grade": "E", "contributors": []},
  "risk_score": 72,
  "grade": "E",
  "summary": "…",
  "findings": [],
  "iocs": [],
  "entities": [],
  "evidence": [],
  "sources": [],
  "data": {},
  "schema_version": "2.0"
}
```

---

## 4. Programmatic use

```python
import asyncio

from the_big_brother.core.bootstrap import bootstrap

async def main():
    reg = bootstrap()
    result = await reg.run("dns_intel", target="example.com")
    print(result.risk.score, result.risk.grade, result.summary)
    print(result.to_dict())

asyncio.run(main())
```

New tools implement the protocol:

```python
from the_big_brother.core.context import ToolContext
from the_big_brother.core.models import InputField, ResultEnvelope, ToolSpec, make_risk
from the_big_brother.core.registry import registry

class MyTool:
    spec = ToolSpec(
        id="my_tool",
        name="My Tool",
        pack="network",
        description="Does one useful thing.",
        inputs=[InputField("target", "DOMAIN", "example.com")],
        mode="passive",
        auth="none",
        tags=["keyless"],
        sample="example.com",
    )

    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope:
        target = params["target"]
        response = ctx.http.get(f"https://example.com/{target}")
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(12),
            summary=f"HTTP {response.status}",
            data={"status": response.status},
        )

registry.register(MyTool())
```

Then add the import to `the_big_brother/core/bootstrap.py`. The tool automatically appears in the CLI, API v2, and MCP.

---

## 5. Safety behavior

- **SSRF guard:** `core/egress.py` blocks loopback, private, link-local, multicast, reserved and cloud-metadata destinations, plus non-HTTP schemes. The HTTP client validates every redirect.
- **Authorization gate:** active and person-targeting tools return an error unless `authorized=true`.
- **No silent success:** failures are returned as `status: error` or `status: degraded`, never a fake clean result.
- **No secrets in logs:** the core logger is on stderr; tool output is JSON on stdout.

---

## 6. Cases and the evidence graph

Cases are stored in SQLite (default `data/bb.db`, override with `BB_DATABASE_PATH`).
A run can be attached to a case from the CLI (`--case`) or the API (`"case_id"`).
The store records the run, entities, edges, findings, IOCs and notes, so a
case survives restarts and can be rendered as a graph.

The graph currently connects:

- the case target
- each run target (`investigates`)
- each extracted entity (`observed`)
- each IOC (`indicator`)

Entity resolution is deliberately simple in this slice: `(case_id, type, value)`
is unique, so repeated sightings update `last_seen` and confidence instead of
creating duplicates.

## 7. Production deployment

Local use needs no auth. For a network deployment:

```bash
export BB_API_KEYS="$(openssl rand -hex 32)"
docker compose -f docker-compose.prod.yml up --build -d
```

| Variable | Default | Purpose |
|---|---|---|
| `BB_ENV` | `development` | Set to `production` for prod |
| `BB_REQUIRE_AUTH` | `false` | Require `X-API-Key` |
| `BB_API_KEYS` | empty | Comma-separated valid keys |
| `BB_RATE_LIMIT` | `120` | Requests per minute per key/IP |
| `BB_DATABASE_PATH` | `data/bb.db` | SQLite case database |
| `BB_CORS_ORIGINS` | `*` | Comma-separated allowed origins |
| `BB_ALLOW_ACTIVE` | `false` | Allow active MCP tools |

The production container runs as a non-root user, writes only to `/app/data`,
and exposes a healthcheck at `/api/v2/health` (always public so Docker/K8s
probes work without a key).

## 8. Watchlists

A watchlist is `(tool, target, params, interval, channels)`. Each manual run
stores a snapshot and computes a structured diff against the previous one:
added/removed entities, IOCs and findings, risk delta, and changed data keys.
Webhook channels receive an alert only when a change is detected after the
baseline run.

Run the scheduler in the foreground with `bb watch daemon` (or `--once` from
cron). The API also exposes `/watchlists/due` and `/watchlists/run-due` for an
external scheduler. Runtime tool counters are available from
`GET /api/v2/health` and `GET /api/v2/sources/health`.

## 9. Known limitations (next slices)

1. The VX.1 engines are adapters and still use the VX.1 transport internally; the 13 native plugins cover the newest workflows.
2. The evidence graph is a first pass: no cross-case entity resolution, timeline UI, or advanced graph layout yet.
3. MCP is available over stdio and JSON-RPC HTTP; full streamable-HTTP/SSE parity is next.
4. Reports are Markdown/HTML/JSON/CSV/STIX 2.1/MISP/PDF; more export formats (SARIF, DOCX) are future work.
5. The tool registry is explicit; YAML/entry-point discovery comes with the plugin phase.
6. The dashboard is served at `/`; `/v2/` and `/v3/` are kept as redirects for old bookmarks.
7. The scheduler is a foreground poller; run it under systemd/supervisord or call `/watchlists/run-due` from cron.
8. Runtime health counters are in-process; persistent Prometheus/OpenTelemetry metrics are next.

---

## 10. Verify the slice

```bash
python3 -m pytest -q
python3 -m ruff check the_big_brother/core the_big_brother/cli the_big_brother/mcp the_big_brother/api the_big_brother/tools tests/test_core.py
python3 -m compileall -q the_big_brother
```

Expected: **176 tests pass**, ruff clean, compileall clean, JS syntax clean, React build clean.
