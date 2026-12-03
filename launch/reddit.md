# Reddit Posts

Read each subreddit's self-promotion rules before posting. Lead with the problem
and the lesson, not the link. Answer questions in the thread.

## r/OSINT

**Title:** I built a keyless-first OSINT platform with 158 tools, an evidence graph, and an MCP server

**Body:**

```text
Every OSINT stack I tried had the same problem: a dozen tabs, a dozen API keys,
and no memory of what I found yesterday.

So I built The Big Brother: a self-hosted platform with 101 keyless tools, a
CLI, a REST API, an MCP server for AI agents, persistent cases, watchlists with
diffs, and STIX/MISP/PDF reports.

What is actually in it:
- DNS/CT/subdomains/email auth/security.txt
- cloud storage (S3/GCS/Azure), exposed services, Firebase
- AppSec (JS recon, OpenAPI, CMS, CORS/CSP, OAuth/OIDC, dependency/OSV, typosquat)
- threat intel (URLhaus, ThreatFox, urlscan, OpenPhish, CVE exploit radar)
- file forensics (PE, ELF, PDF, Office macros, archives, YARA)
- identity/breach/social/crypto/GEOINT legacy modules

One command:
  bb run domain_investigation example.com

It is alpha, MIT, and self-hosted. 176 tests. I am looking for feedback on the
tool coverage and the MCP workflow, not stars.

Repo: https://github.com/chadi0x/TheBigBrother
Docs: https://chadi0x.github.io/the-big-brother/
```

## r/cybersecurity

**Title:** Open-source, keyless OSINT/ASM platform with an MCP server and evidence graph

**Body:**

```text
I wanted a self-hosted alternative to the "one tool, one API key" pattern for
external recon. The result is The Big Brother: 158 tools, keyless by default,
with cases, watchlists, reports and an MCP server.

A few design choices that may be interesting here:
- SSRF guard blocks private/loopback/metadata destinations.
- Active and person-targeting tools require an explicit authorized=true flag.
- Upstream failures return "degraded", not a fake clean result.
- Everything is local: SQLite, no telemetry, no cloud account.

Quick start:
  docker compose up --build -d
  http://localhost:8000/

I would value feedback from defenders on the attack-surface scorecard, the
watchlist diffing, and the report exports.

Repo: https://github.com/chadi0x/TheBigBrother
```

## r/netsec

**Title:** The Big Brother: keyless OSINT platform with CLI, MCP, cases and reports

**Body:**

```text
This is a tooling release, not a research writeup.

The Big Brother is a self-hosted OSINT/ASM platform with 101 keyless tools. The
parts that might be useful to netsec people:
- DNS/CT/subdomain enumeration, takeover fingerprints, origin unmasking
- S3/GCS/Azure storage permission audits
- exposed service discovery (K8s, Docker, Elasticsearch, Jenkins, Grafana,
  Actuator, Prometheus, RabbitMQ, Kibana, Jupyter, MinIO)
- PE/ELF/PDF/Office/archive/YARA triage
- watchlists with structured diffs and webhook alerts
- MCP server for agent workflows

Active probes are opt-in and require authorization. Everything is MIT and
self-hosted.

Repo: https://github.com/chadi0x/TheBigBrother
```

## r/selfhosted

**Title:** Self-hosted OSINT platform — 158 tools, SQLite, no API keys, Docker

**Body:**

```text
I built a self-hosted OSINT platform for people who do not want to send every
query through a paid API.

- One Docker Compose stack, SQLite data volume, no external database
- 101 keyless tools
- One unified dashboard at / with all 158 tools
- CLI, REST API, and MCP server
- Cases, evidence graph, watchlists, reports (MD/HTML/JSON/CSV/STIX/MISP/PDF)
- Optional BYOK integrations, stored locally

  docker compose up --build -d
  http://localhost:8000/

It is alpha, so I am looking for install friction reports and missing tools.

Repo: https://github.com/chadi0x/TheBigBrother
```

## r/Python

**Title:** I built a 101-tool OSINT platform with a typed plugin runtime, FastAPI, CLI and MCP

**Body:**

```text
The project is Python + FastAPI + SQLite, with a Vite/React console.

Engineering bits that may be interesting:
- a dependency-free core (`ToolSpec`, `ResultEnvelope`, registry, cache, token
  bucket, SSRF guard) that works without FastAPI/Pydantic;
- lazy adapters that expose legacy modules without importing optional deps at
  startup;
- one contract shared by CLI, REST, MCP and the web console;
- 176 tests with mocked HTTP fixtures, ruff, and CI on Python 3.9/3.11/3.12;
- YARA/PDF/Office/PE/ELF parsers with no mandatory cloud services.

  pip install -r requirements-dev.txt
  python -m pytest -q

I would value feedback on the plugin API and packaging.

Repo: https://github.com/chadi0x/TheBigBrother
```
