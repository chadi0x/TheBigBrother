# Show HN

## Title

```text
Show HN: The Big Brother – 101 keyless OSINT tools with CLI, MCP, cases and reports
```

Alternative titles:

```text
Show HN: A self-hosted OSINT platform with 101 keyless tools and an MCP server
Show HN: Keyless OSINT from your terminal, browser, and AI agent
```

## Body

```text
Hi HN,

I built The Big Brother because every OSINT tool I tried forced the same trade-off:
a CLI with no memory, a dated web UI, or a paid platform that wants an API key for
basic recon.

The Big Brother is a self-hosted OSINT and attack-surface platform. The core is
keyless: 158 tools across 16 packs, from DNS and subdomains to email
authentication, cloud storage, AppSec, threat intel, and file forensics.

Three things make it different:

1. It is agent-native. Every tool is exposed through an MCP server, so Claude,
   Cursor, Codex, or a local Ollama model can run the same registry you use in
   the CLI and browser.

2. It keeps evidence. Cases are stored in SQLite with entities, edges, findings,
   IOCs and notes. Watchlists snapshot results, diff them, and send webhook
   alerts when something changes.

3. It is honest about failure. If an upstream source is down, the result is
   "degraded", not a fake clean result. Active and person-targeting tools require
   an explicit authorization flag.

Quick start:

  docker compose up --build -d
  # unified dashboard: http://localhost:8000/

  python3 -m the_big_brother.cli.main run domain_investigation example.com

One command runs DNS, email auth, subdomains, security.txt and HTTP posture, then
merges the findings into one scored envelope.

Other things you can do:

  bb run dependency_audit npm:lodash@4.17.20
  bb run s3_bucket_audit my-bucket
  bb run yara_scan --file sample.bin
  bb run cve_exploit_radar CVE-2024-3400
  bb watch create "ACME DNS" --tool dns_intel --target acme.com --interval 21600
  bb cases report <case-id> --format pdf

The stack is Python/FastAPI, SQLite, and a Vite/React console. MIT licensed.
176 tests, CI, non-root Docker image, SSRF guard, and authorization gates.

Known limitations: this is an alpha. 158 tools are live; the catalog is complete.
Some legacy modules still use the old transport. The hosted demo is not part of
this release. PDF/MISP/STIX exports are available, SARIF/DOCX are next.

I would especially value feedback on:
- which tools are missing for your workflow;
- whether the MCP integration is useful in practice;
- install friction on macOS/Linux/Windows;
- anything that looks like a false positive or a dangerous default.

Repo: https://github.com/chadi0x/TheBigBrother
Docs: https://chadi0x.github.io/the-big-brother/
```

## Comment bank

**"Is this legal?"**
> It is a reconnaissance tool. It queries public data and services you point it at. Active and person-targeting modules require `authorized=true`, and the docs cover lawful use. Use it on assets you own or have written permission to test.

**"How is this different from SpiderFoot?"**
> SpiderFoot is a broad automation engine with a dated UI and many keyed modules. We are keyless-first, ship an evidence graph, watchlists, reports, and an MCP server, and make the UI usable by non-specialists. If you want a 200-module firehose, SpiderFoot is great; if you want a daily driver, try ours.

**"Does it need API keys?"**
> No. 100+ tools work keyless. Optional keys (Shodan, VirusTotal, HIBP, Censys) add coverage and stay local.

**"Why another OSINT tool?"**
> Because the existing options force a choice between a CLI with no memory, a dated web UI, and a paid platform. We wanted one self-hosted place for recon, evidence, monitoring, and reports — plus MCP so agents can use it.

**"Is the AI required?"**
> No. Every tool works without an LLM. The agent layer is optional and can run fully locally with Ollama.

**"Is this a SaaS?"**
> No. It is self-hosted. Docker is the recommended path. There is no cloud account or telemetry.

**"Why is the UI called VX.3 if the release is VX.2?"**
> VX.2 is the API/engine platform. The unified dashboard at `/` merges all 158 tools into the legacy shell; old `/v2/` and `/v3/` URLs redirect there.

**"What is the license?"**
> MIT. Use it, fork it, ship it.
