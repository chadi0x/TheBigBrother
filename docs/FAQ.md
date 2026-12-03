# FAQ

## What is The Big Brother?

A self-hosted OSINT and attack-surface platform. 101 keyless tools across 16
packs, with a CLI, REST API v2, MCP server, two web consoles, SQLite cases, an
evidence graph, watchlists, and reports.

## Do I need API keys?

No. 100+ tools work without keys. Optional keys (Shodan, VirusTotal, Censys,
HIBP, AbuseIPDB, GreyNoise) add coverage and are stored locally.

## Is this a SaaS?

No. It is self-hosted. Docker is the recommended path. There is no cloud
account, no telemetry, and no data sent to the maintainers.

## Do I need Docker?

No. Bare metal works with Python 3.10+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
uvicorn the_big_brother.gui.main:app --host 0.0.0.0 --port 8000
```

Docker is simply the easiest path because the Playwright base image already has
Chromium.

## Is AI required?

No. Every tool works without an LLM. The MCP server lets an agent use the same
registry, but the platform is fully useful without one. The agent layer can run
locally with Ollama if you want no cloud dependency.

## Is it legal?

It is a reconnaissance tool. It queries public data and services you point it
at. Active and person-targeting modules require `authorized=true`. Use it only
on assets you own or have explicit written permission to assess. See
`SECURITY.md`.

## Does it store personal data?

It stores the cases and results you create in a local SQLite database. File tools
process files locally as base64. Nothing is uploaded to a third party by the
platform itself; individual tools query the public sources listed in
`the_big_brother/resources/sources.json`.

## How is it different from SpiderFoot / theHarvester / Sherlock?

See [Comparisons](COMPARISONS.md). Short version: keyless-first, one contract
across CLI/API/MCP/UI, cases + evidence graph, watchlists, and reports.

## Why VX.2?

- **VX.2** is the API/engine platform: typed tools, CLI, API v2, MCP, cases,
  watchlists, reports.
- The React source remains in `web/`, but the single shipped dashboard is VX.2 at `/`; `/v2/` and `/v3/` redirect there.
- The single unified dashboard is at `/`; the old `/v2/` and `/v3/` URLs redirect to it.

## How stable is it?

Alpha. 158 tools, 176 tests, CI, Docker, and a real API. Some legacy modules use
the old transport and a few are still file/URL-specific. Treat it as a daily
driver for passive recon, not as a certified enterprise product.

## Can I add a tool?

Yes. A tool is a `ToolSpec` plus an async `run(ctx, params)`. Add the module, run
`register_tool()`, and it appears in the CLI, API, MCP and consoles. See
`CONTRIBUTING.md` for the template and test checklist.

## Does it work on Windows?

The CLI and API are pure Python. Docker is the easiest path. Playwright-based
legacy modules need Chromium; the Docker image includes it. WSL2 is recommended.

## How do I update?

```bash
git pull
docker compose up --build -d
```

Or rebuild the image and keep the `bb-data` volume. The SQLite schema is
created/updated on startup.

## How do I report a vulnerability?

Email `chadi0x@protonmail.com` with `[SECURITY]` in the subject. Do not open a
public issue. See `SECURITY.md`.

## Why "The Big Brother"?

It is a reference to the surveillance state in Orwell's *1984* — the project is
an investigation console, not a surveillance service. Use it responsibly.
