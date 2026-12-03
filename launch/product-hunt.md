# Product Hunt

## Tagline

```text
101 keyless OSINT tools with an evidence graph and an MCP server
```

## Short description

```text
The self-hosted OSINT platform that works from your terminal, browser, and AI
agent. 158 tools, cases, watchlists, STIX/MISP/PDF reports, and no API keys for
the core workflows.
```

## Long description

```text
The Big Brother is a self-hosted OSINT and attack-surface platform for security
teams, bug-bounty hunters, investigators, and AI builders.

Most OSINT stacks force a choice between a CLI with no memory, a dated web UI,
or a paid platform that charges for basic recon. The Big Brother gives you one
place for all three:

• 101 keyless tools across 16 packs — DNS, subdomains, email auth, cloud
  storage, exposed services, AppSec, threat intel, PE/ELF/PDF/Office/YARA
  forensics, identity, breach, social, crypto, GEOINT.
• A typed plugin runtime with one result envelope shared by CLI, REST API, MCP
  and the React console.
• Persistent cases with an evidence graph, findings, IOCs and notes.
• Watchlists that snapshot, diff and alert on changes.
• Reports in Markdown, HTML, JSON, CSV, STIX 2.1, MISP and PDF with a SHA-256
  evidence seal.
• An MCP server so Claude, Cursor, Codex or local Ollama can run every tool.
• Safety defaults: SSRF guard, authorization gates, and honest "degraded"
  results when an upstream source fails.

Self-hosted with Docker, SQLite, and no telemetry. MIT licensed.

Alpha today: 158 tools live. Feedback welcome.
```

## Maker comment

```text
Hi Product Hunt 👋

I built The Big Brother because I kept repeating the same workflow: open a dozen
OSINT sites, paste the same target, copy results into notes, and lose the context
by the next day.

The first version was a collection of scripts. This release turns it into a
platform: a typed tool registry, a CLI, API v2, an MCP server, persistent cases,
watchlists, reports, and a React console.

What I am most proud of:
- 100+ tools work without API keys.
- The same tool runs from the CLI, browser, REST and an AI agent.
- Every result has risk, findings, sources and evidence — and failures are
  reported honestly.

What is next:
- 58 more tools toward the 158 target
- deeper YARA/PE/ELF/Office analysis
- streamable HTTP/SSE MCP
- more report formats (SARIF, DOCX)
- a hosted read-only demo

I would love feedback on:
1. Which tools are missing for your workflow?
2. Does the MCP integration feel useful in practice?
3. Any install friction?

Everything is MIT and self-hosted. Thanks for taking a look.
```
