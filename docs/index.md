# The Big Brother VX.2

**Keyless OSINT platform · CLI · MCP · cases · watchlists · reports**

The Big Brother is a self-hosted OSINT and attack-surface platform. It runs on
your machine, needs no API keys for its core workflows, and plugs into your
browser, terminal, and AI agent.

```bash
# from the repository
python3 -m the_big_brother.cli.main version
python3 -m the_big_brother.cli.main run domain_investigation example.com
python3 -m the_big_brother.mcp.server
```

```bash
# production container
export BB_API_KEYS="$(openssl rand -hex 32)"
docker compose -f docker-compose.prod.yml up --build -d
# http://localhost:8000
```

## Why this exists

Most OSINT tools force a choice: a CLI with no memory, a dated web UI, or a
paid platform. The Big Brother gives you one self-hosted place for passive
recon, evidence, monitoring, and reports — with an MCP server so agents can use
the same tools.

## What you get

| Capability | Details |
|---|---|
| **158 VX.2 tools** | DNS, subdomains, email auth, security.txt, entity extraction, JWT, CVE, IOC, social, blockchain, GEOINT, DevSecOps, cloud storage, forensics, sanctions, and more |
| **76 legacy engines** | The VX.1 Arsenal and tactical console remain available |
| **Unified dashboard** | One premium console at `/` with all 158 tools, cases, graphs and watchlists. `/v2/` and `/v3/` redirect here. |
| **CLI** | `bb tools`, `bb run`, `bb cases`, `bb watch`, `bb mcp serve` |
| **MCP** | Every tool exposed with a JSON Schema over stdio or JSON-RPC HTTP |
| **Cases** | SQLite persistence, entities, edges, findings, IOCs, notes |
| **Watchlists** | Snapshots, structured diffs, webhook alerts, scheduler |
| **Reports** | Markdown, HTML, JSON, CSV, STIX 2.1 with a SHA-256 evidence seal |
| **API v2** | Typed tools, cases, watchlists, sources, optional auth + quotas |
| **Safety** | SSRF guard, authorization gates, no false all-clear |

## Start here

- [VX.2 Alpha — what works today](VX2_ALPHA.md)
- [CLI reference](CLI.md)
- [API v2 reference](API.md)
- [MCP setup](MCP.md)
- [Recipes](RECIPES.md)
- [Comparisons](COMPARISONS.md)
- [FAQ](FAQ.md)
- [Benchmarks](BENCHMARKS.md)
- [VX.2 Roadmap](ROADMAP_VX2.md)
- [Tool Catalog](TOOL_CATALOG_VX2.md)
- [Architecture](ARCHITECTURE_VX2.md)
- [Launch Playbook](LAUNCH_PLAYBOOK.md)

## Responsible use

Use The Big Brother only on assets you own or have explicit written permission
to assess. Active and person-targeting tools require `authorized=true`. Findings
are leads, not proof. See [SECURITY.md](https://github.com/chadi0x/the-big-brother/blob/main/SECURITY.md)
and the disclaimer in the repository.

---

**VX.2 alpha** · MIT · Built by [CHADI0X](https://github.com/chadi0x)
