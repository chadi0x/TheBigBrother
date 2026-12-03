# VX.2 Upgrade Plan — Index

This folder contains the full engineering and go-to-market plan to take The Big Brother from a strong demo to a category-defining open-source platform.

| Document | What it covers |
|---|---|
| **[ROADMAP_VX2.md](./ROADMAP_VX2.md)** | Audit, positioning, 6-phase roadmap, new logic systems, metrics, risks, first sprint |
| **[TOOL_CATALOG_VX2.md](./TOOL_CATALOG_VX2.md)** | 158 tools across 11 packs, with inputs, sources, keyless/BYOK, priority, effort |
| **[ARCHITECTURE_VX2.md](./ARCHITECTURE_VX2.md)** | Target architecture, core contracts, storage, orchestration, security, API/CLI/MCP, testing, deployment |
| **[LAUNCH_PLAYBOOK.md](./LAUNCH_PLAYBOOK.md)** | README wireframe, launch assets, GitHub optimization, channels, content engine, 30/60/90 plan |

## The short version

**Current state:** 24 keyless Arsenal engines + ~36 legacy modules, a distinctive UI, a unified result envelope, and a flagship attack-surface orchestrator.

**What is missing:** MCP server, CLI/SDK, persistence/evidence graph, tests/CI, auth/rate limits/SSRF protection, honest evidence semantics, and a credible launch.

**The plan:** rebuild the core as a typed plugin platform; ship MCP + CLI + API v2; add 100+ tools in 11 packs; add evidence graph, monitoring, reports, and an optional local-AI analyst; relaunch with a credibility-first README and a coordinated community launch.

**Target after 18 weeks**

- 150+ tools (90+ keyless)
- MCP-native, CLI-first, Docker one-liner, PyPI package
- Persistent cases, evidence graph, PDF/STIX/MISP exports
- Watchlists, scheduled scans, diff alerts
- CI green, >70 % coverage, signed releases, SBOM
- A launch kit built to reach GitHub Trending

**North star:** weekly *investigations completed*, not stars.

---

## Start here

1. Read `ROADMAP_VX2.md` §11 "First 10 Actions".
2. Approve the tool priority tiers in `TOOL_CATALOG_VX2.md`.
3. Implement Phase 0 (credibility & safety) before any launch work.
4. Ship the MCP server in Phase 1 — it is the highest-leverage distribution feature.
5. Run the launch playbook only after the 60-second quickstart is proven on a clean machine.
