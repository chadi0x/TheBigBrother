# VX.2 Launch Playbook — From Repo to Trending

> Goal: turn The Big Brother from a well-kept secret into a project developers discover, try, star, and contribute to.
> This is the distribution half of the VX.2 plan. It assumes the engineering roadmap is on track.

---

## 0. The one rule

**The repo is the landing page.** Every channel points to GitHub, not a marketing site. Stars are broadcast to followers, and GitHub is where trust is assessed in under 10 seconds.

---

## 1. Positioning (lock this first)

### Primary

> **The Big Brother — 150+ keyless OSINT tools, one evidence graph, and an MCP server for your AI agent.**

### Supporting lines

- "Self-hosted. No API keys required. Works with Claude, Cursor, and Ollama."
- "From a domain to a dossier in one command."
- "The open-source OSINT operating system."

### What we are **not**

- Not a surveillance tool. Not a doxxing tool. Not a "hacker" toy.
- Not an API-key wrapper. Not another link list. Not a Maltego clone.

### Audience order

1. Bug-bounty hunters and pentesters.
2. SOC/CTI analysts.
3. OSINT investigators and journalists.
4. Defenders and SMB IT.
5. AI/agent builders.

---

## 2. README wireframe (above the fold)

The first screen must answer: **what, who, proof, how**.

````markdown
# The Big Brother VX.2

**150+ keyless OSINT tools · evidence graph · MCP-native · self-hosted**

One command. No API keys. Works in your browser, terminal, and AI agent.

[![CI](...)](...) [![PyPI](...)](...) [![Docker](...)](...)
[![License](...)](...) [![MCP](...)](...)

![90-second demo GIF](docs/assets/demo.gif)

```bash
docker run -p 8000:8000 ghcr.io/chadi0x/the-big-brother:latest
# open http://localhost:8000
```

[Quickstart](#quickstart) · [MCP setup](#mcp) · [Tool catalog](#tools) · [Docs](...) · [Live demo](...)

> If this saves you time, a star helps others find it.
````

### README section order

1. Hero: one-liner, badges, GIF, one-command quickstart.
2. "Why this exists" — 3 bullets, problem-first.
3. "What you get" — 6 cards (Keyless, Evidence graph, MCP, Monitoring, Reports, Beautiful UI).
4. 60-second quickstart (Docker + pip + CLI + MCP).
5. Screenshots (3 max, real data, no lorem ipsum).
6. Tool catalog summary (link to docs, not 150 rows).
7. Comparison table (honest, with "when to use X instead").
8. Architecture diagram (small).
9. Safety & legal (short, confident).
10. Roadmap + contributing + star CTA.

### Conversion rules

- One command must work on a clean machine. Test it weekly.
- GIF must show a real result in < 15 seconds of playback.
- No wall of badges; 5 max.
- No "TOP SECRET" cosplay above the fold. Personality can live lower.
- Include a "Works with" row: Claude, Cursor, Codex, Ollama, Docker, Python.

---

## 3. Launch assets checklist

| Asset | Spec | Owner | Status |
|---|---|---|---|
| 90-second demo video | 1080p, captioned, no audio dependency | — | ☐ |
| 15-second GIF | tool run → result → graph | — | ☐ |
| Social preview | 1280×640, title + 3 proof points | — | ☐ |
| Logo / icon | SVG + PNG 512 | — | ☐ |
| 5 screenshots | Command Center, Tools, Result, Graph, Watchlist | — | ☐ |
| Docs site | MkDocs Material, search, recipes | — | ☐ |
| Comparison pages | vs SpiderFoot, theHarvester, Sherlock, Maltego | — | ☐ |
| MCP setup guides | Claude Desktop, Claude Code, Cursor, Ollama | — | ☐ |
| Blog posts | 3 technical deep-dives | — | ☐ |
| Benchmark page | latency + source reliability | — | ☐ |

---

## 4. GitHub optimization

### 4.1 Repository metadata

**Description (max 350 chars):**

> Keyless-first OSINT & attack-surface platform: 150+ tools, evidence graph, monitoring, reports, CLI, REST API, and an MCP server for Claude/Cursor/Ollama. Self-hosted, Docker-ready, MIT.

**Topics (20):**

```text
osint, reconnaissance, cybersecurity, threat-intelligence, attack-surface,
bug-bounty, pentesting, mcp, model-context-protocol, ai-agents, cli,
python, fastapi, docker, self-hosted, security-tools, cti, red-team,
infosec, osint-tools
```

### 4.2 Social preview

- Dark background, product name, 3 proof points: `150+ tools · 0 keys · MCP-native`.
- A crop of the UI on the right.
- No tiny text; readable at 640×320.

### 4.3 Community files

- `CONTRIBUTING.md` with a 5-minute dev setup.
- `CODE_OF_CONDUCT.md` (keep existing, tighten).
- `SECURITY.md` with scope + disclosure SLA.
- `CHANGELOG.md` generated from conventional commits.
- Issue templates: bug, feature, new tool proposal, source broken.
- `good first issue` and `help wanted` labels.
- Discussions enabled with categories: Show & tell, Tool requests, Help, Ideas.

### 4.4 Trust badges

- CI status, coverage, PyPI version/downloads, Docker pulls.
- OpenSSF Scorecard.
- "Signed releases" + SBOM link.
- Security policy link.

---

## 5. Distribution channels

### 5.1 MCP ecosystem (highest leverage in 2026)

1. Publish `the-big-brother-mcp` to PyPI and npm (thin wrapper if needed).
2. Submit to MCP registries and directories:
   - Official MCP registry
   - `awesome-mcp-servers`
   - `awesome-osint-mcp-servers`
   - `Awesome_OSINT_MCP_Servers`
   - Smithery / Glama / mcp.so (where applicable)
3. Publish 3 guides:
   - "Use 150 OSINT tools from Claude Desktop"
   - "Local OSINT agent with Ollama + The Big Brother"
   - "Cursor for bug-bounty recon"
4. Record a 60-second MCP demo.
5. Add an `mcp.json` one-liner to the README.

### 5.2 Awesome lists (steady traffic for years)

Submit PRs, follow each list's format exactly:

- `jivoi/awesome-osint`
- `edwardtay/awesome-OSINT`
- `osintshifu/awesome-osint-repos`
- `awesome-selfhosted`
- `awesome-pentest`
- `awesome-security`
- `awesome-mcp-servers`
- `awesome-ai-security`
- `awesome-threat-intelligence`
- `awesome-bugbounty-tools`

**Pitch line for lists:** "Keyless-first OSINT platform with 150+ tools, evidence graph, CLI, REST API, and MCP server. Self-hosted, MIT."

### 5.3 Search / SEO pages

Create docs pages targeting real queries:

- "keyless OSINT tools"
- "open source attack surface management"
- "SpiderFoot alternative"
- "theHarvester alternative"
- "Sherlock alternative with web UI"
- "OSINT MCP server"
- "self-hosted OSINT platform"
- "GitHub secret scanning OSINT"
- "subdomain takeover checker"
- "CVE EPSS KEV API"
- "domain OSINT API Python"

Each page: problem, comparison table, code example, link to repo.

### 5.4 Launch week

**T-14 → T-1**

- Freeze features; fix install bugs.
- Record demo; write 3 posts; prepare 10 screenshots.
- Seed 10 good-first-issues.
- Test quickstart on macOS, Linux, Windows/WSL.
- Brief 20 friendly practitioners; ask for feedback, not stars.

**T-0 (Tuesday–Thursday, 8–10 AM ET)**

| Time | Channel | Format |
|---|---|---|
| 08:00 | Hacker News | `Show HN: The Big Brother – 150 keyless OSINT tools with an MCP server` |
| 08:30 | Reddit r/OSINT | Story: "I built a keyless OSINT platform because every tool needed 12 API keys" |
| 09:00 | X / Bluesky | 6-post thread: problem → demo GIF → architecture → MCP → CTA |
| 09:30 | LinkedIn | Practitioner angle: "external attack surface in one command" |
| 10:00 | dev.to | Technical deep-dive: evidence graph design |
| 11:00 | Discord/Slack communities | Help-first message, not a drive-by link |
| 14:00 | Product Hunt | Schedule for next day; prepare maker comment |

**T+1 → T+7**

- Reply to every comment within 2 hours.
- Ship a patch release addressing the top 3 complaints.
- Post "What I learned from launch" with metrics.
- Submit to 5 awesome lists.
- Publish MCP guide.

**T+30**

- Publish benchmark + roadmap update.
- Host a live demo/AMA.
- Start monthly release cadence.

### 5.5 Channel-specific rules

**Show HN**
- Must be runnable by a visitor. Link the repo, not a landing page.
- Title: plain, no superlatives.
- Be present for 6 hours; answer criticism with specifics.
- Never ask for upvotes.

**Reddit**
- Read self-promo rules per sub.
- Lead with the problem and a lesson, not the product.
- Offer a free hosted demo in comments if asked.
- r/OSINT, r/cybersecurity, r/netsec, r/selfhosted, r/Python, r/homelab.

**Product Hunt**
- Maker comment: why you built it, what's free, what's next.
- Offer a lifetime self-host license (it's MIT anyway) — frame as "free forever".
- Rally existing users, not strangers.

**X/Bluesky**
- Hook: "Every OSINT tool wants an API key. This one doesn't."
- GIF in the first post.
- Thread ends with a clear CTA and docs link.

---

## 6. Content engine (post-launch)

One piece per week, each targeting a search query and linking the repo:

| Week | Content | Keyword |
|---|---|---|
| 1 | "How I built a keyless DNS intelligence engine" | keyless dns osint |
| 2 | "From 60 tools to 150: a plugin architecture for OSINT" | osint plugin architecture |
| 3 | "Designing an evidence graph for investigations" | osint evidence graph |
| 4 | "MCP for security tools: a practical guide" | osint mcp server |
| 5 | "Attack surface scorecard: how it works" | attack surface score |
| 6 | "Building a local OSINT agent with Ollama" | local osint agent |
| 7 | "Subdomain takeover in 2026: 60 fingerprints" | subdomain takeover |
| 8 | "CVE prioritization with KEV + EPSS" | cve prioritization |

Repurpose each into: blog, X thread, LinkedIn post, YouTube short, docs page.

---

## 7. Community & retention

- **Weekly:** merge 1+ external PR; reply to all issues < 48 h.
- **Monthly:** release + changelog + demo GIF.
- **Quarterly:** roadmap vote; contributor spotlight.
- **Always:** label good-first-issues; write "how to add a tool in 10 minutes".
- **Discord/Telegram:** support channel, not a ghost town; pinned FAQ.
- **Newsletter:** monthly "what's new + one technique".

### Contributor funnel

1. **Visitor → user:** working quickstart.
2. **User → reporter:** issue templates + fast replies.
3. **Reporter → contributor:** good-first-issues + tool template.
4. **Contributor → advocate:** shoutouts, swag, co-author credits.

---

## 8. Metrics dashboard

Track weekly in a simple sheet:

| Metric | Source |
|---|---|
| Stars / forks / watchers | GitHub API |
| Views / unique visitors | GitHub Traffic |
| Top referrers | GitHub Traffic |
| PyPI downloads | pypistats |
| Docker pulls | GHCR/Docker Hub |
| MCP installs | registry analytics / npm |
| Issues opened/closed | GitHub |
| Time to first response | GitHub |
| Docs page views | Plausible/Umami |
| Hosted demo runs | app metrics |

**Decision rule:** double down on the top 2 referrers; drop channels that produce views but no installs.

---

## 9. 30/60/90 plan

### First 30 days
- Ship VX.2 alpha (core + MCP + 40 tools).
- Rewrite README + 5 docs pages.
- Launch week.
- 5 awesome list PRs.
- 10 good-first-issues.

### 60 days
- VX.2 stable (100+ tools, graph, reports, watchlists).
- Publish 4 technical posts.
- Hosted demo.
- 10 external contributors.
- First monthly release.

### 90 days
- VX.2.5 (agent + blockchain + GEOINT).
- Benchmark + comparison pages.
- Conference/meetup talk submissions.
- 5k stars target (stretch).
- Plan VX.3 `ORACLE`.

---

## 10. Anti-patterns to avoid

- Buying stars or engagement pods.
- Posting the same link to 20 subreddits in one hour.
- "Please star" as the first line.
- Claiming capabilities the demo does not show.
- Shipping a broken quickstart on launch day.
- Arguing with criticism in public.
- Adding 50 tools with no tests to inflate the count.
- Using "TOP SECRET"/"classified" language in the README hero.
- Ignoring legal/ethical concerns in comments — answer them directly.

---

## 11. Launch-day comment bank (short, honest)

**"Is this legal?"**
> It is a reconnaissance tool. It only queries public data and services you point it at. Active modules require an explicit authorization flag, and we document lawful use in SECURITY.md. Use it on assets you own or have permission to test.

**"How is this different from SpiderFoot?"**
> SpiderFoot is a broad automation engine with a dated UI and many keyed modules. We are keyless-first, ship an evidence graph and MCP server, and make the UI usable by non-specialists. If you want a 200-module firehose, SpiderFoot is great; if you want a daily driver with reports and monitoring, try ours.

**"Does it need API keys?"**
> No. 90+ tools work keyless. Optional keys (Shodan, VirusTotal, HIBP) add coverage and are stored locally.

**"Why another OSINT tool?"**
> Because the existing options force a choice between a CLI with no memory, a dated web UI, and a paid platform. We wanted one self-hosted place for recon, evidence, monitoring, and reports — and an MCP server so agents can use it too.

**"Is the AI required?"**
> No. Every tool works without an LLM. The agent is optional and can run fully locally with Ollama.

---

## 12. The only three numbers that matter

1. **Time to first real result** (target < 90 s).
2. **Weekly investigations completed** (target 1,000+).
3. **Repeat users** (target 25 % week over week).

Stars follow those. Build for them.
