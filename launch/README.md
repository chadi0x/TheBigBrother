# Launch Assets — The Big Brother VX.2/VX.3

Everything needed to launch the project without inventing copy on the day.
Adjust numbers and screenshots to the release you are actually shipping.

> **Current snapshot:** 158 tools · 16 packs · 176 tests · CLI · MCP · API v2 · one unified dashboard at `/` · 157 keyless tools.

## Assets

| File | Use |
|---|---|
| [`show-hn.md`](./show-hn.md) | Hacker News "Show HN" post and comment bank |
| [`reddit.md`](./reddit.md) | r/OSINT, r/cybersecurity, r/netsec, r/selfhosted, r/Python |
| [`x-thread.md`](./x-thread.md) | 8-post X/Bluesky thread |
| [`product-hunt.md`](./product-hunt.md) | Tagline, description, maker comment |
| [`demo-script.md`](./demo-script.md) | 90-second demo shot list and voiceover |
| [`checklist.md`](./checklist.md) | T-14 → T+30 launch checklist |

## The pitch

> **The Big Brother is the keyless-first OSINT platform that plugs into your
> terminal, your browser, and your AI agent. 158 tools, one evidence graph,
> cases, watchlists, and STIX/MISP/PDF reports. Self-hosted, MIT.**

## Proof points

- 158 tools across 16 packs; 157 keyless
- `bb run domain_investigation example.com` — five checks in one pass
- MCP server exposes all 158 tools to Claude, Cursor, Codex, Ollama
- SQLite cases, evidence graph, watchlists with diffs and webhooks
- Reports: Markdown, HTML, JSON, CSV, STIX 2.1, MISP, PDF
- One dashboard at `/`; `/v2/` and `/v3/` redirect to it
- 176 tests, ruff, CI, non-root Docker, SSRF guard, authorization gates

## What not to say

- Do not claim "the most advanced OSINT platform" without qualification.
- The full 158-tool catalog is implemented — say "158 tools live, 157 keyless".
- Do not imply it is a hosted SaaS; it is self-hosted.
- Do not encourage use on targets without authorization.
- Do not promise zero false positives or "military-grade" accuracy.

## Launch sequence (short)

1. **T-14:** freeze features, record demo, fix quickstart, prepare 10 good-first-issues.
2. **T-7:** publish docs site, comparison page, 3 recipes, benchmark page.
3. **T-1:** test on clean macOS/Linux/Windows-WSL; schedule posts.
4. **T-0:** Show HN 08:00 ET, Reddit 08:30, X 09:00, LinkedIn 09:30, dev.to 10:00, Product Hunt next day.
5. **T+1:** patch the top 3 complaints, reply to every comment.
6. **T+7:** publish "what I learned", submit 5 awesome-list PRs.
7. **T+30:** benchmark update, roadmap vote, monthly release cadence.
