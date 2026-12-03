# X / Bluesky Thread

## Post 1

```text
Every OSINT tool wants an API key.

This one doesn't.

The Big Brother: 101 keyless tools, one evidence graph, cases, watchlists, and
reports. Self-hosted. MCP-native. MIT.

🧵
```

## Post 2

```text
One command:

bb run domain_investigation example.com

It runs DNS, email auth, subdomains, security.txt and HTTP posture in parallel,
then merges the findings into one scored envelope.

No keys. No tabs.
```

## Post 3

```text
The registry is one contract:

CLI → REST API v2 → MCP → React console

Same 158 tools everywhere.

Your agent can call them from Claude, Cursor, Codex, or a local Ollama model.
```

## Post 4

```text
It remembers.

Cases are stored in SQLite with entities, edges, findings, IOCs and notes.
Watchlists snapshot results, diff them, and alert on changes.

No more "what did I find last week?"
```

## Post 5

```text
Reports that leave the tool:

Markdown · HTML · JSON · CSV · STIX 2.1 · MISP · PDF

With a SHA-256 evidence seal.

Built for handing work to someone else, not for screenshotting a dashboard.
```

## Post 6

```text
Safety is a feature:

- SSRF guard blocks private/metadata destinations
- active probes require authorization
- person-targeting tools require authorized=true
- upstream failure = "degraded", never a fake clean result
```

## Post 7

```text
What's inside:

DNS/CT/subdomains · email auth · cloud storage · exposed services · AppSec ·
threat intel · PE/ELF/PDF/Office/YARA · identity/breach/social/crypto/GEOINT

158 tools across 16 packs. 176 tests.
```

## Post 8

```text
Self-hosted in one command:

docker compose up --build -d
http://localhost:8000/

Alpha, MIT, no telemetry.
Feedback welcome — especially missing tools and install friction.

https://github.com/chadi0x/TheBigBrother
```
