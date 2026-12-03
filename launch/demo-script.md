# 90-Second Demo Script

Record at 1080p or 1440p. No audio dependency: burn captions in. Show real data;
do not mock results.

## 0:00–0:10 — Hook

**Screen:** README or `/` overview.

**Voiceover / caption:**
> "Every OSINT tool wants an API key. This one doesn't. 101 keyless tools, one evidence graph, and an MCP server for your AI agent."

## 0:10–0:25 — One command

**Terminal:**

```bash
bb run domain_investigation example.com
```

**Caption:**
> "One command runs DNS, email authentication, subdomains, security.txt and HTTP posture in parallel."

**Show:** risk ring, findings, sources.

## 0:25–0:40 — React console

**Browser:** `http://localhost:8000/`

- Click **Tools**
- Search `s3_bucket_audit`
- Run it on a bucket
- Show the risk ring and finding cards

**Caption:**
> "The same registry in the browser. Generated forms, file inputs, and a result envelope you can export."

## 0:40–0:52 — Cases and graph

- Open **Cases**
- Create "ACME Q4"
- Show the evidence graph and runs table
- Click **PDF** to download a report

**Caption:**
> "Cases persist in SQLite. Entities, edges, findings, notes, and reports with an evidence seal."

## 0:52–1:05 — Watchlists

- Open **Watchlists**
- Create a DNS watch
- Click **Run now**
- Show the diff summary and history

**Caption:**
> "Watchlists snapshot results, diff them, and alert on changes."

## 1:05–1:20 — MCP

**Screen:** MCP config + a chat/agent window.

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

**Caption:**
> "Every tool is exposed through MCP. Claude, Cursor, Codex or a local Ollama model can run the same registry."

**Show:** agent calling `domain_investigation` and returning a cited summary.

## 1:20–1:30 — Close

**Screen:** README hero + star button.

**Caption:**
> "Self-hosted. MIT. No telemetry. 158 tools today. If it saves you time, a star helps others find it."

**URL:** `https://github.com/chadi0x/TheBigBrother`

## Shot list

1. README hero (2s)
2. Terminal `bb version` (2s)
3. `bb run domain_investigation example.com` (8s)
4. Result risk/findings (6s)
5. `/` All Tools search + run (10s)
6. Result cards (4s)
7. Cases create + graph (10s)
8. PDF download (3s)
9. Watchlist create + run + diff (10s)
10. MCP config + agent call (12s)
11. README star CTA (5s)
