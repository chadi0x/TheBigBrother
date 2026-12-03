# MCP Setup

The Big Brother exposes every VX.2 tool through the Model Context Protocol.
Use it from Claude Desktop, Claude Code, Cursor, Codex, or a local Ollama agent.

## Transports

- **stdio** (recommended for desktop clients): `bb mcp serve`
- **HTTP JSON-RPC:** `POST /api/v2/mcp` on a running API server

## stdio

```bash
# after installing the package
bb mcp serve

# from the repository
python3 -m the_big_brother.mcp.server
```

### Claude Desktop / Claude Code

Add this to your MCP configuration:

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

If the package is not installed:

```json
{
  "mcpServers": {
    "the-big-brother": {
      "command": "python3",
      "args": ["-m", "the_big_brother.mcp.server"],
      "cwd": "/absolute/path/to/TheBigBrother"
    }
  }
}
```

### Cursor

Use the same JSON under **Settings → MCP → Add server**.

### Ollama / other clients

Any MCP-compatible client can spawn the stdio command above. No cloud model is
required; the tool execution is local.

## HTTP

```bash
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl"}}}'
```

Then:

```bash
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

```bash
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"domain_investigation","arguments":{"target":"example.com"}}}'
```

## Tool shape

Every tool exposes:

- `name` — the registry id (e.g. `dns_intel`)
- `description` — pack, mode, auth and authorization notes
- `inputSchema` — JSON Schema generated from the tool spec
- `annotations` — read-only / open-world hints

`tools/call` returns:

```json
{
  "content": [{"type": "text", "text": "{…full envelope…}"}],
  "structuredContent": {"status": "success", "risk": {}, "findings": []},
  "isError": false
}
```

## Authorization

Active and person-targeting tools require `authorized=true` in the arguments.
The stdio server only allows active tools when started with `--allow-active`:

```bash
bb mcp serve --allow-active
```

Then the client must still pass:

```json
{"name": "exposed_files", "arguments": {"target": "https://example.com", "authorized": true}}
```

Only do this on assets you own or have written permission to test.

## Example prompts

- "List the available OSINT tools."
- "Run `domain_investigation` on `example.com` and summarize the top risks."
- "Audit this JWT: `<token>`."
- "Run `github_identity` on `octocat` and list any sensitive repositories."
- "Create a case called ACME Q4 and add the next run to it."

## Troubleshooting

| Symptom | Fix |
|---|---|
| Client says server exited | Run `python3 -m the_big_brother.mcp.server` manually and check stderr |
| No tools listed | Ensure the package is importable; run `bb version` |
| Active tool blocked | Start with `--allow-active` and pass `authorized=true` |
| HTTP 401 | Set `X-API-Key` when `BB_REQUIRE_AUTH=true` |
| HTTP 429 | Wait for `Retry-After` or raise `BB_RATE_LIMIT` |
