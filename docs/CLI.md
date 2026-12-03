# CLI Reference

The `bb` CLI runs the same VX.2 registry as the API, web console and MCP server.

## Run it

```bash
# without installing the package
python3 -m the_big_brother.cli.main <command>

# after pip install / Docker
bb <command>
```

## Commands

### `bb version`

Show the product, core version, legacy version and registry stats.

```bash
bb version
bb version --json
```

### `bb packs`

List packs and tool counts.

### `bb tools list`

```bash
bb tools list
bb tools list --pack network
bb tools list --mode passive
bb tools list --json
```

### `bb tools show <tool-id>`

Show the spec, inputs, sources and a sample command.

```bash
bb tools show domain_investigation
```

### `bb run <tool-id> [target]`

Run one tool. Extra inputs use `--param KEY=VALUE`.

```bash
bb run dns_intel example.com
bb run email_pattern_guess "John Doe" --param domain=example.com
bb run github_identity octocat --param deep=true
bb run chain_tracer 0x... --param coin=eth
bb run exposed_files https://example.com --authorized
bb run domain_investigation example.com --json
```

- `--authorized` is required for active or person-targeting tools.
- `--file path` reads a file as base64 and passes it as the tool target (used by `binary_triage`, `pdf_forensics`).
- `--json` prints the full envelope.
- Exit codes: `0` success, `2` error/authorization, `130` interrupted.

### `bb cases`

```bash
bb cases create "ACME Q4" --target acme.com
bb cases list
bb cases show <case-id>
bb cases graph <case-id>
bb cases note <case-id> "reviewed the DMARC gap"
bb cases report <case-id> --format md
bb cases report <case-id> --format html -o report.html
bb cases report <case-id> --format stix -o report.stix.json
```

Report formats: `md`, `html`, `json`, `csv`, `stix`, `misp`, `pdf`.

Attach a run to a case:

```bash
bb run dns_intel acme.com --case <case-id>
```

### `bb watch`

```bash
bb watch create "ACME DNS" --tool dns_intel --target acme.com \
  --interval 21600 --channel https://hooks.slack.com/services/...
bb watch list
bb watch show <watch-id>
bb watch run <watch-id>
bb watch history <watch-id>
bb watch daemon --once
bb watch daemon --poll 60
bb watch delete <watch-id>
```

Webhook channels receive a JSON payload only when a change is detected after
the baseline snapshot.

### `bb sources`

```bash
bb sources
bb sources health
bb sources --auth none
bb sources --json
```

### `bb mcp serve`

Serve MCP over stdio.

```bash
bb mcp serve
bb mcp serve --allow-active
```

### `bb serve`

Run the FastAPI app (requires the server dependencies).

```bash
bb serve --host 0.0.0.0 --port 8000
```

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `BB_DATABASE_PATH` | `data/bb.db` | SQLite case database |
| `BB_ENV` | `development` | `production` enables prod posture |
| `BB_REQUIRE_AUTH` | `false` | Require `X-API-Key` on API v2 |
| `BB_API_KEYS` | empty | Comma-separated valid keys |
| `BB_RATE_LIMIT` | `120` | Requests/minute per key/IP |
| `BB_CORS_ORIGINS` | `*` | Comma-separated allowed origins |
| `BB_ALLOW_ACTIVE` | `false` | Allow active MCP tools |
| `BB_MAX_SCAN_SECONDS` | `180` | Scan budget |

## Output and piping

`--json` is machine-readable and stable. Use it with `jq`:

```bash
bb run dns_intel example.com --json | jq '.findings[] | {severity, title}'
bb cases graph <case-id> --json | jq '.node_count, .edge_count'
```

The human output is intentionally compact: status, risk, grade, summary,
top findings, sources and data keys.
