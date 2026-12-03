# API v2 Reference

The VX.2 router is mounted at `/api/v2` alongside the legacy VX.1 API.
Interactive OpenAPI docs are available at `/docs` when the app is running.

## Authentication

Local installs need no key. For a network deployment:

```bash
export BB_REQUIRE_AUTH=true
export BB_API_KEYS="key-one,key-two"
```

Send the key as:

```http
X-API-Key: key-one
```

Health is always public so Docker/Kubernetes probes work without a key.
Per-client rate limiting defaults to 120 requests/minute (`BB_RATE_LIMIT`).

## Response envelope

Every tool returns the same shape (VX.1 aliases included for compatibility):

```json
{
  "status": "success",
  "tool": "dns_intel",
  "target": "example.com",
  "generated_at": "2026-12-02T00:00:00Z",
  "elapsed_ms": 812,
  "risk": {"score": 23, "tier": "GUARDED", "grade": "B", "contributors": [], "confidence": 0.8},
  "risk_score": 23,
  "grade": "B",
  "summary": "…",
  "findings": [],
  "iocs": [],
  "entities": [],
  "evidence": [],
  "sources": [],
  "data": {},
  "notes": [],
  "error": null,
  "schema_version": "2.0"
}
```

`status` is `success`, `degraded` or `error`. A degraded result means an
upstream source failed; it is never reported as a clean result.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v2/health` | Liveness, tool stats, runtime counters |
| GET | `/api/v2/packs` | Packs and counts |
| GET | `/api/v2/tools` | Registry (`?pack=`, `?mode=`) |
| GET | `/api/v2/tools/{id}` | Tool spec |
| GET | `/api/v2/tools/{id}/schema` | JSON Schema for inputs |
| POST | `/api/v2/tools/{id}/run` | Run one tool |
| POST | `/api/v2/scans` | Reserved for DAG scans |
| GET | `/api/v2/cases` | List cases |
| POST | `/api/v2/cases` | Create a case |
| GET | `/api/v2/cases/{id}` | Case + notes |
| DELETE | `/api/v2/cases/{id}` | Delete a case |
| GET | `/api/v2/cases/{id}/runs` | Runs in a case |
| GET | `/api/v2/cases/{id}/graph` | Evidence graph |
| GET | `/api/v2/cases/{id}/notes` | Notes |
| POST | `/api/v2/cases/{id}/notes` | Add a note |
| GET | `/api/v2/cases/{id}/report` | `?format=md|html|json|csv|stix|misp|pdf` |
| GET | `/api/v2/watchlists` | List watchlists |
| POST | `/api/v2/watchlists` | Create a watchlist |
| GET | `/api/v2/watchlists/due` | Due watchlists |
| POST | `/api/v2/watchlists/run-due` | Run due watchlists |
| GET | `/api/v2/watchlists/{id}` | Watchlist |
| PATCH | `/api/v2/watchlists/{id}` | Update |
| DELETE | `/api/v2/watchlists/{id}` | Delete |
| POST | `/api/v2/watchlists/{id}/run` | Run now |
| GET | `/api/v2/watchlists/{id}/history` | Snapshots + diffs |
| GET | `/api/v2/sources` | Source registry |
| GET | `/api/v2/sources/health` | Source registry + runtime |
| GET | `/api/v2/mcp` | MCP HTTP info |
| POST | `/api/v2/mcp` | MCP JSON-RPC |

## Examples

### Run a tool

```bash
curl -X POST http://localhost:8000/api/v2/tools/dns_intel/run \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com"}'
```

With a case:

```bash
curl -X POST http://localhost:8000/api/v2/tools/dns_intel/run \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com","case_id":"case_..."}'
```

Active tool:

```bash
curl -X POST http://localhost:8000/api/v2/tools/exposed_files/run \
  -H 'Content-Type: application/json' \
  -d '{"target":"https://example.com","authorized":true}'
```

File-based tools (`binary_triage`, `pdf_forensics`) accept the file as a
base64 string in `target`, with an optional `filename`:

```bash
B64=$(base64 < sample.bin | tr -d '\n')
curl -X POST http://localhost:8000/api/v2/tools/binary_triage/run \
  -H 'Content-Type: application/json' \
  -d "{\"target\":\"$B64\",\"filename\":\"sample.bin\"}"
```

### Cases

```bash
curl -X POST http://localhost:8000/api/v2/cases \
  -H 'Content-Type: application/json' \
  -d '{"name":"ACME Q4","target":"acme.com"}'

curl http://localhost:8000/api/v2/cases
curl http://localhost:8000/api/v2/cases/case_.../graph
curl -O 'http://localhost:8000/api/v2/cases/case_.../report?format=md'
```

### Watchlists

```bash
curl -X POST http://localhost:8000/api/v2/watchlists \
  -H 'Content-Type: application/json' \
  -d '{"name":"ACME DNS","target":"acme.com","tool":"dns_intel","interval_seconds":21600}'

curl -X POST http://localhost:8000/api/v2/watchlists/watch_.../run
curl http://localhost:8000/api/v2/watchlists/watch_.../history
```

### MCP over HTTP

```bash
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Errors

| Status | Meaning |
|---|---|
| `401` | Missing/invalid `X-API-Key` when auth is enabled |
| `404` | Unknown tool, case, watchlist or source |
| `422` | Invalid input or report format |
| `429` | Rate limit exceeded (see `Retry-After`) |
| `503` | Auth enabled but no keys configured |

Tool-level failures still return HTTP 200 with `status: "error"` or
`"degraded"`, so clients can render a consistent envelope.
