# Benchmarks & Verification

These are reproducibility notes, not a vendor benchmark. Numbers depend on the
machine, network, and upstream providers. Run the commands yourself.

## Environment

- macOS (Apple Silicon), Docker Desktop
- Python 3.9 for core tests / Python 3.10 in the container
- Node 26 for the React console
- Test target: `example.com` where a real network target is needed

## Registry

```bash
python3 -m the_big_brother.cli.main version --json
```

```text
core_version: 11.0.0a1
tools: 158 total, 16 packs, 157 keyless, 23 active, 25 local
```

MCP exposes the same registry:

```bash
curl -X POST http://localhost:8000/api/v2/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Observed: **158 tools**.

## Tests

```bash
python3 -m pytest -q
```

Observed: **176 tests** in ~1 second on a warm machine, with no live network
calls (HTTP is mocked).

```bash
python3 -m ruff check the_big_brother/core the_big_brother/cli \
  the_big_brother/mcp the_big_brother/api the_big_brother/tools \
  tests/test_core.py
```

Observed: clean.

## Domain investigation

```bash
bb run domain_investigation example.com
```

On the test machine, against `example.com` from the Docker container:

- 5/5 steps succeeded (DNS, email auth, subdomains, security.txt, HTTP)
- ~5 seconds wall clock
- 15 findings, 5 entities, 9 sources
- risk score 100 (driven by the HTTP posture sub-result)

This is a live-network number and will vary. A slow `crt.sh` or `security.txt`
fetch can increase it.

## React console

Headless Chromium against `/` in the Docker image:

- title: `The Big Brother VX.3`
- 101 tool cards rendered
- search/filter works
- `entity_extract` and `domain_investigation` run from the UI
- **zero console errors**

## File forensics

Small synthetic fixtures:

| Tool | Fixture | Observed |
|---|---|---|
| `binary_triage` | synthetic ELF + suspicious strings | type ELF, risk 65, `powershell` flagged |
| `pe_analysis` | minimal AMD64 PE with W+X `.text` | risk 57, one section |
| `elf_analysis` | minimal ELF with executable stack | risk 100, `executable_stack=True` |
| `pdf_forensics` | synthetic PDF with JS + OpenAction | risk 60 |
| `office_forensics` | docm-like zip with macros, external template, embedded exe | risk 100 |
| `archive_inspector` | zip with traversal, exe, 1026× compression ratio | risk 100 |
| `yara_scan` | PowerShell marker | `Suspicious_PowerShell`, risk 70 |

## Reports

```bash
bb cases report <case-id> --format pdf -o report.pdf
```

Observed: valid `%PDF`, ~3.3 KB for a one-run case.

Other formats: `md`, `html`, `json`, `csv`, `stix`, `misp`.

## Docker

```bash
docker build -t the-big-brother:vx2-alpha .
docker run -d --name bb -p 8000:8000 \
  -e BB_DATABASE_PATH=/app/data/bb.db \
  the-big-brother:vx2-alpha
```

Observed:

- image builds with the Node console stage and Python/Playwright stage
- container healthy; `/api/v2/health` returns 200
- `/` returns 200; `/v2/` and `/v3/` redirect to `/`
- non-root user, persistent `/app/data` volume

## What is not benchmarked

- Comparative accuracy or coverage against other OSINT tools. We do not claim a
  head-to-head win without a reproducible methodology.
- Upstream source reliability over time. The platform reports `degraded` when a
  source fails rather than hiding it.
- Large-scale concurrency. Default limits are conservative; tune per deployment.

## Reproduce

```bash
python3 -m pytest -q
python3 -m the_big_brother.cli.main version --json
docker compose up --build -d
open http://localhost:8000/
```
