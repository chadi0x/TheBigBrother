# Contributing to The Big Brother

Thanks for considering a contribution. The project is a keyless-first OSINT
platform with a typed tool runtime, a CLI, an MCP server, a REST API and a web
console. The fastest way to help is to add a well-tested tool or fix a broken
upstream source.

---

## 1. Development setup

```bash
git clone https://github.com/chadi0x/TheBigBrother.git
cd TheBigBrother
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

For the full app (legacy console + Playwright modules):

```bash
python -m pip install -r requirements.txt
playwright install chromium
python -m uvicorn the_big_brother.gui.main:app --reload
```

The VX.2 console is at `http://localhost:8000/v2/`; the legacy console is at `/`.

## 2. Useful commands

```bash
python -m pytest -q
python -m ruff check the_big_brother/core the_big_brother/cli the_big_brother/mcp the_big_brother/api the_big_brother/tools tests/test_core.py
python -m compileall -q the_big_brother
node --check the_big_brother/gui/static/v2/app.js
python -m the_big_brother.cli.main tools list
python -m the_big_brother.cli.main run domain_investigation example.com
```

## 3. Adding a tool

A tool is a small object with a `ToolSpec` and an async `run()`:

```python
from the_big_brother.core.context import ToolContext
from the_big_brother.core.models import InputField, ResultEnvelope, ToolSpec, make_risk
from the_big_brother.core.registry import registry

class MyTool:
    spec = ToolSpec(
        id="my_tool",
        name="My Tool",
        pack="network",
        description="One sentence that explains the value.",
        inputs=[InputField("target", "DOMAIN", "example.com")],
        mode="passive",            # passive | active | local
        auth="none",               # none | byok | account
        tags=["dns", "keyless"],
        sample="example.com",
        sources=["Source name"],
    )

    async def run(self, ctx: ToolContext, params: dict) -> ResultEnvelope:
        target = str(params["target"])
        response = ctx.http.get(f"https://example.com/{target}")
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(10),
            summary=f"HTTP {response.status}",
            data={"status": response.status},
        )

registry.register(MyTool())
```

Then import the module in `the_big_brother/core/bootstrap.py` and call its
`register_tool()` (or rely on the module-level registration).

### Tool checklist

- [ ] `spec.id` is unique, lower-case and snake_case.
- [ ] `mode` is honest: `active` if it touches the target, `local` if no network.
- [ ] `requires_authorization=True` for active or person-targeting tools.
- [ ] HTTP goes through `ctx.http`, never `urllib`/`requests` directly.
- [ ] Upstream failures return `degraded` or `error`, never a fake clean result.
- [ ] Secrets and personal data are redacted from logs and output.
- [ ] At least 3 tests, including a failure path and a mocked HTTP response.
- [ ] A source entry in `the_big_brother/resources/sources.json`.
- [ ] The tool works in the CLI, API v2 and MCP automatically (no extra code).

## 4. Adding a legacy adapter

If a VX.1 module already exists and takes a single target string, add it to
`LEGACY_MODULES` in `the_big_brother/core/legacy_adapters.py`. The adapter
imports the module lazily and translates its result into the VX.2 envelope.
Mark it `mode="active"` and `requires_authorization=True` when it probes the
target.

## 5. Tests

- Put unit tests in `tests/`.
- Use `unittest` or pytest style; both run in CI.
- Mock HTTP with the `FakeHTTP` pattern in `tests/test_core.py`.
- No live network in CI. Record or synthesise fixtures instead.
- Keep the suite fast (currently ~1 second).

## 6. Pull requests

- Keep changes focused; one tool or one fix per PR.
- Update `CHANGELOG.md` for user-visible changes.
- Run the full check suite before opening the PR.
- Describe the problem, the change, and how you tested it.
- Be kind in review; assume good intent.

## 7. Good first issues

Look for the `good first issue` label. Good candidates:

- add a new keyless tool with tests;
- add parser fixtures for a provider;
- improve a docs recipe;
- add a report format (MISP, PDF, SARIF);
- improve the VX.2 console accessibility.

## 8. Responsible use

Only test systems you own or have explicit written permission to assess. Do
not submit tools whose primary purpose is unauthorised access, credential
theft, or harassment.
