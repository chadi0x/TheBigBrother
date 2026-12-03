# Comparisons

The Big Brother is not the right tool for every job. This page is deliberately
honest about where it fits and where another project is a better choice.

## At a glance

| Capability | The Big Brother | SpiderFoot | theHarvester | Sherlock / Maigret | Amass / Subfinder | Maltego | OpenOSINT / osint-mcp |
|---|---|---|---|---|---|---|---|
| Keyless default | **Yes, 100+ tools** | Partial | Partial | Yes | Partial | No | Partial |
| Web console | **Yes (React + classic)** | Basic | No | No | No | Yes | Basic |
| CLI | **Yes** | Yes | Yes | Yes | Yes | No | Yes |
| MCP / agent-native | **Yes, first-class** | No | No | No | No | No | Yes |
| Cases + evidence graph | **Yes** | Partial | No | Dossier | Graph | Yes | Partial |
| Attack-surface scorecard | **Yes** | Partial | No | No | No | No | No |
| Watchlists + diffs | **Yes** | Yes | No | No | No | Partial | No |
| Reports (STIX/MISP/PDF) | **Yes** | Partial | No | Dossier | No | Yes | Reports |
| File forensics | **Yes (PE/ELF/PDF/Office/YARA)** | Partial | No | No | No | No | No |
| Self-hosted, MIT | **Yes** | Yes (MIT) | Yes (GPL) | Yes (MIT) | Yes | No | Yes |

## When to use something else

### SpiderFoot

**Use SpiderFoot if:** you want a 200-module firehose and do not mind a dated UI
and many keyed modules.

**Use The Big Brother if:** you want a keyless daily driver with a modern
console, evidence graph, watchlists, reports, and MCP.

### theHarvester

**Use theHarvester if:** you only need email, host and subdomain harvesting from
a long list of passive sources, and you live in a terminal.

**Use The Big Brother if:** you want theHarvester-style discovery plus DNS,
email auth, HTTP posture, cloud exposure, AppSec, threat intel and case
management in one place.

### Sherlock / Maigret

**Use Sherlock or Maigret if:** you only need username enumeration and want the
largest site catalogs.

**Use The Big Brother if:** you want username enumeration as one input to a
broader case, with breach, email, GitHub, phone and graph correlation.

### Amass / Subfinder

**Use Amass or Subfinder if:** deep subdomain enumeration is the whole job and
you are comfortable with Go tooling and active DNS.

**Use The Big Brother if:** you want subdomain discovery alongside certificate,
HTTP, takeover, cloud and email posture, with a single result envelope.

### Maltego

**Use Maltego if:** link analysis is your primary workflow, you need its
commercial transforms, and you have a budget.

**Use The Big Brother if:** you want a self-hosted, code-first platform with
keyless tools, MCP, and reproducible reports.

### OpenOSINT / osint-mcp

**Use them if:** you want a small tool wrapper for a specific agent workflow.

**Use The Big Brother if:** you want a broader registry, a web console, cases,
watchlists, reports and file forensics, while still getting MCP.

## What The Big Brother does differently

1. **Keyless-first.** The core workflows do not require an API key. Optional
   keys add coverage, not basic access.
2. **One contract everywhere.** The same tool runs in the CLI, REST API, MCP,
   and both consoles.
3. **Evidence over adjectives.** Results carry risk, findings, sources and raw
   data. Failures are `degraded`, not fake-clean.
4. **Agent-native.** The MCP server exposes every tool with a JSON Schema.
5. **Self-hosted and local.** SQLite, no telemetry, no cloud account.
6. **Authorized-use gates.** Active and person-targeting tools require an
   explicit `authorized=true`.
