# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `11.x` (VX.2 alpha) | ✅ |
| `10.x` (VX.1 Sovereign) | ✅ security fixes |
| `< 10.0` | ❌ |

## Scope

In scope:

- the FastAPI application and its API v2 surface;
- the CLI (`bb`), MCP server, SDK and web console;
- the tool runtime (SSRF guard, authorization gates, secret handling);
- packaging, Docker images and CI workflows.

Out of scope:

- vulnerabilities in third-party data providers or their APIs;
- findings produced by the OSINT engines (these are data, not code defects);
- issues that require a target owner's credentials or unauthorised access;
- denial-of-service through deliberately abusive scan volumes on a deployment
  the reporter does not own.

## Reporting a vulnerability

Please **do not open a public issue** for a security defect.

1. Email `chadi0x@protonmail.com` with a clear subject such as
   `[SECURITY] The Big Brother — <short title>`.
2. Include the affected version/commit, reproduction steps, impact, and a
   minimal proof of concept.
3. Do not include real credentials, personal data, or third-party targets.
4. Expect an initial acknowledgement within 48 hours and a remediation plan
   within 7 days for confirmed issues.

We will credit reporters in the release notes unless you ask to remain
anonymous.

## Safe harbour

We support good-faith security research on the project itself. Do not use the
project to test systems you do not own or have written permission to assess.
The maintainers will not pursue legal action for research that stays within
this policy and avoids privacy violations, data destruction, and service
disruption.

## Operational safety

- Run the API with `BB_REQUIRE_AUTH=true` and `BB_API_KEYS` before exposing it
  beyond localhost.
- Keep `BB_ALLOW_ACTIVE=false` unless you explicitly need active MCP tools.
- Review `the_big_brother/resources/sources.json` before enabling new
  providers.
- The SSRF guard blocks private, loopback, link-local, multicast and
  cloud-metadata destinations by default. Do not disable it in production.
