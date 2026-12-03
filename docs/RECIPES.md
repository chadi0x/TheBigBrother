# Recipes

Practical workflows with the CLI, API, or MCP. Use only on assets you own or
have written permission to assess.

## 1. Full passive domain audit

```bash
bb run domain_investigation example.com
```

Runs DNS, email authentication, subdomains, security.txt and HTTP posture in
parallel and merges the findings into one envelope.

```bash
bb run domain_investigation example.com --json > domain.json
```

## 2. Email security posture

```bash
bb run email_auth_audit example.com
```

Checks SPF, DMARC, DKIM selectors, MTA-STS, BIMI, CAA, MX and NS.

## 3. Authorized person investigation

```bash
bb run person_investigation analyst@example.com --authorized
```

Detects email/username/phone, runs the relevant public-source tools, and merges
the result. Person-targeting tools require authorization.

## 4. Cloud storage exposure

```bash
bb run s3_bucket_audit my-bucket
bb run gcs_bucket_audit my-bucket
bb run azure_blob_audit myaccount/mycontainer
bb run firebase_scan myapp
```

Checks public listing, ACLs/policies, uniform access, public access prevention
and Firebase surfaces.

## 5. AppSec / supply chain

```bash
bb run dependency_audit npm:lodash@4.17.20
bb run package_typosquat loadsh
bb run ci_cd_posture owner/repo
bb run dockerfile_audit "$(cat Dockerfile)"
bb run iac_scan "$(cat main.tf)"
bb run js_recon https://example.com
bb run openapi_audit https://example.com
bb run cors_csp_audit https://example.com
bb run oauth_oidc_audit https://accounts.example.com
```

## 6. Malware / document triage

```bash
bb run binary_triage --file sample.bin
bb run pe_analysis --file sample.exe
bb run elf_analysis --file sample.elf
bb run yara_scan --file sample.bin
bb run pdf_forensics --file document.pdf
bb run office_forensics --file macro.docm
bb run signature_scan --file sample.ps1
bb run archive_inspector --file attachment.zip
```

All file tools accept base64 through the API and a file picker in the unified dashboard at `/`.
Nothing is uploaded to a third party.

## 7. Threat intel on an IOC

```bash
bb run urlhaus_lookup http://evil.example/payload.exe
bb run threatfox_lookup 1.2.3.4
bb run urlscan_lookup example.com
bb run openphish_lookup https://evil.example/login
bb run cve_exploit_radar CVE-2024-3400
```

## 8. Case + report

```bash
CASE=$(bb cases create "ACME Q4" --target acme.com --json | jq -r .id)
bb run domain_investigation acme.com --case "$CASE"
bb cases graph "$CASE"
bb cases note "$CASE" "reviewed the DMARC gap"
bb cases report "$CASE" --format pdf -o acme.pdf
bb cases report "$CASE" --format stix -o acme.stix.json
```

## 9. Watchlist monitoring

```bash
bb watch create "ACME DNS" --tool dns_intel --target acme.com \
  --interval 21600 --channel https://hooks.slack.com/services/...
bb watch run <watch-id>
bb watch history <watch-id>
bb watch daemon --once
```

The first run is the baseline. Later runs alert only when the diff changes.

## 10. MCP agent workflow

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

Prompt examples:

- "Run `domain_investigation` on `example.com` and summarize the top risks."
- "Audit this JWT and explain the critical findings: `<token>`."
- "Create a case called ACME Q4 and add the next run to it."
- "Scan this file with YARA and tell me which rules matched."

## 11. Raw API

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

## 12. Docker with auth

```bash
export BB_API_KEYS="$(openssl rand -hex 32)"
docker compose -f docker-compose.prod.yml up --build -d
```

Then send `X-API-Key` from the CLI/console/agent.
