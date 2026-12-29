# GDPR / HIPAA / SOC 2 PII & EU Residency Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that blocks **PII/PHI log leaks, unmasked DTO/ORM/GraphQL/SQL serialization, hardcoded Luhn cards/IBANs/SSNs, GDPR Chapter V non-EU cloud regions, unencrypted storage, and missing retention/TTL policies** before merge.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero outbound network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **Strict `[REDACTED]` safety-net masking** — matched payment cards, IBANs, SSNs, personal emails, phones, and query values are never echoed in findings, SARIF, CSV, JSON, Markdown, or CI annotations
- **14 deterministic rules (`PII-001`..`PII-014`)** across JS/TS, Python, Java, Kotlin, Go, C#, Ruby, PHP, Terraform, Kubernetes YAML, SQL, GraphQL, `.env`, and JSON
- **Deterministic outputs:** SARIF 2.1.0, SHA-256 PII & EU Residency Compliance Inventory JSON, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (CWE-1236 protected)

## GitHub Action Usage (`node24`)

```yaml
name: GDPR / HIPAA / SOC 2 PII Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  pii-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/gdpr-pii-residency-gate@v1
        with:
          path: .
          require-eu-residency: "true"
          fail-on: error
          inventory-file: pii-inventory.json
          sarif-file: gdpr-pii.sarif
          csv-file: gdpr-pii.csv
          json-file: gdpr-pii.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gdpr-pii.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `require-eu-residency` | `false` | Escalate GDPR Chapter V non-EU regions (`PII-005`) from warning to error. |
| `allowed-regions` | `""` | Comma-separated cloud regions explicitly permitted by policy. |
| `allow-example-fixtures` | `true` | Allow RFC 2606 `@example.com` and NANPA `555-01xx` test fixtures. |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `PII-007,PII-009`). |
| `inventory-file` | `""` | Output path for deterministic SHA-256 PII & EU Residency Compliance Inventory JSON. |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `residency-violations` | Count of GDPR Chapter V non-EU region findings (`PII-005`). |
| `pii-leaks` | Count of PII/PHI leakage findings (`PII-001`, `PII-002`, `PII-004`, `PII-008`, `PII-010`). |
| `inventory-file` | Written PII & EU Residency Compliance Inventory path, if requested. |
| `sarif-file` | Written SARIF 2.1.0 report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repo with EU data residency enforced and SARIF + Compliance Inventory output
node bin/cli.mjs scan . --require-eu-residency --inventory-file pii-inventory.json --sarif gdpr-pii.sarif

# Strict mode with SHA-256 JSON envelope to stdout
node bin/cli.mjs scan ./src --strict --json

# List all 14 deterministic rules as JSON
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`PII-001`..`PII-014`)

| Rule ID | Family | Default Severity | Frameworks | Description |
| --- | --- | --- | --- | --- |
| `PII-001` | `log-leakage` | `error` | GDPR, HIPAA, SOC 2 | Multi-language PII/PHI variable logged without redaction. |
| `PII-002` | `log-leakage` | `error` | GDPR, HIPAA, SOC 2 | Whole user/patient entity or raw HTTP request body logged. |
| `PII-003` | `dto-redaction` | `warning` | GDPR, HIPAA, SOC 2 | Unmasked DTO/ORM/GraphQL sensitive field or SQL `SELECT *` on personal-data tables. |
| `PII-004` | `fixture-exposure` | `error` | GDPR, HIPAA, SOC 2 | Hardcoded Luhn-valid payment card, ISO 13616 mod-97 IBAN, US SSN, or real personal email (`[REDACTED]`). |
| `PII-005` | `data-residency` | `warning` (`error` when `require-eu-residency: true`) | GDPR | GDPR Chapter V non-EU/EEA cloud region in Terraform, Kubernetes, env, YAML/JSON, or SDK configs. |
| `PII-006` | `encryption-transport` | `error` | GDPR, HIPAA, SOC 2 | Unencrypted PII storage (S3/GCS/RDS), plaintext HTTP export, or browser Web Storage PII/tokens. |
| `PII-007` | `storage-retention` | `warning` | GDPR, SOC 2 | Missing retention/TTL policy on personal-data tables, buckets, or CloudWatch log groups. |
| `PII-008` | `url-leakage` | `error` | GDPR, HIPAA, SOC 2 | Raw PII/PHI passed in URL query strings (`[REDACTED]`). |
| `PII-009` | `log-sanitizer` | `warning` | GDPR, HIPAA, SOC 2 | Missing `[REDACTED]` log sanitizer or redaction middleware on structured logger initialization. |
| `PII-010` | `ai-egress` | `error` | GDPR, HIPAA, SOC 2 | Unmasked PII/PHI sent to external LLM/AI SDK prompts. |
| `PII-011` | `access-control` | `error` | SOC 2, GDPR, HIPAA | Public or wildcard ACL/ingress on personal-data storage or database. |
| `PII-012` | `consent-governance` | `warning` | GDPR | Third-party analytics/session-replay SDK initialized without GDPR consent gate. |
| `PII-013` | `session-error` | `warning` | SOC 2, GDPR | Insecure session cookie flags or raw exception stack trace returned to HTTP clients. |
| `PII-014` | `data-governance` | `warning` | GDPR, SOC 2 | Missing GDPR lawful-basis, data-classification, or erasure hook (`deleteUser`/`anonymize`/`deleted_at`). |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, zero telemetry, and guaranteed `[REDACTED]` masking of all detected PII values. Read the privacy policy at [https://datadock-labs.github.io/privacy/github-gdpr-pii-residency-gate.html](https://datadock-labs.github.io/privacy/github-gdpr-pii-residency-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
