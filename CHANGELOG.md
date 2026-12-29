# Changelog

## 1.0.0 — 2026-12-29
- Initial release of **GDPR / HIPAA / SOC 2 PII & EU Residency Gate** (`M52`).
- Added 14 deterministic rules (`PII-001`..`PII-014`) covering multi-language PII/PHI logging, DTO/ORM/GraphQL/SQL exposure, Luhn/IBAN/SSN/email fixtures, GDPR Chapter V non-EU cloud regions, storage encryption, retention/TTL policies, URL query leakage, and log sanitizer enforcement.
- Added safety-net `[REDACTED]` output sanitizer, deterministic SHA-256 Compliance Inventory JSON (`formatPiiInventory`), SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON envelope, and Markdown summary.
- Zero runtime/dev dependencies and zero outbound network egress on Node 24.
