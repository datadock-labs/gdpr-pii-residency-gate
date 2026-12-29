export const RULES = Object.freeze([
  {
    id: 'PII-001',
    family: 'log-leakage',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Multi-language PII/PHI variable logged without redaction',
    defaultSeverity: 'error',
    description:
      'Log sink writes an unredacted personal, health, payment, or credential field across JS/TS, Python, Go, Java, C#, Ruby, or PHP.',
    recommendation:
      'Remove personal/health fields from log calls or wrap them with an explicit redaction/hashing helper (maskEmail/redactPii/sha256).',
  },
  {
    id: 'PII-002',
    family: 'log-leakage',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Whole user/patient entity or raw HTTP request body logged',
    defaultSeverity: 'error',
    description:
      'Entire user, patient, or customer object or HTTP request payload is dumped directly into logs, risking unintended PII/PHI exposure.',
    recommendation:
      'Log only opaque identifiers (e.g. user.id, correlationId) or pass payloads through a strict allowlist serializer.',
  },
  {
    id: 'PII-003',
    family: 'dto-redaction',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Unmasked DTO, ORM, GraphQL, or SQL sensitive field serialization',
    defaultSeverity: 'warning',
    description:
      'DTO/ORM model, GraphQL type, or SQL SELECT * query on a personal-data table exposes sensitive PII/PHI fields without exclusion or redaction annotations.',
    recommendation:
      'Use explicit SQL column projections, exclude/mask DTO fields (@JsonIgnore, json:"-", writeOnly, select: false), and guard GraphQL PII fields.',
  },
  {
    id: 'PII-004',
    family: 'fixture-exposure',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Hardcoded real-format payment card, IBAN, SSN, or personal email',
    defaultSeverity: 'error',
    description:
      'Hardcoded Luhn-valid payment card PAN, ISO 13616 mod-97 valid IBAN, US SSN, or non-example personal email/phone detected in source or test fixtures. All matched values are masked as [REDACTED].',
    recommendation:
      'Replace real-format personal data with RFC 2606 example domains (@example.com), NANPA fiction numbers (555-01xx), or synthetic runtime generators.',
  },
  {
    id: 'PII-005',
    family: 'data-residency',
    frameworks: ['GDPR'],
    title: 'Non-EU/EEA cloud region configured (GDPR Chapter V)',
    defaultSeverity: 'warning',
    description:
      'Infrastructure, Kubernetes, environment, or cloud SDK configuration targets a non-EU/EEA cloud region (flagged as warning by default; escalated to error when require-eu-residency is true).',
    recommendation:
      'Deploy personal-data workloads in an approved EU/EEA region (e.g. eu-central-1, eu-west-1, europe-west3, westeurope) or explicitly whitelist approved regions with SCC documentation.',
  },
  {
    id: 'PII-006',
    family: 'encryption-transport',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Unencrypted PII storage, plaintext HTTP export, or browser Web Storage',
    defaultSeverity: 'error',
    description:
      'Storage encryption at rest is disabled or missing on personal-data S3/GCS/RDS stores, an export/webhook uses plaintext HTTP, or PII/tokens are persisted in browser localStorage/sessionStorage.',
    recommendation:
      'Enable KMS/AES-256 encryption at rest on all personal-data buckets and databases, enforce HTTPS/TLS 1.2+, and use HttpOnly/Secure cookies instead of Web Storage.',
  },
  {
    id: 'PII-007',
    family: 'storage-retention',
    frameworks: ['GDPR', 'SOC 2'],
    title: 'Missing retention or TTL policy on personal-data tables, buckets, or log groups',
    defaultSeverity: 'warning',
    description:
      'CloudWatch log group, S3/GCS bucket, DynamoDB table, or SQL personal/audit table lacks an explicit retention or TTL expiration policy (GDPR Art. 5(1)(e)).',
    recommendation:
      'Configure bounded retention (retention_in_days, lifecycle_rule expiration, DynamoDB ttl, or scheduled purge policy) matching your retention schedule.',
  },
  {
    id: 'PII-008',
    family: 'url-leakage',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Raw PII/PHI passed in URL query string',
    defaultSeverity: 'error',
    description:
      'Personal or health identifiers are transmitted in URL query string parameters, exposing them to proxy access logs, Referer headers, and browser history.',
    recommendation:
      'Send PII/PHI inside an encrypted HTTPS POST/PUT body or use an opaque short-lived lookup token instead of query parameters.',
  },
  {
    id: 'PII-009',
    family: 'log-sanitizer',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Missing [REDACTED] log sanitizer or redaction middleware on logger setup',
    defaultSeverity: 'warning',
    description:
      'Structured logger initialization lacks redaction/censoring paths or a [REDACTED] log sanitizer hook.',
    recommendation:
      'Configure logger redaction paths (e.g. pino redact with censor "[REDACTED]", winston format redactor, or structlog PII processor).',
  },
  {
    id: 'PII-010',
    family: 'ai-egress',
    frameworks: ['GDPR', 'HIPAA', 'SOC 2'],
    title: 'Unmasked PII/PHI sent to external LLM/AI SDK prompt',
    defaultSeverity: 'error',
    description:
      'Personal or health fields are passed into an external LLM/AI SDK invocation without an explicit redaction or anonymization step.',
    recommendation:
      'Mask, tokenize, or pseudonymize PII/PHI prior to prompt assembly and verify DPA/BAA/zero-retention controls.',
  },
  {
    id: 'PII-011',
    family: 'access-control',
    frameworks: ['SOC 2', 'GDPR', 'HIPAA'],
    title: 'Public or wildcard ACL on personal-data storage or database',
    defaultSeverity: 'error',
    description:
      'Storage bucket, database instance, or IAM policy grants public or wildcard access to resources handling personal or health data.',
    recommendation:
      'Restrict bucket ACLs to private with public-access blocks enabled and limit database ingress strictly to private VPC CIDR blocks.',
  },
  {
    id: 'PII-012',
    family: 'consent-governance',
    frameworks: ['GDPR'],
    title: 'Third-party analytics or session-replay SDK without GDPR consent gate',
    defaultSeverity: 'warning',
    description:
      'Behavioral analytics or session-replay SDK is initialized without an explicit user consent verification check (GDPR Art. 6/7).',
    recommendation:
      'Gate analytics and replay initialization behind verified opt-in user consent (CMP/TCF flag).',
  },
  {
    id: 'PII-013',
    family: 'session-error',
    frameworks: ['SOC 2', 'GDPR'],
    title: 'Insecure session cookie flags or raw exception stack trace exposure',
    defaultSeverity: 'warning',
    description:
      'HTTP cookie omits Secure, HttpOnly, or SameSite attributes, or raw exception stack traces are returned directly to HTTP clients.',
    recommendation:
      'Set Secure, HttpOnly, and SameSite on all session cookies and return generic correlation-ID errors rather than raw stack traces.',
  },
  {
    id: 'PII-014',
    family: 'data-governance',
    frameworks: ['GDPR', 'SOC 2'],
    title: 'Missing GDPR lawful-basis, data-classification, or erasure hook',
    defaultSeverity: 'warning',
    description:
      'Personal-data model, SQL table, or service manifest lacks data-classification/lawful-basis metadata or a deletion/anonymization hook (GDPR Art. 6/17).',
    recommendation:
      'Document data classification and GDPR lawful basis on personal-data models/manifests and implement a right-to-erasure/anonymization hook.',
  },
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));
