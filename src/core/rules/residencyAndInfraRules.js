import { DEFAULT_EU_REGIONS } from '../config.js';
import { redactPii } from '../redactor.js';
import {
  createFinding,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const INFRA_EXTS = new Set(['.tf', '.hcl', '.yml', '.yaml', '.json', '.properties', '.env', '.env.example', '.toml']);
const SDK_CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php']);

export const KNOWN_NON_EU_REGIONS = new Set([
  // AWS
  'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
  'ca-central-1', 'ca-west-1', 'sa-east-1',
  'ap-south-1', 'ap-south-2', 'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
  'ap-southeast-1', 'ap-southeast-2', 'ap-southeast-3', 'ap-southeast-4', 'ap-east-1',
  'me-south-1', 'me-central-1', 'af-south-1', 'il-central-1',
  'cn-north-1', 'cn-northwest-1', 'us-gov-east-1', 'us-gov-west-1',
  // GCP
  'us-central1', 'us-east1', 'us-east4', 'us-east5', 'us-south1',
  'us-west1', 'us-west2', 'us-west3', 'us-west4',
  'northamerica-northeast1', 'southamerica-east1',
  'asia-east1', 'asia-northeast1', 'asia-southeast1', 'asia-south1',
  'australia-southeast1', 'me-west1',
  // Azure
  'eastus', 'eastus2', 'westus', 'westus2', 'westus3',
  'centralus', 'northcentralus', 'southcentralus', 'westcentralus',
  'canadacentral', 'brazilsouth', 'southeastasia', 'eastasia',
  'japaneast', 'australiaeast', 'centralindia', 'southafricanorth', 'uaenorth',
]);

const EU_REGION_SET = new Set(DEFAULT_EU_REGIONS);

const EU_TAG_RE =
  /\b(?:data_?residency|residency|region_?policy|data_?zone)\s*["']?\s*[:=]\s*["']?(?:eu|eea|eu-only|europe)\b|\b(?:eu_?only|require_?eu_?residency|gdpr_?enabled|gdpr)\s*["']?\s*[:=]\s*(?:true|"true"|'true')|\bcompliance\s*["']?\s*[:=]\s*["']?(?:gdpr|eu|eu-gdpr)\b/i;

const REGION_ASSIGN_RE =
  /\b(?:aws_region|gcp_region|azure_region|region_name|region|location|AWS_REGION|AWS_DEFAULT_REGION|AZURE_LOCATION|GCP_REGION|cloud_region|bucket_location)\s*["']?\s*[:=]\s*["']?([a-z0-9-]+)["']?/i;

const UNENCRYPTED_FLAG_RE =
  /\b(?:encrypted|storage_encrypted|kms_encrypted|enable_https_traffic_only|https_only|ssl_enforcement_enabled|tls_enabled|in_transit_encryption|encryption_at_rest)\s*["']?\s*[:=]\s*(?:false|"false"|'false')\b|\bsse_algorithm\s*["']?\s*[:=]\s*["']?none["']?/i;

const HTTP_EXPORT_RE = /(https?:\/\/[^\s"'`<>]+)/gi;

const SAFE_HTTP_HOST_RE =
  /^http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)|(?:www\.)?w3\.org|schemas\.microsoft\.com|json-schema\.org|apache\.org|maven\.apache\.org|java\.sun\.com)/i;

const PUBLIC_ACL_RE =
  /\bacl\s*["']?\s*[:=]\s*["']?(public-read-write|public-read)["']?|\b(allUsers|allAuthenticatedUsers)\b|\bpublicly_accessible\s*["']?\s*[:=]\s*(?:true|"true"|'true')\b|\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*["']?\s*[:=]\s*(?:false|"false"|'false')\b/i;

const DB_PORT_RE = /\b(?:5432|3306|1433|1521|27017|6379|9200|5984)\b/;
const DB_CONTEXT_RE = /\b(?:db|database|rds|postgres|mysql|mssql|oracle|mongo|redis|elastic|sql|pii|patient|customer|user)\b/i;

const RETENTION_MARKER_RE =
  /\b(?:retention_in_days|lifecycle_rule|aws_s3_bucket_lifecycle_configuration|lifecycle\s*\{|expireAfterSeconds|ttl|retention_days|retention_policy|max_age_days|DELETE\s+FROM|PARTITION\s+BY)\b/i;

const MANIFEST_PII_MARKER_RE =
  /\b(?:personal_?data|pii|phi|patient_?data|customer_?data|health_?data)\b/i;

const MANIFEST_GOVERNANCE_RE =
  /\b(?:lawful_?basis|data_?residency|residency|dpia|retention_?days|data_?classification|gdpr_?basis)\b/i;

export function scanResidencyAndInfraRules(relPath, content, opts = {}) {
  const ext = getExtension(relPath);
  const lines = content.split('\n');
  const findings = [];
  const discoveredRegions = [];

  const isInfra = INFRA_EXTS.has(ext);
  const isSdkCode = SDK_CODE_EXTS.has(ext);
  const isSql = ext === '.sql';

  const fileHasEuTag = EU_TAG_RE.test(content);
  const enforceStrictEu = Boolean(opts.requireEuResidency) || fileHasEuTag;
  const allowedList =
    Array.isArray(opts.allowedRegions) && opts.allowedRegions.length > 0
      ? opts.allowedRegions.map((r) => String(r).trim().toLowerCase())
      : [...DEFAULT_EU_REGIONS];
  const allowedSet = new Set(allowedList);

  const fileHasLifecycleResource = /resource\s+"aws_s3_bucket_lifecycle_configuration"/.test(content);
  const fileHasBucketEncryptionResource = /resource\s+"aws_s3_bucket_server_side_encryption_configuration"/.test(content);
  const fileHasSqlRetention = RETENTION_MARKER_RE.test(content);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

    // PII-005: GDPR Chapter V non-EU cloud region (warning by default; error when require-eu-residency: true or EU residency tag present)
    if (isInfra || isSdkCode) {
      const regMatch = line.match(REGION_ASSIGN_RE);
      if (regMatch) {
        const region = regMatch[1].toLowerCase();
        if (EU_REGION_SET.has(region)) {
          discoveredRegions.push({ region, zone: 'EU/EEA', file: relPath, line: lineNo });
        } else if (KNOWN_NON_EU_REGIONS.has(region)) {
          discoveredRegions.push({ region, zone: 'NON-EU', file: relPath, line: lineNo });
          if (!allowedSet.has(region) && !parseInlineSuppression(lines, i, 'PII-005')) {
            findings.push(
              createFinding(RULE_MAP.get('PII-005'), {
                severity: enforceStrictEu ? 'error' : 'warning',
                file: relPath,
                line: lineNo,
                column: Math.max(1, (regMatch.index ?? 0) + 1),
                message: enforceStrictEu
                  ? `Non-EU cloud region '${region}' configured while EU data-residency policy is enforced (GDPR Chapter V).`
                  : `Non-EU cloud region '${region}' configured; review GDPR Chapter V transfer safeguards or enable require-eu-residency.`,
                evidence: redactPii(trimmed),
                metadata: { region, strictEu: enforceStrictEu },
              }),
            );
          }
        }
      }
    }

    // PII-006 & PII-007 (Terraform resources)
    if (ext === '.tf' || ext === '.hcl') {
      const logGroupMatch = line.match(/^\s*resource\s+"aws_cloudwatch_log_group"\s+"([^"]+)"/);
      if (logGroupMatch) {
        const block = lines.slice(i, Math.min(lines.length, i + 25)).join('\n');
        if (!/\bretention_in_days\s*=/.test(block) && !parseInlineSuppression(lines, i, 'PII-007')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-007'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `CloudWatch log group '${logGroupMatch[1]}' omits retention_in_days (GDPR Art. 5(1)(e) storage limitation).`,
              evidence: redactPii(trimmed),
            }),
          );
        }
      }

      const s3Match = line.match(/^\s*resource\s+"aws_s3_bucket"\s+"([^"]+)"/);
      if (s3Match) {
        const block = lines.slice(i, Math.min(lines.length, i + 30)).join('\n');
        const sensitiveBucket = /\b(?:log|logs|audit|user|customer|pii|phi|patient|event|backup|export|data)\b/i.test(`${s3Match[1]} ${block}`);
        if (sensitiveBucket && !/\blifecycle_rule\b/.test(block) && !fileHasLifecycleResource && !parseInlineSuppression(lines, i, 'PII-007')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-007'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `S3 bucket '${s3Match[1]}' lacks lifecycle_rule or aws_s3_bucket_lifecycle_configuration retention policy.`,
              evidence: redactPii(trimmed),
            }),
          );
        }
        if (
          sensitiveBucket &&
          !/server_side_encryption_configuration/.test(block) &&
          !fileHasBucketEncryptionResource &&
          !parseInlineSuppression(lines, i, 'PII-006')
        ) {
          findings.push(
            createFinding(RULE_MAP.get('PII-006'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `Personal-data S3 bucket '${s3Match[1]}' lacks server-side encryption configuration (KMS/AES-256).`,
              evidence: redactPii(trimmed),
            }),
          );
        }
      }

      const gcsMatch = line.match(/^\s*resource\s+"google_storage_bucket"\s+"([^"]+)"/);
      if (gcsMatch) {
        const block = lines.slice(i, Math.min(lines.length, i + 30)).join('\n');
        const sensitiveBucket = /\b(?:log|logs|audit|user|customer|pii|phi|patient|event|backup|export|data)\b/i.test(`${gcsMatch[1]} ${block}`);
        if (sensitiveBucket && !/\blifecycle_rule\b/.test(block) && !parseInlineSuppression(lines, i, 'PII-007')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-007'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `GCS bucket '${gcsMatch[1]}' lacks lifecycle_rule retention policy.`,
              evidence: redactPii(trimmed),
            }),
          );
        }
      }

      const dynamoMatch = line.match(/^\s*resource\s+"aws_dynamodb_table"\s+"([^"]+)"/);
      if (dynamoMatch) {
        const block = lines.slice(i, Math.min(lines.length, i + 30)).join('\n');
        if (!/\bttl\s*\{/.test(block) && !parseInlineSuppression(lines, i, 'PII-007')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-007'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `DynamoDB table '${dynamoMatch[1]}' omits a TTL retention block.`,
              evidence: redactPii(trimmed),
            }),
          );
        }
      }
    }

    if (isSql) {
      const tableMatch = line.match(
        /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`[]?(?:\w+\.)?(\w*(?:log|logs|audit|event|events|session|sessions|user_events|audit_trail)\w*)["`\]]?/i,
      );
      if (tableMatch && !fileHasSqlRetention && !parseInlineSuppression(lines, i, 'PII-007')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-007'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `SQL event/log table '${tableMatch[1]}' has no visible retention/TTL/purge policy in schema file.`,
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    if (
      (ext === '.yml' || ext === '.yaml' || ext === '.json') &&
      /["']?(?:log_group|event_store|user_events|audit_logs|session_store)["']?\s*[:{]/i.test(line)
    ) {
      const block = lines.slice(i, Math.min(lines.length, i + 12)).join('\n');
      if (!RETENTION_MARKER_RE.test(block) && !parseInlineSuppression(lines, i, 'PII-007')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-007'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Log/event store configuration omits retention_in_days, ttl, or expireAfterSeconds policy.',
            evidence: redactPii(trimmed),
          }),
        );
      }
    }

    // PII-006: Unencrypted storage flags (RDS, EBS, S3, Azure)
    if (isInfra && UNENCRYPTED_FLAG_RE.test(line) && !parseInlineSuppression(lines, i, 'PII-006')) {
      findings.push(
        createFinding(RULE_MAP.get('PII-006'), {
          file: relPath,
          line: lineNo,
          column: 1,
          message: 'Encryption at rest or HTTPS-only enforcement is explicitly disabled.',
          evidence: redactPii(trimmed),
        }),
      );
    }

    // PII-006: Plaintext http:// export/webhook/API endpoints
    if (HTTP_EXPORT_RE.test(line)) {
      HTTP_EXPORT_RE.lastIndex = 0;
      let m;
      while ((m = HTTP_EXPORT_RE.exec(line)) !== null) {
        const url = m[1];
        if (/^http:\/\//i.test(url) && !SAFE_HTTP_HOST_RE.test(url)) {
          const looksSensitiveEndpoint =
            /\b(?:webhook|export|callback|upload|sync|ingest|patient|user|customer|pii|phi|api|endpoint|url|dsn|host)\b/i.test(line);
          if (looksSensitiveEndpoint && !parseInlineSuppression(lines, i, 'PII-006')) {
            findings.push(
              createFinding(RULE_MAP.get('PII-006'), {
                file: relPath,
                line: lineNo,
                column: Math.max(1, m.index + 1),
                message: 'Plaintext http:// endpoint used for export/webhook/API transport (use https://).',
                evidence: redactPii(trimmed),
              }),
            );
            break;
          }
        }
      }
    }

    // PII-011: Wildcard / public ACLs, allUsers, publicly_accessible, 0.0.0.0/0 DB ingress
    if (isInfra) {
      const aclMatch = line.match(PUBLIC_ACL_RE);
      if (aclMatch && !parseInlineSuppression(lines, i, 'PII-011')) {
        findings.push(
          createFinding(RULE_MAP.get('PII-011'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (aclMatch.index ?? 0) + 1),
            message: `Public/wildcard access setting ('${aclMatch[0].trim()}') exposed on data store.`,
            evidence: redactPii(trimmed),
          }),
        );
      }

      if (/(?:0\.0\.0\.0\/0|::\/0)/.test(line)) {
        const ctx = lines.slice(Math.max(0, i - 6), Math.min(lines.length, i + 6)).join('\n');
        if ((DB_PORT_RE.test(ctx) || DB_CONTEXT_RE.test(ctx)) && !parseInlineSuppression(lines, i, 'PII-011')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-011'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: 'Wildcard network ingress (0.0.0.0/0 or ::/0) exposed on database/data-store security group.',
              evidence: redactPii(trimmed),
            }),
          );
        }
      }

      if (/["']?Principal["']?\s*[:=]\s*["']?\*["']?/.test(line)) {
        const ctx = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 6)).join('\n');
        if (/\b(?:s3:|rds:|dynamodb:|kms:|storage\.|Allow)\b/i.test(ctx) && !parseInlineSuppression(lines, i, 'PII-011')) {
          findings.push(
            createFinding(RULE_MAP.get('PII-011'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: 'Wildcard IAM Principal ("*") grants overly broad access on data resource.',
              evidence: redactPii(trimmed),
            }),
          );
        }
      }
    }
  }

  // PII-014 (JSON/YAML manifest check)
  if (
    (ext === '.json' || ext === '.yml' || ext === '.yaml') &&
    MANIFEST_PII_MARKER_RE.test(content) &&
    !MANIFEST_GOVERNANCE_RE.test(content) &&
    !parseInlineSuppression(lines, 0, 'PII-014')
  ) {
    findings.push(
      createFinding(RULE_MAP.get('PII-014'), {
        file: relPath,
        line: 1,
        column: 1,
        message: 'Service/data manifest references PII/PHI without lawful_basis, data_residency, or DPIA declaration.',
        evidence: 'Missing lawful_basis / data_residency / dpia field',
      }),
    );
  }

  return { findings, discoveredRegions };
}
