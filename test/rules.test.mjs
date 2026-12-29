import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  RULES,
  isValidIban,
  isValidLuhn,
  isValidUsSsn,
  redactPii,
  scanContent,
} from '../src/index.js';

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

// Assemble synthetic valid test values dynamically to verify detection + redaction cleanly
const TEST_VISA_LUHN = ['4532', '0151', '1283', '0366'].join('-');
const TEST_DE_IBAN = ['DE89', '3704', '0044', '0532', '0130', '00'].join(' ');
const TEST_SSN = ['123', '45', '6789'].join('-');
const TEST_PERSONAL_EMAIL = ['maria.schmidt', 'bankcorp.de'].join('@');

describe('M52 GDPR / HIPAA / SOC 2 PII & EU Residency Rules (PII-001..PII-014)', () => {
  it('catalog contains exactly 14 unique deterministic rules PII-001..PII-014', () => {
    assert.equal(RULES.length, 14);
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, 14);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`PII-${String(i).padStart(3, '0')}`));
    }
  });

  it('PII-001 detects multi-language PII/PHI logging leaks across JS, Python, Go, Java', () => {
    assert.ok(ruleIds(scanContent('src/a.js', `console.log("user:", email, ssn);\n`)).includes('PII-001'));
    assert.ok(ruleIds(scanContent('src/a.py', `logging.info("patient diagnosis=%s", diagnosis)\n`)).includes('PII-001'));
    assert.ok(ruleIds(scanContent('src/a.go', `log.Printf("iban=%s", iban)\n`)).includes('PII-001'));
    assert.ok(ruleIds(scanContent('src/a.java', `logger.info("dob=" + dob);\n`)).includes('PII-001'));
  });

  it('PII-001 passes when values are explicitly redacted/masked/hashed', () => {
    const safe = `logger.info("user:", maskEmail(email), sha256(ssn));\n`;
    assert.ok(!ruleIds(scanContent('src/safe.js', safe)).includes('PII-001'));
  });

  it('PII-002 detects logging entire user/patient objects and raw HTTP request bodies', () => {
    const code = `
logger.info(JSON.stringify(patient));
console.log(req.body);
`;
    const report = scanContent('src/handler.js', code);
    assert.equal(report.findings.filter((f) => f.ruleId === 'PII-002').length, 2);
  });

  it('PII-003 detects SQL SELECT * on personal-data tables, unmasked DTO fields, and GraphQL PII exposure', () => {
    const sql = `SELECT * FROM patients WHERE active = true;\n`;
    const javaDto = `
public class PatientDto {
  private String ssn;
  private String diagnosis;
}
`;
    const gql = `
type User {
  id: ID!
  ssn: String!
  iban: String
}
`;
    assert.ok(ruleIds(scanContent('db/query.sql', sql)).includes('PII-003'));
    assert.ok(ruleIds(scanContent('src/PatientDto.java', javaDto)).includes('PII-003'));
    assert.ok(ruleIds(scanContent('schema/user.graphql', gql)).includes('PII-003'));
  });

  it('PII-003 passes when @JsonIgnore or @redact annotation protects sensitive fields', () => {
    const safeDto = `
// @GDPR lawful_basis: contract
public class PatientDto {
  @JsonIgnore
  private String ssn;
  public void deletePatient() {}
}
`;
    assert.ok(!ruleIds(scanContent('src/SafeDto.java', safeDto)).includes('PII-003'));
  });

  it('PII-004 detects hardcoded Luhn cards, mod-97 IBANs, SSNs, and real emails and always masks them as [REDACTED]', () => {
    assert.equal(isValidLuhn(TEST_VISA_LUHN), true);
    assert.equal(isValidIban(TEST_DE_IBAN), true);
    assert.equal(isValidUsSsn(TEST_SSN), true);

    const fixture = `
export const seed = {
  card: "${TEST_VISA_LUHN}",
  iban: "${TEST_DE_IBAN}",
  ssn: "${TEST_SSN}",
  contact: "${TEST_PERSONAL_EMAIL}",
};
`;
    const report = scanContent('test/fixtures/customers.js', fixture);
    const hits = report.findings.filter((f) => f.ruleId === 'PII-004');
    assert.equal(hits.length, 4);
    const serialized = JSON.stringify(report);
    assert.ok(!serialized.includes(TEST_VISA_LUHN));
    assert.ok(!serialized.includes(TEST_DE_IBAN));
    assert.ok(!serialized.includes(TEST_SSN));
    assert.ok(!serialized.includes(TEST_PERSONAL_EMAIL));
    assert.ok(serialized.includes('[REDACTED]'));
  });

  it('PII-004 allows RFC 2606 @example.com emails when allowExampleFixtures is true', () => {
    const code = `const demo = "alice@example.com";\n`;
    assert.ok(!ruleIds(scanContent('test/demo.js', code)).includes('PII-004'));
  });

  it('PII-005 flags non-EU regions as warning by default and escalates to error when requireEuResidency is true', () => {
    const tf = `
provider "aws" {
  region = "us-east-1"
}
`;
    const defaultReport = scanContent('infra/main.tf', tf);
    const warnHit = defaultReport.findings.find((f) => f.ruleId === 'PII-005');
    assert.ok(warnHit);
    assert.equal(warnHit.severity, 'warning');
    assert.equal(defaultReport.status, 'pass');

    const strictEuReport = scanContent('infra/main.tf', tf, { requireEuResidency: true });
    const errHit = strictEuReport.findings.find((f) => f.ruleId === 'PII-005');
    assert.ok(errHit);
    assert.equal(errHit.severity, 'error');
    assert.equal(strictEuReport.status, 'fail');
  });

  it('PII-005 detects non-EU Azure/GCP/AWS regions in K8s YAML, .env, and JS SDK and passes EU regions', () => {
    assert.ok(ruleIds(scanContent('k8s/deploy.yaml', `env:\n  AWS_REGION: us-west-2\n`)).includes('PII-005'));
    assert.ok(ruleIds(scanContent('.env.example', `AZURE_LOCATION=eastus\n`)).includes('PII-005'));
    assert.ok(ruleIds(scanContent('src/s3.js', `const s3 = new S3Client({ region: "ap-southeast-1" });\n`)).includes('PII-005'));

    const euTf = `provider "aws" {\n  region = "eu-central-1"\n}\n`;
    const euReport = scanContent('infra/eu.tf', euTf, { requireEuResidency: true });
    assert.ok(!ruleIds(euReport).includes('PII-005'));
    assert.equal(euReport.regions[0].zone, 'EU/EEA');
  });

  it('PII-006 detects unencrypted RDS/S3 storage, plaintext http:// exports, and Web Storage PII', () => {
    const tf = `
resource "aws_db_instance" "patients" {
  storage_encrypted = false
}
resource "aws_s3_bucket" "patient_exports" {
  bucket = "patient-exports-eu"
}
`;
    const js = `
const webhookUrl = "http://partner.billing-host.io/export";
localStorage.setItem("patient_token", tok);
`;
    const tfReport = scanContent('infra/storage.tf', tf);
    assert.equal(tfReport.findings.filter((f) => f.ruleId === 'PII-006').length, 2);

    const jsReport = scanContent('src/client.js', js);
    assert.equal(jsReport.findings.filter((f) => f.ruleId === 'PII-006').length, 2);
  });

  it('PII-007 detects missing retention/TTL policies on CloudWatch, S3, DynamoDB, and SQL tables', () => {
    const tf = `
resource "aws_cloudwatch_log_group" "api_logs" {
  name = "/app/api"
}
resource "aws_dynamodb_table" "user_sessions" {
  name = "user_sessions"
}
`;
    const sql = `CREATE TABLE audit_logs (id INT PRIMARY KEY, payload TEXT);\n`;
    assert.equal(scanContent('infra/logs.tf', tf).findings.filter((f) => f.ruleId === 'PII-007').length, 2);
    assert.ok(ruleIds(scanContent('db/audit.sql', sql)).includes('PII-007'));

    const safeTf = `
resource "aws_cloudwatch_log_group" "api_logs" {
  name = "/app/api"
  retention_in_days = 90
}
`;
    assert.ok(!ruleIds(scanContent('infra/logs-ok.tf', safeTf)).includes('PII-007'));
  });

  it('PII-008 detects raw PII in URL query strings and searchParams, masking values as [REDACTED]', () => {
    const code = `
const url = "https://api.service.io/lookup?email=victim@corp.de&ssn=${TEST_SSN}";
urlObj.searchParams.set("patient_id", pid);
`;
    const report = scanContent('src/api.js', code);
    const hits = report.findings.filter((f) => f.ruleId === 'PII-008');
    assert.equal(hits.length, 2);
    assert.ok(!JSON.stringify(report).includes(TEST_SSN));
    assert.ok(!JSON.stringify(report).includes('victim@corp.de'));
  });

  it('PII-009 detects structured logger setup missing [REDACTED] sanitizer and passes when redact is configured', () => {
    const bad = `const logger = pino({ level: 'info' });\n`;
    const good = `const logger = pino({ level: 'info', redact: { paths: ['req.headers.authorization', '*.email'], censor: '[REDACTED]' } });\n`;
    assert.ok(ruleIds(scanContent('src/logger.js', bad)).includes('PII-009'));
    assert.ok(!ruleIds(scanContent('src/logger-ok.js', good)).includes('PII-009'));
  });

  it('PII-010 detects unredacted PII/PHI passed into external LLM SDK calls', () => {
    const bad = `
client.chat.completions.create({
  model: 'gpt-4o-2024-11-20',
  messages: [{ role: 'user', content: patient.diagnosis }],
});
`;
    const good = `
client.chat.completions.create({
  model: 'gpt-4o-2024-11-20',
  messages: [{ role: 'user', content: redactPii(patient.diagnosis) }],
});
`;
    assert.ok(ruleIds(scanContent('src/ai.js', bad)).includes('PII-010'));
    assert.ok(!ruleIds(scanContent('src/ai-ok.js', good)).includes('PII-010'));
  });

  it('PII-011 detects public bucket ACLs, publicly_accessible DBs, 0.0.0.0/0 DB ingress, and wildcard IAM principals', () => {
    const tf = `
resource "aws_s3_bucket_acl" "b" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  port = 5432
  cidr_blocks = ["0.0.0.0/0"]
}
`;
    const report = scanContent('infra/public.tf', tf);
    assert.equal(report.findings.filter((f) => f.ruleId === 'PII-011').length, 3);
  });

  it('PII-012 flags analytics/session-replay SDKs without consent gate and passes with consent check', () => {
    const bad = `hotjar.init(123456);\n`;
    const good = `if (userConsent.analyticsAllowed) { hotjar.init(123456); }\n`;
    assert.ok(ruleIds(scanContent('src/analytics.js', bad)).includes('PII-012'));
    assert.ok(!ruleIds(scanContent('src/analytics-ok.js', good)).includes('PII-012'));
  });

  it('PII-013 detects insecure cookies and raw stack trace responses', () => {
    const bad = `
res.cookie('sid', token, { httpOnly: false });
res.status(500).json(err.stack);
`;
    const report = scanContent('src/auth.js', bad);
    assert.equal(report.findings.filter((f) => f.ruleId === 'PII-013').length, 2);

    const good = `res.cookie('sid', token, { secure: true, httpOnly: true, sameSite: 'Strict' });\n`;
    assert.ok(!ruleIds(scanContent('src/auth-ok.js', good)).includes('PII-013'));
  });

  it('PII-014 flags personal-data SQL table or manifest lacking lawful_basis/classification/erasure hook', () => {
    const sql = `CREATE TABLE customers (id INT, email VARCHAR(255), ssn VARCHAR(32));\n`;
    const manifest = JSON.stringify({ service: 'billing', stores: 'personal_data' });
    assert.ok(ruleIds(scanContent('db/customers.sql', sql)).includes('PII-014'));
    assert.ok(ruleIds(scanContent('service.json', manifest)).includes('PII-014'));

    const safeManifest = JSON.stringify({ service: 'billing', stores: 'personal_data', lawful_basis: 'contract', data_residency: 'eu' });
    assert.ok(!ruleIds(scanContent('service-ok.json', safeManifest)).includes('PII-014'));
  });

  it('redactPii redacts cards, IBANs, SSNs, emails, and Bearer tokens deterministically', () => {
    const raw = `card=${TEST_VISA_LUHN} iban=${TEST_DE_IBAN} ssn=${TEST_SSN} email=${TEST_PERSONAL_EMAIL}`;
    const masked = redactPii(raw);
    assert.ok(!masked.includes(TEST_VISA_LUHN));
    assert.ok(!masked.includes(TEST_DE_IBAN));
    assert.ok(!masked.includes(TEST_SSN));
    assert.ok(!masked.includes(TEST_PERSONAL_EMAIL));
    assert.ok(masked.includes('[REDACTED]'));
  });

  it('PII-003 flags unredacted PII in toString()/__repr__() without falsely flagging JS String() casts', () => {
    const leakyToString = `
class UserDto {
  toString() {
    return \`User(\${this.email}, \${this.ssn})\`;
  }
}
`;
    const safeCast = `
function normalize(raw) {
  const s = String(raw || '').trim();
  return s;
}
function check(email) {
  return email.length > 0;
}
`;
    assert.ok(ruleIds(scanContent('src/UserDto.js', leakyToString)).includes('PII-003'));
    assert.ok(!ruleIds(scanContent('src/util.js', safeCast)).includes('PII-003'));
  });

  it('supports inline suppression comments (pii-gate-ignore and datadock-ignore)', () => {
    const code = `
// pii-gate-ignore: PII-001
console.log(email);
const logger = pino({ level: 'info' }); // datadock-ignore: PII-009
`;
    const report = scanContent('src/suppressed.js', code);
    assert.equal(report.findings.length, 0);
  });
});
