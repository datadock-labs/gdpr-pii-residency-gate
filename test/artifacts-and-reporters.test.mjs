import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatPiiInventory,
  formatSarif,
  resolveConfig,
  scanContent,
} from '../src/index.js';

describe('M52 Compliance Inventory & Reporters', () => {
  it('formatPiiInventory outputs deterministic SHA-256 JSON summarizing EU vs non-EU regions and frameworks', () => {
    const tf = `
provider "aws" {
  region = "us-east-1"
}
resource "aws_s3_bucket" "eu_archive" {
  bucket = "eu-archive"
  region = "eu-central-1"
}
`;
    const report = scanContent('infra/main.tf', tf, { requireEuResidency: true });
    const inv1 = formatPiiInventory(report);
    const inv2 = formatPiiInventory(report);
    assert.equal(inv1, inv2);

    const parsed = JSON.parse(inv1);
    assert.equal(parsed.schema, 'datadock-gdpr-pii-residency-inventory/1.0');
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.allEvidenceRedacted, true);
    assert.equal(parsed.summary.euRegionBindings, 1);
    assert.equal(parsed.summary.nonEuRegionBindings, 1);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    assert.match(parsed.integrity.sha256, /^[a-f0-9]{64}$/);
  });

  it('formatSarif produces valid SARIF 2.1.0 with redaction & zero-egress metadata', () => {
    const report = scanContent('src/log.js', `console.log(email);\n`);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.allEvidenceRedacted, true);
    assert.equal(sarif.runs[0].results[0].ruleId, 'PII-001');
  });

  it('formatJson emits deterministic SHA-256 integrity envelope verified independently', () => {
    const report = scanContent('src/log.js', `console.log(email);\n`);
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.sha256, expected);
  });

  it('formatCsv emits RFC 4180 CRLF rows with CWE-1236 formula neutralization', () => {
    const report = scanContent('src/log.js', `console.log(email);\n`);
    report.findings[0].message = '+SUM(1,2)';
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'+SUM(1,2)"));
  });

  it('formatMarkdown includes framework counts, SHA-256 digest, and findings table', () => {
    const report = scanContent('src/log.js', `console.log(email);\n`);
    const md = formatMarkdown(report);
    assert.ok(md.includes('GDPR / HIPAA / SOC 2 PII & EU Residency Gate'));
    assert.ok(md.includes('FAIL'));
    assert.ok(md.includes('PII-001'));
    assert.ok(md.includes(report.summarySha256));
  });

  it('resolveConfig loads .datadock-policy.json, merges allowedRegions, and rejects invalid config', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm52-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({ requireEuResidency: true, allowedRegions: ['us-east-1'], disableRules: ['PII-012'] }),
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.equal(cfg.requireEuResidency, true);
      assert.ok(cfg.allowedRegions.includes('us-east-1'));
      assert.ok(cfg.allowedRegions.includes('eu-central-1'));
      assert.deepEqual(cfg.disableRules, ['PII-012']);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { failOn: 'bad' } }), /Invalid 'failOn'/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
