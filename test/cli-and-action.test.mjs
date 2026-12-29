import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      exitCode: err.status ?? 1,
      stdout: err.stdout ? err.stdout.toString('utf8') : '',
      stderr: err.stderr ? err.stderr.toString('utf8') : '',
    };
  }
}

describe('M52 CLI & GitHub Action E2E', () => {
  it('CLI rules --json outputs all 14 rules and exits 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.exitCode, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'PII-001');
  });

  it('CLI --help and --version exit 0', () => {
    assert.equal(runCli(['--help']).exitCode, 0);
    const v = runCli(['--version']);
    assert.equal(v.exitCode, 0);
    assert.equal(v.stdout.trim(), '1.0.0');
  });

  it('CLI scan passes clean EU-resident project and writes inventory, SARIF, CSV, JSON', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm52-cli-pass-'));
    try {
      fs.writeFileSync(path.join(tmp, 'main.tf'), `provider "aws" {\n  region = "eu-central-1"\n}\n`, 'utf8');
      fs.writeFileSync(path.join(tmp, 'app.js'), `const id = 42;\nconsole.log("ok", id);\n`, 'utf8');
      const inv = path.join(tmp, 'out', 'inv.json');
      const sarif = path.join(tmp, 'out', 'res.sarif');
      const csv = path.join(tmp, 'out', 'res.csv');
      const jsonFile = path.join(tmp, 'out', 'res.json');

      const res = runCli([
        'scan', tmp,
        '--require-eu-residency',
        '--inventory-file', inv,
        '--sarif', sarif,
        '--csv', csv,
        '--json-file', jsonFile,
        '--json',
      ]);
      assert.equal(res.exitCode, 0, res.stderr || res.stdout);
      assert.equal(JSON.parse(res.stdout).status, 'pass');
      assert.ok(fs.existsSync(inv));
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI fails exit 1 on non-EU region when --require-eu-residency is set and honors --disable-rules', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm52-cli-fail-'));
    try {
      fs.writeFileSync(path.join(tmp, 'infra.tf'), `provider "aws" {\n  region = "us-east-1"\n}\n`, 'utf8');
      assert.equal(runCli(['scan', tmp]).exitCode, 0);
      assert.equal(runCli(['scan', tmp, '--require-eu-residency']).exitCode, 1);
      assert.equal(runCli(['scan', tmp, '--require-eu-residency', '--disable-rules', 'PII-005']).exitCode, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI exits 2 on invalid option or missing scan directory', () => {
    assert.equal(runCli(['--unknown-flag']).exitCode, 2);
    assert.equal(runCli(['scan', path.join(os.tmpdir(), 'm52-nonexistent-dir')]).exitCode, 2);
  });

  it('GitHub Action entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, inventory, and SARIF', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm52-action-'));
    try {
      fs.writeFileSync(path.join(tmp, 'infra.tf'), `provider "aws" {\n  region = "us-east-1"\n}\n`, 'utf8');
      const outputFile = path.join(tmp, 'github_output.txt');
      const summaryFile = path.join(tmp, 'github_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_REQUIRE-EU-RESIDENCY': 'true',
        'INPUT_FAIL-ON': 'error',
        'INPUT_INVENTORY-FILE': 'artifacts/inventory.json',
        'INPUT_SARIF-FILE': 'artifacts/results.sarif',
        'INPUT_CSV-FILE': 'artifacts/results.csv',
        'INPUT_JSON-FILE': 'artifacts/results.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'fail');
      assert.equal(report.counts.residencyViolations, 1);
      const outText = fs.readFileSync(outputFile, 'utf8');
      assert.ok(outText.includes('status=fail'));
      assert.ok(outText.includes('residency-violations=1'));
      assert.ok(outText.includes('inventory-file=artifacts/inventory.json'));
      assert.ok(outText.includes('sarif-file=artifacts/results.sarif'));
      assert.ok(fs.readFileSync(summaryFile, 'utf8').includes('GDPR / HIPAA / SOC 2 PII & EU Residency Gate'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
