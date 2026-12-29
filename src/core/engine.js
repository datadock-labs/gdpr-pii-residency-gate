import { DEFAULT_EU_REGIONS, resolveConfig, shouldFailGate } from './config.js';
import { redactFinding } from './redactor.js';
import {
  ALL_RULES,
  RULES,
  scanLogAndCodeRules,
  scanResidencyAndInfraRules,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'gdpr-pii-residency-gate';
export const TOOL_DISPLAY_NAME = 'GDPR / HIPAA / SOC 2 PII & EU Residency Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/gdpr-pii-residency-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-gdpr-pii-residency-gate.html';

export { ALL_RULES, RULES };

const PII_LEAK_RULE_IDS = new Set(['PII-001', 'PII-002', 'PII-004', 'PII-008', 'PII-010']);

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    // Safety-net redaction guarantee: zero raw PII can ever leave the engine
    out.push(redactFinding({ ...f, severity: override || f.severity }));
  }
  return sortFindings(out);
}

function buildFrameworkCounts(findings) {
  const counts = { GDPR: 0, HIPAA: 0, 'SOC 2': 0 };
  for (const f of findings) {
    for (const fw of f.frameworks || []) {
      if (Object.prototype.hasOwnProperty.call(counts, fw)) {
        counts[fw] += 1;
      }
    }
  }
  return counts;
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    requireEuResidency: Boolean(config.requireEuResidency),
    allowedRegions:
      Array.isArray(config.allowedRegions) && config.allowedRegions.length > 0
        ? config.allowedRegions
        : [...DEFAULT_EU_REGIONS],
    allowExampleFixtures: config.allowExampleFixtures !== false,
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  const discoveredRegions = [];
  let filesScanned = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;
    filesScanned += 1;
    rawFindings.push(
      ...scanLogAndCodeRules(file.path, file.content, {
        allowExampleFixtures: resolvedConfig.allowExampleFixtures,
      }),
    );
    const infraRes = scanResidencyAndInfraRules(file.path, file.content, {
      requireEuResidency: resolvedConfig.requireEuResidency,
      allowedRegions: resolvedConfig.allowedRegions,
    });
    rawFindings.push(...infraRes.findings);
    discoveredRegions.push(...infraRes.discoveredRegions);
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);
  const frameworks = buildFrameworkCounts(findings);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let residencyViolations = 0;
  let piiLeaks = 0;

  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;

    if (f.ruleId === 'PII-005') residencyViolations += 1;
    if (PII_LEAK_RULE_IDS.has(f.ruleId)) piiLeaks += 1;
  }

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const sortedRegions = [...discoveredRegions].sort(
    (a, b) =>
      String(a.region).localeCompare(String(b.region)) ||
      String(a.file).localeCompare(String(b.file)) ||
      (a.line || 0) - (b.line || 0),
  );

  const counts = {
    filesScanned,
    residencyViolations,
    piiLeaks,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      status: failed ? 'fail' : 'pass',
      requireEuResidency: resolvedConfig.requireEuResidency,
      counts,
      frameworks,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    requireEuResidency: resolvedConfig.requireEuResidency,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    allEvidenceRedacted: true,
    rulesEvaluated,
    frameworks,
    regions: sortedRegions,
    counts,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(relPathOrContent, maybeContent, options = {}) {
  let relPath = relPathOrContent;
  let content = maybeContent;
  let opts = options;

  if (typeof maybeContent !== 'string') {
    opts = maybeContent && typeof maybeContent === 'object' ? maybeContent : {};
    relPath = opts.filePath || opts.file || 'input.js';
    content = String(relPathOrContent ?? '');
  }

  const config = resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || opts,
  });

  const posixRel = toPosixPath(relPath || 'input.js');
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: opts.rootDir || process.cwd(),
      files: [
        {
          path: posixRel,
          content: normalized,
          kind: kind === 'ignore' ? 'auditable' : kind,
          isBinary: false,
          skippedLarge: false,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
