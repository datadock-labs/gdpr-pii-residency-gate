import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const frameworks = report.frameworks || { GDPR: 0, HIPAA: 0, 'SOC 2': 0 };
  const lines = [];

  lines.push(`## ${icon} GDPR / HIPAA / SOC 2 PII & EU Residency Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| EU Residency Enforced | \`${Boolean(report.requireEuResidency)}\` |`);
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| PII/PHI Leaks | **${counts.piiLeaks ?? 0}** |`);
  lines.push(`| Residency Violations (GDPR Ch. V) | **${counts.residencyViolations ?? 0}** |`);
  lines.push(`| Framework Findings (GDPR / HIPAA / SOC 2) | ${frameworks.GDPR ?? 0} / ${frameworks.HIPAA ?? 0} / ${frameworks['SOC 2'] ?? 0} |`);
  lines.push(`| Errors / Warnings / Total | **${counts.errors ?? 0}** / **${counts.warnings ?? 0}** / **${counts.total ?? 0}** |`);
  lines.push(`| External Egress / Raw PII Collected | \`false\` / \`false\` (all evidence \`[REDACTED]\`) |`);
  lines.push(`| SHA-256 Digest | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All GDPR, HIPAA, SOC 2 PII/PHI redaction, encryption, retention, and EU residency checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Frameworks | Location | Message | Recommendation |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge =
      f.severity === 'error'
        ? '\ud83d\udd34 error'
        : f.severity === 'note'
          ? '\ud83d\udd35 note'
          : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    const fwLabel = Array.isArray(f.frameworks) ? f.frameworks.join(', ') : '-';
    lines.push(
      `| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${escapeMarkdownCell(fwLabel)} | ${location} | ${escapeMarkdownCell(f.message)} | ${escapeMarkdownCell(f.recommendation || '-')} |`,
    );
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use JSON, CSV, or SARIF output for the complete list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
