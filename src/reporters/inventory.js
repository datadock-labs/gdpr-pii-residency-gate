import { TOOL_NAME, TOOL_VERSION } from '../core/engine.js';
import { canonicalStringify, sha256Hex } from '../core/utils.js';

export function formatPiiInventory(report) {
  const regions = report.regions || [];
  const euRegions = regions.filter((r) => r.zone === 'EU/EEA');
  const nonEuRegions = regions.filter((r) => r.zone !== 'EU/EEA');

  const ruleBreakdown = {};
  for (const f of report.findings || []) {
    ruleBreakdown[f.ruleId] = (ruleBreakdown[f.ruleId] || 0) + 1;
  }

  const payload = {
    schema: 'datadock-gdpr-pii-residency-inventory/1.0',
    tool: {
      name: `@datadock-labs/${TOOL_NAME}`,
      version: TOOL_VERSION,
    },
    status: report.status || 'pass',
    requireEuResidency: Boolean(report.requireEuResidency),
    externalEgress: false,
    piiCollected: false,
    allEvidenceRedacted: true,
    frameworks: report.frameworks || { GDPR: 0, HIPAA: 0, 'SOC 2': 0 },
    summary: {
      filesScanned: report.counts?.filesScanned ?? 0,
      totalFindings: report.counts?.total ?? 0,
      piiLeaks: report.counts?.piiLeaks ?? 0,
      residencyViolations: report.counts?.residencyViolations ?? 0,
      euRegionBindings: euRegions.length,
      nonEuRegionBindings: nonEuRegions.length,
    },
    cloudRegions: {
      euEea: euRegions,
      nonEu: nonEuRegions,
    },
    ruleBreakdown,
  };

  const digest = sha256Hex(canonicalStringify(payload));
  const doc = {
    ...payload,
    integrity: {
      algorithm: 'SHA-256',
      sha256: digest,
    },
  };

  return `${JSON.stringify(doc, null, 2)}\n`;
}

export const formatComplianceInventory = formatPiiInventory;
