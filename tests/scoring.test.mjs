// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for the scoring model.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getRiskTier, computeScores, MAX_TOTAL_SCORE, PILLAR_MAX_SCORES, summarizeDependencies } from '../src/scoring.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */
/** @typedef {import('../src/types.mjs').FindingKind} FindingKind */
/** @typedef {import('../src/types.mjs').Pillar} Pillar */
/** @typedef {import('../src/types.mjs').Severity} Severity */

/**
 * Build a minimal teardown finding for tests.
 * @param {{ pillar?: Pillar; severity?: Severity; kind?: FindingKind; teardownId?: string | null; file?: string; source?: { provider: string; ruleId?: string | null } }} [overrides]
 * @returns {Finding}
 */
function finding(overrides = {}) {
  return /** @type {Finding} */ ({
    id: 't',
    kind: 'teardown',
    file: 'a.ts',
    line: 1,
    column: 1,
    severity: 'low',
    pillar: 'qa',
    teardownId: 'TD-045',
    title: 'test finding',
    message: null,
    fixSummary: null,
    source: { provider: 'test', ruleId: 'x' },
    dependency: null,
    ...overrides,
  });
}

test('getRiskTier respects green ≤17 / amber ≤46 / red >46 boundaries', () => {
  assert.equal(getRiskTier(0), 'green');
  assert.equal(getRiskTier(17), 'green');
  assert.equal(getRiskTier(18), 'amber');
  assert.equal(getRiskTier(46), 'amber');
  assert.equal(getRiskTier(47), 'red');
  assert.equal(getRiskTier(100), 'red');
});

test('computeScores caps per-pillar and total (distinct risk groups)', () => {
  const findings = [
    ...Array.from({ length: 50 }, (_, i) => finding({ pillar: 'security', severity: 'critical', teardownId: `TD-1${100 + i}` })),
    ...Array.from({ length: 50 }, (_, i) => finding({ pillar: 'runtime', severity: 'critical', teardownId: `TD-2${100 + i}` })),
    ...Array.from({ length: 50 }, (_, i) => finding({ pillar: 'architecture', severity: 'critical', teardownId: `TD-3${100 + i}` })),
    ...Array.from({ length: 50 }, (_, i) => finding({ pillar: 'qa', severity: 'critical', teardownId: `TD-4${100 + i}` })),
  ];
  const result = computeScores(findings);
  assert.equal(result.pillars[0].score, PILLAR_MAX_SCORES.security);
  assert.equal(result.total, MAX_TOTAL_SCORE);
  assert.equal(result.tier, 'red');
});

test('REG-005: repeated manifestations of the same risk do not accumulate', () => {
  // Thirteen missing-RLS findings (same teardown) = one architectural risk
  // scored once at its worst severity + one point per additional location.
  const thirteen = Array.from({ length: 13 }, (_, i) =>
    finding({ pillar: 'security', severity: 'high', teardownId: 'TD-008', file: `m${i}.sql` }),
  );
  const result = computeScores(thirteen);
  assert.equal(result.pillars[0].score, 10 + 12, 'max severity + one point per extra location');
  assert.ok(result.total < 130, 'repetition must not dominate the pillar');
});

test('REG-005: distinct defects still sum independently; hygiene groups by rule', () => {
  const findings = [
    finding({ pillar: 'security', severity: 'high', teardownId: 'TD-008' }),
    finding({ pillar: 'security', severity: 'high', teardownId: 'TD-008' }),
    finding({ pillar: 'security', severity: 'high', teardownId: 'TD-016' }),
    finding({ pillar: 'qa', severity: 'medium', kind: 'hygiene', teardownId: null, source: { provider: 'eslint', ruleId: 'no-unused-vars' } }),
    finding({ pillar: 'qa', severity: 'medium', kind: 'hygiene', teardownId: null, source: { provider: 'eslint', ruleId: 'no-unused-vars' } }),
  ];
  const result = computeScores(findings);
  // security: TD-008 group 10+1 + TD-016 group 10 = 21; qa: rule group 5+1 = 6.
  assert.equal(result.pillars[0].score, 21);
  assert.equal(result.pillars[3].score, 6);
});

test('a critical finding forces the tier above green', () => {
  // One critical = 20 points → ~6% → would otherwise be green.
  const result = computeScores([finding({ pillar: 'qa', severity: 'critical' })]);
  assert.equal(result.tier, 'amber');
});

test('no findings → score 0 and green', () => {
  const result = computeScores([]);
  assert.equal(result.total, 0);
  assert.equal(result.riskPercentage, 0);
  assert.equal(result.tier, 'green');
});

test('summarizeDependencies rolls up only dependency-kind findings', () => {
  const findings = [
    finding({ kind: 'dependency', severity: 'critical', pillar: 'security' }),
    finding({ kind: 'dependency', severity: 'high', pillar: 'security' }),
    finding({ kind: 'dependency', severity: 'high', pillar: 'security' }),
    finding({ kind: 'teardown', severity: 'critical', pillar: 'security' }), // not a dependency
  ];
  const summary = summarizeDependencies(findings);
  assert.equal(summary.total, 3);
  assert.equal(summary.critical, 1);
  assert.equal(summary.high, 2);
  assert.equal(summary.medium, 0);
  assert.equal(summary.low, 0);
});

test('REG-002: components and unique vulnerabilities are distinct quantities', () => {
  /** @param {string} pkg @param {string[]} cves */
  const dep = (pkg, cves) => ({
    ...finding({ kind: 'dependency', severity: 'high', pillar: 'security' }),
    dependency: { package: pkg, version: '1.0.0', ecosystem: 'npm', cveIds: cves },
  });
  // One vulnerability (CVE-A) affects two packages; another package carries
  // two CVEs. 3 components, 3 unique CVEs — NOT 5 of anything.
  const summary = summarizeDependencies([
    dep('left-pad', ['CVE-A']),
    dep('right-pad', ['CVE-A', 'CVE-B']),
    dep('top-pad', ['CVE-B', 'CVE-C']),
  ]);
  assert.equal(summary.components, 3);
  assert.equal(summary.vulnerabilities, 3); // A, B, C — CVE-A/CVE-B recurrences deduped
  assert.equal(summary.identifiers, 3);
  assert.equal(summary.total, 3);
});

test('REG-015: groups sharing an alias collapse into one canonical vulnerability', () => {
  const shared = {
    kind: 'dependency',
    severity: 'high',
    pillar: 'security',
  };
  /** @param {string} pkg @param {Array<{ primary: string; identifiers: string[] }>} groups */
  const withGroup = (pkg, groups) => ({
    ...finding(/** @type {any} */ (shared)),
    dependency: {
      package: pkg,
      version: '1.0.0',
      ecosystem: 'npm',
      cveIds: [...new Set(groups.flatMap((g) => g.identifiers))],
      primaryIds: groups.map((g) => g.primary),
      groups,
    },
  });
  const summary = summarizeDependencies([
    withGroup('left-pad', [{ primary: 'GO-2023-1', identifiers: ['GO-2023-1', 'CVE-2023-1'] }]),
    withGroup('right-pad', [{ primary: 'GHSA-2023-2', identifiers: ['GHSA-2023-2', 'CVE-2023-1'] }]),
  ]);
  assert.equal(summary.components, 2, 'two affected packages');
  assert.equal(summary.vulnerabilities, 1, 'one canonical vulnerability across aliases');
  assert.equal(summary.identifiers, 3, 'GO-2023-1 + GHSA-2023-2 + CVE-2023-1');
});

test('REG-015: unrelated advisories on one package never merge', () => {
  const finding = {
    kind: 'dependency',
    severity: 'high',
    pillar: 'security',
    dependency: {
      package: 'pkg',
      version: '1.0.0',
      ecosystem: 'npm',
      cveIds: ['GO-1', 'CVE-1', 'GO-2', 'CVE-2'],
      primaryIds: ['GO-1', 'GO-2'],
      groups: [
        { primary: 'GO-1', identifiers: ['GO-1', 'CVE-1'] },
        { primary: 'GO-2', identifiers: ['GO-2', 'CVE-2'] },
      ],
    },
  };
  const summary = summarizeDependencies([/** @type {any} */ (finding)]);
  assert.equal(summary.vulnerabilities, 2, 'two unrelated advisories stay separate');
});

test('REG-015: identifiers missing from group metadata count provisionally — never silently excluded', () => {
  const f = /** @type {any} */ ({
    kind: 'dependency',
    severity: 'high',
    pillar: 'security',
    dependency: {
      package: 'minimatch', version: '3.1.2', ecosystem: 'npm',
      cveIds: ['GHSA-1', 'GHSA-2', 'CVE-1', 'CVE-2'],
      primaryIds: ['GHSA-1', 'GHSA-2'],
      groups: [
        { primary: 'GHSA-1', identifiers: ['GHSA-1'] },
        { primary: 'GHSA-2', identifiers: ['GHSA-2'] },
      ],
    },
  });
  const summary = summarizeDependencies([f]);
  assert.equal(summary.identifiers, 4, 'all four identifiers reported');
  assert.equal(summary.vulnerabilities, 4, '2 grouped + 2 provisionally distinct');
  assert.equal(summary.unresolved, 2, 'the ungrouped identifiers are disclosed');
});

test('REG-015 edge case: entirely absent group metadata — identifiers are unresolved, not covered', () => {
  const f = /** @type {any} */ ({
    kind: 'dependency',
    severity: 'high',
    pillar: 'security',
    dependency: {
      package: 'legacy-pkg', version: '1.0.0', ecosystem: 'npm',
      cveIds: ['CVE-A', 'CVE-B'],
      // No groups, no primaryIds — a provider record without relationship
      // metadata. Both identifiers must count provisionally AND be disclosed.
    },
  });
  const summary = summarizeDependencies([f]);
  assert.equal(summary.vulnerabilities, 2, 'both identifiers count provisionally distinct');
  assert.equal(summary.unresolved, 2, 'absence of evidence is disclosed, never covered');
});
