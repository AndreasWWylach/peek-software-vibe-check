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
 * @param {{ pillar?: Pillar; severity?: Severity; kind?: FindingKind }} [overrides]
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

test('computeScores caps per-pillar and total', () => {
  const findings = [
    ...Array.from({ length: 50 }, () => finding({ pillar: 'security', severity: 'critical' })),
    ...Array.from({ length: 50 }, () => finding({ pillar: 'runtime', severity: 'critical' })),
    ...Array.from({ length: 50 }, () => finding({ pillar: 'architecture', severity: 'critical' })),
    ...Array.from({ length: 50 }, () => finding({ pillar: 'qa', severity: 'critical' })),
  ];
  const result = computeScores(findings);
  assert.equal(result.pillars[0].score, PILLAR_MAX_SCORES.security);
  assert.equal(result.total, MAX_TOTAL_SCORE);
  assert.equal(result.tier, 'red');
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
  assert.equal(summary.total, 3);
});
