// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C7-B2 — Findings Summary completeness. Regressions proving
 * that every provider present in the code/advisory/test buckets gets exactly
 * one deterministic summary row (previously omitted: rls, ratelimit, csrf,
 * cors, tenant-rule and any future provider), while known-provider zero rows
 * and the OSV dependency-summary special case are preserved.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { renderMarkdown } from '../src/report.mjs';

/** @param {string} provider @param {string} [ruleId] */
const codeFinding = (provider, ruleId = 'x') => ({
  kind: 'teardown',
  teardownId: 'TD-008',
  pillar: 'security',
  severity: 'medium',
  file: 'src/a.ts',
  line: 1,
  title: `finding from ${provider}`,
  source: { provider, ruleId },
});

/** @param {{ findings: any[]; dependencies?: any }} [shape] */
function render(shape = { findings: [] }) {
  return renderMarkdown(
    /** @type {any} */ ({
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
      generatedAt: '2026-11-13T00:00:00.000Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings: shape.findings,
      dependencies: shape.dependencies ?? { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      notStaticallyVerifiable: [],
    }),
  );
}

/** Extract the Findings Summary table body.
 * @param {string} markdown */
function summaryRows(markdown) {
  const start = markdown.indexOf('## Findings Summary');
  const end = markdown.indexOf('\n\n', start + 10);
  return markdown.slice(start, end === -1 ? markdown.length : end);
}

test('B2 all five previously omitted providers get exactly one row with counts', () => {
  const markdown = render({
    findings: [
      codeFinding('rls'),
      codeFinding('ratelimit'),
      codeFinding('csrf'),
      codeFinding('cors'),
      codeFinding('tenant-rule'),
    ],
  });
  const rows = summaryRows(markdown);
  for (const provider of ['rls', 'ratelimit', 'csrf', 'cors', 'tenant-rule']) {
    assert.ok(rows.includes(`| ${provider} | 1 |`), `${provider} row present with count`);
    const occurrences = rows.split(`| ${provider} |`).length - 1;
    assert.equal(occurrences, 1, `${provider} appears exactly once`);
  }
});

test('B2 additional rows are appended after the known order in alphabetical order', () => {
  const markdown = render({
    findings: [codeFinding('tenant-rule'), codeFinding('rls'), codeFinding('csrf'), codeFinding('cors'), codeFinding('ratelimit')],
  });
  const rows = summaryRows(markdown);
  const rlsIdx = rows.indexOf('| rls |');
  const ratelimitIdx = rows.indexOf('| ratelimit |');
  const csrfIdx = rows.indexOf('| csrf |');
  const corsIdx = rows.indexOf('| cors |');
  const tenantIdx = rows.indexOf('| tenant-rule |');
  assert.ok(
    corsIdx < csrfIdx && csrfIdx < ratelimitIdx && ratelimitIdx < rlsIdx && rlsIdx < tenantIdx,
    'alphabetical tail ordering (cors < csrf < ratelimit < rls < tenant-rule)',
  );
  // Known providers keep their historical order and zero rows.
  assert.ok(rows.indexOf('| semgrep |') < rows.indexOf('| osv |') || !rows.includes('| osv |'));
  assert.ok(rows.includes('| gitleaks | 0 | — |'), 'known-provider zero row preserved');
});

test('B2 synthetic future provider is included automatically', () => {
  const markdown = render({ findings: [codeFinding('future-scan')] });
  assert.ok(summaryRows(markdown).includes('| future-scan | 1 |'));
});

test('B2 advisory-only and test-only providers keep their category qualifiers', () => {
  const markdown = render({
    findings: [
      { ...codeFinding('adv-only'), advisory: true },
      { ...codeFinding('test-only'), inTests: true },
    ],
  });
  const rows = summaryRows(markdown);
  assert.ok(rows.includes('| adv-only | 0 · 1 advisory |'));
  assert.ok(rows.includes('| test-only | 0 · 1 in tests |'));
});

test('B2 mixed-category provider reports counts plus qualifiers without duplication', () => {
  const markdown = render({
    findings: [
      codeFinding('mixed-scan'),
      { ...codeFinding('mixed-scan', 'y'), advisory: true },
      { ...codeFinding('mixed-scan', 'z'), inTests: true },
    ],
  });
  const rows = summaryRows(markdown);
  const occurrences = rows.split('| mixed-scan |').length - 1;
  assert.equal(occurrences, 1, 'one row for the mixed provider');
  assert.ok(rows.includes('| mixed-scan | 1 · 1 advisory · 1 in tests |'));
});

test('B2 OSV dependency-summary special case is preserved — no duplicate osv row', () => {
  const markdown = render({
    dependencies: { total: 1, critical: 1, high: 0, medium: 0, low: 0 },
    findings: [
      {
        kind: 'dependency',
        severity: 'critical',
        pillar: 'security',
        file: 'package-lock.json',
        line: null,
        title: 'osv advisory',
        source: { provider: 'osv', ruleId: 'CVE-1' },
        dependency: { package: 'p', version: '1', ecosystem: 'npm', cveIds: ['CVE-1'] },
      },
    ],
  });
  const rows = summaryRows(markdown);
  assert.ok(rows.includes('| OSV-Scanner | 1 affected package(s) |'), 'dependency summary preserved');
  assert.ok(!rows.includes('| osv |'), 'no lowercase duplicate osv row');
});

test('B2 no category leakage: advisories and in-test findings stay out of code rows', () => {
  const markdown = render({
    findings: [{ ...codeFinding('leak-scan'), advisory: true }],
  });
  const rows = summaryRows(markdown);
  assert.ok(rows.includes('| leak-scan | 0 · 1 advisory |'), 'advisory counted only in its qualifier');
  assert.ok(!rows.includes('| leak-scan | 1 |'), 'no code-count inflation');
});
