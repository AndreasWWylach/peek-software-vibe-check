// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Catalog REG-019 evidence gate + gosec Go fix summaries
 * (Phase B A1: technology-specific remediation must require evidence of the
 * relevant technology).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { enrichTeardowns } from '../src/catalog.mjs';
import { parseGosecJson } from '../src/providers/gosec.mjs';

/** @param {Partial<import('../src/types.mjs').Finding>} overrides */
function finding(overrides) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: 'test:1',
    kind: 'teardown',
    file: 'src/app.py',
    line: 1,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: 'TD-042',
    title: 'Shell command',
    message: null,
    fixSummary: null,
    source: { provider: 'bandit', ruleId: 'B602' },
    dependency: null,
    ...overrides,
  });
}

test('catalog fixSummary is inherited when the fact lists the finding language', async () => {
  const [enriched] = await enrichTeardowns([finding({ file: 'src/app.py', teardownId: 'TD-042' })]);
  assert.equal(enriched.severity, 'critical'); // catalog severity always applies
  assert.ok(enriched.fixSummary, 'python is listed for TD-042 → fixSummary inherited');
});

test('catalog fixSummary is NOT inherited by an unlisted language (REG-019)', async () => {
  // The catalog's TD-033 text is PHP (`%s prepare()`) and its languages list
  // has no `go` — a Go finding must not inherit it.
  const [enriched] = await enrichTeardowns([
    finding({ file: 'src/db.go', teardownId: 'TD-033', source: { provider: 'gosec', ruleId: 'G201' } }),
  ]);
  assert.equal(enriched.severity, 'critical'); // severity/pillar still apply
  assert.equal(enriched.fixSummary, null, 'no cross-stack remediation text');
});

test('provider-authored fix text always wins over the catalog', async () => {
  const [enriched] = await enrichTeardowns([
    finding({ file: 'src/db.go', teardownId: 'TD-033', fixSummary: 'Use placeholders (Go).' }),
  ]);
  assert.equal(enriched.fixSummary, 'Use placeholders (Go).');
});

test('unknown file extensions keep severity/pillar but never inherit fix text', async () => {
  const [enriched] = await enrichTeardowns([finding({ file: 'Dockerfile', teardownId: 'TD-042' })]);
  assert.equal(enriched.severity, 'critical');
  assert.equal(enriched.fixSummary, null);
});

test('gosec findings carry Go-authored fix summaries (not catalog text)', () => {
  const stdout = JSON.stringify({
    Issues: [
      { rule_id: 'G201', severity: 'HIGH', confidence: 'HIGH', details: 'SQL string formatting', file: '/repo/app.go', line: '9', column: '5' },
      { rule_id: 'G702', severity: 'HIGH', confidence: 'HIGH', details: 'Command injection', file: '/repo/app.go', line: '11', column: '20' },
    ],
  });
  const findings = parseGosecJson(stdout, '/repo');
  const sql = findings.find((f) => f.source.ruleId === 'G201');
  const shell = findings.find((f) => f.source.ruleId === 'G702');
  assert.ok(sql?.fixSummary, 'TD-033 Go fix summary present');
  assert.ok(shell?.fixSummary, 'TD-042 Go fix summary present');
  assert.ok(!sql?.fixSummary?.includes('prepare()'), 'no PHP wording');
  assert.ok(!shell?.fixSummary?.includes('execFile'), 'no Node wording');
});
