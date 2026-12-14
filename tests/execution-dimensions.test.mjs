// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 execution-dimension contract fixtures (FND-03, WP0-R05,
 * WP0-A02): the authoritative effective execution state, independent
 * completeness vs semantic-context dimensions, contradiction normalization
 * with preserved original declarations, and unknown-stays-unknown.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { executionRecord, normalizeExecution } from '../src/assessment.mjs';
import { runProviders } from '../src/providers/registry.mjs';

/** @typedef {import('../src/assessment.mjs').ProviderExecution} ProviderExecution */

test('contradictory declaration (completed-with-findings + truncated) normalizes to partially-completed with a recorded note', () => {
  const record = normalizeExecution(
    executionRecord('phpstan', 'completed-with-findings', {
      matches: 11,
      completeness: 'truncated',
    }),
  );
  assert.equal(record.status, 'partially-completed');
  assert.equal(record.declaredStatus, 'completed-with-findings');
  assert.equal(record.completeness, 'truncated');
  assert.match(record.normalizationNote ?? '', /contradictory execution declaration/i);
  assert.match(record.normalizationNote ?? '', /declaredStatus/i);
});

test('completed-without-findings + partial output normalizes to partially-completed', () => {
  const record = normalizeExecution(executionRecord('eslint', 'completed-without-findings', { completeness: 'partial' }));
  assert.equal(record.status, 'partially-completed');
  assert.equal(record.declaredStatus, 'completed-without-findings');
  assert.ok(record.normalizationNote);
});

test('unknown completeness stays unknown — success never implies complete output', () => {
  const record = normalizeExecution(executionRecord('semgrep', 'completed-with-findings', { matches: 4 }));
  assert.equal(record.status, 'completed-with-findings');
  assert.equal(record.completeness, 'unknown');
  assert.equal(record.semanticContext, 'unknown');
  assert.equal(record.normalizationNote, null);
});

test('complete output does NOT imply adequate semantic context (dimensions are independent)', () => {
  const record = normalizeExecution(
    executionRecord('phpstan', 'completed-with-findings', {
      matches: 3,
      completeness: 'complete',
      semanticContext: 'incomplete',
    }),
  );
  assert.equal(record.status, 'completed-with-findings');
  assert.equal(record.completeness, 'complete');
  assert.equal(record.semanticContext, 'incomplete');
});

test('effective analyzer identity + provenance is preserved', () => {
  const identity = { binary: '/app/vendor/bin/phpstan', version: '2.4.0', provenance: /** @type {const} */ ('project-local') };
  const record = normalizeExecution(
    executionRecord('phpstan', 'completed-with-findings', { matches: 1, effectiveIdentity: identity }),
  );
  assert.deepEqual(record.effectiveIdentity, identity);
});

test('normalization is idempotent — the original declaration survives re-normalization', () => {
  const first = normalizeExecution(executionRecord('x', 'completed-with-findings', { completeness: 'truncated' }));
  const second = normalizeExecution(first);
  assert.equal(second.status, 'partially-completed');
  assert.equal(second.declaredStatus, 'completed-with-findings');
  assert.equal(second.normalizationNote, first.normalizationNote);
});

test('registry-level fixture: a provider declaring completed + truncated is recorded as partially-completed with provenance', async () => {
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => ({
      findings: [{
        id: 'f:1',
        kind: /** @type {const} */ ('hygiene'),
        file: 'a.ts',
        line: 1,
        column: null,
        severity: /** @type {const} */ ('low'),
        pillar: /** @type {const} */ ('qa'),
        teardownId: null,
        title: 'x',
        message: null,
        fixSummary: null,
        source: { provider: 'fake', ruleId: 'x' },
        dependency: null,
      }],
      status: /** @type {const} */ ('completed-with-findings'),
      completeness: /** @type {const} */ ('truncated'),
    }),
  };
  const config = {
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    exclude: [],
    languages: ['typescript'],
    enabledRules: [],
    ruleParams: {},
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  };
  const ctx = {
    repoRoot: '/repo',
    targets: ['/repo/src'],
    stack: {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  };
  const { executions } = await runProviders([/** @type {any} */ (provider)], /** @type {any} */ (config), /** @type {any} */ (ctx));
  assert.equal(executions.length, 1);
  assert.equal(executions[0].status, 'partially-completed');
  assert.equal(executions[0].declaredStatus, 'completed-with-findings');
  assert.equal(executions[0].completeness, 'truncated');
  assert.equal(executions[0].semanticContext, 'unknown');
  assert.ok(executions[0].normalizationNote, 'contradiction recorded, never silently dropped');
  assert.equal(executions[0].matches, 1, 'findings are preserved alongside the normalized status');
});

test('registry-level fixture: an unadorned completion keeps unknown dimensions (never inferred)', async () => {
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => [],
  };
  const config = {
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    exclude: [],
    languages: ['typescript'],
    enabledRules: [],
    ruleParams: {},
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  };
  const ctx = {
    repoRoot: '/repo',
    targets: ['/repo/src'],
    stack: {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  };
  const { executions } = await runProviders([/** @type {any} */ (provider)], /** @type {any} */ (config), /** @type {any} */ (ctx));
  assert.equal(executions[0].status, 'completed-without-findings');
  assert.equal(executions[0].declaredStatus, 'completed-without-findings');
  assert.equal(executions[0].completeness, 'unknown');
  assert.equal(executions[0].semanticContext, 'unknown');
  assert.deepEqual(executions[0].effectiveIdentity, { binary: null, version: null, provenance: 'unknown' });
  assert.equal(executions[0].normalizationNote, null);
});

test('default execution records carry the unknown-identity placeholder and declared status', () => {
  const record = /** @type {ProviderExecution} */ (executionRecord('bandit', 'failed'));
  assert.equal(record.declaredStatus, 'failed');
  assert.equal(record.completeness, 'unknown');
  assert.equal(record.semanticContext, 'unknown');
  assert.deepEqual(record.effectiveIdentity, { binary: null, version: null, provenance: 'unknown' });
  assert.equal(record.normalizationNote, null);
});

test('WP0-F05 registry fixture: completed execution preserves declared limitations and semantic-context dimensions', async () => {
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => ({
      findings: [{
        id: 'f:1',
        kind: /** @type {const} */ ('hygiene'),
        file: 'a.ts',
        line: 1,
        column: null,
        severity: /** @type {const} */ ('low'),
        pillar: /** @type {const} */ ('qa'),
        teardownId: null,
        title: 'x',
        message: null,
        fixSummary: null,
        source: { provider: 'fake', ruleId: 'x' },
        dependency: null,
      }],
      status: /** @type {const} */ ('completed-with-findings'),
      limitations: ['framework configuration not resolved — semantic context incomplete'],
      semanticContext: /** @type {const} */ ('incomplete'),
      completeness: /** @type {const} */ ('complete'),
    }),
  };
  const config = {
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    exclude: [],
    languages: ['typescript'],
    enabledRules: [],
    ruleParams: {},
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  };
  const ctx = {
    repoRoot: '/repo',
    targets: ['/repo/src'],
    stack: {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  };
  const { executions } = await runProviders([/** @type {any} */ (provider)], /** @type {any} */ (config), /** @type {any} */ (ctx));
  assert.equal(executions.length, 1);
  const record = executions[0];
  assert.equal(record.status, 'completed-with-findings', 'completeness complete → status not downgraded');
  assert.equal(record.declaredStatus, 'completed-with-findings');
  assert.equal(record.completeness, 'complete');
  assert.equal(record.semanticContext, 'incomplete', 'semantic-context inadequacy is visible on a completed run');
  assert.deepEqual(record.limitations, ['framework configuration not resolved — semantic context incomplete'], 'limitations survive into the persisted execution record (F05)');
  assert.equal(record.normalizationNote, null);
});
