// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Provider-registry execution-status contract tests (REG-006/023):
 * a provider that returns before executing must never be recorded as
 * completing with zero findings; declared non-completed statuses are honored,
 * persisted with their reason, and surfaced as skipped checks.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runProviders } from '../src/providers/registry.mjs';

/**
 * @param {import('../src/types.mjs').Provider} provider
 * @returns {ReturnType<typeof runProviders>}
 */
function runOne(provider) {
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
  return runProviders([provider], /** @type {any} */ (config), /** @type {any} */ (ctx));
}

/** Fake finding shape (schema-conformant).
 * @param {string} title
 * @returns {import('../src/types.mjs').Finding}
 */
function finding(title) {
  return {
    id: `fake:${title}`,
    kind: 'hygiene',
    file: 'src/a.ts',
    line: 1,
    column: null,
    severity: 'low',
    pillar: 'qa',
    teardownId: null,
    title,
    message: null,
    fixSummary: null,
    source: { provider: 'fake', ruleId: 'x' },
    dependency: null,
  };
}

/** Provider whose run() returns the given value.
 * @param {any} run
 * @returns {import('../src/types.mjs').Provider}
 */
function fakeProvider(run) {
  return {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => run,
  };
}

test('declared missing-prerequisite is persisted with reason, never completed-without-findings', async () => {
  const { findings, skipped, executions } = await runOne(
    fakeProvider({ findings: [], status: 'missing-prerequisite', reason: 'vendor/autoload.php missing' }),
  );
  assert.equal(findings.length, 0);
  assert.equal(executions.length, 1);
  assert.equal(executions[0].status, 'missing-prerequisite');
  assert.equal(executions[0].matches, 0);
  assert.deepEqual(executions[0].limitations, ['vendor/autoload.php missing']);
  assert.equal(skipped.length, 1);
  assert.equal(skipped[0].reason, 'missing-prerequisite');
});

test('declared unsupported is persisted with reason and surfaced as a skipped check', async () => {
  const { executions, skipped } = await runOne(
    fakeProvider({ findings: [], status: 'unsupported', reason: 'multiple composer apps' }),
  );
  assert.equal(executions[0].status, 'unsupported');
  assert.equal(skipped.length, 1);
  assert.equal(skipped[0].reason, 'unsupported');
  assert.equal(skipped[0].detail, 'multiple composer apps');
});

test('partially-completed analysis keeps its findings, status and limitations, and is not a skip', async () => {
  const { findings, executions, skipped } = await runOne(
    fakeProvider({
      findings: [finding('kept')],
      status: 'partially-completed',
      limitations: ['second app not analyzed'],
    }),
  );
  assert.equal(findings.length, 1);
  assert.equal(executions[0].status, 'partially-completed');
  assert.equal(executions[0].matches, 1);
  assert.deepEqual(executions[0].limitations, ['second app not analyzed']);
  assert.equal(skipped.length, 0, 'partial completion is not a skipped check');
});

test('successful execution with zero findings stays completed-without-findings', async () => {
  const { executions, skipped } = await runOne(fakeProvider([]));
  assert.equal(executions[0].status, 'completed-without-findings');
  assert.equal(executions[0].matches, 0);
  assert.deepEqual(executions[0].limitations, []);
  assert.equal(skipped.length, 0);
});

test('successful execution with findings stays completed-with-findings', async () => {
  const { executions } = await runOne(fakeProvider([finding('one')]));
  assert.equal(executions[0].status, 'completed-with-findings');
  assert.equal(executions[0].matches, 1);
});

test('declared not-applicable is surfaced as a skipped check', async () => {
  const { executions, skipped } = await runOne(
    fakeProvider({ findings: [], status: 'not-applicable', reason: 'no composer.json in scope' }),
  );
  assert.equal(executions[0].status, 'not-applicable');
  assert.equal(skipped.length, 1);
  assert.equal(skipped[0].reason, 'not-applicable');
});

test('throwing providers remain failed with the error as a limitation', async () => {
  const { executions, skipped } = await runOne(
    fakeProvider(new Promise((_resolve, reject) => reject(new Error('boom')))),
  );
  assert.equal(executions[0].status, 'failed');
  assert.deepEqual(executions[0].limitations, ['boom']);
  assert.equal(skipped[0].reason, 'error');
});
