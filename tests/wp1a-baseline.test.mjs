// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-A registry-wide adoption baseline (WP1-R06): every
 * provider in the canonical registry produces an HONEST execution record
 * carrying all six execution dimensions, with unknown dimensions preserved as
 * unknown — never invented as zero/complete/adequate. A provider timeout must
 * surface as a failed execution with the timeout limitation, never as a clean
 * completion.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PROVIDERS } from '../src/run.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { ProviderTimeoutError } from '../src/proc.mjs';

/** @typedef {import('../src/types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../src/types.mjs').RunContext} RunContext */

/** @type {ScanConfig} */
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

/** @type {RunContext} */
const ctx = {
  repoRoot: '/repo',
  targets: ['/repo/src'],
  stack: {},
  log: () => {},
  noteDisabled: () => {},
  noteNotVerifiable: () => {},
};

const SIX_DIMENSIONS = ['status', 'declaredStatus', 'completeness', 'semanticContext', 'effectiveIdentity', 'limitations'];

test('the canonical registry lists all 21 providers with unique ids and the Provider contract', () => {
  assert.equal(PROVIDERS.length, 21, 'WP1-R06: no provider may silently escape the registry');
  const ids = PROVIDERS.map((provider) => provider.id);
  assert.equal(new Set(ids).size, ids.length, 'provider ids must be unique');
  for (const provider of PROVIDERS) {
    assert.equal(typeof provider.id, 'string');
    assert.equal(typeof provider.name, 'string');
    assert.equal(typeof provider.available, 'function');
    assert.equal(typeof provider.applicable, 'function');
    assert.equal(typeof provider.run, 'function');
  }
});

test('every real provider, when unavailable, yields an honest six-dimension execution record through the registry', async () => {
  for (const provider of PROVIDERS) {
    const stub = { ...provider, available: () => false };
    const { findings, executions, skipped } = await runProviders([stub], config, ctx);
    assert.equal(findings.length, 0, `${provider.id}: no findings when it never ran`);
    assert.equal(executions.length, 1, `${provider.id}: exactly one execution record`);
    const record = executions[0];
    for (const dim of SIX_DIMENSIONS) {
      assert.ok(dim in record, `${provider.id}: execution record is missing dimension '${dim}'`);
    }
    assert.equal(record.status, 'missing-prerequisite', `${provider.id}: status`);
    assert.equal(record.declaredStatus, 'missing-prerequisite', `${provider.id}: declaredStatus`);
    assert.equal(record.completeness, 'unknown', `${provider.id}: completeness must stay unknown`);
    assert.equal(record.semanticContext, 'unknown', `${provider.id}: semanticContext must stay unknown`);
    assert.deepEqual(
      record.effectiveIdentity,
      { binary: null, version: null, provenance: 'unknown' },
      `${provider.id}: effective identity must stay unknown (WP1-R03)`,
    );
    assert.deepEqual(record.limitations, [], `${provider.id}: limitations`);
    assert.equal(skipped.length, 1, `${provider.id}: skipped record`);
    assert.equal(skipped[0].reason, 'not-installed');
  }
});

test('a provider timeout surfaces as failed with the timeout limitation, never as a clean completion', async () => {
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => true,
    applicable: () => true,
    run: async () => {
      throw new ProviderTimeoutError('fake', ['--long'], 100);
    },
  };
  const { executions, skipped } = await runProviders([provider], config, ctx);
  assert.equal(executions.length, 1);
  assert.equal(executions[0].status, 'failed');
  assert.equal(executions[0].declaredStatus, 'failed');
  assert.ok(executions[0].limitations.some((limitation) => /exceeded its 100 ms execution budget/i.test(limitation)));
  assert.equal(skipped[0].reason, 'error');
});

test('a bare-findings provider run keeps honest unknown dimensions (success never implies completeness)', async () => {
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => [],
  };
  const { executions } = await runProviders([provider], config, ctx);
  const record = executions[0];
  for (const dim of SIX_DIMENSIONS) {
    assert.ok(dim in record, `missing dimension '${dim}'`);
  }
  assert.equal(record.status, 'completed-without-findings');
  assert.equal(record.completeness, 'unknown', 'a clean exit does NOT establish complete output');
  assert.equal(record.semanticContext, 'unknown', 'a clean exit does NOT establish adequate context');
  assert.equal(record.normalizationNote, null);
});

test('a provider-declared completeness/context/identity passes through the registry unchanged', async () => {
  const identity = { binary: '/repo/vendor/bin/phpstan', version: null, provenance: /** @type {const} */ ('project-local') };
  const provider = {
    id: 'fake',
    name: 'Fake',
    available: () => Promise.resolve(true),
    applicable: () => true,
    run: async () => ({
      findings: [],
      completeness: /** @type {const} */ ('complete'),
      semanticContext: /** @type {const} */ ('incomplete'),
      effectiveIdentity: identity,
    }),
  };
  const { executions } = await runProviders([provider], config, ctx);
  assert.equal(executions[0].completeness, 'complete');
  assert.equal(executions[0].semanticContext, 'incomplete');
  assert.deepEqual(executions[0].effectiveIdentity, identity);
});
