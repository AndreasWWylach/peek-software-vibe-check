/**
 * @fileoverview Behavioral tests for the provisional M1 configuration
 * contract (`src/config.ts`): strict runtime validation of external JSON,
 * documented defaults, and rejection of unsupported fields and syntax.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  isValidExclusionEntry,
  normalizeExclusionEntry,
  parseConfig,
  readConfigFile,
} from '../src/config.js';

/**
 * Creates a temporary directory for one test and removes it afterwards.
 *
 * @param fn - The test body receiving the fixture directory path.
 */
async function withTempDir(fn: (dir: string) => void | Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'm1-config-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('accepts the minimal valid configuration with documented defaults', () => {
  const outcome = parseConfig({ version: 2, engine: '>=0.2.0' });
  assert.equal(outcome.ok, true);
  if (!outcome.ok) return;
  assert.deepEqual(outcome.config.targets, ['.']);
  assert.deepEqual(outcome.config.exclude, []);
  assert.deepEqual(outcome.config.analysis, { mode: 'automatic' });
  assert.equal(outcome.config.engine, '>=0.2.0');
});

test('accepts the full provisional configuration shape', () => {
  const outcome = parseConfig({
    version: 2,
    engine: '>=0.2.0',
    targets: ['src', 'api/'],
    exclude: ['src/generated/', 'docs'],
    analysis: { mode: 'automatic' },
  });
  assert.equal(outcome.ok, true);
  if (!outcome.ok) return;
  assert.deepEqual(outcome.config.targets, ['src', 'api/']);
  // Trailing separators are normalized away for deterministic comparison.
  assert.deepEqual(outcome.config.exclude, ['src/generated', 'docs']);
});

test('rejects non-object configuration', () => {
  for (const value of [null, 5, 'config', [], true]) {
    const outcome = parseConfig(value);
    assert.equal(outcome.ok, false, `expected rejection for ${JSON.stringify(value)}`);
  }
});

test('rejects unsupported configuration versions', () => {
  for (const version of [1, 3, '2', null, undefined]) {
    const outcome = parseConfig({ version, engine: '>=0.2.0' });
    assert.equal(outcome.ok, false, `expected rejection for version ${JSON.stringify(version)}`);
  }
});

test('rejects missing or invalid engine declarations', () => {
  for (const engine of [undefined, null, 5, '', '  ']) {
    const outcome = parseConfig({ version: 2, engine });
    assert.equal(outcome.ok, false, `expected rejection for engine ${JSON.stringify(engine)}`);
  }
});

test('rejects malformed targets and an explicitly empty target set', () => {
  for (const targets of ['src', 5, [1], [''], ['src', 7], []]) {
    const outcome = parseConfig({ version: 2, engine: '>=0.2.0', targets });
    assert.equal(outcome.ok, false, `expected rejection for targets ${JSON.stringify(targets)}`);
  }
});

test('rejects unsupported analysis modes and unknown analysis fields', () => {
  for (const analysis of [
    { mode: 'manual' },
    { mode: 'automatic', strict: true },
    'automatic',
  ]) {
    const outcome = parseConfig({ version: 2, engine: '>=0.2.0', analysis });
    assert.equal(outcome.ok, false, `expected rejection for analysis ${JSON.stringify(analysis)}`);
  }
});

test('rejects unknown configuration fields instead of ignoring them', () => {
  const outcome = parseConfig({
    version: 2,
    engine: '>=0.2.0',
    scoring: { weights: {} },
  });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.ok(outcome.errors.some((e) => e.includes('scoring')));
});

test('rejects unsupported exclusion syntax', () => {
  for (const entry of [
    '../outside',
    '/absolute',
    'a//b',
    '*.js',
    'src/[ab].ts',
    'src\\generated',
    '.',
    '..',
    '',
  ]) {
    assert.equal(isValidExclusionEntry(entry), false, `expected rejection for ${JSON.stringify(entry)}`);
    const outcome = parseConfig({ version: 2, engine: '>=0.2.0', exclude: [entry] });
    assert.equal(outcome.ok, false, `expected parse rejection for ${JSON.stringify(entry)}`);
  }
});

test('accepts and normalizes supported exclusion syntax', () => {
  for (const entry of ['src/generated', 'src/generated/', 'docs/legacy', 'one-file.ts']) {
    assert.equal(isValidExclusionEntry(entry), true, `expected acceptance for ${JSON.stringify(entry)}`);
  }
  assert.equal(normalizeExclusionEntry('src/generated/'), 'src/generated');
  assert.equal(normalizeExclusionEntry('plain'), 'plain');
});

test('collects every validation problem in one outcome', () => {
  const outcome = parseConfig({
    version: 1,
    engine: 5,
    unknownField: true,
    targets: [],
    analysis: { mode: 'strict' },
  });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.ok(outcome.errors.length >= 5, `expected many errors, got ${outcome.errors.length}: ${outcome.errors.join(' | ')}`);
});

test('readConfigFile reads and validates a real configuration file', async () => {
  await withTempDir((dir) => {
    const path = join(dir, 'peek-config.json');
    writeFileSync(path, JSON.stringify({ version: 2, engine: '>=0.2.0' }));
    return readConfigFile(path).then((config) => {
      assert.equal(config.version, 2);
      assert.deepEqual(config.targets, ['.']);
    });
  });
});

test('readConfigFile reports malformed JSON and validation errors with the path', async () => {
  await withTempDir(async (dir) => {
    const broken = join(dir, 'broken.json');
    writeFileSync(broken, '{ not json');
    await assert.rejects(readConfigFile(broken), /not valid JSON/);

    const invalid = join(dir, 'invalid.json');
    writeFileSync(invalid, JSON.stringify({ version: 3, engine: 'x' }));
    await assert.rejects(readConfigFile(invalid), /invalid configuration.*unsupported configuration version/s);
  });
});
