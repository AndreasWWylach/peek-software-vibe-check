// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview ESLint provider gating tests (REG-023 — TypeScript scope).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eslintProvider, repoEslintConfig } from '../src/providers/eslint.mjs';

/** @param {string[]} languages */
function makeConfig(languages) {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages,
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}

test('REG-023: ESLint is applicable to TypeScript repos', () => {
  assert.equal(eslintProvider.applicable(makeConfig(['typescript'])), true);
  assert.equal(eslintProvider.applicable(makeConfig(['typescript', 'go'])), true);
  assert.equal(eslintProvider.applicable(makeConfig(['javascript'])), true);
  assert.equal(eslintProvider.applicable(makeConfig(['go', 'python'])), false);
  assert.equal(eslintProvider.applicable(makeConfig([])), false);
});

test('repoEslintConfig finds the flat config in repo-root order', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-eslint-'));
  try {
    assert.equal(repoEslintConfig(root), null);
    writeFileSync(join(root, 'eslint.config.mjs'), 'export default [];\n');
    assert.ok(repoEslintConfig(root)?.endsWith('eslint.config.mjs'));
    writeFileSync(join(root, 'eslint.config.js'), 'module.exports = [];\n');
    // `.js` wins per the documented precedence order.
    assert.ok(repoEslintConfig(root)?.endsWith('eslint.config.js'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TypeScript scope selection is fully encoded by applicable + repoEslintConfig', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-eslint-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'src', 'a.ts'), 'export const x: number = 1;\n');
    writeFileSync(join(root, 'eslint.config.mjs'), 'export default [];\n');
    assert.ok(repoEslintConfig(root), 'repo config found for the TS selection path');
    assert.equal(eslintProvider.applicable(makeConfig(['typescript'])), true);
    assert.equal(eslintProvider.applicable(makeConfig(['go'])), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
