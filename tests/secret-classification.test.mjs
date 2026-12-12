// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Tests for the shared secret classifier across providers —
 * semgrep TD-016 must agree with gitleaks/trivy on what is NOT a secret.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isClassifiedSecret } from '../src/providers/semgrep.mjs';
import { classifySecretValue, isSyntheticCredential } from '../src/secretClassify.mjs';

/** @param {string} file @param {number | null} line @param {string} [td]
 * @returns {import('../src/types.mjs').Finding} */
function tdFinding(file, line, td = 'TD-016') {
  return {
    id: 'x',
    kind: 'teardown',
    file,
    line,
    column: null,
    severity: 'critical',
    pillar: 'security',
    teardownId: td,
    title: 't',
    message: null,
    fixSummary: null,
    source: { provider: 'semgrep', ruleId: 'r' },
    dependency: null,
  };
}

test('semgrep TD-016 skips placeholder examples via the shared classifier', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-classify-'));
  try {
    writeFileSync(
      join(dir, 'secretClassify.mjs'),
      ' *   - Placeholder secrets (`sk_test_placeholder`, `changeme`, …).\n',
      'utf8',
    );
    assert.equal(isClassifiedSecret(tdFinding('secretClassify.mjs', 1), dir), true);

    // A real Stripe test key stays flagged.
    writeFileSync(join(dir, 'keys.ts'), "const stripe = 'sk_test_51Hq7abcdefghijklmnop';\n", 'utf8');
    assert.equal(isClassifiedSecret(tdFinding('keys.ts', 1), dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('semgrep TD-016 classification only applies to TD-016 with a line', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-classify-'));
  try {
    assert.equal(isClassifiedSecret(tdFinding('x.ts', 1, 'TD-033'), dir), false, 'non-TD-016 untouched');
    assert.equal(isClassifiedSecret(tdFinding('x.ts', null), dir), false, 'line-less findings untouched');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('A3: synthetic credential shapes are classified, not skipped and not scored', () => {
  assert.equal(isSyntheticCredential(`const key = '0123456789abcdef';`), true);
  assert.equal(isSyntheticCredential(`secret = "aaaaaaaaaaaaaaaa"`), true);
  assert.equal(isSyntheticCredential(`token = 'foobarbaz'`), true);
  assert.equal(isSyntheticCredential(`pw = 'qwerty123'`), true);
  assert.equal(isSyntheticCredential(`secret_key = 'fedcba9876543210fedcba9876543210'`), true, 'reversed sequential hex (PlatformKit)');
  assert.equal(isSyntheticCredential(`rawKey := "lsk_testapikey1234567890"`), true, 'test-api-key marker (LastSaaS)');
  assert.equal(isSyntheticCredential(`token = "Zm9vYmFyYmF6AQT3yZ0pQ0d0dGhlIHF1aWNrIGJyb3duIGZveA"`), true, 'base64 of foobarbaz (PlatformKit)');
  assert.equal(isSyntheticCredential(`key = 'sk_test_51Hq7abcdefghijklmnop'`), false, 'real-looking keys stay scored');
  assert.equal(isSyntheticCredential(`value = 'H8j2KpQx9m'`), false, 'high-entropy values stay scored');
  assert.equal(isSyntheticCredential(`password = 'the-frame-floor-chooses-this-1'`), false, 'passphrase-like values stay scored (human triage)');
});

test('A3: classifySecretValue separates the four dispositions', () => {
  assert.equal(classifySecretValue(`const key = '0123456789abcdef';`, '/x.ts'), 'synthetic');
  assert.equal(classifySecretValue(`secret = 'sk_test_51Hq7abcdefghijklmnop'`, '/x.ts'), 'scored');
  assert.equal(classifySecretValue(`password = 'changeme'`, '/x.ts'), 'inert');
  // public-by-design requires the Firebase Auth REST usage context (the
  // public web key only travels as the `key` query param there).
  assert.equal(
    classifySecretValue(`const key = 'AIzaSy0123456789abcdefghijklmnop';`, '/x.ts'),
    'scored',
  );
});

test('A3: semgrep TD-016 keeps synthetic shapes as findings (advisory), drops only inert/public', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-classify-'));
  try {
    // Synthetic shape: NOT classified non-secret → the finding survives as an
    // advisory (reported, not scored).
    writeFileSync(join(dir, 'keys.ts'), `const key = '0123456789abcdef01234567';\n`, 'utf8');
    assert.equal(isClassifiedSecret(tdFinding('keys.ts', 1), dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
