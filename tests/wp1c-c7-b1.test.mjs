// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C7-B1 — shared server-framework recognition consolidation.
 * Unit contracts for `detectServerFrameworks` in `src/stack.mjs` plus
 * provider-level equivalence regressions proving headers/ratelimit consume the
 * shared recognizer and cors retains its provider-local hosting/PHP evidence
 * with unchanged semantics (B1-R02).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { detectServerFrameworks } from '../src/stack.mjs';
import { headersProvider } from '../src/providers/headers.mjs';
import { corsProvider } from '../src/providers/cors.mjs';
import { rateLimitProvider } from '../src/providers/ratelimit.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * @param {(root: string) => void} setup
 * @returns {{ root: string; cleanup: () => void }}
 */
function repo(setup) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c7b1-'));
  setup(root);
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

/** @param {Record<string, string>} [deps] @param {Record<string, string>} [dev] @param {Record<string, string>} [peer] */
const PKG = (deps, dev, peer) =>
  JSON.stringify({ name: 'app', dependencies: deps ?? {}, devDependencies: dev ?? {}, peerDependencies: peer ?? {} });

/** @param {string} root @returns {any} minimal run context */
function ctxFor(root, targets = [join(root, 'src')]) {
  return { repoRoot: root, targets, stack: {}, log: () => {} };
}

/**
 * Unwrap a provider result into a record with findings/limitations/counts.
 * @param {ProviderResult | Finding[]} result
 */
function record(result) {
  if (Array.isArray(result)) return { findings: result, status: undefined, reason: undefined, limitations: [], counts: {} };
  return { findings: result.findings ?? [], status: result.status, reason: result.reason, limitations: result.limitations ?? [], counts: result.counts ?? {} };
}

// ---------------------------------------------------------------------------
// Shared recognizer unit contracts (src/stack.mjs)
// ---------------------------------------------------------------------------

test('B1 shared recognizer: npm dependencies/devDependencies/peerDependencies all recognized', () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }, { next: '^14' }, { koa: '^2' }));
  });
  try {
    const { frameworks, incomplete, limitations } = detectServerFrameworks(root, ['package.json']);
    assert.deepEqual([...frameworks], ['express', 'next', 'koa'], 'insertion order preserved');
    assert.equal(incomplete, false);
    assert.deepEqual(limitations, []);
  } finally {
    cleanup();
  }
});

test('B1 shared recognizer: requirements.txt and pyproject.toml Python recognition', () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'requirements.txt'), '# deps\nflask==3.0\nDjango>=4\n');
    // Unquoted TOML entries with a leading space — the preserved recognizer
    // regex requires `(^|\s)name\s*(=|>|<)` (pre-existing semantics).
    writeFileSync(join(r, 'pyproject.toml'), '[project]\ndependencies = [ fastapi>=0.100, requests ]\n');
  });
  try {
    const { frameworks } = detectServerFrameworks(root, ['requirements.txt', 'pyproject.toml']);
    assert.deepEqual([...frameworks], ['flask', 'django', 'fastapi'], 'line/TOML order preserved; unrelated package ignored');
  } finally {
    cleanup();
  }
});

test('B1 shared recognizer: pyproject recognition is opt-out for cors (no semantic expansion)', () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'pyproject.toml'), '[project]\ndependencies = [ flask>=3.0 ]\n');
  });
  try {
    const on = detectServerFrameworks(root, ['pyproject.toml']);
    assert.deepEqual([...on.frameworks], ['flask']);
    const off = detectServerFrameworks(root, ['pyproject.toml'], { pyproject: false });
    assert.equal(off.frameworks.size, 0, 'cors domain excludes pyproject signals');
    assert.equal(off.incomplete, false, 'skipped pyproject is not a read failure');
    assert.deepEqual(off.limitations, []);
  } finally {
    cleanup();
  }
});

test('B1 shared recognizer: malformed manifest is a disclosed read/parse failure, never clean', () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), '{ not json');
  });
  try {
    const { frameworks, incomplete, limitations } = detectServerFrameworks(root, ['package.json']);
    assert.equal(frameworks.size, 0);
    assert.equal(incomplete, true);
    assert.deepEqual(limitations, [
      'manifest package.json could not be read — its server-framework dependencies were not inspected',
    ]);
  } finally {
    cleanup();
  }
});

test('B1 shared recognizer: mixed manifest ordering is deterministic (first observation wins)', () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'requirements.txt'), 'flask\n');
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4', fastify: '^5' }));
  });
  try {
    const { frameworks } = detectServerFrameworks(root, ['requirements.txt', 'package.json']);
    assert.deepEqual([...frameworks], ['flask', 'express', 'fastify']);
    const reversed = detectServerFrameworks(root, ['package.json', 'requirements.txt']);
    assert.deepEqual([...reversed.frameworks], ['express', 'fastify', 'flask']);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Provider-level equivalence regressions
// ---------------------------------------------------------------------------

test('B1 headers: pyproject server framework keeps the legitimate advisory path', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'pyproject.toml'), '[project]\ndependencies = [ flask>=3.0 ]\n');
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.py'), 'x = 1\n');
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctxFor(root))));
    assert.equal(out.findings.length, 1, 'flask detected via shared recognizer → advisory finding');
    assert.match(out.findings[0].message ?? '', /flask/);
  } finally {
    cleanup();
  }
});

test('B1 cors: hosting-config and PHP signals are preserved through the local wrapper', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'nginx.conf'), 'server { add_header Access-Control-Allow-Origin *; }\n');
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'index.php'), '<?php header("Access-Control-Allow-Origin: *");\n');
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctxFor(root))));
    // Both the hosting config and the PHP source carry wildcard evidence.
    assert.equal(out.findings.length, 2);
    const files = out.findings.map((f) => f.file).sort();
    assert.deepEqual(files, ['nginx.conf', 'src/index.php']);
  } finally {
    cleanup();
  }
});

test('B1 cors: pyproject is NOT part of the cors evidence domain (no semantic expansion)', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'pyproject.toml'), '[project]\ndependencies = ["flask"]\n');
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.py'), 'x = 1\n');
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctxFor(root))));
    assert.equal(out.status, 'not-applicable', 'no framework and no CORS evidence → typed non-applicability (unchanged)');
    assert.equal(out.findings.length, 0);
  } finally {
    cleanup();
  }
});

test('B1 ratelimit: shared recognizer drives the same framework-gated applicability', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.js'), 'x = 1;\n');
  });
  try {
    const out = record(await rateLimitProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctxFor(root))));
    assert.equal(out.findings.length, 1, 'express detected → rate-limit advisory emitted');
    assert.match(out.findings[0].message ?? '', /express/);
  } finally {
    cleanup();
  }
});

test('B1 headers: unreadable manifest still prevents claiming non-applicability (shared failure path)', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'package.json'), { recursive: true }); // directory where a file belongs
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.js'), 'x = 1;\n');
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctxFor(root))));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)), 'shared read-failure disclosure preserved');
  } finally {
    cleanup();
  }
});
