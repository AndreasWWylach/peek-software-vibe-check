// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Increment 3 applicability contract (I3-01/I3-02/I3-03/I3-04).
 *
 * Framework recognition is not inspection; configuration is not execution;
 * missing recognized evidence is not established absence. These controls pin
 * the discriminating outcomes:
 *
 *  - a framework recognized from manifest evidence is never presented as an
 *    established application framework;
 *  - a Laravel app (composer.json) reads as typed 'unsupported' for
 *    security-header inspection, never "no server framework detected";
 *  - uv-format pyproject dependency arrays are recognized (the Zulip
 *    django/tornado demonstration);
 *  - helmet is JS-only evidence (the Zulip emoji `:helmet:` false positive);
 *  - Django recognized from pyproject reads as built-in CSRF protection;
 *  - incomplete DISCOVERY can never authorize a clean not-applicable
 *    conclusion (C7-INV-01 / I3-03), and incomplete discovery WITHOUT usable
 *    inspection evidence is the established no-usable-evidence non-success
 *    ('failed') — never a partially-completed observation claim (I3-F01);
 *  - positive evidence never erases discovery limitations (I3-F01);
 *  - CI propositions are bounded to the inspected configuration: "no
 *    recognized test invocation", "configured test invocation without a
 *    recognized coverage reference" — execution, wrapper behavior and
 *    coverage enforcement stay unestablished (I3-F02);
 *  - a recognized project-local test wrapper establishes a CONFIGURED
 *    invocation only — execution and behavior stay unestablished; an
 *    unrelated script with a test-like name is not recognized;
 *  - a coverage reference is not established enforcement;
 *  - the downstream coverage summary classifies failed execution as a
 *    material limitation with NO observation basis, and partial completion
 *    with usable evidence as an observation basis.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { detectServerFrameworks } from '../src/stack.mjs';
import { headersProvider } from '../src/providers/headers.mjs';
import { corsProvider } from '../src/providers/cors.mjs';
import { rateLimitProvider } from '../src/providers/ratelimit.mjs';
import { csrfProvider } from '../src/providers/csrf.mjs';
import { ciProvider } from '../src/providers/ci.mjs';
import { testsProvider } from '../src/providers/tests.mjs';
import { coverageSummary, coverageConditions } from '../src/report.mjs';

/** Build a temp repo from a file map and return its root.
 * @param {Record<string, string>} files
 * @returns {string}
 */
function repo(files) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i3-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

/**
 * Run one provider against a temp repo with a `src` target.
 * @param {import('../src/types.mjs').Provider} provider
 * @param {string} root
 * @param {Record<string, unknown>} [extra]
 * @returns {Promise<any>}
 */
async function runProvider(provider, root, extra = {}) {
  const result = await provider.run(
    /** @type {any} */ ({}),
    /** @type {any} */ ({ repoRoot: root, targets: [join(root, 'src')], log: () => {}, ...extra }),
  );
  return /** @type {any} */ (Array.isArray(result) ? { findings: result } : result);
}

test('I3-01: uv-format pyproject dependency arrays are recognized (Zulip django/tornado demonstration)', () => {
  const root = repo({
    'pyproject.toml': '[project]\nname = "zulip-server"\nversion = "0.1.0"\n\n[dependency-groups]\nprod = [\n  "django[argon2]==5.2.*",\n  "tornado",\n]\nclassifiers = ["Framework :: Django"]\n',
  });
  try {
    const { frameworks } = detectServerFrameworks(root, ['pyproject.toml']);
    assert.deepEqual([...frameworks].sort(), ['django', 'tornado'], 'quoted uv array entries are dependency evidence');
    // The trove classifier is NOT a dependency token — but must not corrupt
    // the recognized set either.
    assert.ok(frameworks.has('django'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-01: Laravel headers inspection is typed unsupported, never "no server framework"', async () => {
  const root = repo({
    'composer.json': JSON.stringify({ require: { 'laravel/framework': '^11.0' } }),
    'src/app.php': '<?php echo "x";',
  });
  try {
    const result = await runProvider(headersProvider, root);
    assert.equal(result.status, 'unsupported', JSON.stringify(result.reason));
    assert.match(String(result.reason ?? ''), /laravel/);
    assert.equal((result.findings ?? []).length, 0, 'no fabricated absence finding');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-01: mixed supported/unsupported frameworks proceed with disclosure', async () => {
  const root = repo({
    'package.json': JSON.stringify({ dependencies: { express: '^4' } }),
    'composer.json': JSON.stringify({ require: { 'laravel/framework': '^11.0' } }),
    'src/app.js': "require('express')();\n",
  });
  try {
    const result = await runProvider(headersProvider, root);
    assert.notEqual(result.status, 'unsupported', 'supported portion keeps inspection');
    const limitations = /** @type {string[]} */ (result.limitations ?? []);
    assert.ok(limitations.some((l) => /not inspectable for security headers \(laravel\)/.test(l)), 'mixed portion disclosed');
    assert.equal((result.findings ?? []).length, 1, 'absence advisory over the supported portion');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-01: helmet is JS-only evidence — the emoji :helmet: false positive is gone', async () => {
  const root = repo({
    'pyproject.toml': '[project]\nname = "x"\ndependencies = ["django>=5.0"]\n',
    'src/emoji_names.py': 'EMOJI = { "military": ":helmet:" }\n',
  });
  try {
    const result = await runProvider(headersProvider, root);
    const positives = /** @type {string[]} */ (result.limitations ?? []).filter((l) => /evidence detected/.test(l));
    assert.equal(positives.length, 0, 'no fabricated evidence claim from a Python emoji name');
    assert.equal((result.findings ?? []).length, 1, 'absence advisory fires for the Django app');
    assert.match(String(result.findings?.[0]?.message ?? ''), /django/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-01: Django recognized from pyproject reads as built-in CSRF protection', async () => {
  const root = repo({
    'pyproject.toml': '[project]\nname = "x"\ndependencies = ["django>=5.0"]\n',
    'src/views.py': 'from django.http import HttpResponse\n',
  });
  try {
    const result = await runProvider(csrfProvider, root);
    const positives = /** @type {string[]} */ (result.limitations ?? []).filter((l) => /CSRF protection built in/.test(l));
    assert.ok(positives.length > 0, 'Django recognized as built-in CSRF');
    assert.equal((result.findings ?? []).length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F01: incomplete discovery with zero enumerated inputs → failed, no observation basis (C7-INV-01)', async () => {
  for (const provider of [corsProvider, headersProvider, rateLimitProvider, csrfProvider]) {
    const root = repo({});
    const src = join(root, 'src');
    mkdirSync(src);
    chmodSync(src, 0o000);
    try {
      const result = await runProvider(provider, root);
      assert.equal(result.status, 'failed', `${provider.id}: zero enumerated inputs never claim a partial observation basis`);
      assert.match(String(result.reason ?? ''), /discovery incomplete/);
      assert.equal((result.findings ?? []).length, 0, `${provider.id}: no findings without an observation basis`);
      assert.ok(
        (result.limitations ?? []).some((/** @type {any} */ l) => /could not be listed/.test(l)),
        `${provider.id}: unlistable target disclosed`,
      );
      const summary = coverageSummary(/** @type {any} */ ([{ provider: provider.id, status: result.status }]), [], []);
      assert.ok(
        summary.materialIncomplete.some((e) => e.provider === provider.id && e.state === 'failed'),
        `${provider.id}: summary classifies the outcome as failed execution`,
      );
      assert.equal(summary.coverageUnestablished, true, `${provider.id}: no observation basis downstream`);
      assert.equal(summary.unestablishedCause, 'known-failure');
      chmodSync(src, 0o755);
      // Complete discovery over the same (now listable) empty tree.
      const clean = await runProvider(provider, root);
      assert.equal(clean.status, 'not-applicable', `${provider.id}: complete empty discovery keeps positive non-applicability`);
    } finally {
      try { chmodSync(src, 0o755); } catch { /* restored */ }
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('I3-F01: recognized framework, zero eligible inputs, incomplete discovery → failed (recognition is not inspection)', async () => {
  for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
    const root = repo({
      'package.json': JSON.stringify({ dependencies: { express: '^4' } }),
    });
    const src = join(root, 'src');
    mkdirSync(src);
    chmodSync(src, 0o000);
    try {
      const result = await runProvider(provider, root);
      assert.equal(result.status, 'failed', `${provider.id}: framework recognition alone is not inspection`);
      assert.match(String(result.reason ?? ''), /discovery incomplete/);
      assert.equal((result.findings ?? []).length, 0, `${provider.id}: no absence finding over an uninspected population`);
    } finally {
      try { chmodSync(src, 0o755); } catch { /* restored */ }
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('I3-F01: no recognized framework + incomplete discovery → failed, non-applicability withheld', async () => {
  for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
    const root = repo({ 'README.md': '# x\n' });
    const src = join(root, 'src');
    mkdirSync(src);
    chmodSync(src, 0o000);
    try {
      const result = await runProvider(provider, root, { targets: [join(root, 'README.md'), src] });
      assert.equal(result.status, 'failed', `${provider.id}: clean non-applicability withheld`);
      assert.match(String(result.reason ?? ''), /non-applicability not established/);
    } finally {
      try { chmodSync(src, 0o755); } catch { /* restored */ }
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('I3-F01: csrf — no enumerated auth inputs + incomplete discovery → failed', async () => {
  const root = repo({ 'src/app.js': 'export const x = 1;\n' });
  const other = join(root, 'other');
  mkdirSync(other);
  chmodSync(other, 0o000);
  try {
    const result = await runProvider(csrfProvider, root, { targets: [join(root, 'src'), other] });
    assert.equal(result.status, 'failed');
    assert.match(String(result.reason ?? ''), /no observation basis/);
    assert.equal((result.findings ?? []).length, 0);
  } finally {
    try { chmodSync(other, 0o755); } catch { /* restored */ }
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F01: csrf — enumerated auth inputs inspected + incomplete discovery → partially-completed with the discovery limitation', async () => {
  const root = repo({ 'src/requirements.txt': 'requests==2.0\n' });
  const other = join(root, 'other');
  mkdirSync(other);
  chmodSync(other, 0o000);
  try {
    const result = await runProvider(csrfProvider, root, { targets: [join(root, 'src'), other] });
    assert.equal(result.status, 'partially-completed');
    assert.match(String(result.reason ?? ''), /discovery incomplete/);
    assert.ok((result.limitations ?? []).some((/** @type {any} */ l) => /could not be listed/.test(l)), 'discovery limitation disclosed');
  } finally {
    try { chmodSync(other, 0o755); } catch { /* restored */ }
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F01: positive evidence does not erase discovery limitations — csrf built-in protection', async () => {
  const root = repo({ 'package.json': JSON.stringify({ dependencies: { csurf: '^1' } }) });
  const src = join(root, 'src');
  mkdirSync(src);
  chmodSync(src, 0o000);
  try {
    const result = await runProvider(csrfProvider, root);
    assert.equal(result.status, 'partially-completed');
    assert.match(String(result.reason ?? ''), /discovery incomplete/);
    assert.ok((result.limitations ?? []).some((/** @type {any} */ l) => /built in \(csurf\)/.test(l)), 'positive evidence retained');
    assert.ok((result.limitations ?? []).some((/** @type {any} */ l) => /could not be listed/.test(l)), 'discovery limitation retained');
  } finally {
    try { chmodSync(src, 0o755); } catch { /* restored */ }
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F01: CI discovery with zero enumerated configs → failed, pipeline-absence withheld', async () => {
  const root = repo({});
  const wf = join(root, '.github', 'workflows');
  mkdirSync(wf, { recursive: true });
  chmodSync(wf, 0o000);
  try {
    const result = await runProvider(ciProvider, root);
    assert.equal(result.status, 'failed');
    assert.match(String(result.reason ?? ''), /discovery incomplete/);
    assert.equal((result.findings ?? []).length, 0, 'pipeline-absence proposition withheld');
    const summary = coverageSummary(/** @type {any} */ ([{ provider: 'ci', status: result.status }]), [], []);
    assert.ok(summary.materialIncomplete.some((e) => e.provider === 'ci' && e.state === 'failed'));
  } finally {
    try { chmodSync(wf, 0o755); } catch { /* restored */ }
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F01: downstream coverage summary interprets the corrected outcomes from real provider runs', async () => {
  // (a) failed execution (zero enumeration + incomplete discovery) — a
  // material limitation with NO observation basis.
  const rootA = repo({});
  const srcA = join(rootA, 'src');
  mkdirSync(srcA);
  chmodSync(srcA, 0o000);
  try {
    const failed = await runProvider(corsProvider, rootA);
    const summaryA = coverageSummary(/** @type {any} */ ([{ provider: 'cors', status: failed.status }]), [], []);
    assert.equal(summaryA.coverageUnestablished, true, 'failed execution establishes no observation basis');
    assert.equal(summaryA.unestablishedCause, 'known-failure');
    assert.ok(coverageConditions(summaryA).includes('cors failed — verify this analysis separately before launch.'));
  } finally {
    try { chmodSync(srcA, 0o755); } catch { /* restored */ }
    rmSync(rootA, { recursive: true, force: true });
  }

  // (b) complete empty discovery — positive non-applicability, never a failure.
  const rootB = repo({ 'src/app.js': 'export const x = 1;\n' });
  try {
    const clean = await runProvider(corsProvider, rootB);
    assert.equal(clean.status, 'not-applicable');
    const summaryB = coverageSummary(/** @type {any} */ ([{ provider: 'cors', status: clean.status }]), [], []);
    assert.equal(summaryB.notApplicableCount, 1);
    assert.equal(summaryB.materialIncomplete.length, 0, 'non-applicability is never a material gap');
    assert.equal(summaryB.coverageUnestablished, true);
    assert.equal(summaryB.unestablishedCause, 'non-applicable');
  } finally {
    rmSync(rootB, { recursive: true, force: true });
  }

  // (c) positive evidence + incomplete discovery — partial completion with
  // usable evidence keeps an observation basis and is disclosed.
  const rootC = repo({
    'package.json': JSON.stringify({ dependencies: { express: '^4' } }),
    'src/app.js': "const app = require('express')();\napp.use(require('cors')({ origin: '*' }));\n",
  });
  const otherC = join(rootC, 'other');
  mkdirSync(otherC);
  chmodSync(otherC, 0o000);
  try {
    const partial = await runProvider(corsProvider, rootC, { targets: [join(rootC, 'src'), otherC] });
    assert.equal(partial.status, 'partially-completed', 'positive evidence + incomplete discovery stays partial');
    assert.equal((partial.findings ?? []).length, 1, 'wildcard evidence retained');
    const summaryC = coverageSummary(/** @type {any} */ ([{ provider: 'cors', status: partial.status }]), [], []);
    assert.equal(summaryC.coverageUnestablished, false, 'partial completion with usable evidence keeps an observation basis');
    assert.deepEqual(summaryC.materialIncomplete.map((e) => e.state), ['completed partially']);
  } finally {
    try { chmodSync(otherC, 0o755); } catch { /* restored */ }
    rmSync(rootC, { recursive: true, force: true });
  }
});

test('I3-02: a configured test framework without executable tests is disclosed, never equated with tests', async () => {
  const root = repo({ 'src/package.json': JSON.stringify({ scripts: { test: 'jest' } }) });
  try {
    const result = await runProvider(testsProvider, root);
    const limitations = /** @type {string[]} */ (result.limitations ?? []);
    assert.ok(limitations.some((l) => /recognized test-runner invocation declared in (?:[^ (]*\/)?package\.json/.test(l)), 'configuration disclosed');
    assert.ok(limitations.some((l) => /declaration presence only/.test(l)), 'never equated with executable tests');
    assert.equal((result.findings ?? []).length, 1, 'no-test-files finding still fires');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-02: a direct recognized test command (manage.py test) suppresses the no-tests finding', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: python manage.py test\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    assert.equal((result.findings ?? []).filter((/** @type {any} */ f) => f.source.ruleId === 'no-tests').length, 0, 'no no-tests finding');
    assert.equal(result.status, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-02: a recognized project-local test wrapper establishes a CONFIGURED invocation only', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: ./tools/test-backend\n',
    'tools/test-backend': '#!/usr/bin/env python3\nfrom django.test.utils import get_runner\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    const limitations = /** @type {string[]} */ (result.limitations ?? []);
    assert.equal((result.findings ?? []).filter((/** @type {any} */ f) => f.source.ruleId === 'no-tests').length, 0, 'configured invocation suppresses the no-tests finding');
    assert.ok(limitations.some((l) => /project-local test wrapper recognized/.test(l)), 'wrapper disclosed');
    assert.ok(limitations.some((l) => /EXECUTION and BEHAVIOR remain unestablished/.test(l)), 'execution explicitly unestablished');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-02: an unrelated script with a test-like name is NOT recognized', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  build:\n    steps:\n      - run: ./tools/test-fixtures.sh\n',
    'tools/test-fixtures.sh': '#!/bin/sh\necho "generating fixtures"\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    assert.equal((result.findings ?? []).length, 1, 'no-tests finding still fires');
    assert.equal(result.findings?.[0]?.source.ruleId, 'no-tests');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-02: a coverage reference is not established enforcement', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: pytest\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    const finding = (result.findings ?? [])[0];
    assert.equal(finding?.source.ruleId, 'no-coverage');
    assert.equal(finding?.title, 'Configured test invocation without a recognized coverage reference');
    assert.match(String(finding?.message ?? ''), /not established by the inspected configuration/);
    assert.doesNotMatch(String(finding?.message ?? ''), /not tracked or enforced/, 'no enforcement claim');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F02: the no-tests proposition is bounded — no recognized test invocation in the inspected configuration', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  build:\n    steps:\n      - run: echo hi\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    const finding = (result.findings ?? [])[0];
    assert.equal(finding?.source.ruleId, 'no-tests');
    assert.equal(finding?.title, 'No recognized test invocation in inspected CI configuration');
    assert.match(String(finding?.message ?? ''), /inspected CI configuration/);
    assert.match(String(finding?.message ?? ''), /remains unestablished/);
    assert.doesNotMatch(String(finding?.title ?? ''), /runs no tests/, 'execution is never asserted');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-F02: the no-coverage proposition is bounded — execution, wrapper behavior and coverage enforcement stay unestablished', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: pytest\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    const finding = (result.findings ?? [])[0];
    assert.equal(finding?.source.ruleId, 'no-coverage');
    assert.match(String(finding?.message ?? ''), /remain unestablished/);
    assert.doesNotMatch(String(finding?.message ?? ''), /Tests run in CI/, 'execution is never asserted');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I3-02: a recognized coverage reference suppresses the coverage finding without claiming enforcement', async () => {
  const root = repo({
    '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: pytest --cov\n',
  });
  try {
    const result = await runProvider(ciProvider, root);
    assert.equal((result.findings ?? []).length, 0, 'coverage reference recognized');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
