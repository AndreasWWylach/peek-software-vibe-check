// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C6-A consolidated correctness-closure fixtures
 * (C6A-R01..R04):
 *   - R01: framework-detection incompleteness remains disclosed after a
 *     readable manifest establishes applicability (cors/headers/ratelimit).
 *   - R02: positive evidence never erases observed inspection failures —
 *     partial status with usable evidence (csrf/headers/ratelimit/ci).
 *   - R03: honest file populations — collected files are never counted as
 *     analyzed; early termination never reports a visited prefix as the full
 *     population; unknown measurements are omitted (null).
 *   - R04: applicable inspection attempted but entirely unsuccessful with no
 *     usable evidence is `failed`, never `partially-completed`.
 *
 * Deterministic read-failure fixtures: directory-in-file-position entries
 * (EISDIR, privilege-independent) for manifest and CI-config failures;
 * chmod-000 files (with a root skip guard) where real files are required.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { csrfProvider } from '../src/providers/csrf.mjs';
import { corsProvider } from '../src/providers/cors.mjs';
import { depsProvider } from '../src/providers/deps.mjs';
import { headersProvider } from '../src/providers/headers.mjs';
import { rateLimitProvider } from '../src/providers/ratelimit.mjs';
import { ciProvider } from '../src/providers/ci.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * @param {(root: string) => void} setup
 * @returns {{ root: string; cleanup: () => void }}
 */
function repo(setup) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c6acl-'));
  setup(root);
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

/** @param {string} root @returns {any} */
function ctxFor(root, targets = [join(root, 'src')]) {
  return /** @type {any} */ ({ repoRoot: root, targets, stack: {}, log: () => {} });
}

/**
 * @param {ProviderResult | Finding[]} result
 * @returns {{ findings: Finding[]; status: string | undefined; reason: string | undefined; limitations: string[]; counts: { eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null } | undefined }}
 */
function record(result) {
  if (Array.isArray(result)) return { findings: result, status: undefined, reason: undefined, limitations: [], counts: undefined };
  return {
    findings: result.findings ?? [],
    status: result.status,
    reason: result.reason,
    limitations: result.limitations ?? [],
    counts: result.counts
      ? { eligibleFiles: result.counts.eligibleFiles ?? null, analyzedFiles: result.counts.analyzedFiles ?? null, skippedFiles: result.counts.skippedFiles ?? null }
      : undefined,
  };
}

/** @param {Record<string, string>} deps */
const PKG = (deps) => JSON.stringify({ name: 'app', dependencies: deps });

// ---------------------------------------------------------------------------
// C6A-R01 — framework-detection incompleteness preserved after applicability
// ---------------------------------------------------------------------------

test('R01 cors: a readable manifest establishing express + an unreadable manifest stays incomplete (zero findings)', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    // requirements.txt as a DIRECTORY → readFileSync throws EISDIR regardless
    // of privileges.
    mkdirSync(join(r, 'requirements.txt'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'framework established but manifest failure disclosed');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /requirements\.txt could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R01 cors: mixed manifest with positive wildcard evidence keeps findings and partial status', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'requirements.txt'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "app.use(cors({ origin: '*' }));\n");
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'wildcard-cors');
    assert.ok(out.limitations.some((l) => /requirements\.txt could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R01 headers: mixed manifest with no header evidence keeps the finding and partial status', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'requirements.txt'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-security-headers');
    assert.ok(out.limitations.some((l) => /requirements\.txt could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R01/R02 headers: mixed manifest with positive evidence — zero findings, partial, failures visible', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'requirements.txt'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import helmet from 'helmet';\napp.use(helmet());\n");
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'positive evidence does not erase the manifest failure');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /header evidence detected/.test(l)));
    assert.ok(out.limitations.some((l) => /requirements\.txt could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R01/R02 ratelimit: mixed manifest with rate-limit dependency — zero findings, partial, failures visible', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4', 'express-rate-limit': '^7' }));
    mkdirSync(join(r, 'requirements.txt'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await rateLimitProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /rate-limiting evidence detected/.test(l)));
    assert.ok(out.limitations.some((l) => /requirements\.txt could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R02 ratelimit: positive evidence with an unreadable source file stays partial', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4', 'express-rate-limit': '^7' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
    chmodSync(join(r, 'src', 'app.ts'), 0o000);
  });
  try {
    const out = record(await rateLimitProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'dep-based positive evidence + observed source read failure');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
  } finally {
    chmodSync(join(root, 'src', 'app.ts'), 0o644);
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// C6A-R02 — positive evidence must not erase limitations (csrf)
// ---------------------------------------------------------------------------

test('R02 csrf: built-in protection with an unreadable manifest stays partial and disclosed', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ csurf: '^1' }));
    // composer.json as a DIRECTORY → auth-phase read failure (EISDIR).
    mkdirSync(join(r, 'composer.json'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'built-in protection never erases the auth-phase failure');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /built in \(csurf\)/.test(l)));
    assert.ok(out.limitations.some((l) => /composer\.json could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('R02 csrf: positive protection evidence with an auth-phase failure stays partial', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'composer.json'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "app.use(csrf({ cookie: true })); const t = csrfToken();\n");
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /CSRF protection evidence detected/.test(l)));
    assert.ok(out.limitations.some((l) => /composer\.json could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// C6A-R03 — honest file populations
// ---------------------------------------------------------------------------

test('R03: applicability paths emit no fabricated counts (collected ≠ analyzed)', async () => {
  for (const { provider, name } of [
    { provider: csrfProvider, name: 'csrf' },
    { provider: corsProvider, name: 'cors' },
    { provider: headersProvider, name: 'headers' },
    { provider: rateLimitProvider, name: 'ratelimit' },
  ]) {
    const { root, cleanup } = repo((r) => {
      mkdirSync(join(r, 'src'), { recursive: true });
      writeFileSync(join(r, 'src', 'lib.ts'), 'export const x = 1;\n');
    });
    try {
      const out = record(await provider.run(/** @type {any} */ ({}), ctxFor(root)));
      assert.equal(out.status, 'not-applicable', `${name} applicability path`);
      assert.equal(out.counts, undefined, `${name}: no counts manufactured on the applicability path`);
    } finally {
      cleanup();
    }
  }
});

test('R03 headers: early termination omits counts (visited prefix ≠ eligible population)', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'a.ts'), "import helmet from 'helmet';\napp.use(helmet());\n");
    writeFileSync(join(r, 'src', 'b.ts'), 'export const y = 2;\n');
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /header evidence detected/.test(l)));
    assert.equal(out.counts, undefined, 'early-terminated scan must not report a prefix as the whole population');
  } finally {
    cleanup();
  }
});

test('R03 deps: unparseable manifests are excluded from the analyzed count and disclosed', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), '{"dependencies": {"lodash": "*"');
    writeFileSync(join(r, 'requirements.txt'), 'flask==2.3.0\n');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root, [join(root, 'src')])));
    assert.equal(out.counts?.eligibleFiles, 2);
    assert.equal(out.counts?.analyzedFiles, 1, 'unparseable manifest not counted as analyzed');
    assert.equal(out.counts?.skippedFiles, 1);
    assert.ok(out.limitations.some((l) => /excluded from the analyzed-file count/.test(l)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// C6A-R04 — failed versus partially completed
// ---------------------------------------------------------------------------

test('R04 cors: all eligible source reads failing is failed, not partial', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
    chmodSync(join(r, 'src', 'app.ts'), 0o000);
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'failed', 'framework applicability alone is not usable CORS inspection');
    assert.equal(out.findings.length, 0);
    assert.equal(out.counts?.eligibleFiles, 1);
    assert.equal(out.counts?.analyzedFiles, 0);
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
  } finally {
    chmodSync(join(root, 'src', 'app.ts'), 0o644);
    cleanup();
  }
});

test('R04 headers: all eligible source reads failing is failed, not partial', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
    chmodSync(join(r, 'src', 'app.ts'), 0o000);
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'failed');
    assert.equal(out.findings.length, 0);
    assert.equal(out.counts?.eligibleFiles, 1);
    assert.equal(out.counts?.analyzedFiles, 0);
  } finally {
    chmodSync(join(root, 'src', 'app.ts'), 0o644);
    cleanup();
  }
});

test('R04 csrf: cookie auth established but all evidence reads failing is failed, not partial', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import session from 'express-session';\n");
    chmodSync(join(r, 'src', 'app.ts'), 0o000);
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'failed', 'auth evidence alone is not usable protection-evidence inspection');
    assert.equal(out.findings.length, 0);
    assert.equal(out.counts?.eligibleFiles, 1);
    assert.equal(out.counts?.analyzedFiles, 0);
  } finally {
    chmodSync(join(root, 'src', 'app.ts'), 0o644);
    cleanup();
  }
});

test('R04 deps: mixed usable and failed inspection stays partial with findings preserved', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ lodash: '*' }));
    chmodSync(join(r, 'package.json'), 0o000);
    writeFileSync(join(r, 'requirements.txt'), 'flask\n');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root, [join(root, 'src')])));
    assert.equal(out.status, 'partially-completed', 'mixed usable (floating finding) + failed (unreadable manifest)');
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'floating-version');
    assert.equal(out.counts?.eligibleFiles, 2);
    assert.equal(out.counts?.analyzedFiles, 1);
    assert.equal(out.counts?.skippedFiles, 1);
  } finally {
    chmodSync(join(root, 'package.json'), 0o644);
    cleanup();
  }
});

test('R04 final csrf: mixed bounded usable inspection + read failure is partial, never failed', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    // Successfully read but beyond the 200,000-UTF-16-code-unit bound — usable
    // partial evidence that must prevent `failed` when another file is
    // unreadable (C6A-R04 final, consistent with cors).
    writeFileSync(join(r, 'src', 'big.ts'), '// filler\n' + 'x'.repeat(210000) + '\n');
    writeFileSync(join(r, 'src', 'app.ts'), "import session from 'express-session';\n");
    chmodSync(join(r, 'src', 'app.ts'), 0o000);
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'bounded inspected file is usable partial evidence');
    assert.equal(out.findings.length, 0, 'absence finding suppressed under incomplete inspection');
    assert.equal(out.counts?.eligibleFiles, 2);
    assert.equal(out.counts?.analyzedFiles, 0, 'bounded files do not count as analyzed');
    assert.equal(out.counts?.skippedFiles, 2, 'one unreadable + one bound-exceeded');
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
    assert.ok(out.limitations.some((l) => /UTF-16-code-unit/.test(l)));
  } finally {
    chmodSync(join(root, 'src', 'app.ts'), 0o644);
    cleanup();
  }
});

test('R04 clean control: applicable complete inspection with zero findings stays completed', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, undefined, 'plain completed path');
    assert.equal(out.findings.length, 0);
    assert.equal(out.counts?.eligibleFiles, 1);
    assert.equal(out.counts?.analyzedFiles, 1);
    assert.equal(out.counts?.skippedFiles, 0);
  } finally {
    cleanup();
  }
});
