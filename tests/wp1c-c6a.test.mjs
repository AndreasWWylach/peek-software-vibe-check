// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C6-A contract fixtures — built-in provider execution and
 * applicability integrity (tests, firebase, csrf, cors, deps, headers,
 * ratelimit, ci). Binding decisions exercised here:
 *   - typed `not-applicable` for positively established non-applicability and
 *     for absence of eligible inputs (never an ordinary clean completion);
 *   - genuinely clean applicable inspections remain usable evidence
 *     (completed-without-findings, zero findings);
 *   - incomplete inspection (unreadable inputs, inspection-bound exceedance)
 *     suppresses unsupported ABSENCE conclusions and is disclosed;
 *   - unreadable rules/config/manifests are never evidence of absent auth,
 *     tests or coverage (C6-F04);
 *   - honest file-accounting units (C6-F03): counts count FILES, never
 *     findings/tables/declarations;
 *   - C6-F05 tests-provider telemetry: no-existing-targets is a typed
 *     non-applicability, distinct from an inspected target without tests.
 *
 * Read-failure fixtures are deterministic: directory-in-file-position entries
 * make `readFileSync` throw EISDIR regardless of privileges (ci, csrf, cors,
 * headers, ratelimit); where that is impossible (firebase rules discovery and
 * deps manifest discovery require real files), a chmod-000 file is used and
 * the fixture is skipped only under an elevated (root) test process.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { testsProvider } from '../src/providers/tests.mjs';
import { firebaseProvider } from '../src/providers/firebase.mjs';
import { csrfProvider } from '../src/providers/csrf.mjs';
import { corsProvider } from '../src/providers/cors.mjs';
import { depsProvider } from '../src/providers/deps.mjs';
import { headersProvider } from '../src/providers/headers.mjs';
import { rateLimitProvider } from '../src/providers/ratelimit.mjs';
import { ciProvider } from '../src/providers/ci.mjs';
import { runProviders } from '../src/providers/registry.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * @param {(root: string) => void} setup
 * @returns {{ root: string; cleanup: () => void }}
 */
function repo(setup) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c6a-'));
  setup(root);
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

/** @param {string} root @returns {any} minimal context */
function ctxFor(root, targets = [join(root, 'src')]) {
  return /** @type {any} */ ({ repoRoot: root, targets, stack: {}, log: () => {} });
}

/**
 * Unwrap a provider result (record or legacy array) into a record with a
 * findings array.
 * @param {ProviderResult | Finding[]} result
 * @returns {{ findings: Finding[]; status: string | undefined; reason: string | undefined; limitations: string[]; counts: { eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null } }}
 */
function record(result) {
  if (Array.isArray(result)) return { findings: result, status: undefined, reason: undefined, limitations: [], counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null } };
  return {
    findings: result.findings ?? [],
    status: result.status,
    reason: result.reason,
    limitations: result.limitations ?? [],
    counts: {
      eligibleFiles: result.counts?.eligibleFiles ?? null,
      analyzedFiles: result.counts?.analyzedFiles ?? null,
      skippedFiles: result.counts?.skippedFiles ?? null,
      executedRules: result.counts?.executedRules ?? null,
    },
  };
}

/** @param {Record<string, string>} deps */
const PKG = (deps) => JSON.stringify({ name: 'app', dependencies: deps });

// ---------------------------------------------------------------------------
// tests provider — C6-F05
// ---------------------------------------------------------------------------

test('C6-F05 tests: no existing targets is a typed non-applicability, distinct from an inspected target', async () => {
  const { root, cleanup } = repo(() => {});
  try {
    const out = record(await testsProvider.run(/** @type {any} */ ({}), ctxFor(root, [join(root, 'missing')])));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
    assert.match(out.reason ?? '', /no existing scan targets/);
    assert.deepEqual(out.counts, { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0, executedRules: null });
  } finally {
    cleanup();
  }
});

test('C6-F05 tests: an inspected target with no tests keeps the no-tests finding (usable evidence)', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.js'), 'export const x = 1;\n');
  });
  try {
    const out = record(await testsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, undefined, 'plain completed path — registry derives the status');
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-tests');
  } finally {
    cleanup();
  }
});

test('C6-F05 tests: honest eligible/analyzed/skipped telemetry counts files', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src', '__tests__'), { recursive: true });
    writeFileSync(join(r, 'src', '__tests__', 'ok.test.js'), 'test("x", () => expect(1).toBe(1));\n');
    writeFileSync(join(r, 'src', '__tests__', 'helpers.js'), 'export const fake = () => 1;\n');
  });
  try {
    const out = record(await testsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.counts.eligibleFiles, 2, 'recognized test files (both)');
    assert.equal(out.counts.analyzedFiles, 1, 'only the declaration-bearing file is judged');
    assert.equal(out.counts.skippedFiles, 1, 'helper file not judged');
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// firebase — C6-F04 rules read-failure integrity
// ---------------------------------------------------------------------------

const FIREBASE_PKG = PKG({ 'firebase-admin': '^12' });
const OPEN_RULES = 'service cloud.firestore { match /databases/{db}/documents { match /{document=**} { allow read, write: if true; } } }';
const AUTH_RULES = 'service cloud.firestore { match /databases/{db}/documents { match /{document=**} { allow read, write: if request.auth != null; } } }';

test('C6-F04 firebase: no Firebase markers is a typed non-applicability', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.js'), 'export const x = 1;\n');
  });
  try {
    const out = record(await firebaseProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
    assert.match(out.reason ?? '', /no Firebase markers/);
  } finally {
    cleanup();
  }
});

test('C6-F04 firebase: readable auth-requiring rules are a genuinely clean applicable inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), FIREBASE_PKG);
    writeFileSync(join(r, 'firestore.rules'), AUTH_RULES);
  });
  try {
    const out = record(await firebaseProvider.run(/** @type {any} */ ({}), ctxFor(root, [root])));
    assert.equal(out.status, undefined);
    assert.equal(out.findings.length, 0);
    assert.equal(out.limitations.length, 0);
    assert.deepEqual(out.counts, { eligibleFiles: 1, analyzedFiles: 1, skippedFiles: 0, executedRules: null });
  } finally {
    cleanup();
  }
});

test('C6-F04 firebase: open rules finding is preserved (positive evidence)', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), FIREBASE_PKG);
    writeFileSync(join(r, 'firestore.rules'), OPEN_RULES);
  });
  try {
    const out = record(await firebaseProvider.run(/** @type {any} */ ({}), ctxFor(root, [root])));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'open-rules');
  } finally {
    cleanup();
  }
});

test('C6-F04 firebase: unreadable rules are never evidence of absent auth — failed inspection, disclosed', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), FIREBASE_PKG);
    writeFileSync(join(r, 'firestore.rules'), AUTH_RULES);
    chmodSync(join(r, 'firestore.rules'), 0o000);
  });
  try {
    const out = record(await firebaseProvider.run(/** @type {any} */ ({}), ctxFor(root, [root])));
    assert.equal(out.status, 'failed');
    assert.equal(out.findings.length, 0, 'no no-auth fabrication from unreadable content');
    assert.ok(out.limitations.some((l) => /firestore\.rules could not be read/.test(l)));
    assert.deepEqual(out.counts, { eligibleFiles: 1, analyzedFiles: 0, skippedFiles: 1, executedRules: null });
  } finally {
    chmodSync(join(root, 'firestore.rules'), 0o644);
    cleanup();
  }
});

test('C6-F04 firebase: mixed readable storage + unreadable firestore rules is partial with disclosure', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), FIREBASE_PKG);
    writeFileSync(join(r, 'firestore.rules'), AUTH_RULES);
    // `storage.<bucket>.rules` is the supported per-bucket naming contract.
    writeFileSync(join(r, 'storage.rvmedia.rules'), 'service firebase.storage { match /b/{bucket}/o { match /{allPaths=**} { allow read, write: if request.auth != null; } } }');
    chmodSync(join(r, 'firestore.rules'), 0o000);
  });
  try {
    const out = record(await firebaseProvider.run(/** @type {any} */ ({}), ctxFor(root, [root])));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0, 'readable storage rules are clean; unreadable firestore rules never fabricate auth absence');
    assert.ok(out.limitations.some((l) => /firestore\.rules could not be read/.test(l)));
    assert.deepEqual(out.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1, executedRules: null });
  } finally {
    chmodSync(join(root, 'firestore.rules'), 0o644);
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// csrf — C6-F04 evidence integrity + UTF-16 code-unit bound disclosure
// ---------------------------------------------------------------------------

test('C6-F04 csrf: token-only app (no cookie auth) is a typed non-applicability under complete inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ jsonwebtoken: '^9' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import jwt from 'jsonwebtoken';\n");
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
  } finally {
    cleanup();
  }
});

test('C6-F04 csrf: cookie auth with no protection and complete inspection keeps the advisory finding', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import session from 'express-session';\n");
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-csrf-protection');
    assert.equal(out.findings[0].advisory, true);
  } finally {
    cleanup();
  }
});

test('C6-F04 csrf: positive protection evidence is preserved as a clean applicable inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "app.use(csrf({ cookie: true })); const t = csrfToken();\n");
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /CSRF protection evidence detected/.test(l)));
  } finally {
    cleanup();
  }
});

test('C6-F04 csrf: inspection-bound exceedance suppresses the absence finding and discloses code-unit semantics', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ 'express-session': '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    // Protection evidence sits BEYOND the 200,000-UTF-16-code-unit bound.
    writeFileSync(join(r, 'src', 'big.ts'), '// filler\n' + 'x'.repeat(210000) + '\napp.use(csrf());\n');
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'absence not established');
    assert.equal(out.findings.length, 0, 'unsupported absence finding suppressed');
    assert.ok(out.limitations.some((l) => /200,000-UTF-16-code-unit/.test(l)), 'bound described in UTF-16 code units, not bytes');
    assert.equal(out.counts.skippedFiles, 1, 'bound-exceeded file is not counted as analyzed');
  } finally {
    cleanup();
  }
});

test('C6-F04 csrf: unreadable auth evidence prevents claiming non-applicability', async () => {
  const { root, cleanup } = repo((r) => {
    // package.json as a DIRECTORY at the repo root: `readFileSync` throws
    // EISDIR deterministically regardless of privileges.
    mkdirSync(join(r, 'package.json'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'cookie-auth absence NOT established');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /package\.json could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('C6-F04 csrf: built-in protection is a clean applicable inspection with a disclosure', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ csurf: '^1' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await csrfProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /built in \(csurf\)/.test(l)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// cors — C6-F04 positive evidence + bound disclosure
// ---------------------------------------------------------------------------

test('C6-F04 cors: no server framework and no hosting config is a typed non-applicability under complete inspection', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'lib.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
  } finally {
    cleanup();
  }
});

test('C6-F04 cors: wildcard evidence within the bound is preserved', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "app.use(cors({ origin: '*' }));\n");
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'wildcard-cors');
  } finally {
    cleanup();
  }
});

test('C6-F04 cors: inspection-bound exceedance is disclosed; no complete coverage claimed', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'big.ts'), '// filler\n' + 'x'.repeat(210000) + "\napp.use(cors({ origin: '*' }));\n");
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0, 'wildcard beyond the bound is not established');
    assert.ok(out.limitations.some((l) => /UTF-16-code-unit/.test(l)));
  } finally {
    cleanup();
  }
});

test('C6-F04 cors: unreadable framework evidence prevents claiming non-applicability', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'package.json'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await corsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// deps — C6-F03 file-accounting units + C6-F04 unreadable/unparseable manifests
// ---------------------------------------------------------------------------

test('C6-F03 deps: zero manifests is a typed non-applicability with zero counts', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
    assert.deepEqual(out.counts, { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0, executedRules: null });
  } finally {
    cleanup();
  }
});

test('C6-F03 deps: counts count manifest FILES — never findings or declarations', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'package.json'), JSON.stringify({ dependencies: { lodash: '*', axios: 'latest', express: '^4' } }));
    writeFileSync(join(r, 'src', 'requirements.txt'), 'flask\nrequests>=2\n');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root, [join(root, 'src')])));
    // 3 floating declarations + 1 missing lockfile = 4 findings, but the
    // file-count fields hold the two manifest files — no unit substitution.
    assert.equal(out.findings.length, 5);
    assert.equal(out.counts.eligibleFiles, 2);
    assert.equal(out.counts.analyzedFiles, 2);
    assert.equal(out.counts.skippedFiles, 0);
    assert.equal(out.counts.executedRules, null, 'executed-rule counts are never manufactured');
  } finally {
    cleanup();
  }
});

test('C6-F04 deps: unreadable manifest is disclosed — never a clean completion (C6A-R04: failed)', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ lodash: '^4' }));
    chmodSync(join(r, 'package.json'), 0o000);
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'failed', 'all eligible manifests unreadable — no usable evidence');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /package\.json could not be read/.test(l)));
    assert.deepEqual(out.counts, { eligibleFiles: 1, analyzedFiles: 0, skippedFiles: 1, executedRules: null });
  } finally {
    chmodSync(join(root, 'package.json'), 0o644);
    cleanup();
  }
});

test('C6-F04 deps: unparseable manifest preserves the conservative lockfile check and fabricates no floating evidence', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), '{"dependencies": {"lodash": "*"');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    // Conservative missing-lockfile finding survives (unparseable manifests
    // are treated as dependency-bearing).
    assert.ok(out.findings.some((f) => f.source.ruleId === 'no-lockfile'));
    // No floating finding from content that could not be parsed.
    assert.equal(out.findings.some((f) => f.source.ruleId === 'floating-version'), false);
    assert.ok(out.limitations.some((l) => /unparseable/.test(l)));
    assert.equal(out.status, 'partially-completed');
  } finally {
    cleanup();
  }
});

test('C6-F04 deps: a genuinely clean pinned manifest set is a clean applicable inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.21' } }));
    writeFileSync(join(r, 'package-lock.json'), '{}');
  });
  try {
    const out = record(await depsProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, undefined);
    assert.equal(out.findings.length, 0);
    assert.equal(out.limitations.length, 0);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// headers / ratelimit — C6-F04 applicability + evidence integrity
// ---------------------------------------------------------------------------

test('C6-F04 headers: no framework under complete inspection is a typed non-applicability', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'lib.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'not-applicable');
    assert.equal(out.findings.length, 0);
  } finally {
    cleanup();
  }
});

test('C6-F04 headers: absence finding is only produced under complete inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-security-headers');
    assert.equal(out.findings[0].advisory, true);
  } finally {
    cleanup();
  }
});

test('C6-F04 headers: positive evidence is a clean applicable inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import helmet from 'helmet';\napp.use(helmet());\n");
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /header evidence detected/.test(l)));
  } finally {
    cleanup();
  }
});

test('C6-F04 headers: unreadable manifest prevents claiming non-applicability', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'package.json'), { recursive: true });
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), 'export const x = 1;\n');
  });
  try {
    const out = record(await headersProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0);
  } finally {
    cleanup();
  }
});

test('C6-F04 ratelimit: absence finding preserved under complete inspection; positive evidence clean', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await rateLimitProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-rate-limiting');
  } finally {
    cleanup();
  }
});

test('C6-F04 ratelimit: positive rate-limit dependency evidence is a clean applicable inspection', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, 'package.json'), PKG({ express: '^4', 'express-rate-limit': '^7' }));
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.ts'), "import express from 'express';\n");
  });
  try {
    const out = record(await rateLimitProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /rate-limiting evidence detected/.test(l)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// ci — C6-F04 unreadable configuration vs established absence
// ---------------------------------------------------------------------------

test('C6-F04 ci: established absence under the discovery contract keeps the no-pipeline finding', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, 'src'), { recursive: true });
    writeFileSync(join(r, 'src', 'app.js'), 'export const x = 1;\n');
  });
  try {
    const out = record(await ciProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-pipeline');
  } finally {
    cleanup();
  }
});

test('C6-F04 ci: unreadable configuration is never evidence of absent tests — failed inspection', async () => {
  const { root, cleanup } = repo((r) => {
    // A DIRECTORY in file position: `readFileSync` throws EISDIR
    // deterministically regardless of privileges.
    mkdirSync(join(r, '.github', 'workflows', 'broken.yml'), { recursive: true });
  });
  try {
    const out = record(await ciProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'failed');
    assert.equal(out.findings.length, 0, 'no no-tests fabrication from unreadable content');
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
    assert.deepEqual(out.counts, { eligibleFiles: 1, analyzedFiles: 0, skippedFiles: 1, executedRules: null });
  } finally {
    cleanup();
  }
});

test('C6-F04 ci: test-command absence is suppressed while any config is unreadable', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, '.github', 'workflows', 'broken.yml'), { recursive: true });
    writeFileSync(join(r, '.github', 'workflows', 'build.yml'), 'name: ci\njobs:\n  build:\n    steps:\n      - run: echo hi\n');
  });
  try {
    const out = record(await ciProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed');
    assert.equal(out.findings.length, 0, 'unsupported no-tests proposition suppressed');
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
    assert.deepEqual(out.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1, executedRules: null });
  } finally {
    cleanup();
  }
});

test('C6-F04 ci: readable tests+coverage with an unreadable sibling is partial-with-limitation (C6A-R02)', async () => {
  const { root, cleanup } = repo((r) => {
    mkdirSync(join(r, '.github', 'workflows', 'broken.yml'), { recursive: true });
    writeFileSync(join(r, '.github', 'workflows', 'ci.yml'), 'name: ci\njobs:\n  test:\n    steps:\n      - run: npm test -- --coverage\n');
  });
  try {
    const out = record(await ciProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.status, 'partially-completed', 'positive evidence never erases the unreadable-config incompleteness');
    assert.equal(out.findings.length, 0);
    assert.ok(out.limitations.some((l) => /could not be read/.test(l)));
  } finally {
    cleanup();
  }
});

test('C6-F04 ci: established test-command absence with all configs readable keeps the finding', async () => {
  const { root, cleanup } = repo((r) => {
    writeFileSync(join(r, '.gitlab-ci.yml'), 'build:\n  script:\n    - echo hi\n');
  });
  try {
    const out = record(await ciProvider.run(/** @type {any} */ ({}), ctxFor(root)));
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].source.ruleId, 'no-tests');
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Registry persistence — statuses, limitations and counts survive the pipeline
// ---------------------------------------------------------------------------

test('C6-A registry: typed status, reason, limitations and counts persist through runProviders', async () => {
  const { root, cleanup } = repo(() => {});
  try {
    const ctx = ctxFor(root, [join(root, 'missing')]);
    const { findings, skipped, executions } = await runProviders([testsProvider], /** @type {any} */ ({}), ctx);
    assert.equal(findings.length, 0);
    assert.equal(skipped.length, 1);
    assert.equal(skipped[0].id, 'tests');
    assert.equal(skipped[0].reason, 'not-applicable');
    const execution = executions.find((e) => e.provider === 'tests');
    assert.ok(execution);
    assert.equal(execution?.status, 'not-applicable');
    assert.equal(execution?.eligibleFiles, 0);
    assert.equal(execution?.analyzedFiles, 0);
    assert.equal(execution?.skippedFiles, 0);
    assert.ok((execution?.limitations ?? []).some((l) => /no existing scan targets/.test(l)));
  } finally {
    cleanup();
  }
});
