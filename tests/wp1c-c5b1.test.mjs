// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B1 contract fixtures — Bandit, Gosec and Madge
 * execution-integrity adoption. Deterministic injected runners for
 * defensive conditions; real-analyzer production-chain coverage lives in
 * `tests/wp1c-c5b1-production.test.mjs`.
 *
 * Binding decisions exercised here: B1-D01 (gosec non-quiet invocation,
 * empty stdout never clean), B1-D02 (findings-bearing exit ≠ partial
 * execution; bandit in-band errors; gosec Golang errors independent of
 * findings), B1-D03 (madge per-target strategy; non-JSON = declared
 * failure; failed targets never concealed), B1-F01/F02/F03/F04
 * (attribution, structural admission, declared counts, safety).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { createBanditProvider, analyzeBanditOutput } from '../src/providers/bandit.mjs';
import { createGosecProvider, analyzeGosecOutput } from '../src/providers/gosec.mjs';
import { createMadgeProvider, analyzeMadgeTargetOutput } from '../src/providers/madge.mjs';

void analyzeMadgeTargetOutput;
void analyzeBanditOutput;
void analyzeGosecOutput;

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */

/** @param {string[]} languages */
function makeConfig(languages) {
  return /** @type {ScanConfig} */ ({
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

/**
 * Scripted-runner harness shared by all three providers.
 * @param {{ provider: 'bandit' | 'gosec' | 'madge'; responses: Array<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probe?: { status?: number | null; stdout?: string; signal?: string | null } | null; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages: string[]; apply: (deps: { attemptRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }) => import('../src/types.mjs').Provider }} params
 */
async function runProviderHarness({ provider, responses, probe = { status: 0, stdout: '', signal: null }, targets = ['src'], create = [], createContent = {}, languages, apply }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b1-'));
  try {
    for (const rel of create) {
      const abs = join(root, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, createContent[rel] ?? 'placeholder\n', 'utf8');
    }
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (async (_command, args, opts) => {
      calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
      if (args[0] === '--version' || args[0] === '-version') {
        if (probe === null) return {};
        return { status: probe.status, stdout: probe.stdout, signal: probe.signal };
      }
      const next = responses.shift();
      if (!next) throw new Error('no scripted response left');
      return { status: next.status, stdout: next.stdout?.replaceAll('__ROOT__', root), stderr: next.stderr, signal: next.signal };
    });
    const probeRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (attemptRunner);
    const created = apply({ attemptRunner, probeRunner });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {ProviderResult} */ (await created.run(makeConfig(languages), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages: string[] }} p */
function runBandit(p) {
  return runProviderHarness({ provider: 'bandit', apply: (deps) => createBanditProvider(deps), ...p });
}
/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages: string[] }} p */
function runGosec(p) {
  return runProviderHarness({ provider: 'gosec', apply: (deps) => createGosecProvider(deps), ...p });
}
/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages: string[] }} p */
function runMadge(p) {
  return runProviderHarness({ provider: 'madge', apply: (deps) => createMadgeProvider(deps), ...p });
}

/** Bandit JSON payload builder. @param {Array<Record<string, any>>} results @param {Array<Record<string, any>>} errors */
function banditDoc(results, errors = []) {
  return JSON.stringify({ errors, generated_at: '2026-12-19T00:00:00Z', metrics: { _totals: { loc: 0 } }, results });
}

/** Gosec JSON payload builder.
 * @param {Array<Record<string, unknown>>} issues
 * @param {Record<string, unknown>} golangErrors
 * @param {Record<string, unknown>} stats
 */
function gosecDoc(issues, golangErrors = {}, stats = { files: 1, lines: 5, nosec: 0, found: issues.length }) {
  return JSON.stringify({ 'Golang errors': golangErrors, Issues: issues, Stats: stats, GosecVersion: '2.30.0' });
}

// ---------------------------------------------------------------------------
// Bandit
// ---------------------------------------------------------------------------

test('B1 bandit: findings-bearing exit 1 is a NORMAL outcome — findings retained, not partially-completed', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n  python version = 3.10.12\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 1,
      signal: null,
      stdout: banditDoc([{ test_id: 'B105', issue_severity: 'HIGH', issue_text: 'hardcoded password', filename: '__ROOT__/src/a.py', line_number: 1, issue_confidence: 'HIGH' }]),
    }],
  });
  assert.equal(result.status, undefined, 'normal findings-bearing exit is completed-with-findings, never partially-completed (B1-D02)');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.teardownId, 'TD-016', 'TD mapping preserved');
  assert.equal(result.findings?.[0]?.advisory, false);
  assert.equal(result.counts?.analyzedFiles, null, 'no manufactured counts');
  assert.equal(result.effectiveIdentity?.version, '1.9.4', 'declared identity');
});

test('B1 bandit: clean exit 0 with empty results is completed-without-findings', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{ status: 0, signal: null, stdout: banditDoc([]) }],
  });
  assert.equal(result.status, undefined);
  assert.equal(result.findings?.length, 0);
});

test('B1 bandit MT42: exit 0 with in-band errors is NEVER an unqualified clean outcome', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 0,
      signal: null,
      stdout: banditDoc([], [{ filename: '/gone/x', reason: 'No such file or directory' }]),
    }],
  });
  assert.equal(result.status, 'partially-completed', 'in-band errors are blockers (B1-D02)');
  assert.ok((result.limitations ?? []).some((l) => /1 in-band target error/.test(l)));
});

test('B1 bandit: mixed findings + in-band errors — findings retained, partially-completed', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 0,
      signal: null,
      stdout: banditDoc(
        [{ test_id: 'B602', issue_severity: 'MEDIUM', issue_text: 'shell true', filename: '__ROOT__/src/a.py', line_number: 2, issue_confidence: 'HIGH' }],
        [{ filename: '/gone/x', reason: 'missing' }],
      ),
    }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 1, 'valid findings retained alongside errors');
});

test('B1 bandit: all configured targets missing → typed non-execution, never a clean run', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    responses: [],
    targets: ['does-not-exist-dir'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 0);
  assert.match(result.reason ?? '', /do not exist/);
});

test('B1 bandit: non-JSON stdout → unusable payload, partially-completed', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{ status: 0, signal: null, stdout: 'not json' }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /no usable diagnostic payload/.test(l)));
});

test('B1 bandit MT43: structurally invalid results are malformed — valid siblings survive', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 1,
      signal: null,
      stdout: banditDoc([
        { test_id: 42, issue_severity: 'HIGH', issue_text: 'x', filename: '__ROOT__/src/a.py', line_number: 1 },
        { test_id: 'B602', issue_severity: 'MEDIUM', issue_text: 'shell true', filename: '__ROOT__/src/a.py', line_number: 2, issue_confidence: 'HIGH' },
        { test_id: 'B603', issue_severity: 'MEDIUM', issue_text: 'ok', filename: '__ROOT__/src/a.py', line_number: -1, issue_confidence: 'HIGH' },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'only the valid sibling admitted');
  assert.equal(result.status, 'partially-completed', 'malformed entries are blockers');
  assert.ok((result.limitations ?? []).some((l) => /2 malformed result entrie/.test(l)));
});

test('B1 bandit: out-of-repository paths are unattributable and excluded', async () => {
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 1,
      signal: null,
      stdout: banditDoc([{ test_id: 'B602', issue_severity: 'MEDIUM', issue_text: 'shell', filename: '/elsewhere/x.py', line_number: 2, issue_confidence: 'HIGH' }]),
    }],
  });
  assert.equal(result.findings?.length, 0);
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
});

test('B1 bandit: RC-5 title/message bounds are disclosed, never silent', async () => {
  const longText = 'x'.repeat(400);
  const { result } = await runBandit({
    languages: ['python'],
    probe: { status: 0, stdout: 'bandit 1.9.4\n', signal: null },
    create: ['src/a.py'],
    responses: [{
      status: 1,
      signal: null,
      stdout: banditDoc([{ test_id: 'B999', issue_severity: 'LOW', issue_text: longText, filename: '__ROOT__/src/a.py', line_number: 1, issue_confidence: 'LOW' }]),
    }],
  });
  assert.equal(result.findings?.[0]?.title?.length, 300, 'title bounded to the shared policy');
  assert.ok((result.limitations ?? []).some((l) => /bounded to 300 chars/.test(l)));
});

// ---------------------------------------------------------------------------
// Gosec
// ---------------------------------------------------------------------------

test('B1 gosec: findings-bearing exit 1 is a NORMAL outcome', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'Subprocess launched with variable', file: '__ROOT__/main.go', line: 7, column: 9 }]),
    }],
  });
  assert.equal(result.status, undefined, 'normal findings exit (B1-D02)');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.advisory, true, 'G204 stays advisory');
  assert.equal(result.counts?.analyzedFiles, 1, 'declared Stats.files validated and persisted (B1-F03)');
  assert.equal(result.effectiveIdentity?.version, '2.30.0');
});

test('B1 gosec: clean exit 0 with JSON payload is completed-without-findings', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{ status: 0, signal: null, stdout: gosecDoc([], {}, { files: 3, lines: 20, nosec: 0, found: 0 }) }],
  });
  assert.equal(result.status, undefined);
  assert.equal(result.findings?.length, 0);
  assert.equal(result.counts?.analyzedFiles, 3);
});

test('B1 gosec: multi-line version probe output establishes the declared version (observed 66-byte shape)', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\nGit tag: v2.30.0\nBuild date: 2026-10-23T09:12:01Z', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{ status: 0, signal: null, stdout: gosecDoc([]) }],
  });
  assert.equal(result.effectiveIdentity?.version, '2.30.0');
});

test('B1 gosec MT44: Golang type errors are an actual tooling failure, independent of findings', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: gosecDoc([], { '__ROOT__/main.go': [{ line: 3, column: 6, error: 'other declaration of main' }] }, { files: 1, lines: 5, nosec: 0, found: 0 }),
    }],
  });
  assert.equal(result.status, 'partially-completed', 'type errors are a tooling failure, not a normal outcome');
  assert.ok((result.limitations ?? []).some((l) => /1 Golang type error/.test(l)));
  assert.equal(result.findings?.length, 0);
});

test('B1 gosec MT45: EMPTY stdout NEVER establishes a successful clean analysis', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{ status: 0, signal: null, stdout: '' }],
  });
  assert.equal(result.status, 'partially-completed', 'empty stdout + zero exit is unusable, never clean (B1-D01)');
  assert.ok((result.limitations ?? []).some((l) => /no usable diagnostic payload/.test(l)));
});

test('B1 gosec: no go.mod/go.sum → typed missing-prerequisite, never a bare findings array', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    responses: [],
    targets: ['src'],
  });
  assert.equal(result.status, 'missing-prerequisite');
  assert.equal(result.findings?.length, 0);
});

test('B1 gosec: structurally invalid issues are malformed; valid siblings survive', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: gosecDoc([
        { rule_id: 7, severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/main.go', line: '1', column: '1' },
        // The observed gosec contract reports coordinates as digit strings.
        { rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'Subprocess launched with variable', file: '__ROOT__/main.go', line: '7', column: '9' },
        { rule_id: 'G301', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/main.go', line: 'NaN', column: '1' },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'only the valid sibling admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /2 malformed issue entrie/.test(l)));
});

test('B1 gosec: out-of-repository paths are unattributable (B1-F01)', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '/elsewhere/main.go', line: 7, column: 9 }]),
    }],
  });
  assert.equal(result.findings?.length, 0);
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
});

test('B1 gosec MT46: invalid Stats.files is never persisted — counts stay null', async () => {
  const { result } = await runGosec({
    languages: ['go'],
    probe: { status: 0, stdout: 'Version: 2.30.0\n', signal: null },
    create: ['go.mod'],
    createContent: { 'go.mod': 'module m\n\ngo 1.18\n' },
    responses: [{ status: 0, signal: null, stdout: gosecDoc([], {}, { files: 'seven', lines: 5, nosec: 0, found: 0 }) }],
  });
  assert.equal(result.counts?.analyzedFiles, null, 'invalid declared counts never persisted (B1-F03)');
});

// ---------------------------------------------------------------------------
// Madge
// ---------------------------------------------------------------------------

test('B1 madge: cycles exit 1 is a NORMAL findings outcome (per-target)', async () => {
  const { result, calls } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([['a.js', 'b.js']]) }],
  });
  assert.equal(result.status, undefined, 'cycle exit is normal (B1-D02/D03)');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.teardownId, 'TD-021');
  assert.equal(calls.length, 2, 'one invocation + one version probe');
});

test('B1 madge: clean exit 0 with [] is completed-without-findings', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 0, signal: null, stdout: '[]' }],
  });
  assert.equal(result.status, undefined);
  assert.equal(result.findings?.length, 0);
});

test('B1 madge MT48: non-JSON stdout is a DECLARED target failure — never an uncaught parser exception', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 1, signal: null, stdout: '✖ Error: ENOENT: no such file or directory' }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /target invocation\(s\) failed/.test(l)));
});

test('B1 madge MT47: an incompatible process outcome is a declared target failure', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 2, signal: null, stdout: '[]' }],
  });
  assert.equal(result.status, 'partially-completed', 'outcome outside the captured contract is a failure');
  assert.ok((result.limitations ?? []).some((l) => /target invocation\(s\) failed/.test(l)));
});

test('B1 madge MT47: a failed target invocation is never concealed by a successful one', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    targets: ['app', 'web'],
    create: ['app/index.js', 'web/index.js'],
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([['a.js', 'b.js']]) },
      { status: 1, signal: null, stdout: '✖ Error: ENOENT' },
    ],
  });
  assert.equal(result.status, 'partially-completed', 'mixed outcomes are declared (B1-D03)');
  assert.equal(result.findings?.length, 1, 'valid cycles from the successful target retained');
  assert.ok((result.limitations ?? []).some((l) => /1 target invocation\(s\) failed/.test(l)));
});

test('B1 madge: overlapping targets do not create misleading accounting (dedup)', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    targets: ['app', 'app/sub'],
    create: ['app/index.js', 'app/sub/index.js'],
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([['x.js', 'y.js']]) },
      // The second target reports the SAME files via parent-relative paths.
      { status: 1, signal: null, stdout: JSON.stringify([['../x.js', '../y.js']]) },
    ],
  });
  assert.equal(result.findings?.length, 1, 'identical re-anchored cycles deduplicate across targets');
});

test('B1 madge: malformed cycles (short arrays / non-strings) are excluded', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([['a.js'], ['a.js', 'b.js'], ['c.js', 7]]) }],
  });
  assert.equal(result.findings?.length, 1, 'only the valid two-string cycle admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /2 malformed cycle entrie/.test(l)));
});

test('B1 madge: ignored/vendored cycles are deliberate policy exclusions', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([['dist/bundle-a.js', 'dist/bundle-b.js']]) }],
  });
  assert.equal(result.findings?.length, 0, 'dist/ cycles excluded by policy');
  assert.equal(result.status, undefined, 'policy exclusion is not a failure');
});

test('B1 madge: out-of-repository re-anchored paths are unattributable', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    probe: { status: 0, stdout: '8.0.0\n', signal: null },
    create: ['src/index.js'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([['../../outside/a.js', '../../outside/b.js']]) }],
  });
  assert.equal(result.findings?.length, 0);
  assert.equal(result.status, 'partially-completed');
});

test('B1 madge: all configured targets missing → typed non-execution', async () => {
  const { result } = await runMadge({
    languages: ['typescript'],
    responses: [],
    targets: ['does-not-exist-dir'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 0);
});
