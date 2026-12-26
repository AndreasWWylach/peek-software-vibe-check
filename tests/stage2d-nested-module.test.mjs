// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 2D — nested Go module discovery and execution (LS-WP1-01).
 *
 * D01: bounded module discovery (never execution): real directories only,
 * vendor/testdata/node_modules/.git skipped, symlinked directories never
 * traversed, go.work recorded but never parsed.
 * D02 (S2A-Q05): ONE cumulative 120 s execution budget per provider run —
 * each invocation receives the REMAINING budget, never a fresh full budget.
 * D03 (S2A-Q06): invocation-specific module membership — observations
 * attributed to a different module are excluded, never cross-attributed.
 * D04 (S2A-Q07): discovery is not execution — not-executed, timeout,
 * spawn-failed and incompatible-outcome invocations are represented
 * explicitly and never manufacture a successful or partial observation basis.
 * D05: declared populations are per-module analyzer declarations; the SUM is
 * disclosed as a sum (disjoint by module membership), never eligible-file
 * coverage.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, mkdirSync, rmSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import {
  analyzeGosecOutput,
  createGosecProvider,
  discoverGoModules,
  GOSEC_MODULE_BUDGET_MS,
  GOSEC_MIN_MODULE_BUDGET_MS,
} from '../src/providers/gosec.mjs';
import { ProviderSpawnError, ProviderTimeoutError } from '../src/proc.mjs';
import { coverageSummary } from '../src/report.mjs';
import { assessFindings, authorityOf } from '../src/assessment.mjs';

/** Gosec JSON payload builder.
 * @param {Array<Record<string, unknown>>} issues
 * @param {Record<string, unknown>} [golangErrors]
 * @param {Record<string, unknown>} [stats]
 */
function gosecDoc(issues, golangErrors = {}, stats = { files: issues.length, lines: 5, nosec: 0, found: issues.length }) {
  return JSON.stringify({ 'Golang errors': golangErrors, Issues: issues, Stats: stats, GosecVersion: '2.30.0' });
}

/** Build a fixture repo tree from repo-relative path → content.
 * @param {Record<string, string>} files
 * @returns {string} root
 */
function makeRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2d-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }
  return root;
}

/**
 * Scripted multi-module harness: the runner dispatches on the invocation
 * cwd (module root). `modules` keys are repo-relative module roots ('.' for
 * the repository root).
 * @param {{ files: Record<string, string>; targets?: string[]; modules: Record<string, { status?: number | null; stdout?: string; advance?: number; throw?: 'timeout' | 'spawn' | 'error' }>; prepare?: (root: string) => void }} opts
 */
async function runFixture(opts) {
  const root = makeRepo(opts.files);
  if (opts.prepare) opts.prepare(root);
  const clock = { t: 0 };
  /** @type {Array<{ args: string[]; cwd: string; timeoutMs: number | undefined }>} */
  const calls = [];
  const attemptRunner = /** @type {(command: string, args: string[], runOpts: { cwd?: string; timeoutMs?: number }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (
    async (_command, args, runOpts) => {
      if (args[0] === '-version') return { status: 0, stdout: 'Version: 2.30.0\n', signal: null };
      const cwd = runOpts.cwd ?? '';
      calls.push({ args: [...args], cwd, timeoutMs: runOpts.timeoutMs });
      const rel = relative(root, cwd) || '.';
      const script = opts.modules[rel];
      if (!script) throw new Error(`no scripted response for module ${rel}`);
      if (script.advance) clock.t += script.advance;
      if (script.throw === 'timeout') throw new ProviderTimeoutError('gosec', ['-fmt', 'json', './...'], runOpts.timeoutMs ?? GOSEC_MODULE_BUDGET_MS);
      if (script.throw === 'spawn') throw new ProviderSpawnError('gosec', new Error('spawn scripted'));
      if (script.throw === 'error') throw new Error('scripted runner failure');
      return { status: script.status ?? 0, stdout: (script.stdout ?? gosecDoc([])).replaceAll('__ROOT__', root), signal: null };
    }
  );
  const provider = createGosecProvider({ attemptRunner, probeRunner: attemptRunner, now: () => clock.t });
  const ctx = /** @type {import('../src/types.mjs').RunContext} */ ({
    repoRoot: root,
    // Default: full-repository target (mirrors a real `targets: ["."]`
    // config). Narrow-target tests pass explicit relative targets.
    targets: (opts.targets ?? ['']).map((t) => join(root, t)),
    stack: {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  });
  const result = /** @type {import('../src/types.mjs').ProviderResult} */ (
    await provider.run(/** @type {import('../src/types.mjs').ScanConfig} */ ({}), ctx)
  );
  return { root, calls, clock, result };
}

const GO_MOD = 'module m\n\ngo 1.18\n';

// ---------------------------------------------------------------------------
// D01 — discovery
// ---------------------------------------------------------------------------

test('S2D-T01: discovery — a root-only module is the repository root', () => {
  const root = makeRepo({ 'go.mod': GO_MOD });
  try {
    const { modules, goWork } = discoverGoModules(root);
    assert.equal(modules.length, 1);
    assert.equal(modules[0].root, root);
    assert.equal(modules[0].relative, '.');
    assert.equal(goWork, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T02: discovery — a rootless nested module is attributed repo-relatively', () => {
  const root = makeRepo({ 'sub/go.mod': GO_MOD });
  try {
    const { modules } = discoverGoModules(root);
    assert.equal(modules.length, 1);
    assert.equal(modules[0].root, join(root, 'sub'));
    assert.equal(modules[0].relative, 'sub');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T03: discovery — root first, then lexicographic; siblings ordered', () => {
  const root = makeRepo({ 'go.mod': GO_MOD, 'b/go.mod': GO_MOD, 'a/go.mod': GO_MOD });
  try {
    const { modules } = discoverGoModules(root);
    assert.deepEqual(modules.map((m) => m.relative), ['.', 'a', 'b']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T04: discovery — go.work is recorded but never parsed; no module invented from it', () => {
  const root = makeRepo({ 'go.work': 'go 1.22\n\nuse sub\n', 'sub/go.mod': GO_MOD });
  try {
    const { modules, goWork } = discoverGoModules(root);
    assert.equal(goWork, true);
    assert.deepEqual(modules.map((m) => m.relative), ['sub'], 'only repository-contained modules are discovered');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T05: discovery — vendor/testdata/node_modules subtrees are never traversed', () => {
  const root = makeRepo({
    'go.mod': GO_MOD,
    'vendor/x/go.mod': GO_MOD,
    'testdata/y/go.mod': GO_MOD,
    'node_modules/z/go.mod': GO_MOD,
  });
  try {
    const { modules } = discoverGoModules(root);
    assert.deepEqual(modules.map((m) => m.relative), ['.']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T06: discovery — symlinked directories are never traversed (containment)', () => {
  const root = makeRepo({ 'go.mod': GO_MOD });
  const outside = makeRepo({ 'go.mod': GO_MOD });
  try {
    symlinkSync(outside, join(root, 'lnk'));
    const { modules } = discoverGoModules(root);
    assert.deepEqual(modules.map((m) => m.relative), ['.'], 'the symlinked outside module is not discovered');
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('S2D-T07: discovery — no go.mod anywhere yields no modules', () => {
  const root = makeRepo({ 'src/main.go': 'package main\n' });
  try {
    const { modules, goWork } = discoverGoModules(root);
    assert.equal(modules.length, 0);
    assert.equal(goWork, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// D02/D03/D04 — execution
// ---------------------------------------------------------------------------

test('S2D-T08: a single root module runs once from the module root with the full budget', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(result.status, undefined);
    assert.deepEqual(result.findings, []);
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1);
    assert.equal(runs[0].cwd, root, 'invocation cwd is the module root');
    assert.equal(runs[0].timeoutMs, GOSEC_MODULE_BUDGET_MS, 'the single module receives the full cumulative budget');
    assert.equal(result.counts?.analyzedFiles, 0);
    assert.equal(result.effectiveIdentity?.version, '2.30.0');
    assert.ok(!(result.limitations ?? []).some((l) => /^module /.test(l)), 'no module prefix for a single-module run');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T09: a rootless nested module is executed and its findings attributed repo-relatively', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD },
    modules: {
      sub: {
        status: 1,
        stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'Subprocess launched with variable', file: '__ROOT__/sub/x.go', line: 7, column: 9 }]),
      },
    },
  });
  try {
    assert.equal(result.status, undefined);
    assert.equal(result.findings?.length, 1);
    assert.equal(result.findings?.[0]?.file, 'sub/x.go');
    assert.equal(result.findings?.[0]?.advisory, true);
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1);
    assert.equal(runs[0].cwd, join(root, 'sub'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T10: root + nested modules are both executed, root first, findings never merged destructively', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }], {}, { files: 1, lines: 5, nosec: 0, found: 1 }) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'b', file: '__ROOT__/sub/x.go', line: 3, column: 5 }], {}, { files: 2, lines: 5, nosec: 0, found: 1 }) },
    },
  });
  try {
    assert.equal(result.status, undefined);
    assert.deepEqual(result.findings?.map((f) => f.file).sort(), ['main.go', 'sub/x.go']);
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 2);
    assert.equal(runs[0].cwd, root, 'repository-root module invoked first');
    assert.equal(runs[1].cwd, join(root, 'sub'));
    assert.ok((result.limitations ?? []).some((l) => /invoked 2 of 2 selected Go module\(s\) — 2 yielded a valid diagnostic payload/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /declared 3 analyzed file\(s\) across 2 module invocation\(s\) — the SUM/.test(l)), 'the SUM of per-invocation declared counts is disclosed as a sum');
    assert.ok((result.limitations ?? []).some((l) => /distinct-file disjointness is NOT established/.test(l)), 'S2D-F02: the disjointness claim is removed');
    assert.equal(result.counts?.analyzedFiles, null, 'S2D-F02: the aggregate sum is never persisted as a distinct analyzed-file count');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T11: sibling modules execute in deterministic lexicographic order', async () => {
  const { root, calls } = await runFixture({
    files: { 'b/go.mod': GO_MOD, 'a/go.mod': GO_MOD },
    modules: { a: { status: 0, stdout: gosecDoc([]) }, b: { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs[0].cwd, join(root, 'a'));
    assert.equal(runs[1].cwd, join(root, 'b'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T12: a vendor-nested go.mod is never executed', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'vendor/p/go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(calls.filter((c) => c.args.includes('./...')).length, 1, 'only the root module invoked');
    assert.equal(result.status, undefined);
    assert.ok(!(result.limitations ?? []).some((l) => /executed 1 of 2/.test(l)), 'vendor module is not part of the discovery population');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T13: no module discovered → typed missing-prerequisite, never executed', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'src/main.go': 'package main\n' },
    modules: {},
  });
  try {
    assert.equal(result.status, 'missing-prerequisite');
    assert.equal(result.findings?.length, 0);
    assert.equal(calls.length, 0, 'no probe, no invocation');
    assert.match(result.reason ?? '', /no Go module \(go\.mod\) discovered within the repository/);
    assert.ok((result.limitations ?? []).some((l) => /none was discovered/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T14: findings-bearing exit 1 in every module is a NORMAL outcome', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'b', file: '__ROOT__/sub/x.go', line: 3, column: 5 }]) },
    },
  });
  try {
    assert.equal(result.status, undefined, 'no blockers — findings exit is normal');
    assert.equal(result.findings?.length, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T15: two clean zero-exit modules → completed without findings', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) }, sub: { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(result.status, undefined);
    assert.equal(result.findings?.length, 0);
    assert.equal(result.counts?.analyzedFiles, null, 'multi-invocation aggregate is never persisted (S2D-F02)');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T15b: the validated single-invocation analyzer-declared file count IS preserved', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([], {}, { files: 7, lines: 5, nosec: 0, found: 0 }) } },
  });
  try {
    assert.equal(result.status, undefined);
    assert.equal(result.counts?.analyzedFiles, 7, 'S2D-F02: single-invocation semantics preserved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T16: success-then-incompatible → partially-completed, the successful module is preserved', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { status: 2, stdout: gosecDoc([]) },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed');
    assert.equal(result.findings?.length, 1);
    assert.equal(result.findings?.[0]?.file, 'main.go');
    assert.ok((result.limitations ?? []).some((l) => /module sub: invocation outcome/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T17: failed-then-success → partially-completed, the later module is preserved', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 2, stdout: gosecDoc([]) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'b', file: '__ROOT__/sub/x.go', line: 3, column: 5 }]) },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed');
    assert.equal(result.findings?.length, 1);
    assert.equal(result.findings?.[0]?.file, 'sub/x.go');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T18: all modules incompatible → failed, never a manufactured partial basis', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: { '.': { status: 2, stdout: gosecDoc([]) }, sub: { status: 2, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(result.status, 'failed');
    assert.equal(result.findings?.length, 0);
    assert.match(result.reason ?? '', /no usable analysis evidence/);
    assert.equal((result.limitations ?? []).filter((l) => /invocation outcome/.test(l)).length, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T19: cumulative budget exhaustion (S2A-Q05) — the exhausted module is NOT executed and is disclosed', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, advance: GOSEC_MODULE_BUDGET_MS - GOSEC_MIN_MODULE_BUDGET_MS + 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { status: 0, stdout: gosecDoc([]) },
    },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1, 'only the first module executed');
    assert.equal(runs[0].timeoutMs, GOSEC_MODULE_BUDGET_MS);
    assert.equal(result.status, 'partially-completed', 'usable findings preserved');
    assert.equal(result.findings?.length, 1);
    assert.ok((result.limitations ?? []).some((l) => /module sub: not executed — cumulative execution budget exhausted \(9999 ms remaining below the 10000 ms minimum\)/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /1 module\(s\) not executed — cumulative 120 s execution budget exhausted \(one budget per provider run, S2A-Q05\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T20: the remaining budget is passed per invocation, decreasing monotonically, floor inclusive', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, advance: GOSEC_MODULE_BUDGET_MS - GOSEC_MIN_MODULE_BUDGET_MS, stdout: gosecDoc([]) },
      sub: { status: 0, stdout: gosecDoc([]) },
    },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 2, 'exactly the minimum remaining budget still executes');
    assert.equal(runs[0].timeoutMs, GOSEC_MODULE_BUDGET_MS);
    assert.equal(runs[1].timeoutMs, GOSEC_MIN_MODULE_BUDGET_MS, 'the second module receives the REMAINING budget, never a fresh one');
    assert.equal(result.status, undefined);
    assert.ok(!(result.limitations ?? []).some((l) => /not executed/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T21: timeout with prior usable evidence → partially-completed, prior findings preserved', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { throw: 'timeout' },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed');
    assert.equal(result.findings?.length, 1);
    assert.ok((result.limitations ?? []).some((l) => /module sub: invocation exceeded the remaining cumulative budget/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /module sub: invocation timed out under the cumulative budget \(120000 ms remaining\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T22: timeout without usable evidence → failed, never a clean run', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { throw: 'timeout' } },
  });
  try {
    assert.equal(result.status, 'failed');
    assert.equal(result.findings?.length, 0);
    assert.match(result.reason ?? '', /no usable analysis evidence/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T23: spawn failure is a per-invocation blocker, never a clean skip', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { throw: 'spawn' } },
  });
  try {
    assert.equal(result.status, 'failed');
    assert.ok((result.limitations ?? []).some((l) => /gosec invocation could not execute — `gosec` could not be run: spawn scripted/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T24: any unexpected runner failure is a per-invocation blocker', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { throw: 'error' } },
  });
  try {
    assert.equal(result.status, 'failed');
    assert.ok((result.limitations ?? []).some((l) => /gosec invocation could not execute — scripted runner failure/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T25: empty stdout in a nested module is never a clean module', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) }, sub: { status: 0, stdout: '' } },
  });
  try {
    assert.equal(result.status, 'partially-completed', 'the root module is usable; the empty nested payload is not');
    assert.ok((result.limitations ?? []).some((l) => /module sub: produced no usable diagnostic payload/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// D03 — invocation-specific membership (S2A-Q06)
// ---------------------------------------------------------------------------

test('S2D-T26: an observation attributed to a DIFFERENT module is excluded, never cross-attributed', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([]) },
      // The sub invocation reports a file whose nearest go.mod is the ROOT
      // module — that observation does not belong to this invocation.
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
    },
  });
  try {
    assert.equal(result.findings?.length, 0);
    assert.equal(result.status, 'partially-completed', 'the clean root module is usable evidence');
    assert.ok((result.limitations ?? []).some((l) => /module sub: 1 issue entrie\(s\) outside this invocation's module scope/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T27: the configured-target gate applies CONSISTENTLY — root-module observations outside targets are excluded (no root exemption); an unrelated module is never invoked', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD, 'src/keep.go': 'package keep\n' },
    targets: ['src'],
    modules: {
      // Root module: SELECTED (the target src/ lies inside it) — but the
      // reported root-level main.go is outside the configured target and
      // must be excluded exactly like a nested-module observation.
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'root', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
    },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1, 'only the root module invoked');
    assert.equal(runs[0].cwd, root);
    assert.equal(result.findings?.length, 0, 'no root-module exemption — the out-of-target observation is excluded');
    assert.equal(result.status, 'failed', 'nothing usable retained — never a partial basis');
    assert.ok((result.limitations ?? []).some((l) => /1 issue entrie\(s\) outside configured targets/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /discovered 2 Go module\(s\); 1 intersect the configured targets/.test(l)), 'the unrelated sub module is disclosed as not invoked');
    assert.ok(!(result.limitations ?? []).some((l) => /do not reconcile/.test(l)), 'populations reconcile (MT57 negative control)');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T28: identical filenames in different modules stay distinct repo-relative attributions', async () => {
  const { root, result } = await runFixture({
    files: { 'a/go.mod': GO_MOD, 'b/go.mod': GO_MOD },
    modules: {
      a: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/a/x.go', line: 1, column: 1 }]) },
      b: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'b', file: '__ROOT__/b/x.go', line: 2, column: 2 }]) },
    },
  });
  try {
    assert.deepEqual(result.findings?.map((f) => f.file).sort(), ['a/x.go', 'b/x.go']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T29: exactly one invocation per SELECTED module (full-repository target selects all)', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD, 'a/go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) }, sub: { status: 0, stdout: gosecDoc([]) }, a: { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(calls.filter((c) => c.args.includes('./...')).length, 3);
    assert.equal(result.status, undefined);
    assert.ok((result.limitations ?? []).some((l) => /invoked 3 of 3 selected Go module\(s\) — 3 yielded a valid diagnostic payload/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T30: span-coordinate observations from a nested module keep Stage 2B admission', async () => {
  const { root, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD },
    modules: {
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/sub/x.go', line: '7-9', column: '3' }]) },
    },
  });
  try {
    assert.equal(result.findings?.length, 1);
    assert.equal(result.findings?.[0]?.line, 7, 'span persisted at the start line');
    assert.ok((result.limitations ?? []).some((l) => /1 span-coordinate issue entrie\(s\) attributed to the span start line/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T31: malformed entries in a nested module are excluded with per-module accounting', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([]) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 7, severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/sub/x.go', line: 1, column: 1 }]) },
    },
  });
  try {
    assert.equal(result.findings?.length, 0);
    assert.equal(result.status, 'partially-completed');
    assert.ok((result.limitations ?? []).some((l) => /module sub: 1 malformed issue entrie\(s\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T32: Golang type errors in a nested module are per-module tooling failures', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([]) },
      sub: { status: 1, stdout: gosecDoc([], { '__ROOT__/sub/x.go': [{ line: 3, column: 6, error: 'other declaration of x' }] }) },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed');
    assert.ok((result.limitations ?? []).some((l) => /module sub: 1 Golang type error\(s\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T33: out-of-repository paths from a nested module are unattributable', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([]) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '/elsewhere/main.go', line: 7, column: 9 }]) },
    },
  });
  try {
    assert.equal(result.findings?.length, 0);
    assert.ok((result.limitations ?? []).some((l) => /module sub: 1 issue entrie\(s\) could not be attributed/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T34: a module-less invocation context can never establish membership (analysis-level control)', () => {
  const root = makeRepo({ 'ghost/x.go': 'package ghost\n' });
  try {
    const doc = gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: `${root}/ghost/x.go`, line: 7, column: 9 }]);
    const analysis = analyzeGosecOutput(doc, root, { moduleRoot: join(root, 'ghost') });
    assert.equal(analysis.output, 'valid-object');
    assert.equal(analysis.retained.length, 0);
    assert.equal(analysis.membershipUnestablished, 1, 'no go.mod at the module root → membership explicitly unestablished');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T35: go.work presence is disclosed with corrected workspace wording; only repo-contained selected modules are invoked', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.work': 'go 1.22\n\nuse sub\n', 'sub/go.mod': GO_MOD },
    modules: { sub: { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(calls.filter((c) => c.args.includes('./...')).length, 1);
    assert.equal(result.status, undefined);
    assert.ok((result.limitations ?? []).some((l) => /go\.work present — the scanner invokes only selected repository-contained module roots/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /No claim is made that execution or inspection outside the repository is impossible/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S2D-F01 — configured execution scope and attribution
// ---------------------------------------------------------------------------

test('S2D-T39: a narrow target INSIDE the root module selects the root module and admits the in-target observation', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'src/main.go': 'package main\n' },
    targets: ['src'],
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/src/main.go', line: 7, column: 9 }], {}, { files: 4, lines: 5, nosec: 0, found: 1 }) },
    },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1);
    assert.equal(runs[0].cwd, root);
    assert.equal(result.status, undefined);
    assert.equal(result.findings?.length, 1, 'in-target root-module observation admitted');
    assert.equal(result.findings?.[0]?.file, 'src/main.go');
    assert.equal(result.counts?.analyzedFiles, 4, 'single-invocation count preserved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T40: a target inside a nested module selects ONLY that nested module — root and unrelated siblings are never invoked', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD, 'unrelated/go.mod': GO_MOD },
    targets: ['sub'],
    modules: {
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'x', file: '__ROOT__/sub/x.go', line: 3, column: 5 }]) },
    },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 1, 'only the nested module invoked');
    assert.equal(runs[0].cwd, join(root, 'sub'));
    assert.equal(result.findings?.length, 1);
    assert.equal(result.status, undefined);
    assert.ok((result.limitations ?? []).some((l) => /discovered 3 Go module\(s\); 1 intersect the configured targets/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /NOT invoked \(outside configured scope\): \., unrelated/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T41: a target containing MULTIPLE module roots selects every module under it', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'svc/go.mod': GO_MOD, 'svc/a/go.mod': GO_MOD, 'svc/b/go.mod': GO_MOD },
    targets: ['svc'],
    modules: { svc: { status: 0, stdout: gosecDoc([]) }, 'svc/a': { status: 0, stdout: gosecDoc([]) }, 'svc/b': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 3);
    assert.deepEqual(runs.map((r) => relative(root, r.cwd)).sort(), ['svc', 'svc/a', 'svc/b']);
    assert.equal(result.status, undefined);
    assert.ok((result.limitations ?? []).some((l) => /invoked 3 of 3 selected Go module\(s\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T42: overlapping configured targets never duplicate an invocation', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'svc/go.mod': GO_MOD, 'svc/a/go.mod': GO_MOD },
    targets: ['svc', 'svc/a'],
    modules: { svc: { status: 0, stdout: gosecDoc([]) }, 'svc/a': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    const runs = calls.filter((c) => c.args.includes('./...'));
    assert.equal(runs.length, 2, 'one invocation per module, never per target');
    assert.deepEqual(runs.map((r) => relative(root, r.cwd)).sort(), ['svc', 'svc/a']);
    assert.equal(result.status, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T43: a full-repository target preserves the authorized full-repository scan behavior (every module selected)', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD, 'unrelated/go.mod': GO_MOD },
    targets: [''],
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { status: 0, stdout: gosecDoc([]) },
      unrelated: { status: 0, stdout: gosecDoc([]) },
    },
  });
  try {
    assert.equal(calls.filter((c) => c.args.includes('./...')).length, 3);
    assert.equal(result.findings?.length, 1);
    assert.equal(result.status, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T44: every discovered module outside the configured targets → typed excluded-by-scope, never executed', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD, 'frontend/app.js': '// js\n' },
    targets: ['frontend'],
    modules: {},
  });
  try {
    assert.equal(result.status, 'excluded-by-scope');
    assert.equal(result.findings?.length, 0);
    assert.equal(calls.length, 0, 'no probe, no invocation');
    assert.match(result.reason ?? '', /every discovered Go module lies outside the configured targets/);
    assert.ok((result.limitations ?? []).some((l) => /none intersects the configured targets/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S2D-F02 — analyzed-population integrity
// ---------------------------------------------------------------------------

test('S2D-T45: overlapping per-invocation declared populations are disclosed as a sum with possible overlap — never persisted', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      // The root invocation over-reports into the nested module (real gosec
      // behavior, demonstrated by the controlled fixture) — Stats.files=5
      // and Stats.files=3 can therefore overlap.
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }], {}, { files: 5, lines: 5, nosec: 0, found: 1 }) },
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'b', file: '__ROOT__/sub/x.go', line: 3, column: 5 }], {}, { files: 3, lines: 5, nosec: 0, found: 1 }) },
    },
  });
  try {
    assert.equal(result.status, undefined);
    assert.equal(result.findings?.length, 2);
    assert.equal(result.counts?.analyzedFiles, null, 'the overlapping sum is never persisted as a distinct count');
    assert.ok((result.limitations ?? []).some((l) => /declared 8 analyzed file\(s\) across 2 module invocation\(s\) — the SUM/.test(l)));
    assert.ok((result.limitations ?? []).some((l) => /distinct-file disjointness is NOT established \(invocations can overlap\)/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T46: the invocation count is never labeled as the valid-payload count', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) }, sub: { throw: 'spawn' } },
  });
  try {
    assert.equal(result.status, 'partially-completed', 'the clean root module is usable evidence');
    assert.ok((result.limitations ?? []).some((l) => /invoked 2 of 2 selected Go module\(s\) — 1 yielded a valid diagnostic payload/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S2D-F03 — discovery completeness and workspace applicability
// ---------------------------------------------------------------------------

test('S2D-T47: an unreadable relevant directory is disclosed as discovery incompleteness — never a clean run', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'locked/go.mod': GO_MOD },
    prepare: (r) => chmodSync(join(r, 'locked'), 0o000),
    modules: { '.': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    chmodSync(join(root, 'locked'), 0o755);
    assert.equal(result.status, 'partially-completed', 'usable evidence preserved, but discovery incompleteness is a blocker');
    assert.ok((result.limitations ?? []).some((l) => /gosec module discovery incomplete — .*locked.* could not be read/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T48: an unreadable repository root is incomplete discovery — failed, never missing-prerequisite and never a clean basis', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'go.mod': GO_MOD },
    prepare: (r) => chmodSync(r, 0o000),
    modules: {},
  });
  try {
    chmodSync(root, 0o755);
    assert.equal(result.status, 'failed');
    assert.equal(result.findings?.length, 0);
    assert.equal(calls.length, 0);
    assert.match(result.reason ?? '', /module discovery incomplete/);
    assert.ok(!(result.limitations ?? []).some((l) => /none was discovered/.test(l)), 'established absence is never claimed from incomplete discovery');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T49: the bare-configuration applicability predicate recognizes nested-only Go modules via the same discovery responsibility', () => {
  const nestedOnly = makeRepo({ 'sub/go.mod': GO_MOD });
  const goSumOnly = makeRepo({ 'go.sum': 'placeholder\n' });
  const empty = makeRepo({ 'README.md': 'no go here\n' });
  try {
    const cfg = /** @type {import('../src/types.mjs').ScanConfig} */ ({
      version: 1,
      engine: '>=0.1.0',
      targets: ['.'],
      languages: [],
      enabledRules: [],
      ruleParams: {},
      exclude: [],
      scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
      quiz: undefined,
    });
    const ctx = /** @type {import('../src/types.mjs').RunContext} */ ({ repoRoot: nestedOnly, targets: [], stack: {}, log: () => {}, noteDisabled: () => {}, noteNotVerifiable: () => {} });
    assert.equal(createGosecProvider().applicable(cfg, ctx), true, 'nested-only Go module applies even with no root go.mod');
    const ctx2 = /** @type {import('../src/types.mjs').RunContext} */ ({ repoRoot: goSumOnly, targets: [], stack: {}, log: () => {}, noteDisabled: () => {}, noteNotVerifiable: () => {} });
    assert.equal(createGosecProvider().applicable(cfg, ctx2), false, 'a go.sum-only root is not a module');
    const ctx3 = /** @type {import('../src/types.mjs').RunContext} */ ({ repoRoot: empty, targets: [], stack: {}, log: () => {}, noteDisabled: () => {}, noteNotVerifiable: () => {} });
    assert.equal(createGosecProvider().applicable(cfg, ctx3), false, 'no modules → not applicable');
  } finally {
    rmSync(nestedOnly, { recursive: true, force: true });
    rmSync(goSumOnly, { recursive: true, force: true });
    rmSync(empty, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// M01 — S2D-F02-A: analyzed-population persistence (invocation-count based)
// ---------------------------------------------------------------------------

test('S2D-T50: multiple invocations with only ONE valid declared count never persist that count (M01)', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([], {}, { files: 7, lines: 5, nosec: 0, found: 0 }) },
      sub: { throw: 'spawn' },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed', 'the valid root payload is usable evidence');
    assert.equal(result.counts?.analyzedFiles, null, 'two actual invocations — the single declared count is NOT single-invocation evidence');
    assert.ok((result.limitations ?? []).some((l) => /declared 7 analyzed file\(s\) — analyzer-declared/.test(l)), 'the per-invocation declaration is still disclosed');
    assert.ok(!(result.limitations ?? []).some((l) => /across 2 module invocation/.test(l)), 'no SUM wording when only one payload declared');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T51: a successful invocation followed by a TIMEOUT never persists the declared count (M01)', async () => {
  const { root, result } = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 0, stdout: gosecDoc([], {}, { files: 7, lines: 5, nosec: 0, found: 0 }) },
      sub: { throw: 'timeout' },
    },
  });
  try {
    assert.equal(result.status, 'partially-completed');
    assert.equal(result.counts?.analyzedFiles, null, 'success + timeout = two invocations — never single-invocation semantics');
    assert.ok((result.limitations ?? []).some((l) => /module sub: invocation exceeded the remaining cumulative budget/.test(l)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// M02 — S2D-F03-A: discovery uncertainty
// ---------------------------------------------------------------------------

test('S2D-T52: bare configuration with NO module and INCOMPLETE discovery applies (uncertainty) and runs to the discovery-failure outcome', async () => {
  const root = makeRepo({ 'go.mod': GO_MOD });
  chmodSync(root, 0o000);
  try {
    const cfg = /** @type {import('../src/types.mjs').ScanConfig} */ ({
      version: 1,
      engine: '>=0.1.0',
      targets: ['.'],
      languages: [],
      enabledRules: [],
      ruleParams: {},
      exclude: [],
      scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
      quiz: undefined,
    });
    const ctx = /** @type {import('../src/types.mjs').RunContext} */ ({
      repoRoot: root,
      targets: [root],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const provider = createGosecProvider();
    assert.equal(provider.applicable(cfg, ctx), true, 'M02: incomplete discovery is uncertainty, never non-applicability — the discovery-failure outcome must surface');
    const neverRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (
      async () => { throw new Error('the analyzer must never be invoked'); }
    );
    const result = /** @type {import('../src/types.mjs').ProviderResult} */ (
      await createGosecProvider({ attemptRunner: neverRunner, probeRunner: neverRunner, now: () => 0 }).run(cfg, ctx)
    );
    assert.equal(result.status, 'failed');
    assert.equal(result.findings?.length, 0);
    assert.match(result.reason ?? '', /module discovery incomplete/);
  } finally {
    chmodSync(root, 0o755);
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T53: known modules outside targets with INCOMPLETE relevant discovery → failed, never excluded-by-scope (M02)', async () => {
  const { root, calls, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD, 'frontend/app.js': '// js\n', 'locked/x.go': 'package locked\n' },
    targets: ['frontend'],
    prepare: (r) => chmodSync(join(r, 'locked'), 0o000),
    modules: {},
  });
  try {
    chmodSync(join(root, 'locked'), 0o755);
    assert.equal(result.status, 'failed', 'complete scope exclusion cannot be established under incomplete discovery');
    assert.equal(result.findings?.length, 0);
    assert.equal(calls.length, 0);
    assert.match(result.reason ?? '', /relevant-module selection cannot be established/);
    assert.ok((result.limitations ?? []).some((l) => /1 unreadable directorie\(s\)/.test(l)));
    assert.ok(!(result.limitations ?? []).some((l) => /none intersects the configured targets/.test(l)), 'scope exclusion is never claimed');

    // Downstream observation-basis interpretation: the failed outcome is a
    // material coverage gap, never a successful or excluded basis.
    const summary = coverageSummary(
      /** @type {any} */ ([{ provider: 'gosec', status: 'failed' }]),
      [],
      [],
    );
    assert.deepEqual(summary.materialIncomplete, [{ provider: 'gosec', state: 'failed' }]);
    assert.deepEqual(summary.successful, []);
    assert.equal(summary.scopeExcludedCount, 0, 'incomplete discovery never counts as scope exclusion');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// D05 — downstream contracts
// ---------------------------------------------------------------------------

test('S2D-T36: partially-completed and failed multi-module runs keep their observation-basis semantics', async () => {
  const partial = await runFixture({
    files: { 'go.mod': GO_MOD, 'sub/go.mod': GO_MOD },
    modules: {
      '.': { status: 1, stdout: gosecDoc([{ rule_id: 'G204', severity: 'MEDIUM', confidence: 'HIGH', details: 'a', file: '__ROOT__/main.go', line: 7, column: 9 }]) },
      sub: { status: 2, stdout: gosecDoc([]) },
    },
  });
  const failed = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { status: 2, stdout: gosecDoc([]) } },
  });
  const clean = await runFixture({
    files: { 'go.mod': GO_MOD },
    modules: { '.': { status: 0, stdout: gosecDoc([]) } },
  });
  try {
    assert.equal(partial.result.status, 'partially-completed');
    assert.equal(failed.result.status, 'failed');
    assert.equal(clean.result.status, undefined);

    const summary = coverageSummary(
      /** @type {any} */ ([
        { provider: 'gosec', status: 'completed-without-findings' },
        { provider: 'gosec', status: 'partially-completed' },
        { provider: 'gosec', status: 'failed' },
      ]),
      [],
      [],
    );
    assert.deepEqual(summary.successful, ['gosec']);
    assert.deepEqual(summary.materialIncomplete, [
      { provider: 'gosec', state: 'completed partially' },
      { provider: 'gosec', state: 'failed' },
    ]);
  } finally {
    rmSync(partial.root, { recursive: true, force: true });
    rmSync(failed.root, { recursive: true, force: true });
    rmSync(clean.root, { recursive: true, force: true });
  }
});

test('S2D-T37: nested-module G201 observations keep Stage 1 authority semantics (transitional, unresolved)', async () => {
  const { root, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD },
    modules: {
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G201', severity: 'MEDIUM', confidence: 'HIGH', details: 'SQL string built by concatenation', file: '__ROOT__/sub/db.go', line: 7, column: 9 }]) },
    },
  });
  try {
    const finding = result.findings?.[0];
    assert.ok(finding);
    assert.equal(finding.file, 'sub/db.go');
    assert.equal(finding.teardownId, 'TD-033', 'teardown mapping preserved through the nested-module pipeline');
    assessFindings([finding]);
    assert.equal(finding.assessment?.confirmation, 'transitional', 'Stage 1 authority: gosec observations stay transitional');
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2D-T38: nested-module G402 observations keep the Stage 1D neutral unresolved wording', async () => {
  const { root, result } = await runFixture({
    files: { 'sub/go.mod': GO_MOD },
    modules: {
      sub: { status: 1, stdout: gosecDoc([{ rule_id: 'G402', severity: 'HIGH', confidence: 'HIGH', details: 'TLS InsecureSkipVerify may be set to true.', file: '__ROOT__/sub/tls.go', line: 7, column: 9 }]) },
    },
  });
  try {
    const finding = result.findings?.[0];
    assert.ok(finding);
    assert.equal(finding.file, 'sub/tls.go');
    assert.equal(finding.teardownId, null, 'no teardown authority from an unsupported severity');
    assert.equal(finding.advisory, false, 'G402 stays score-eligible as an unresolved observation (Stage 1D)');
    assert.match(finding.title ?? '', /potentially disabled/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
