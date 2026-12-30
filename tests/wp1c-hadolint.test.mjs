// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C3-B Hadolint provider regression fixtures.
 *
 * Contract tier (pure analysis + plan) + production tier (real provider, real
 * registry, real shared assessment incl. D01 `applyDockerContext`, production
 * scoring selection verified against source, real remediation renderer,
 * schema-validation + serialization + reader round-trip). Deterministic
 * injected runners only — no subprocesses, no real signal delivery.
 *
 * Empirical anchor (Hadolint 2.12.0, probe log `/tmp/hadolint-probes`): one
 * flat JSON array of diagnostics, no per-file records, exit 0 = clean, exit 1
 * = diagnostics (never universally an execution failure). Expected outcomes
 * follow the accepted C3-A plan, C01–C04 addendum and D02 clarification.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeHadolintOutput,
  createHadolintProvider,
  planHadolintTargets,
} from '../src/providers/hadolint.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { assessFindings, normalizeExecution } from '../src/assessment.mjs';
import { applyDockerContext } from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { assignFindingIdentities, assignObservationIdentities } from '../src/identity.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * R2 RC-1 adoption proof: the shared acceptance boundary. Hadolint analysis
 * records must be structurally assignable to the canonical
 * `AnalyzerOutcome` contract — these calls compile only while that holds
 * (`npm run typecheck` enforces it; the R1-F01 fixtures prove the contract
 * rejects invalid variants).
 * @param {import('../src/providers/execution-outcome.mjs').AnalyzerOutcome<unknown>} outcome
 * @returns {import('../src/providers/execution-outcome.mjs').AnalyzerOutcome<unknown>}
 */
function acceptSharedOutcome(outcome) {
  return outcome;
}

/**
 * Narrow an analysis record to its enumerable variant. The fixtures above
 * always enumerate a valid array — a non-enumerable result would be a test
 * bug and fails here. (The shared contract makes counter access on the
 * union a compile-time error, so tests narrow explicitly.)
 * @param {ReturnType<typeof analyzeHadolintOutput>} analysis
 * @returns {Extract<ReturnType<typeof analyzeHadolintOutput>, { enumeration: 'enumerable' }>}
 */
function enumerableOf(analysis) {
  if (analysis.enumeration !== 'enumerable') throw new Error('fixture expected an enumerable analysis');
  return analysis;
}

/** A complete 64-character hexadecimal digest (syntactically complete, never verified). */
const SHA256_64 = '1ca5ca4ed44656cf6a169e24eaa3d1aa551f6ee408ac5d2b88cf799bfd25d832';

function makeConfig() {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages: [],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}

/** One hadolint diagnostic entry (file gets `__ROOT__` substitution).
 * @param {string} code
 * @param {string} level
 * @param {string} file
 * @param {string} message
 * @param {number} [line]
 * @param {number} [column] */
const diag = (code, level, file, message, line = 1, column = 1) => ({ code, level, file, line, column, message });

/** @param {unknown[]} records */
const stdoutOf = (records) => JSON.stringify(records);

/**
 * The provider record shape the registry consumes.
 * @typedef {Object} HadolintResultRecord
 * @property {import('../src/assessment.mjs').ExecutionStatus | undefined} status
 * @property {'complete' | 'partial' | 'unknown'} completeness
 * @property {'adequate' | 'incomplete' | 'unknown'} semanticContext
 * @property {Finding[]} findings
 * @property {string[] | undefined} limitations
 * @property {string | undefined} reason
 * @property {{ eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null } | undefined} counts
 * @property {{ binary: string | null; version: string | null; provenance: 'path' | 'project-local' | 'declared' | 'unknown' } | undefined} effectiveIdentity
 */

/**
 * Deterministic production-path harness over the REAL provider.
 * @param {{
 *   responses: Array<{ status?: number | null; stdout?: string; signal?: string | null }>;
 *   probe?: { status?: number | null; stdout?: string; signal?: string | null } | null;
 *   targets?: string[];
 *   create?: string[];
 * }} input
 */
async function runHadolint({
  responses,
  probe = { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null },
  targets = ['src'],
  create,
}) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hadolint-'));
  try {
    for (const rel of create ?? []) {
      const abs = join(root, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, 'FROM alpine:3.20\n', 'utf8');
    }
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (async (_command, args, opts) => {
      if (args[0] === '--version') {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        if (probe === null) return {};
        return { status: probe.status, stdout: probe.stdout, signal: probe.signal };
      }
      calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
      const next = responses.shift();
      if (!next) throw new Error('no scripted response left');
      return { status: next.status, stdout: next.stdout?.replaceAll('__ROOT__', root), signal: next.signal };
    });
    const provider = createHadolintProvider({ attemptRunner });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Find the actual hadolint invocation (first non-version call).
 * @param {Array<{ args: string[]; cwd: string }>} calls
 */
const invocationOf = (calls) => calls.find((c) => c.args[0] === '--format');

/** @param {string} markdown */
const noRewriteAuthority = (markdown) => {
  assert.ok(!markdown.includes('**Fix:**'), 'never a mandatory fix');
  assert.ok(!markdown.includes('Fix every location'), 'never an unconditional destructive rewrite instruction');
};

// ---------------------------------------------------------------------------
// Non-execution (B04 / C01 rule 1 / MT22a / MT22n)
// ---------------------------------------------------------------------------

test('C3B MT22a: empty discovery returns an explicit excluded-by-scope record, never a bare array', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.js'), 'export const x = 1;\n', 'utf8');
    let invoked = false;
    const provider = createHadolintProvider({
      attemptRunner: async () => {
        invoked = true;
        throw new Error('the analyzer must not be invoked for non-execution');
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
    assert.equal(invoked, false, 'no invocation for an established empty scope');
    assert.equal(result.status, 'excluded-by-scope');
    assert.deepEqual(result.findings, []);
    assert.equal(result.completeness, 'unknown');
    assert.equal(result.semanticContext, 'unknown');
    assert.deepEqual(result.counts, { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B MT22f: uninspectable targets are recorded discovery failures, never swallowed', async () => {
  const { result, calls } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src', 'does-not-exist'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'failed discovery with usable inputs stays partially-completed even before analysis');
  assert.equal(calls.filter((c) => c.args[0] === '--format').length, 1, 'usable inputs are still invoked');
  assert.ok((result.limitations ?? []).some((l) => /discovery\/inspection failure/.test(l)), 'the discovery failure is disclosed');
  assert.ok(!(result.limitations ?? []).some((l) => /established absence/i.test(l)), 'a failed inspection is never asserted as filesystem absence');
});

test('C3B: failed discovery with NO usable inputs never implies an invocation', async () => {
  const { result, calls } = await runHadolint({
    responses: [],
    targets: ['does-not-exist'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  assert.equal(result.completeness, 'unknown');
  assert.equal(calls.filter((c) => c.args[0] === '--format').length, 0, 'no invocation');
});

test('C3B MT22n: non-execution never claims completion', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.js'), 'x\n', 'utf8');
    const provider = createHadolintProvider({ attemptRunner: async () => ({ status: 0, stdout: '[]', signal: null }) });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { executions } = await runProviders([provider], makeConfig(), ctx);
    assert.equal(executions[0]?.status, 'excluded-by-scope', 'non-execution is never recorded as completed-without-findings');
    assert.notEqual(executions[0]?.status, 'completed-without-findings');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Discovery and invocation planning (B04 / A07 / MT22g / MT22j)
// ---------------------------------------------------------------------------

test('C3B MT22g: root-level dedup keeps one invocation argument per file', async () => {
  const { result, calls } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['.'],
    create: ['Dockerfile'],
  });
  const invocation = invocationOf(calls);
  assert.ok(invocation, 'one invocation');
  const fileArgs = invocation.args.filter((a) => a.endsWith('Dockerfile'));
  assert.equal(fileArgs.length, 1, 'the root Dockerfile is submitted exactly once');
  assert.ok(result.counts?.eligibleFiles === null, 'B01: eligibility stays null');
});

test('C3B MT22g: overlapping target and root discovery deduplicate before submission', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-dup-'));
  try {
    writeFileSync(join(root, 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    const plan = planHadolintTargets(root, [root]);
    assert.equal(plan.submitted.length, 1, 'the same file is submitted once');
    assert.ok(plan.deduplicatedCount >= 1, 'the duplicate discovery is counted, never silently swallowed');
    assert.equal(plan.failures.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B MT22j: invocation cwd is pinned to the repository root', async () => {
  const { root, calls } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  const invocation = invocationOf(calls);
  assert.ok(invocation);
  assert.equal(invocation.cwd, root, 'A07: cwd pinned to the repository root — configuration discovery is cwd-dependent');
  assert.deepEqual(invocation.args.slice(0, 2), ['--format', 'json']);
  assert.equal(invocation.args[2], join(root, 'src', 'Dockerfile'), 'actual arguments derive from the discovery plan');
});

test('C3B: a Dockerfile-named DIRECTORY is an inspection failure with a clean sibling result', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-'));
  try {
    mkdirSync(join(root, 'Dockerfile'), { recursive: true }); // a directory named Dockerfile at the root
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, opts) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 0, signal: null, stdout: '[]' };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
    assert.equal(result.status, 'partially-completed', 'b5: a failed candidate inspection is a blocker even with a clean reported result');
    assert.ok((result.limitations ?? []).some((l) => /not a regular file/.test(l)), 'the inspection failure is disclosed');
    assert.ok((result.limitations ?? []).some((l) => /clean reported outcome/.test(l)), 'the clean sibling result is disclosed independently');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B: unreadable directories are recorded failures and survive a clean result', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    mkdirSync(join(root, 'locked'), { recursive: true });
    writeFileSync(join(root, 'locked', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    chmodSync(join(root, 'locked'), 0o000);
    try {
      const provider = createHadolintProvider({
        attemptRunner: async (_c, args, opts) => {
          if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
          return { status: 0, signal: null, stdout: '[]' };
        },
      });
      const ctx = /** @type {RunContext} */ ({
        repoRoot: root,
        targets: [join(root, 'src'), join(root, 'locked')],
        stack: {},
        log: () => {},
        noteDisabled: () => {},
        noteNotVerifiable: () => {},
      });
      const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
      assert.equal(result.status, 'partially-completed', 'an unreadable directory is a discovery failure — never swallowed');
      assert.ok((result.limitations ?? []).some((l) => /directory not readable/.test(l)));
    } finally {
      chmodSync(join(root, 'locked'), 0o755);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B: symlink candidates are deliberate policy, counted and disclosed, never blockers', async () => {
  // F03: REAL symlinks. Directory-entry symlinks (root-level and nested) are
  // skipped policy (counted, disclosed, never submitted, never blockers);
  // direct configured symlink targets are followed (accepted legacy
  // statSync behavior — documented, preserved).
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-sym-'));
  try {
    writeFileSync(join(root, 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    symlinkSync(join(root, 'Dockerfile'), join(root, 'Dockerfile.linked')); // root-level symlink entry
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile.prod'), 'FROM alpine:3.20\n', 'utf8');
    symlinkSync(join(root, 'src', 'Dockerfile.prod'), join(root, 'src', 'Dockerfile.link')); // nested symlink entry

    const plan = planHadolintTargets(root, [join(root, 'src')]);
    assert.equal(plan.failures.length, 0, 'symlink policy skips are never failures');
    assert.ok(plan.symlinkSkipped >= 1, 'symlink entries are counted');
    const paths = plan.submitted.map((c) => c.path);
    assert.ok(paths.includes('Dockerfile'), 'the real root Dockerfile is submitted');
    assert.ok(paths.includes('src/Dockerfile.prod'), 'the real nested Dockerfile is submitted');
    assert.ok(!paths.includes('Dockerfile.linked'), 'root-level symlink entries are never submitted');
    assert.ok(!paths.includes('src/Dockerfile.link'), 'nested symlink entries are never submitted');

    // Provider-level: the policy is disclosed, not a blocker.
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 0, signal: null, stdout: '[]' };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
    assert.equal(result.status, undefined, 'symlink skips are policy, never blockers');
    assert.ok((result.limitations ?? []).some((l) => /symlink entrie/.test(l)), 'the policy is disclosed');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B F03: direct configured symlink targets are followed — legacy traversal preserved', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-sym2-'));
  try {
    mkdirSync(join(root, 'real'), { recursive: true });
    writeFileSync(join(root, 'real', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    symlinkSync(join(root, 'real', 'Dockerfile'), join(root, 'Dockerfile')); // the direct configured target IS a symlink
    const plan = planHadolintTargets(root, [join(root, 'Dockerfile')]);
    assert.equal(plan.submitted.length, 1, 'the configured symlink target is stat-inspected and followed');
    assert.equal(plan.submitted[0]?.path, 'Dockerfile', 'submitted under its own path');
    assert.equal(plan.failures.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B F04: Dockerfile-named directories in recursive discovery are recorded failures, never silently omitted', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-f04-'));
  try {
    mkdirSync(join(root, 'src', 'Dockerfile'), { recursive: true }); // a nested Dockerfile-named DIRECTORY
    writeFileSync(join(root, 'src', 'Dockerfile', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8'); // a real file inside it
    const plan = planHadolintTargets(root, [join(root, 'src')]);
    assert.ok(plan.failures.some((f) => /not a regular file/.test(f.reason)), 'the non-regular candidate is recorded');
    const paths = plan.submitted.map((c) => c.path);
    assert.ok(paths.includes(join('src', 'Dockerfile', 'Dockerfile')), 'the subtree is still traversed and the real file submitted');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Process outcome (C1 classifier + analyzer compatibility)
// ---------------------------------------------------------------------------

test('C3B: compatible exit 1 with ordinary diagnostics is NOT an execution failure', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'Always tag the version of an image explicitly')]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, undefined, 'no blocker: the registry derives completed-with-findings');
  assert.equal(result.findings.length, 1);
  assert.equal(result.completeness, 'unknown');
});

test('C3B: unsupported exit with valid observations → partially-completed, findings retained', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 4, signal: null, stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'pin it')]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings.length, 1, 'independently valid diagnostics survive an incompatible process outcome');
  assert.equal(result.completeness, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /invocation outcome/.test(l)));
});

test('C3B MT22c: missing status observation is partially-completed with findings retained', async () => {
  const { result } = await runHadolint({
    responses: [{ signal: null, stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'pin it')]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings.length, 1, 'valid observations survive missing process evidence');
});

test('C3B: signal-terminated with valid observations → partially-completed, findings retained', async () => {
  const { result } = await runHadolint({
    responses: [{ status: null, signal: 'SIGKILL', stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'pin it')]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings.length, 1);
});

test('C3B: contradictory status and signal observations never acquire execution authority', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: 'SIGTERM', stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'pin it')]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings.length, 1, 'retention is independent of process integrity');
});

test('C3B: malformed status observation never acquires execution authority', async () => {
  const { result } = await runHadolint({
    responses: [{ status: /** @type {any} */ ('bogus'), signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /invocation outcome/.test(l)));
});

// ---------------------------------------------------------------------------
// Payload integrity (B03 / C01 rules 2–3 / b8 / MT22 / MT22h / MT22m)
// ---------------------------------------------------------------------------

test('C3B MT22h: unusable payload is never completed, absent stdout stays partially-completed', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'even a clean process outcome never rescues an absent payload');
  assert.deepEqual(result.findings, [], 'empty stdout never becomes a successful empty diagnostic array');
  assert.equal(result.completeness, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /no usable diagnostic payload/.test(l)));
});

test('C3B MT22: non-JSON output never becomes a successful empty result', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: 'not json at all' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'a clean process outcome never rescues a non-JSON payload');
  assert.deepEqual(result.findings, []);
  assert.ok((result.limitations ?? []).some((l) => /not JSON/.test(l)));
});

test('C3B: non-array JSON payload → partially-completed', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '{"results": []}' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  assert.ok((result.limitations ?? []).some((l) => /not a JSON array/.test(l)));
});

test('C3B MT22m: no input-file-failure claim, unusable payload cause stays unestablished', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: '' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.ok((result.limitations ?? []).some((l) => /unestablished/.test(l)), 'the cause is disclosed as unestablished');
  assert.ok(!(result.limitations ?? []).some((l) => /input.?file failure|failed input/i.test(l)), 'no established input-file-failure claim is made');
  assert.ok(!(result.limitations ?? []).some((l) => /withBinaryFile/.test(l)), 'stderr is never disclosed');
});

test('C3B: exit 0 with a valid empty array → registry completed-without-findings, unknown completeness', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, undefined, 'no blockers — registry derives the completed status');
  assert.deepEqual(result.findings, []);
  assert.equal(result.completeness, 'unknown');
});

test('C3B: exit 1 with a valid EMPTY array → partially-completed, b8 unexplained outcome', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /exited 1 with an empty diagnostic array/.test(l)));
});

// ---------------------------------------------------------------------------
// Admission (C02) and accounting (B01 / B05 / C1 partitions)
// ---------------------------------------------------------------------------

test('C3B: valid ordinary entries are admitted with level-mapped severity and advisory authority only', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([
        diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'tag it', 1, 1),
        diag('DL3002', 'error', '__ROOT__/src/Dockerfile', 'not root', 2, 1),
        diag('DL3015', 'info', '__ROOT__/src/Dockerfile', 'no recommends', 3, 1),
      ]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 3);
  assert.equal(result.findings[0]?.severity, 'medium');
  assert.equal(result.findings[1]?.severity, 'high');
  assert.equal(result.findings[2]?.severity, 'low');
  for (const f of result.findings) {
    assert.equal(f.advisory, true, 'every hadolint finding stays advisory — never scored, never fix authority');
    assert.equal(f.kind, 'hygiene');
    assert.equal(f.pillar, 'runtime');
    assert.equal(f.assessment, undefined, 'no pre-attached assessment — the shared pipeline assesses');
  }
});

test('C3B MT22b: non-object entries are malformed and never admitted', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 0,
      signal: null,
      stdout: stdoutOf([42, diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'tag it')]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 1, 'the valid sibling survives');
  assert.equal(result.status, 'partially-completed', 'b4: malformed entries are a blocker');
  assert.equal(result.completeness, 'partial', 'D02: malformed entries establish an incomplete returned population');
  assert.ok((result.limitations ?? []).some((l) => /1 malformed diagnostic entrie/.test(l)));
});

test('C3B: structural field violations are malformed — valid siblings survive', async () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([
      { code: 42, level: 'error', file: '/repo/Dockerfile', line: 1, column: 1, message: 'x' },
      { code: 'DL3006', level: 'warning', file: '/repo/Dockerfile', line: 1, column: 1, message: 'tag it' },
      { code: 'DL3006', level: 'warning', file: '', line: 1, column: 1, message: 'tag it' },
      { code: 'DL3006', level: 'warning', file: '/repo/Dockerfile', line: 0, column: 1, message: 'tag it' },
      { code: 'DL3006', level: 'warning', file: '/repo/Dockerfile', line: 1, column: -1, message: 'tag it' },
    ]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  const enumerated = enumerableOf(analysis);
  assert.equal(enumerated.malformed, 4, 'type violations and non-positive coordinates are malformed');
  assert.equal(enumerated.retained.length, 1, 'the valid sibling survives');
  assert.ok(enumerated.partitionReconciled, 'partitions reconcile exactly');
});

test('C3B MT22r: unsupported identifier is tooling evidence, never malformed', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 0,
      signal: null,
      stdout: stdoutOf([diag('X1', 'error', '__ROOT__/src/Dockerfile', 'x'), diag('DL30', 'error', '__ROOT__/src/Dockerfile', 'x')]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.deepEqual(result.findings, [], 'typed-unsupported identifiers are never findings');
  assert.equal(result.status, 'partially-completed', 'b6: unsupported values are a blocker');
  assert.equal(result.completeness, 'partial', 'D02: unsupported values establish an incomplete returned population');
  assert.ok((result.limitations ?? []).some((l) => /unsupported diagnostic value/.test(l)));
  assert.ok(!(result.limitations ?? []).some((l) => /malformed/.test(l)), 'never conflated with malformed');
});

test('C3B MT22o: unsupported severity is tooling evidence, never malformed and never a fallback', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 0,
      signal: null,
      stdout: stdoutOf([diag('DL3006', 'note', '__ROOT__/src/Dockerfile', 'tag it')]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.deepEqual(result.findings, [], 'no severity fallback is invented');
  assert.equal(result.status, 'partially-completed', 'b6');
  assert.equal(result.completeness, 'partial');
  assert.ok(!(result.limitations ?? []).some((l) => /malformed/.test(l)), 'never conflated with malformed');
});

test('C3B: unrecognized diagnostic semantics are restricted advisories without quality-rule authority', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([diag('XX1234', 'warning', '__ROOT__/src/Dockerfile', 'some future rule')]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.ok(finding);
  assert.equal(finding.advisory, true);
  assert.equal(finding.severity, 'medium', 'F07: the admitted and level-mapped severity is preserved');
  assert.equal(finding.assessment?.disposition, 'informational', 'pre-attached restricted assessment');
  assert.equal(finding.assessment?.mode, 'none', 'no remediation authority');
  assert.ok((result.limitations ?? []).some((l) => /unrecognized or unresolved semantics/.test(l)));
  assert.ok(!finding.title.includes('some future rule'), 'the unvalidated message is never echoed');
});

test('C3B: representation limit — long-but-valid messages are admitted, bounded and disclosed', async () => {
  const long = 'x'.repeat(400);
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', long)]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 1, 'classified on the original text — admitted');
  assert.equal(result.findings[0]?.title.length, 300, 'presentation bound applies to the title');
  assert.equal(result.findings[0]?.message, long, 'F07: the original diagnostic evidence is preserved on the finding — presentation bounding never removes it');
  assert.ok((result.limitations ?? []).some((l) => /truncated to 300/.test(l)), 'the representation limitation is disclosed');
});

test('C3B G01: message evidence channel isolated for D01 grade B, source channel verified silent', async () => {
  // Source-backed explanation (src/assessment.mjs `applyDockerContext`):
  //  - Grade A consumes ONLY the reported source line
  //    (`/^\s*ADD\s+--checksum(?:=[^\s]|\s)/i` on `readLine(abs, line)`);
  //  - Grade C consumes ONLY the reported source line (`/--checksum/i`);
  //  - Grade B consumes ONLY `finding.message` for provider `hadolint`
  //    (`/invalid flag:\s*--checksum(?![-A-Za-z0-9])/i`).
  // `readLine` returns '' when the source is unavailable. This fixture makes
  // the source file INTENTIONALLY unavailable (the finding references
  // `src/Dockerfile`, the fixture directory contains no such file), so the
  // source channel cannot independently produce Grade A or Grade C — the
  // message channel is the only evidence channel that can fire.
  const long = 'invalid flag: --checksum ' + 'x'.repeat(1200);
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('DL1000', 'error', '__ROOT__/src/Dockerfile', long, 2, 1)]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.ok(finding);
  // Positive storage-bound assertions retained (F07).
  assert.equal(finding.message?.length, 1000, 'the stored message is bounded');
  assert.match(finding.message ?? '', /^invalid flag: --checksum/, 'the leading parser-class evidence survives the bound');
  assert.equal(finding.title.length, 300, 'the title stays presentation-bounded');
  assert.ok((result.limitations ?? []).some((l) => /bounded to 1000 chars/.test(l)), 'the storage bound is disclosed');
  assert.equal(finding.assessment, undefined, 'no pre-attached assessment — the shared path remains authoritative');

  // The REAL shared D01 path, fed by the production-shaped finding.
  const { applyDockerContext } = await import('../src/assessment.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'vibe-s-hd-g01-'));
  try {
    // The fixture directory intentionally contains NO `src/Dockerfile` —
    // `readLine` returns '' and Grades A/C cannot fire from the source.
    writeFileSync(join(dir, 'unrelated.txt'), 'x\n', 'utf8');

    /** Positive: the preserved message is the ONLY grade-B evidence channel. */
    const positive = /** @type {Finding} */ (structuredClone(finding));
    applyDockerContext(positive, dir);
    assert.equal(positive.assessment?.disposition, 'informational');
    assert.equal(positive.assessment?.mode, 'review');
    assert.equal(positive.assessment?.confidence, 'low', 'grade B carries low confidence');
    assert.match(
      positive.assessment?.rationale ?? '',
      /reported rejecting a `--checksum` flag/,
      'the SPECIFIC grade-B proposition is asserted, not merely the remediation mode',
    );
    assert.match(positive.assessment?.rationale ?? '', /source instruction is not established/);
    assert.equal(positive.assessment?.evidence?.proposition, 'pattern-matched');
    assert.ok(
      (positive.assessment?.evidence?.limitations ?? []).some((l) => /Diagnostic-only evidence; the source instruction is unestablished/.test(l)),
      'the grade-B evidence limitation is asserted',
    );

    /** Controlled counterfactual (negative control): removing the message
     *  evidence removes the grade-B conclusion. This is a CONTROLLED test
     *  fixture — not a claim about an unmodified production finding. */
    const noMessage = /** @type {Finding} */ (structuredClone(finding));
    noMessage.message = null;
    applyDockerContext(noMessage, dir);
    const unrefinedNoMessage = noMessage.assessment === undefined;
    assert.ok(unrefinedNoMessage, 'without message evidence neither A, B nor C fires — the source channel alone is silent');
    assessFindings([noMessage]);
    assert.equal(noMessage.assessment?.disposition, 'informational', 'the counterfactual retains the restricted advisory authority');
    assert.equal(noMessage.assessment?.mode, 'none', 'never a code-modifying mode');

    /** Second counterfactual: same diagnostic shape, different flag name —
     *  the exact rejection wording is the discriminator. */
    const otherFlag = /** @type {Finding} */ (structuredClone(finding));
    otherFlag.message = 'invalid flag: --exclude';
    applyDockerContext(otherFlag, dir);
    assert.equal(otherFlag.assessment, undefined, 'a non-checksum rejection never acquires the grade-B proposition');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C3B F01: clean-outcome language requires a valid zero-exit conclusion', async () => {
  /** @type {Array<{ label: string; response: { status?: number | null; stdout?: string; signal?: string | null }; status: 'undefined' | 'partially-completed'; clean: boolean }>} */
  const cases = [
    { label: 'valid exit 0', response: { status: 0, signal: null, stdout: '[]' }, status: 'undefined', clean: true },
    { label: 'valid exit 1', response: { status: 1, signal: null, stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'unsupported exit', response: { status: 4, signal: null, stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'missing status', response: { signal: null, stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'malformed status', response: { status: /** @type {any} */ ('bogus'), signal: null, stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'signal termination', response: { status: null, signal: 'SIGKILL', stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'contradictory exit 0 plus signal', response: { status: 0, signal: 'SIGTERM', stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'missing signal', response: { status: 0, stdout: '[]' }, status: 'partially-completed', clean: false },
    { label: 'malformed signal', response: { status: 0, signal: 'BOGUS', stdout: '[]' }, status: 'partially-completed', clean: false },
  ];
  for (const c of cases) {
    const { result } = await runHadolint({
      responses: [c.response],
      targets: ['src'],
      create: ['src/Dockerfile'],
    });
    if (c.status === 'undefined') {
      assert.equal(result.status, undefined, `${c.label}: no blockers — registry derives the completed status`);
    } else {
      assert.equal(result.status, 'partially-completed', `${c.label}: process integrity is a blocker`);
    }
    const hasClean = (result.limitations ?? []).some((l) => /clean reported outcome/.test(l));
    assert.equal(hasClean, c.clean, `${c.label}: clean-outcome language ${c.clean ? 'required' : 'forbidden'}`);
    if (!c.clean) {
      assert.ok((result.limitations ?? []).some((l) => /no usable diagnostic payload|invocation outcome|exited 1 with an empty diagnostic array/.test(l)), `${c.label}: the independent limitation remains`);
    }
  }
});

test('C3B: C1 partition invariants hold across a mixed population', () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([
      diag('DL3006', 'warning', '/repo/Dockerfile', 'tag it'),
      diag('DL3006', 'warning', '/repo-app2/Dockerfile', 'tag it'), // sibling prefix → excluded
      diag('DL3006', 'warning', 'relative/Dockerfile', 'tag it'), // relative → excluded
      diag('X1', 'error', '/repo/Dockerfile', 'x'), // unsupported identifier → tooling
      { code: 'DL3006', level: 'warning', file: '/repo/Dockerfile', line: 0, column: 1, message: 'x' }, // malformed
    ]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  const enumerated = enumerableOf(analysis);
  assert.equal(enumerated.entries, 5);
  assert.equal(enumerated.retained.length, 1);
  assert.equal(enumerated.unattributable, 2);
  assert.equal(enumerated.tooling, 1, 'typed-unsupported identifier counts in the canonical tooling counter');
  assert.equal(enumerated.malformed, 1);
  assert.ok(enumerated.partitionReconciled, 'raw === validApplication + tooling + malformed; validApplication === retained + excluded');
  // RC-2: the canonical PopulationStream shape feeds reconcilePopulations —
  // no provider-local flat partition record remains.
  assert.equal(enumerated.unsupported, 0);
});

test('C3B MT22k: eligibleFiles and analyzedFiles stay null, diagnostics never derive eligibility', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'tag it')]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.deepEqual(result.counts, { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null }, 'B01: flat-array contract — no per-file completion records');
});

// ---------------------------------------------------------------------------
// Parser diagnostics (B05 / D02 / MT22d / MT22l)
// ---------------------------------------------------------------------------

test('C3B: SC1072 is a recognized parser diagnostic → partial completeness and restricted authority', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('SC1072', 'error', '__ROOT__/src/Dockerfile', 'Expected end of double quoted string. Fix any mentioned problems and try again.', 2, 1)]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'b3: recognized parser diagnostic is a blocker');
  assert.equal(result.completeness, 'partial', 'D02: parser diagnostics prove parser failure');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0]?.advisory, true, 'parser diagnostics never acquire code-modifying authority');
  assert.ok((result.limitations ?? []).some((l) => /recognized parser diagnostic/.test(l)));
});

test('C3B MT22d: SC2164 stays ordinary, the SC prefix has no parser authority', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('SC2164', 'warning', '__ROOT__/src/Dockerfile', "Use 'cd ... || exit' or 'cd ... || return' in case cd fails.")]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, undefined, 'ordinary diagnostics carry no blocker — registry derives completed-with-findings');
  assert.equal(result.completeness, 'unknown', 'SC2164 never establishes parser incompleteness');
  assert.equal(result.findings.length, 1);
  assert.ok(!(result.limitations ?? []).some((l) => /parser diagnostic/.test(l)));
});

test('C3B: DL1000 recognized message classes are parser diagnostics', () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([
      diag('DL1000', 'error', '/repo/Dockerfile', 'invalid flag: --checksum'),
      diag('DL1000', 'error', '/repo/Dockerfile', 'missing whitespace'),
      diag('DL1000', 'error', '/repo/Dockerfile', "unexpected 'N'\nexpecting '#', ADD, ..."),
    ]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  assert.equal(enumerableOf(analysis).parserDiagnostics, 3, 'the three recognized DL1000 message classes');
  assert.equal(analysis.retained.length, 3);
});

test('C3B F02: DL1000 with a non-recognized message has unresolved semantics, never ordinary', () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([diag('DL1000', 'error', '/repo/Dockerfile', 'something entirely different')]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  assert.equal(enumerableOf(analysis).parserDiagnostics, 0, 'DL1000 alone does not establish parser failure');
  assert.equal(enumerableOf(analysis).unsupported, 1, 'the diagnostic is unresolved, never promoted to ordinary');
  assert.equal(analysis.retained.length, 1);
  assert.equal(analysis.retained[0]?.category, 'unresolved');
});

test('C3B F02: unknown DL/SC identifiers are restricted, never promoted by family prefix', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([
        diag('DL9999', 'warning', '__ROOT__/src/Dockerfile', 'unknown future DL rule'),
        diag('SC9999', 'error', '__ROOT__/src/Dockerfile', 'unknown future SC rule'),
      ]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 2, 'retained as restricted advisories');
  for (const f of result.findings) {
    assert.equal(f.assessment?.disposition, 'informational', 'restricted authority — never ordinary');
    assert.equal(f.assessment?.mode, 'none');
    assert.equal(f.advisory, true);
  }
  assert.equal(result.findings[0]?.severity, 'medium', 'F07: mapped severity preserved');
  assert.equal(result.findings[1]?.severity, 'high', 'F07: mapped severity preserved');
  assert.equal(result.status, undefined, 'unresolved semantics are not a process blocker');
  assert.ok((result.limitations ?? []).some((l) => /unrecognized or unresolved semantics/.test(l)));
});

test('C3B F02: recognized ordinary rules keep established semantics with no pre-attached assessment', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([
        diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'Always tag the version of an image explicitly'),
        diag('SC2164', 'warning', '__ROOT__/src/Dockerfile', "Use 'cd ... || exit' in case cd fails."),
      ]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 2);
  for (const f of result.findings) {
    assert.equal(f.assessment, undefined, 'the shared pipeline assesses ordinary diagnostics');
    assert.equal(f.advisory, true);
    assert.ok((f.message ?? '').length > 0, 'F07: the original diagnostic evidence is preserved on the finding');
  }
});

test('C3B MT22l: parser diagnostics carry no compatibility or invalid-syntax conclusion', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: stdoutOf([diag('DL1000', 'error', '__ROOT__/src/Dockerfile', 'invalid flag: --checksum', 2, 1)]) }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /recognized parser diagnostic/.test(l)));
  assert.ok(!limitations.some((l) => /compatib/i.test(l)), 'no compatibility conclusion');
  assert.ok(!limitations.some((l) => /invalid syntax|invalid Dockerfile syntax/i.test(l)), 'no invalid-syntax conclusion');
});

// ---------------------------------------------------------------------------
// Attribution (B06 / MT22e / MT22p)
// ---------------------------------------------------------------------------

test('C3B MT22e: sibling-prefix paths are unattributable', () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([diag('DL3006', 'warning', '/repo-app2/Dockerfile', 'tag it')]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  assert.equal(enumerableOf(analysis).unattributable, 1, 'boundary-aware containment rejects sibling repository prefixes');
  assert.equal(analysis.retained.length, 0);
});

test('C3B MT22p: submission membership is required for attribution', () => {
  const analysis = analyzeHadolintOutput(
    stdoutOf([
      diag('DL3006', 'warning', '/repo/Dockerfile', 'submitted'),
      diag('DL3006', 'warning', '/repo/other/Dockerfile', 'in-repo but unsubmitted'),
      diag('DL3006', 'warning', '/repo', 'the repository root itself'),
      diag('DL3006', 'warning', '/repo/../escape/Dockerfile', 'dot-segment escape'),
      diag('DL3006', 'warning', '/elsewhere/Dockerfile', 'outside the repository'),
      diag('DL3006', 'warning', 'relative/Dockerfile', 'unsupported relative representation'),
    ]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  assert.equal(analysis.retained.length, 1, 'only the submitted path is attributed');
  assert.equal(enumerableOf(analysis).unattributable, 5, 'all six B06 distinctions are enforced');
});

test('C3B: unattributable valid entries are the excluded population — counted, disclosed, never findings', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([
        diag('DL3006', 'warning', '__ROOT__/src/Dockerfile', 'tag it'),
        diag('DL3006', 'warning', `${join(tmpdir(), 'elsewhere')}/Dockerfile`, 'not ours'),
      ]),
    }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.findings.length, 1, 'the unattributable entry never becomes a finding');
  assert.equal(result.status, 'partially-completed', 'b7');
  assert.equal(result.completeness, 'unknown', 'D02: attribution extent is unestablished');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
});

// ---------------------------------------------------------------------------
// Completeness and status precedence (D02 / C01 / MT22i / MT22q / MT22s)
// ---------------------------------------------------------------------------

test('C3B MT22i: clean reported outcomes keep completeness unknown, complete is unreachable', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.completeness, 'unknown', 'exit 0 with an empty array never establishes complete retrieval');
  assert.ok((result.limitations ?? []).some((l) => /clean reported outcome/.test(l)));
});

test('C3B: established partial wins over coexisting unknown limitations', async () => {
  const { result } = await runHadolint({
    responses: [{
      status: 1,
      signal: null,
      stdout: stdoutOf([
        diag('SC1072', 'error', '__ROOT__/src/Dockerfile', 'Expected end of double quoted string.'),
        diag('DL3006', 'warning', `${join(tmpdir(), 'other')}/Dockerfile`, 'not ours'),
      ]),
    }],
    targets: ['src', 'missing-dir'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.completeness, 'partial', 'parser incompleteness survives unrelated unknown limitations');
  assert.equal(result.status, 'partially-completed');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /recognized parser diagnostic/.test(l)), 'parser disclosure present');
  assert.ok(limitations.some((l) => /discovery\/inspection failure/.test(l)), 'discovery limitation retained');
  assert.ok(limitations.some((l) => /could not be attributed/.test(l)), 'attribution limitation retained');
  assert.equal(result.findings.length, 1, 'the valid sibling survives');
});

test('C3B MT22q: status precedence, blockers win over clean compatible outcomes', async () => {
  // b8: exit 1 with an empty array must NOT derive completed-without-findings.
  const { result } = await runHadolint({
    responses: [{ status: 1, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'the blocker list is evaluated before any completed status');
});

test('C3B: unknown completeness and unknown semantic context alone are not blockers', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 1, signal: null, stdout: JSON.stringify([diag('DL3006', 'warning', join(root, 'src', 'Dockerfile'), 'tag it')]) };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { executions } = await runProviders([provider], makeConfig(), ctx);
    const record = executions[0];
    assert.ok(record);
    assert.equal(record.status, 'completed-with-findings', 'unknown completeness/semantic context never block completion');
    assert.equal(record.completeness, 'unknown');
    assert.equal(record.semanticContext, 'unknown');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B MT22s: discovery limitations survive a clean reported result', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src', 'missing-dir'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.status, 'partially-completed', 'a clean reported result never erases a discovery failure');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /discovery\/inspection failure/.test(l)));
  assert.ok(limitations.some((l) => /clean reported outcome/.test(l)), 'the clean result is disclosed independently');
});

// ---------------------------------------------------------------------------
// Identity and semantic context (no promotion)
// ---------------------------------------------------------------------------

test('C3B: version declaration requires the exact observed shape under a zero-exit conclusion', async () => {
  const good = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
    probe: { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null },
  });
  assert.equal(good.result.effectiveIdentity?.version, '2.12.0');

  const signaled = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
    probe: { status: null, signal: 'SIGKILL', stdout: 'Haskell Dockerfile Linter 2.12.0' },
  });
  assert.equal(signaled.result.effectiveIdentity?.version, null, 'a signal-terminated probe yields no declaration');
  assert.ok((signaled.result.limitations ?? []).some((l) => /version declaration unavailable/.test(l)));

  const wrongShape = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
    probe: { status: 0, stdout: '2.12.0', signal: null },
  });
  assert.equal(wrongShape.result.effectiveIdentity?.version, null, 'only the exact observed shape is accepted');
});

test('C3B F07: launcher-unavailable and version-unavailable limitations are independent and both disclosed', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-hd-id-'));
  const oldPath = process.env.PATH;
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    process.env.PATH = ''; // resolveBinary finds no launcher
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return {}; // no version evidence
        return { status: 0, signal: null, stdout: '[]' };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {HadolintResultRecord} */ (await provider.run(makeConfig(), ctx));
    const limitations = result.limitations ?? [];
    assert.ok(limitations.some((l) => /launcher not resolved/.test(l)), 'launcher limitation present');
    assert.ok(limitations.some((l) => /version declaration unavailable/.test(l)), 'version limitation present independently');
  } finally {
    process.env.PATH = oldPath;
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B: semantic context stays unknown for every outcome — never adequate, never inferred from controlled cwd', async () => {
  const { result } = await runHadolint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src'],
    create: ['src/Dockerfile'],
  });
  assert.equal(result.semanticContext, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /cwd/.test(l)), 'the cwd-dependent configuration discovery is disclosed');
});

// ---------------------------------------------------------------------------
// REG-022 / REG-024 preservation through the real production path
// ---------------------------------------------------------------------------

test('persistence chain: real provider/registry/assessment/identities/schema/round-trip/remediation', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-persist-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');

    const versionProbe = async () => ({ status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null });

    // p1: ordinary diagnostics, compatible exit 1 — no blockers.
    const p1 = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 1, signal: null, stdout: JSON.stringify([diag('DL3006', 'warning', join(root, 'src', 'Dockerfile'), 'tag it', 1, 1)]) };
      },
      probeRunner: versionProbe,
    });
    // p2: recognized parser diagnostic — b3 blocker, partial completeness.
    const p2 = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 1, signal: null, stdout: JSON.stringify([diag('SC1072', 'error', join(root, 'src', 'Dockerfile'), 'Expected end of double quoted string.', 2, 1)]) };
      },
      probeRunner: versionProbe,
    });
    // p3: genuinely executed zero-diagnostic result.
    const p3 = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return { status: 0, signal: null, stdout: '[]' };
      },
      probeRunner: versionProbe,
    });
    // p4: non-execution (no Dockerfiles) — never completed-zero.
    const p4 = createHadolintProvider({
      attemptRunner: async () => {
        throw new Error('the analyzer must not be invoked for non-execution');
      },
      probeRunner: versionProbe,
    });

    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const ctxEmpty = /** @type {RunContext} */ ({
      ...ctx,
      targets: [join(root, 'empty')],
    });
    mkdirSync(join(root, 'empty'), { recursive: true }); // established empty scope — successful discovery, zero candidates

    const r1 = await runProviders([p1], makeConfig(), ctx);
    const r2 = await runProviders([p2], makeConfig(), ctx);
    const r3 = await runProviders([p3], makeConfig(), ctx);
    const r4 = await runProviders([p4], makeConfig(), ctxEmpty);

    const findings = [...r1.findings, ...r2.findings];
    const executions = [r1.executions[0], r2.executions[0], r3.executions[0], r4.executions[0]];
    assert.ok(executions.every((e) => e !== undefined));

    assessFindings(findings);
    for (const finding of findings) assignObservationIdentities(finding);
    for (const finding of findings) assignFindingIdentities(finding);

    // D01-SCORE: the production scoring selection seam is INLINE in
    // src/run.mjs (ARCH-01). The predicate below is a REPRODUCED predicate
    // with SOURCE-TEXT CONSISTENCY checks only — not independent execution of
    // the production inclusion path.
    const runSource = readFileSync(fileURLToPath(new URL('../src/run.mjs', import.meta.url)), 'utf8');
    assert.ok(
      runSource.includes("finding.kind !== 'dependency'") &&
        runSource.includes('!finding.inTests') &&
        runSource.includes('!finding.advisory') &&
        runSource.includes("finding.assessment?.disposition !== 'unsupported'") &&
        runSource.includes("finding.assessment?.disposition !== 'suppressed'"),
      'source-text consistency: the reproduced selection predicate matches the production source',
    );
    const codeFindings = findings.filter(
      (finding) =>
        finding.kind !== 'dependency' &&
        !finding.inTests &&
        !finding.advisory &&
        finding.assessment?.disposition !== 'unsupported' &&
        finding.assessment?.disposition !== 'suppressed',
    );
    assert.equal(codeFindings.length, 0, 'all hadolint findings are advisory — never scored');
    assert.equal(computeScores(codeFindings).total, 0, 'scoring authority is zero for hadolint observations');

    const normalized = executions.map((execution) => normalizeExecution(execution));
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-17T12:00:00Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: normalized,
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);

    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
    const [eFindings, ePartial, eZero, eNonExec] = read.providerExecution ?? [];
    assert.equal(eFindings?.status, 'completed-with-findings', 'compatible exit 1 with ordinary diagnostics completes with findings');
    assert.equal(eFindings?.completeness, 'unknown');
    assert.equal(ePartial?.status, 'partially-completed', 'parser blocker survives persistence');
    assert.equal(ePartial?.completeness, 'partial');
    assert.equal(ePartial?.semanticContext, 'unknown', 'semantic context remains independent');
    assert.equal(eZero?.status, 'completed-without-findings', 'executed-zero stays completed-zero');
    assert.equal(eNonExec?.status, 'excluded-by-scope', 'non-execution never becomes completed-zero');
    assert.equal(ePartial?.effectiveIdentity?.version, '2.12.0', 'identity evidence survives without overstatement');
    assert.ok((ePartial?.limitations ?? []).some((l) => /recognized parser diagnostic/.test(l)), 'limitations keep their meaning');
    assert.equal(read.findings?.filter((f) => f.source?.ruleId === 'DL3006').length, 1, 'ordinary findings survive persistence');

    const { markdown } = renderFixPrompts(read);
    // I5-03: advisory findings render as awareness-only observations — never
    // numbered remediation tasks, never unchecked work obligations.
    assert.ok(markdown.includes('## Awareness-only observations'), 'advisory findings render in the awareness section');
    assert.ok(markdown.includes('**No action:**'), 'no-action directive');
    assert.ok(!markdown.includes('**Mode:**'), 'awareness entries are not tasks');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('REG-022 persistence: ADD --checksum observation survives the real chain as informational/review — never a COPY rewrite', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-ck-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'src', 'Dockerfile'),
      `FROM alpine:3.20\nADD --checksum=sha256:${SHA256_64} https://example.com/x.tar.gz /tmp/x.tar.gz\n`,
      'utf8',
    );
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return {
          status: 1,
          signal: null,
          stdout: JSON.stringify([diag('DL1000', 'error', join(root, 'src', 'Dockerfile'), 'invalid flag: --checksum', 2, 88)]),
        };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { findings, executions } = await runProviders([provider], makeConfig(), ctx);
    assert.equal(findings.length, 1, 'the DL1000 observation is retained');

    // The REAL shared path: D01 `applyDockerContext` before assessment.
    applyDockerContext(findings[0], root);
    assessFindings(findings);
    const finding = findings[0];
    assert.ok(finding);
    assert.equal(finding.assessment?.disposition, 'informational');
    assert.equal(finding.assessment?.mode, 'review', 'preservation-safe review authority');
    assert.match(finding.assessment?.rationale ?? '', /preserve the digest verification/);
    assert.equal(finding.advisory, true, 'original severity and advisory classification intact');
    assert.equal(finding.source.ruleId, 'DL1000');
    for (const f of findings) {
      assignObservationIdentities(f);
      assignFindingIdentities(f);
    }

    const normalized = executions.map((execution) => normalizeExecution(execution));
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-17T12:00:00Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: normalized,
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);

    const { markdown } = renderFixPrompts(read);
    assert.match(markdown, /Mode:\*\* Review/, 'review mode — never fix');
    noRewriteAuthority(markdown);
    assert.ok(markdown.includes('--checksum'), 'the digest control is named');
    assert.ok(markdown.includes('preserve the digest verification'), 'preservation is explicit');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('REG-024 persistence: COPY --exclude observation stays unresolved — restricted authority, no rewrite', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-ex-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    // F06: the documented COPY instruction shape — `--exclude` before the
    // source operand (COPY --exclude ≥ Dockerfile 1.19). The fixture
    // represents the documented shape only; no Docker build, frontend
    // execution or control-effectiveness verification is performed.
    writeFileSync(
      join(root, 'src', 'Dockerfile'),
      '# syntax=docker/dockerfile:1.19\nFROM alpine:3.20\nCOPY --exclude=vendor/ . /app/\n',
      'utf8',
    );
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return {
          status: 1,
          signal: null,
          stdout: JSON.stringify([diag('DL1000', 'error', join(root, 'src', 'Dockerfile'), 'invalid flag: --exclude', 3, 6)]),
        };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { findings, executions } = await runProviders([provider], makeConfig(), ctx);
    assert.equal(findings.length, 1);
    applyDockerContext(findings[0], root);
    assessFindings(findings);
    const finding = findings[0];
    assert.ok(finding);
    assert.equal(finding.assessment?.disposition, 'informational', 'class-4 unresolved — restricted authority');
    assert.equal(finding.assessment?.mode, 'none', 'advisory default: no action, never a rewrite');
    assert.equal(finding.advisory, true);
    for (const f of findings) {
      assignObservationIdentities(f);
      assignFindingIdentities(f);
    }

    const normalized = executions.map((execution) => normalizeExecution(execution));
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-17T12:00:00Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: normalized,
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
    // F06: the original diagnostic evidence survives schema validation,
    // serialization and reading unchanged.
    const persisted = read.findings?.find((f) => f.source?.ruleId === 'DL1000');
    assert.equal(persisted?.message, 'invalid flag: --exclude', 'persisted original diagnostic evidence');
    assert.equal(persisted?.assessment?.mode, 'none', 'informational/none assessment survives persistence');
    const { markdown } = renderFixPrompts(read);
    noRewriteAuthority(markdown);
    assert.ok(!markdown.includes('**Fix:**'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// -------------------------------------------------------------------------
// Legacy compatibility contracts
// ---------------------------------------------------------------------------

test('C3B F05: mixed-population accounting persists through the production path as disclosures and findings', async () => {
  // The internal partition object does NOT persist — the production report
  // contract carries per-category disclosures (limitations) and retained
  // findings. This test verifies exactly what IS represented after schema
  // validation, serialization and reading: retained findings, bounded
  // per-category counts, null eligibility/analysis counts and the status.
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-f05-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'Dockerfile'), 'FROM alpine:3.20\n', 'utf8');
    const provider = createHadolintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: 'Haskell Dockerfile Linter 2.12.0', signal: null };
        return {
          status: 0,
          signal: null,
          stdout: JSON.stringify([
            diag('DL3006', 'warning', join(root, 'src', 'Dockerfile'), 'tag it'), // retained
            { code: 'DL3006', level: 'warning', file: join(root, 'src', 'Dockerfile'), line: 0, column: 1, message: 'bad' }, // malformed
            diag('X1', 'error', join(root, 'src', 'Dockerfile'), 'x'), // unsupported identifier
            diag('DL3006', 'warning', join(tmpdir(), 'elsewhere', 'Dockerfile'), 'not ours'), // unattributable
          ]),
        };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { findings, executions } = await runProviders([provider], makeConfig(), ctx);
    assessFindings(findings);
    for (const f of findings) {
      assignObservationIdentities(f);
      assignFindingIdentities(f);
    }
    const normalized = executions.map((execution) => normalizeExecution(execution));
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-17T12:00:00Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: normalized,
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
    const exec = read.providerExecution?.[0];
    assert.ok(exec);
    assert.equal(exec.status, 'partially-completed', 'malformed/unsupported/unattributable entries are blockers');
    assert.equal(exec.completeness, 'partial', 'malformed/unsupported entries establish a partial returned population');
    assert.equal(exec.eligibleFiles, null, 'B01 counts stay null through persistence');
    assert.equal(exec.analyzedFiles, null);
    assert.equal(read.findings?.filter((f) => f.source?.ruleId === 'DL3006').length, 1, 'only the retained diagnostic persists as a finding');
    const limitations = exec.limitations ?? [];
    assert.ok(limitations.some((l) => /1 malformed diagnostic entrie/.test(l)), 'malformed count persists as a disclosure');
    assert.ok(limitations.some((l) => /1 unsupported diagnostic value/.test(l)), 'unsupported count persists as a disclosure');
    assert.ok(limitations.some((l) => /1 diagnostic entrie\(s\) could not be attributed/.test(l)), 'unattributable count persists as a disclosure');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C3B legacy: parseHadolintJson keeps the application-only legacy contract', async () => {
  const { parseHadolintJson } = await import('../src/providers/hadolint.mjs');
  const findings = parseHadolintJson(
    stdoutOf([
      diag('DL3006', 'warning', '/repo/Dockerfile', 'tag it', 1, 1),
      diag('DL3002', 'error', '/repo/docker/Dockerfile.prod', 'not root', 10, 1),
      { code: 'DL3006', level: 'warning', file: '/repo/Dockerfile', line: 0, column: 1, message: 'bad coords' },
    ]),
    '/repo',
  );
  assert.equal(findings.length, 2, 'malformed entries are excluded');
  assert.equal(findings[0]?.severity, 'medium');
  assert.equal(findings[1]?.severity, 'high');
  assert.equal(findings[1]?.file, 'docker/Dockerfile.prod');
});

test('C3B legacy: analyze keeps the plan contract — non-enumerable outputs never fabricate partitions', () => {
  const absent = analyzeHadolintOutput('', '/repo', [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }]);
  assert.equal(absent.output, 'absent');
  assert.equal(absent.enumeration, 'unavailable');
  assert.equal(absent.partitionReconciled, 'not-applicable');
  assert.deepEqual(absent.retained, []);
  const nonJson = analyzeHadolintOutput('nope', '/repo', [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }]);
  assert.equal(nonJson.output, 'not-json');
  assert.equal(nonJson.enumeration, 'unavailable');
  assert.equal(nonJson.partitionReconciled, 'not-applicable');
  assert.deepEqual(nonJson.retained, []);
  const nonArray = analyzeHadolintOutput('{"a":1}', '/repo', [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }]);
  assert.equal(nonArray.output, 'non-array');
  assert.equal(nonArray.enumeration, 'unavailable');
  assert.equal(nonArray.partitionReconciled, 'not-applicable');
  assert.deepEqual(nonArray.retained, []);
});

test('R2 RC-1: hadolint analysis records satisfy the shared AnalyzerOutcome contract', () => {
  // Compile-time AND runtime evidence: `acceptSharedOutcome` is typed
  // against the canonical `AnalyzerOutcome` contract, so these calls
  // compile only while every hadolint variant is structurally assignable
  // (verified by `npm run typecheck`).
  const enumerable = analyzeHadolintOutput(
    stdoutOf([diag('DL3006', 'warning', '/repo/Dockerfile', 'tag it')]),
    '/repo',
    [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }],
  );
  const unavailable = analyzeHadolintOutput('nope', '/repo', [{ abs: '/repo/Dockerfile', path: 'Dockerfile' }]);
  acceptSharedOutcome(enumerable);
  acceptSharedOutcome(unavailable);
  assert.equal(enumerable.enumeration, 'enumerable');
  assert.equal(unavailable.enumeration, 'unavailable');
  assert.equal(unavailable.partitionReconciled, 'not-applicable');
});
