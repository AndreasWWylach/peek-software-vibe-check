// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C C2 residual-correction fixtures (C2-R01…R06). Contract
 * tier (pure analysis) + production tier (real provider, real registry, real
 * assessment, production scoring selection, real remediation renderer,
 * schema-validation + serialization + reader round-trip). Deterministic
 * injected runners only — no subprocesses, no real signal delivery.
 *
 * Expected outcomes are stated independently of the implementation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeEslintOutput, createEslintProvider, parseEslintJson } from '../src/providers/eslint.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { assessFindings, normalizeExecution } from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { assignFindingIdentities, assignObservationIdentities } from '../src/identity.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/** A clean, fully evidenced file record.
 * @param {string} file */
const cleanRecord = (file) => ({
  filePath: file,
  messages: [],
  suppressedMessages: [],
  errorCount: 0,
  fatalErrorCount: 0,
  warningCount: 0,
});

function makeConfig() {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages: ['javascript'],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}

/**
 * The provider record shape the registry consumes.
 * @typedef {Object} EslintResultRecord
 * @property {import('../src/assessment.mjs').ExecutionStatus | undefined} status
 * @property {'complete' | 'partial' | 'unknown'} completeness
 * @property {'adequate' | 'incomplete' | 'unknown'} semanticContext
 * @property {Finding[]} findings
 * @property {string[] | undefined} limitations
 * @property {{ eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null }} counts
 * @property {{ binary: string | null; version: string | null; provenance: 'path' | 'project-local' | 'declared' | 'unknown' }} effectiveIdentity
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
async function runEslint({ responses, probe = { status: 0, stdout: '9.39.5', signal: null }, targets = ['src/a.js'], create }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-eslint-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    const toCreate = create ?? targets;
    for (const target of toCreate) {
      const abs = join(root, target);
      try {
        if (!statSync(abs).isDirectory()) writeFileSync(abs, '// fixture\n', 'utf8');
      } catch {
        writeFileSync(abs, '// fixture\n', 'utf8');
      }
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
    const provider = createEslintProvider({ attemptRunner });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: targets.map((t) => join(root, t)),
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {EslintResultRecord} */ (await provider.run(makeConfig(), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * @param {string} path
 * @param {boolean} [directory]
 * @param {boolean} [known]
 */
const sub = (path, directory = false, known = true) => ({ path, directory, known });

// ---------------------------------------------------------------------------
// C2-R01 — enumeration vs attribution
// ---------------------------------------------------------------------------

test('C2-R01: records without a valid file path still enumerate messages — unattributed entries are excluded, never manufactured', () => {
  const stdout = JSON.stringify([
    { filePath: '', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'unattributed', line: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'attributed', line: 2 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [sub('src/a.js')]);
  assert.equal(analysis.attributionFailures, 1);
  assert.equal(analysis.rawMessages, 2, 'both records enumerated');
  assert.equal(analysis.application.length, 1, 'only the attributed observation is admitted');
  assert.equal(analysis.unattributed.application, 1, 'the unattributed observation is counted');
  assert.equal(analysis.enumerable, true, 'the population IS enumerable');
  assert.deepEqual(analysis.partition, { raw: 2, validApplication: 2, tooling: 0, malformed: 0, retained: 1, excluded: 1 }, 'unattributed valid entries are intentionally excluded');
  assert.equal(analysis.partitionReconciled, true);
});

test('C2-R01: missing messages arrays are genuinely non-enumerable; malformed entries are counted', () => {
  const missing = analyzeEslintOutput(JSON.stringify([{ filePath: '/repo/src/a.js', errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]), '/repo', [sub('src/a.js')]);
  assert.equal(missing.enumerable, false);
  assert.equal(missing.partition, null);
  assert.equal(missing.malformedFileRecords, 1);

  const malformed = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: ['not-an-object'], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(malformed.malformedMessages, 1);
  assert.equal(malformed.enumerable, true, 'the array is enumerable even with a malformed entry');
});

test('C2-R01: mixed valid and invalid records preserve sibling diagnostics and exact accounting', () => {
  const stdout = JSON.stringify([
    'not-an-object',
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'kept', line: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [sub('src/a.js')]);
  assert.equal(analysis.malformedFileRecords, 1);
  assert.equal(analysis.enumerable, false);
  assert.equal(analysis.application.length, 1, 'the valid sibling diagnostic survives');
  assert.equal(analysis.partition, null);
});

// ---------------------------------------------------------------------------
// C2-R02 — order-independent per-file accounting
// ---------------------------------------------------------------------------

test('C2-R02: order permutations produce identical file-level accounting (fatal/clean, malformed/clean, tooling/clean)', () => {
  const pairs = [
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: 'x', severity: 3, message: 'bad' }], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found." }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
  ];
  for (const [first, second] of pairs) {
    const forward = analyzeEslintOutput(JSON.stringify([first, second]), '/repo', [sub('src/a.js')]);
    const reverse = analyzeEslintOutput(JSON.stringify([second, first]), '/repo', [sub('src/a.js')]);
    assert.deepEqual(forward.successfullyAnalyzedFiles, reverse.successfullyAnalyzedFiles, 'successful-analysis classification is order-independent');
    assert.equal(forward.successfullyAnalyzedFiles.includes('src/a.js'), false, 'the file is never successfully analyzed when any record shows incomplete analysis');
  }
  // Duplicate CLEAN records: analyzed exactly once, order-independent.
  const dupForward = analyzeEslintOutput(JSON.stringify([cleanRecord('/repo/src/a.js'), cleanRecord('/repo/src/a.js')]), '/repo', [sub('src/a.js')]);
  const dupReverse = analyzeEslintOutput(JSON.stringify([cleanRecord('/repo/src/a.js'), cleanRecord('/repo/src/a.js')]), '/repo', [sub('src/a.js')]);
  assert.deepEqual(dupForward.successfullyAnalyzedFiles, ['src/a.js']);
  assert.deepEqual(dupReverse.successfullyAnalyzedFiles, ['src/a.js']);
});

test('C2-R02: duplicate file records preserve distinct diagnostics (explicit duplication uncertainty)', () => {
  const stdout = JSON.stringify([
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'first', line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'second', line: 2, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [sub('src/a.js')]);
  assert.deepEqual(analysis.duplicateFiles, ['src/a.js']);
  assert.equal(analysis.rawMessages, 2, 'duplicate records are enumerated, never silently dropped');
  assert.equal(analysis.application.length, 2, 'distinct diagnostics survive the duplicate record');
  assert.deepEqual(analysis.partition, { raw: 2, validApplication: 2, tooling: 0, malformed: 0, retained: 2, excluded: 0 });
});

// ---------------------------------------------------------------------------
// C2-R03 — uncertainty vs established incompleteness
// ---------------------------------------------------------------------------

test('C2-R03: isolated execution uncertainties leave completeness UNKNOWN, semantic context UNKNOWN, findings preserved', async () => {
  const cleanOut = () => JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'kept', line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]);
  const cases = [
    { name: 'missing status', responses: [{ stdout: cleanOut() }], limitation: /no process status observation/ },
    { name: 'missing signal', responses: [{ status: 0, stdout: cleanOut() }], limitation: /exit status observed without a signal observation/ },
    { name: 'contradictory outcome', responses: [{ status: 0, signal: 'SIGKILL', stdout: cleanOut() }], limitation: /contradictory process outcome/ },
    { name: 'unsupported exit', responses: [{ status: 7, signal: null, stdout: cleanOut() }], limitation: /unsupported exit status 7/ },
  ];
  for (const c of cases) {
    const { result } = await runEslint({ responses: c.responses });
    assert.equal(result.completeness, 'unknown', `${c.name}: unverifiable, never partial`);
    assert.equal(result.status, 'partially-completed', `${c.name}: never completed`);
    assert.equal(result.semanticContext, 'unknown', `${c.name}: semantic context is never inferred from execution uncertainty`);
    assert.equal(result.findings.length, 1, `${c.name}: independently valid diagnostics preserved`);
    assert.ok((result.limitations ?? []).some((l) => c.limitation.test(l)), `${c.name}: bounded disclosure`);
  }
});

test('C2-R03: accounting inconsistencies leave completeness UNKNOWN, never partial', async () => {
  const unavailable = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: 1 }], warningCount: 0 }]) }],
  });
  assert.equal(unavailable.result.completeness, 'unknown', 'unavailable counters are unknown');
  assert.equal(unavailable.result.semanticContext, 'unknown');
  assert.equal(unavailable.result.findings.length, 1, 'valid diagnostics preserved');

  const contradictory = await runEslint({
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 1, warningCount: 0 }]) }],
  });
  assert.equal(contradictory.result.completeness, 'unknown', 'contradictory counters are an accounting inconsistency, not established incompleteness');
  assert.equal(contradictory.result.semanticContext, 'unknown');
  assert.ok((contradictory.result.limitations ?? []).some((l) => /contradictory reported counters/.test(l)));

  const overflow = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([
        { filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], errorCount: Number.MAX_SAFE_INTEGER, fatalErrorCount: 0, warningCount: 0 },
        { filePath: '__ROOT__/src/b.js', messages: [], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(overflow.result.completeness, 'unknown', 'aggregate overflow leaves reconciliation unverifiable');
});

test('C2-R03: per-record counter discrepancies that cancel out globally still leave completeness UNKNOWN', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([
        { filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: 1, column: 1 }], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
        { filePath: '__ROOT__/src/b.js', messages: [], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'unknown', 'per-record counter mismatches are disclosed even when they cancel out in the aggregate');
  assert.equal(result.semanticContext, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /per-record counters do not reconcile/.test(l)));
});

test('C2-R03: established incomplete analysis is PARTIAL with semantic context INCOMPLETE', async () => {
  const fatal = await runEslint({
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]) }],
  });
  assert.equal(fatal.result.completeness, 'partial');
  assert.equal(fatal.result.semanticContext, 'incomplete');
  assert.equal(fatal.result.findings.length, 0);
});

test('C2-R03: established incompleteness WINS over unrelated uncertainty (mixed)', async () => {
  const { result } = await runEslint({
    responses: [{ stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]) }],
  });
  assert.equal(result.completeness, 'partial', 'the fatal diagnostic establishes incompleteness despite the missing status');
  assert.equal(result.semanticContext, 'incomplete');
  assert.ok((result.limitations ?? []).some((l) => /1 fatal parse error/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /no process status observation/.test(l)));
});

// ---------------------------------------------------------------------------
// C2-R04 — target eligibility and scope
// ---------------------------------------------------------------------------

test('C2-R04: duplicate and overlapping submitted targets are deduplicated; exact evidence required for files', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/a.js'],
  });
  assert.equal(result.counts.eligibleFiles, 1, 'duplicate submitted targets are deduplicated');
  assert.equal(result.completeness, 'complete');
});

test('C2-R04: out-of-scope output records never count as submitted-scope analysis', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/elsewhere/x.js')]) }],
    targets: ['src/a.js'],
  });
  assert.equal(result.completeness, 'unknown', 'out-of-scope records make the scope proposition unverifiable');
  assert.equal(result.counts.analyzedFiles, 1, 'only the in-scope record counts');
  assert.ok((result.limitations ?? []).some((l) => /1 out-of-scope output record/.test(l)));
});

test('C2-R04: directory and file targets behave distinctly', async () => {
  const dir = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/b.js')]) }],
    targets: ['src'],
  });
  assert.equal(dir.result.counts.eligibleFiles, null);
  assert.equal(dir.result.completeness, 'unknown', 'directory coverage is never claimed complete');
  assert.ok((dir.result.limitations ?? []).some((l) => /directory target coverage not independently verifiable/.test(l)));

  const files = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/b.js')]) }],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(files.result.counts.eligibleFiles, 2);
  assert.equal(files.result.completeness, 'complete');
});

test('C2-R04: a missing target yields no invocation (documented behavior, never a fabricated scope)', async () => {
  const { calls, result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/missing.js'],
    create: ['src/a.js'],
  });
  // src/missing.js does not exist: it is dropped BEFORE the invocation.
  const attempt = calls.find((c) => c.args[0] === '--config');
  assert.equal(attempt?.args.filter((a) => a.endsWith('missing.js')).length, 0, 'missing targets are never passed to eslint');
  assert.equal(result.counts.eligibleFiles, 1, 'only the existing target is submitted');
  assert.equal(result.completeness, 'complete');
});

// ---------------------------------------------------------------------------
// C2-R05 — diagnostic admission and bounded metadata
// ---------------------------------------------------------------------------

test('C2-R05: semantically unsupported (non-fatal null-ruleId) is NEVER classified malformed', () => {
  const analysis = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: null, severity: 2, message: 'some tooling note' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(analysis.malformedMessages, 0);
  assert.equal(analysis.unsupportedMessages, 1, 'structurally valid, semantically unsupported');
  assert.equal(analysis.application.length, 0);
  assert.equal(analysis.partition?.tooling, 1, 'unsupported diagnostics join the tooling population');
});

test('C2-R05: missing-rule recognition requires the COMPLETE shape — near-misses stay application observations', () => {
  const exact = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found." }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(exact.toolingMessages, 1);
  assert.equal(exact.application.length, 0);

  const nearMiss = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found! " }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(nearMiss.toolingMessages, 0, 'a message-string near-miss is not a tooling classification');
  assert.equal(nearMiss.application.length, 1, 'it remains an application observation');
});

test('C2-R05: over-long message text is refused, never silently truncated; scoped rule ids admitted', () => {
  const long = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x'.repeat(400) }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(long.malformedMessages, 1, 'unbounded text is refused');
  assert.equal(long.application.length, 0);

  const scoped = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: '@typescript-eslint/no-unused-vars', severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(scoped.application.length, 1, 'plugin rule identifiers are admitted');
});

test('C2-R05: malformed coordinates are refused, never coerced', () => {
  const analysis = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: -1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(analysis.malformedMessages, 1, 'non-positive coordinates are malformed');
  assert.equal(analysis.application.length, 0, 'never coerced into a finding');
});

test('C2-R05: unsafe tooling rule ids are never echoed; application metadata is bounded', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'x'.repeat(90), severity: 2, message: `Definition for rule '${'x'.repeat(90)}' was not found.` }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) },
    ],
  });
  const tooling = result.findings.filter((f) => f.source.ruleId === 'eslint-tooling');
  assert.equal(tooling.length, 1);
  assert.equal(tooling[0].title, 'ESLint tooling diagnostic — rule definition not found');
  assert.ok(!JSON.stringify(tooling[0]).includes('xxxxx'), 'no raw rule id echo');
});

// ---------------------------------------------------------------------------
// C2-R06 — production integration, persistence and restoration
// ---------------------------------------------------------------------------

test('C2-R06: registry result survives schema validation, serialization, reading and remediation rendering', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-persist-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src/a.js'), '// fixture\n', 'utf8');
    const provider = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return {
          status: 1,
          signal: null,
          stdout: JSON.stringify([{ filePath: join(root, 'src/a.js'), messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found.", line: 1, column: 13 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
        };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src/a.js')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { findings, executions } = await runProviders([provider], makeConfig(), ctx);
    const tooling = findings.filter((f) => f.source.ruleId === 'eslint-tooling');
    assert.equal(tooling.length, 1, 'the informational record survives the REAL registry');
    assert.equal(executions[0]?.status, 'partially-completed');
    assert.equal(executions[0]?.completeness, 'partial');

    // Real assessment + the exact production scoring selection (advisory
    // findings are flagged but never scored) + real risk calculation.
    assessFindings(findings);
    const codeFindings = findings.filter(
      (finding) =>
        finding.kind !== 'dependency' &&
        !finding.inTests &&
        !finding.advisory &&
        finding.assessment?.disposition !== 'unsupported' &&
        finding.assessment?.disposition !== 'suppressed',
    );
    const scores = computeScores(codeFindings);
    assert.equal(scores.total, 0, 'zero scoring contribution through the production selection');
    const scored = /** @type {Finding} */ ({
      ...tooling[0],
      id: 'eslint:x:1:no-unused-vars',
      advisory: undefined,
      assessment: undefined,
      severity: 'medium',
      source: { provider: 'eslint', ruleId: 'no-unused-vars' },
      title: 'real finding',
    });
    assert.ok(computeScores([scored]).total > 0, 'positive scored-application control retained');

    // Persistence chain: registry execution → normalization → report
    // construction → schema validation → JSON round-trip → reader
    // normalization → remediation rendering.
    for (const finding of findings) assignObservationIdentities(finding);
    for (const finding of findings) assignFindingIdentities(finding);
    const normalized = normalizeExecution(executions[0]);
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-16T12:00:00Z',
      riskScore: { total: scores.total, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: scores.pillars,
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: [normalized],
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
    const execution = read.providerExecution?.[0];
    assert.equal(execution?.status, 'partially-completed', 'execution status survives persistence');
    assert.equal(execution?.completeness, 'partial');
    assert.equal(execution?.semanticContext, 'incomplete');
    assert.ok((execution?.limitations ?? []).some((l) => /1 rule-definition diagnostic/.test(l)), 'limitations survive persistence');
    assert.equal(execution?.effectiveIdentity?.version, '9.39.5', 'identity evidence survives persistence');
    assert.equal(read.findings?.filter((f) => f.source?.ruleId === 'eslint-tooling').length, 1, 'the informational record survives persistence');
    const { markdown } = renderFixPrompts(read);
    assert.ok(markdown.includes('**Mode:** No action'), 'no-action remediation after the round trip');
    assert.ok(!markdown.includes('**Fix:**'), 'no mandatory fix for the informational record');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C2-R06: version-probe evidence with an ACTUAL signal observation yields no declaration', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    probe: { status: null, signal: 'SIGKILL', stdout: '9.39.5' },
  });
  assert.equal(result.effectiveIdentity.version, null, 'a signal-terminated probe yields no declaration');
  assert.ok((result.limitations ?? []).some((l) => /version declaration unavailable/.test(l)));
});

test('C2-R06: positive complete paths (exit 0 and exit 1 with findings) retained with explicit null observations', async () => {
  const zero = await runEslint({ responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }] });
  assert.equal(zero.result.status, undefined);
  assert.equal(zero.result.completeness, 'complete');
  assert.equal(zero.result.counts.eligibleFiles, 1);
  assert.equal(zero.result.counts.analyzedFiles, 1);
  assert.ok((zero.result.limitations ?? []).some((l) => /config provenance: shipped core config/.test(l)));

  const one = await runEslint({
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
  });
  assert.equal(one.result.status, undefined);
  assert.equal(one.result.completeness, 'complete');
  assert.equal(one.result.findings.length, 1);
});

test('C2-R06: exit 2 with empty stdout remains a CONFIG FAILURE with semantic context INCOMPLETE', async () => {
  const { result } = await runEslint({ responses: [{ status: 2, signal: null, stdout: '' }] });
  assert.equal(result.status, 'failed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.semanticContext, 'incomplete');
  assert.ok((result.limitations ?? []).some((l) => /configuration\/tooling failure \(exit 2\)/.test(l)));
});

test('C2-R06: repo and shipped configuration selection verified via invocation arguments', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-cfg-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src/a.ts'), '// fixture\n', 'utf8');
    writeFileSync(join(root, 'eslint.config.mjs'), 'export default [];\n', 'utf8');
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const provider = createEslintProvider({
      attemptRunner: async (_c, args, opts) => {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return { status: 0, signal: null, stdout: JSON.stringify([{ filePath: join(root, 'src/a.ts'), messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]) };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src/a.ts')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {EslintResultRecord} */ (await provider.run({ ...makeConfig(), languages: ['typescript'] }, ctx));
    const attempt = calls.find((c) => c.args[0] === '--config');
    assert.ok(attempt);
    assert.equal(attempt.cwd, root);
    assert.equal(attempt.args[1], join(root, 'eslint.config.mjs'), 'repo flat config selected for a TS repo');
    assert.ok((result.limitations ?? []).some((l) => /config provenance: repo eslint\.config\.mjs/.test(l)));
    assert.equal(result.completeness, 'complete');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C2 legacy: parseEslintJson preserves the application-only contract', () => {
  const stdout = JSON.stringify([{ filePath: '/repo/src/x.ts', messages: [{ fatal: true, severity: 2, message: 'Parsing error' }] }]);
  assert.deepEqual(parseEslintJson(stdout), []);
  assert.deepEqual(parseEslintJson(''), []);
  assert.deepEqual(parseEslintJson('not json'), []);
});
