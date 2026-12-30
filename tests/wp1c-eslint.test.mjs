// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C C2 consolidated correction fixtures (S01…S09).
 * Contract tier (pure analysis + plan) + production tier (real provider, real
 * registry, real assessment, production scoring selection verified against
 * source, real remediation renderer, schema-validation + serialization +
 * reader round-trip). Deterministic injected runners only — no subprocesses,
 * no real signal delivery.
 *
 * Empirical anchor (ESLint 9.39.5, probe log `/tmp/vibe-probes`): under the
 * production invocation `--format json --no-warn-ignored`, ignored files are
 * ABSENT from the output (E1), so a record — including a clean one — is
 * positive evidence of analysis (E2). Fixture expectations follow this
 * empirical contract.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeEslintOutput,
  createEslintProvider,
  parseEslintJson,
  planEslintTargets,
} from '../src/providers/eslint.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { assessFindings, normalizeExecution } from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { assignFindingIdentities, assignObservationIdentities } from '../src/identity.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/** A clean, fully evidenced file record (E2: positive analysis evidence).
 * @param {string} file */
const cleanRecord = (file) => ({
  filePath: file,
  messages: [],
  suppressedMessages: [],
  errorCount: 0,
  fatalErrorCount: 0,
  warningCount: 0,
});

/** A severity-2 application diagnostic message.
 * @param {string} ruleId
 * @param {string} text
 * @param {number} [line]
 * @param {number} [column] */
const appMessage = (ruleId, text, line = 1, column = 1) => ({
  ruleId,
  severity: 2,
  message: text,
  line,
  column,
  nodeType: 'Identifier',
});

/** The COMPLETE captured missing-rule diagnostic shape (S02).
 * @param {string} ruleId
 * @param {number} [line]
 * @param {number} [column] */
const missingRuleMessage = (ruleId, line = 1, column = 1) => ({
  ruleId,
  severity: 2,
  nodeType: null,
  message: `Definition for rule '${ruleId}' was not found.`,
  line,
  column,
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
async function runEslint({ responses, probe = { status: 0, stdout: '9.39.5', signal: null }, targets = ['src/a.js'], create }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-eslint-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    const toCreate = create ?? targets;
    for (const target of toCreate) {
      const abs = isAbsolute(target) ? target : join(root, target);
      if (isAbsolute(target)) continue; // never materialize absolute external targets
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
      targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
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
 */
const sub = (path, directory = false) => ({ path, directory });

/**
 * Find the actual eslint invocation (first non-version call).
 * @param {Array<{ args: string[]; cwd: string }>} calls
 */
const invocationOf = (calls) => calls.find((c) => c.args[0] === '--config');

/** @param {unknown[]} records */
const stdoutOf = (records) => JSON.stringify(records);

// ---------------------------------------------------------------------------
// S01 — evidence-based eligibility and successful analysis
// ---------------------------------------------------------------------------

test('S01: a clean record IS positive analysis evidence — absent records are never evidence', () => {
  // E1/E2: under the production invocation ignored files produce NO record.
  // Both submitted targets exist on disk, but only one is evidenced.
  const analysis = analyzeEslintOutput(
    stdoutOf([cleanRecord('/repo/src/a.js')]),
    '/repo',
    [sub('src/a.js'), sub('src/b.js')],
  );
  assert.deepEqual(analysis.successfullyAnalyzedFiles, ['src/a.js'], 'the evidenced clean file is successfully analyzed');
  assert.deepEqual(analysis.missingSubmitted, ['src/b.js'], 'the unevidenced file stays unverifiable — existence on disk is never eligibility evidence');
});

test('S01: equivalent evidence yields equivalent conclusions for ignored and analyzed files', async () => {
  // Two files, both evidenced with IDENTICAL clean records → identical
  // conclusions (both successfully analyzed). Two files, both ABSENT from the
  // output (ignored or dropped — indistinguishable) → identical unverifiable
  // conclusions.
  const bothEvidenced = await runEslint({
    responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/b.js')]) }],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(bothEvidenced.result.completeness, 'complete');
  assert.equal(bothEvidenced.result.counts?.eligibleFiles, 2);
  assert.equal(bothEvidenced.result.counts?.analyzedFiles, 2);

  const bothAbsent = await runEslint({
    responses: [{ status: 0, signal: null, stdout: '[]' }],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(bothAbsent.result.completeness, 'unknown', 'coverage is unverifiable when nothing is evidenced');
  assert.equal(bothAbsent.result.counts?.eligibleFiles, null, 'file existence alone never establishes eligibility');
  assert.equal(bothAbsent.result.counts?.analyzedFiles, null);
  assert.ok((bothAbsent.result.limitations ?? []).some((l) => /not evidenced in output — ignored files produce no records/.test(l)), 'the ignored-file observability limitation is disclosed');
});

test('S01: positive application diagnostics establish complete coverage (positive complete fixture)', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([
        { filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', "'unused' is never used.")], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
        { filePath: '__ROOT__/src/b.js', messages: [appMessage('no-unreachable', 'Unreachable code.')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'complete');
  assert.equal(result.counts?.eligibleFiles, 2);
  assert.equal(result.counts?.analyzedFiles, 2);
  assert.equal(result.findings.length, 2);
  assert.equal(result.semanticContext, 'unknown', 'T01: a single diagnostic never establishes adequate semantic context');
});

test('S01: mixed targets — file evidenced, directory coverage unverifiable', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/b.js')]) },
    ],
    targets: ['src/a.js', 'src'],
  });
  assert.equal(result.completeness, 'unknown', 'directory coverage is never independently verifiable');
  assert.equal(result.counts?.eligibleFiles, null);
  assert.equal(result.counts?.analyzedFiles, null);
  assert.ok((result.limitations ?? []).some((l) => /directory target coverage not independently verifiable/.test(l)));
});

// ---------------------------------------------------------------------------
// S02 — missing-rule diagnostic recognition (complete shape)
// ---------------------------------------------------------------------------

test('S02: only the COMPLETE captured shape acquires tooling authority', () => {
  const base = {
    filePath: '/repo/src/a.js',
    errorCount: 1,
    fatalErrorCount: 0,
    warningCount: 0,
  };
  const exact = analyzeEslintOutput(stdoutOf([{ ...base, messages: [missingRuleMessage('no-such-rule')] }]), '/repo', [sub('src/a.js')]);
  assert.equal(exact.toolingMessages, 1, 'full shape (severity 2 + explicit null nodeType + exact message)');
  assert.equal(exact.application.length, 0);

  const severity1 = analyzeEslintOutput(stdoutOf([{ ...base, messages: [{ ruleId: 'no-such-rule', severity: 1, nodeType: null, message: "Definition for rule 'no-such-rule' was not found." }] }]), '/repo', [sub('src/a.js')]);
  assert.equal(severity1.toolingMessages, 0, 'severity 1 never acquires tooling authority');
  assert.equal(severity1.application.length, 1);

  const missingNodeType = analyzeEslintOutput(stdoutOf([{ ...base, messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found." }] }]), '/repo', [sub('src/a.js')]);
  assert.equal(missingNodeType.toolingMessages, 0, 'missing nodeType is not equivalent to explicit null');
  assert.equal(missingNodeType.application.length, 1);

  const nonNullNodeType = analyzeEslintOutput(stdoutOf([{ ...base, messages: [{ ruleId: 'no-such-rule', severity: 2, nodeType: 'Identifier', message: "Definition for rule 'no-such-rule' was not found." }] }]), '/repo', [sub('src/a.js')]);
  assert.equal(nonNullNodeType.toolingMessages, 0, 'non-null nodeType never acquires tooling authority');
  assert.equal(nonNullNodeType.application.length, 1);

  const mismatchedId = analyzeEslintOutput(stdoutOf([{ ...base, messages: [{ ruleId: 'no-such-rule', severity: 2, nodeType: null, message: "Definition for rule 'other-rule' was not found." }] }]), '/repo', [sub('src/a.js')]);
  assert.equal(mismatchedId.toolingMessages, 0, 'the quoted rule id must equal the validated ruleId');
  assert.equal(mismatchedId.application.length, 1);

  const nearMiss = analyzeEslintOutput(stdoutOf([{ ...base, messages: [{ ruleId: 'no-such-rule', severity: 2, nodeType: null, message: "Definition for rule 'no-such-rule' was not found! " }] }]), '/repo', [sub('src/a.js')]);
  assert.equal(nearMiss.toolingMessages, 0, 'message-text near-misses stay application observations');
  assert.equal(nearMiss.application.length, 1);
});

test('S02: tooling metadata is bounded — unsafe rule ids are never echoed', async () => {
  const longId = 'x'.repeat(90);
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [missingRuleMessage(longId)], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) },
    ],
  });
  const tooling = result.findings.filter((f) => f.source.ruleId === 'eslint-tooling');
  assert.equal(tooling.length, 1);
  assert.equal(tooling[0].title, 'ESLint tooling diagnostic — rule definition not found');
  assert.ok(!JSON.stringify(tooling[0]).includes('xxxxx'), 'no raw rule-id echo');
  assert.equal(result.completeness, 'partial', 'rule-definition diagnostics establish incomplete analysis');
  assert.equal(result.semanticContext, 'incomplete', 'rule-definition failure establishes a semantic limitation');
});

// ---------------------------------------------------------------------------
// S03 — unsupported diagnostics enter file-level accounting
// ---------------------------------------------------------------------------

test('S03: unsupported diagnostics prevent successful-analysis classification in either record order', () => {
  /** @param {string} file */
  const unsupportedRecord = (file) => ({
    filePath: file,
    messages: [{ ruleId: null, severity: 1, nodeType: null, message: 'File ignored because of a matching ignore pattern.' }],
    errorCount: 0,
    fatalErrorCount: 0,
    warningCount: 1,
  });
  const forward = analyzeEslintOutput(stdoutOf([unsupportedRecord('/repo/src/a.js'), cleanRecord('/repo/src/a.js')]), '/repo', [sub('src/a.js')]);
  const reverse = analyzeEslintOutput(stdoutOf([cleanRecord('/repo/src/a.js'), unsupportedRecord('/repo/src/a.js')]), '/repo', [sub('src/a.js')]);
  assert.equal(forward.unsupportedMessages, 1);
  assert.deepEqual(forward.successfullyAnalyzedFiles, [], 'unsupported evidence is never erased by a clean duplicate');
  assert.deepEqual(reverse.successfullyAnalyzedFiles, [], 'order-independent');
});

test('S03: unsupported diagnostics alongside valid application evidence keep the finding and the incompleteness', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([
        { filePath: '__ROOT__/src/a.js', messages: [
          { ruleId: null, severity: 1, nodeType: null, message: 'File ignored because of a matching ignore pattern.' },
          appMessage('no-unused-vars', 'kept'),
        ], errorCount: 1, fatalErrorCount: 0, warningCount: 1 },
      ]) },
    ],
  });
  assert.equal(result.findings.length, 1, 'the valid application diagnostic survives');
  assert.equal(result.completeness, 'partial', 'run-level incompleteness established');
  assert.equal(result.counts?.analyzedFiles, 0, 'the file is not successfully analyzed');
});

test('S03: mixed unsupported, fatal and malformed populations stay distinct and order-independent', () => {
  const records = [
    { filePath: '/repo/src/a.js', messages: [{ ruleId: null, severity: 1, nodeType: null, message: 'unsupported' }], errorCount: 0, fatalErrorCount: 0, warningCount: 1 },
    { filePath: '/repo/src/b.js', messages: [{ ruleId: null, fatal: true, severity: 2, nodeType: null, message: 'Parsing error: x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 },
    { filePath: '/repo/src/c.js', messages: [{ ruleId: 'ok', severity: 3, message: 'bad' }], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
  ];
  const forward = analyzeEslintOutput(stdoutOf(records), '/repo', [sub('src/a.js'), sub('src/b.js'), sub('src/c.js')]);
  const reverse = analyzeEslintOutput(stdoutOf([...records].reverse()), '/repo', [sub('src/a.js'), sub('src/b.js'), sub('src/c.js')]);
  assert.equal(forward.unsupportedMessages, 1);
  assert.equal(forward.fatalMessages, 1);
  assert.equal(forward.malformedMessages, 1);
  assert.deepEqual(forward.successfullyAnalyzedFiles, []);
  assert.deepEqual(reverse.successfullyAnalyzedFiles, [], 'order-independent');
});

// ---------------------------------------------------------------------------
// S04 — authoritative target plan
// ---------------------------------------------------------------------------

test('S04: duplicates are deduplicated; overlapping directory and file targets are both invoked', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-plan-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'a.js'), '// fixture\n', 'utf8');
    const plan = planEslintTargets(
      [join(root, 'src'), join(root, 'src'), join(root, 'src', 'a.js')],
      root,
    );
    assert.deepEqual(plan.submitted.map((e) => e.path), ['src', 'src/a.js']);
    assert.equal(plan.deduplicatedCount, 1);
    assert.equal(plan.directoryCount, 1);
    assert.equal(plan.fileCount, 1);
    assert.deepEqual(plan.notSubmitted, []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S04: missing targets are preserved as requested-but-unsubmitted scope', () => {
  const plan = planEslintTargets(['/repo/src/missing.js'], '/repo');
  assert.equal(plan.submitted.length, 0);
  assert.equal(plan.notSubmitted.length, 1);
  assert.match(plan.notSubmitted[0].reason, /not found or not inspectable/);
});

test('S04: unverifiable target types (devices) are never submitted', () => {
  const plan = planEslintTargets(['/dev/null'], '/repo');
  assert.equal(plan.submitted.length, 0);
  assert.match(plan.notSubmitted[0].reason, /unverifiable target type/);
});

test('S04: the invocation arguments derive from the same plan as the accounting', async () => {
  const { calls, result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/a.js', 'src/missing.js'],
    create: ['src/a.js'],
  });
  const invocation = invocationOf(calls);
  assert.ok(invocation);
  const aArgs = invocation.args.filter((a) => a.endsWith('a.js'));
  const missingArgs = invocation.args.filter((a) => a.endsWith('missing.js'));
  assert.equal(aArgs.length, 1, 'duplicate target invoked exactly once');
  assert.equal(missingArgs.length, 0, 'missing target never reaches the analyzer');
  assert.equal(result.completeness, 'unknown', 'requested-scope completeness is not claimed after removing a target');
  assert.equal(result.counts?.eligibleFiles, null);
  assert.ok((result.limitations ?? []).some((l) => /1 requested target\(s\) not submitted/.test(l)));
});

test('S04: exact file matching versus directory containment and out-of-scope records', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([
      cleanRecord('/repo/src/a.js'),
      cleanRecord('/repo/src/nested/b.js'),
      cleanRecord('/repo/elsewhere/c.js'),
    ]),
    '/repo',
    [sub('src', true)],
  );
  assert.deepEqual(analysis.outOfScopeFiles, ['elsewhere/c.js']);
  assert.equal(analysis.directoryTargets, 1);
  assert.deepEqual(analysis.successfullyAnalyzedFiles, ['src/a.js', 'src/nested/b.js'], 'directory containment, exact evidence');
});

test('S04: relative and absolute paths normalize under the production target contract', () => {
  // Production passes absolute targets; records carry absolute filePaths.
  const analysis = analyzeEslintOutput(
    stdoutOf([cleanRecord('/repo/src/a.js')]),
    '/repo',
    [{ path: 'src/a.js', directory: false }],
  );
  assert.deepEqual(analysis.evidencedFiles, ['src/a.js']);
  assert.deepEqual(analysis.successfullyAnalyzedFiles, ['src/a.js']);
});

// ---------------------------------------------------------------------------
// S05 — independent completeness and semantic context (decision table)
// ---------------------------------------------------------------------------

test('S05 decision table: independent expected outcomes', async () => {
  const cases = [
    {
      name: 'clean records, unresolved eligibility',
      responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      targets: ['src/a.js', 'src/b.js'],
      expected: { completeness: 'unknown', status: 'partially-completed', semanticContext: 'unknown', limitation: /not evidenced in output/ },
    },
    {
      name: 'valid application diagnostics',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'complete', status: undefined, semanticContext: 'unknown', limitation: null },
    },
    {
      name: 'fatal parse diagnostics',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, nodeType: null, message: 'Parsing error: x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'unknown', limitation: /fatal parse error/ },
    },
    {
      name: 'missing-rule diagnostics',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [missingRuleMessage('no-such-rule')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'incomplete', limitation: /rule-definition diagnostic/ },
    },
    {
      name: 'malformed diagnostic entries',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'ok', severity: 9, message: 'x' }], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'unknown', limitation: /malformed message/ },
    },
    {
      name: 'non-enumerable records',
      responses: [{ status: 0, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'unknown', limitation: /malformed file record/ },
    },
    {
      name: 'counter inconsistencies',
      responses: [{ status: 0, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 1, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'unknown', status: 'partially-completed', semanticContext: 'unknown', limitation: /contradictory reported counters/ },
    },
    {
      name: 'missing process observations',
      responses: [{ stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'unknown', status: 'partially-completed', semanticContext: 'unknown', limitation: /invocation outcome/ },
    },
    {
      name: 'missing signal observation',
      responses: [{ status: 0, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'unknown', status: 'partially-completed', semanticContext: 'unknown', limitation: /exit status observed without a signal observation/ },
    },
    {
      name: 'mixed established incompleteness and uncertainty',
      responses: [{ stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, nodeType: null, message: 'Parsing error: x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'unknown', limitation: /fatal parse error/ },
    },
    {
      name: 'tooling plus unrelated uncertainty',
      responses: [{ stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [missingRuleMessage('no-such-rule')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      targets: ['src/a.js'],
      expected: { completeness: 'partial', status: 'partially-completed', semanticContext: 'incomplete', limitation: /rule-definition diagnostic/ },
    },
  ];
  for (const c of cases) {
    const { result } = await runEslint({ responses: c.responses, targets: c.targets });
    assert.equal(result.completeness, c.expected.completeness, `${c.name}: completeness`);
    assert.equal(result.status, c.expected.status, `${c.name}: status`);
    assert.equal(result.semanticContext, c.expected.semanticContext, `${c.name}: semanticContext independent`);
    if (c.expected.limitation !== null) {
      const limitation = c.expected.limitation;
      assert.ok((result.limitations ?? []).some((l) => limitation.test(l)), `${c.name}: limitation`);
    }
  }
});

// ---------------------------------------------------------------------------
// S06 — non-execution is never completed-zero
// ---------------------------------------------------------------------------

test('S06: empty requested target population → explicit excluded-by-scope', async () => {
  const { calls, result } = await runEslint({ responses: [], targets: [] });
  assert.equal(result.status, 'excluded-by-scope');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.semanticContext, 'unknown');
  assert.ok(result.reason?.includes('no scan targets existed'));
  const invocation = invocationOf(calls);
  assert.equal(invocation, undefined, 'the analyzer is never invoked');
});

test('S06: all requested targets missing → excluded-by-scope with disclosure', async () => {
  const { result } = await runEslint({ responses: [], targets: ['src/missing.js'], create: [] });
  assert.equal(result.status, 'excluded-by-scope');
  assert.ok(result.reason?.includes('none of the requested targets are analyzable'));
  assert.ok((result.limitations ?? []).some((l) => /requested target\(s\) not submitted/.test(l)));
});

test('S06: mixed existing and missing targets → executed on the existing subset, never completed', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/missing.js'],
    create: ['src/a.js'],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.findings.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /requested target\(s\) not submitted/.test(l)));
});

// ---------------------------------------------------------------------------
// S07 — analyzer-specific exit compatibility
// ---------------------------------------------------------------------------

test('S07: exit code matrix — compatible, failed and inconsistent outcomes', async () => {
  const cases = [
    {
      name: 'exit 0 compatible population',
      responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      expected: { completeness: 'complete', status: undefined, findings: 0 },
    },
    {
      name: 'exit 1 compatible population',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      expected: { completeness: 'complete', status: undefined, findings: 1 },
    },
    {
      name: 'exit 1 with warnings only — population inconsistent',
      responses: [{ status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 1, message: 'w', line: 1, column: 1, nodeType: 'Identifier' }], errorCount: 0, fatalErrorCount: 0, warningCount: 1 }]) }],
      expected: { completeness: 'unknown', status: 'partially-completed', findings: 1, limitation: /exit 1 reported with no error-severity/ },
    },
    {
      name: 'exit 0 with error-severity diagnostics — population inconsistent',
      responses: [{ status: 0, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      expected: { completeness: 'unknown', status: 'partially-completed', findings: 1, limitation: /exit 0 reported with 1 error-severity/ },
    },
    {
      name: 'exit 2 with empty output — config/tooling failure',
      responses: [{ status: 2, signal: null, stdout: '' }],
      expected: { completeness: 'partial', status: 'failed', semanticContext: 'incomplete', findings: 0, limitation: /configuration\/tooling failure \(exit 2\)/ },
    },
    {
      name: 'exit 2 with valid clean JSON',
      responses: [{ status: 2, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      expected: { completeness: 'partial', status: 'failed', semanticContext: 'incomplete', findings: 0, limitation: /configuration\/tooling failure \(exit 2\)/ },
    },
    {
      name: 'exit 2 with valid application diagnostics — findings preserved',
      responses: [{ status: 2, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'kept')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      expected: { completeness: 'partial', status: 'failed', semanticContext: 'incomplete', findings: 1, limitation: /configuration\/tooling failure \(exit 2\)/ },
    },
    {
      name: 'unsupported exit with valid diagnostics',
      responses: [{ status: 7, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'kept')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      expected: { completeness: 'unknown', status: 'partially-completed', findings: 1, limitation: /unsupported exit status 7/ },
    },
    {
      name: 'signal termination with valid diagnostics',
      responses: [{ status: null, signal: 'SIGKILL', stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'kept')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
      expected: { completeness: 'unknown', status: 'partially-completed', findings: 1, limitation: /invocation outcome/ },
    },
    {
      name: 'contradictory process observations',
      responses: [{ status: 0, signal: 'SIGKILL', stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
      expected: { completeness: 'unknown', status: 'partially-completed', findings: 0, limitation: /invocation outcome/ },
    },
  ];
  for (const c of cases) {
    const { result } = await runEslint({ responses: c.responses, targets: ['src/a.js'] });
    assert.equal(result.completeness, c.expected.completeness, `${c.name}: completeness`);
    assert.equal(result.status, c.expected.status, `${c.name}: status`);
    assert.equal(result.findings.length, c.expected.findings, `${c.name}: findings preserved`);
    if (c.expected.semanticContext) assert.equal(result.semanticContext, c.expected.semanticContext, `${c.name}: semanticContext`);
    if (c.expected.limitation) {
      const limitation = c.expected.limitation;
      assert.ok((result.limitations ?? []).some((l) => limitation.test(l)), `${c.name}: limitation`);
    }
  }
});

// ---------------------------------------------------------------------------
// S08 — independent counter observations
// ---------------------------------------------------------------------------

test('S08: each independently valid counter is preserved; an unavailable sibling never erases evidence', () => {
  /** @param {Record<string, unknown>} overrides */
  const record = (overrides) => ({ filePath: '/repo/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0, ...overrides });

  const missingErrors = analyzeEslintOutput(stdoutOf([record({ errorCount: undefined, warningCount: 2, fatalErrorCount: 0 })]), '/repo', [sub('src/a.js')]);
  assert.equal(missingErrors.anchors.errors.sum, null);
  assert.equal(missingErrors.anchors.errors.complete, false, 'missing errors counter is disclosed as incomplete');
  assert.equal(missingErrors.anchors.warnings.sum, 2, 'the valid sibling counter is preserved at its evidentiary strength');
  assert.equal(missingErrors.reconciled.errors, null, 'unsupported comparisons stay explicitly null');

  const malformedWarnings = analyzeEslintOutput(stdoutOf([record({ warningCount: 'two' })]), '/repo', [sub('src/a.js')]);
  assert.equal(malformedWarnings.anchors.warnings.sum, null);
  assert.equal(malformedWarnings.anchors.warnings.complete, false);
  assert.equal(malformedWarnings.anchors.errors.sum, 0, 'independently valid errors counter preserved');

  const negativeFatals = analyzeEslintOutput(stdoutOf([record({ fatalErrorCount: -1 })]), '/repo', [sub('src/a.js')]);
  assert.equal(negativeFatals.anchors.fatals.sum, null);
  assert.equal(negativeFatals.anchors.fatals.complete, false);
});

test('S08: valid counters with unavailable messages are preserved but never reconciled', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([{ filePath: '/repo/src/a.js', errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(analysis.anchors.errors.sum, 1, 'the reported counter survives the unavailable messages population');
  assert.equal(analysis.anchors.errors.complete, true);
  assert.equal(analysis.enumerable, false);
  assert.equal(analysis.reconciled.errors, null, 'non-equivalent populations are never compared');
});

test('S08: anchors across mixed valid and invalid records reflect only the valid subset', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([
      { filePath: '/repo/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      { filePath: '/repo/src/b.js', messages: [{ ruleId: 'no-unused-vars', severity: 1, message: 'w', line: 1, column: 1 }], errorCount: 'bad', fatalErrorCount: 0, warningCount: 1 },
    ]),
    '/repo',
    [sub('src/a.js'), sub('src/b.js')],
  );
  assert.equal(analysis.anchors.errors.sum, 1, 'only the valid errors counter contributes');
  assert.equal(analysis.anchors.errors.complete, false);
  assert.equal(analysis.anchors.warnings.sum, 1);
  assert.equal(analysis.anchors.warnings.complete, true);
  assert.equal(analysis.reconciled.errors, null);
  assert.equal(analysis.reconciled.warnings, true, 'the fully available warning counter reconciles independently');
});

test('T04: overflow is order-independent — an unrepresentable aggregate is never a retained subset', () => {
  /** @param {number} errorCount
   * @param {number} warningCount */
  const record = (errorCount, warningCount) => ({ filePath: '/repo/src/a.js', messages: [], errorCount, fatalErrorCount: 0, warningCount });

  // MAX + MAX: unrepresentable.
  const both = analyzeEslintOutput(stdoutOf([record(Number.MAX_SAFE_INTEGER, 0), record(Number.MAX_SAFE_INTEGER, 0)]), '/repo', [sub('src/a.js')]);
  assert.equal(both.anchors.errors.sum, null, 'the unrepresentable aggregate is explicitly null');
  assert.equal(both.anchors.errors.overflow, true);
  assert.equal(both.anchors.errors.complete, true, 'completeness is about availability, not representability');
  assert.equal(both.reconciled.errors, null);

  // MAX + 1 in BOTH orders → identical unrepresentable conclusion.
  const forward = analyzeEslintOutput(stdoutOf([record(Number.MAX_SAFE_INTEGER, 0), record(1, 0)]), '/repo', [sub('src/a.js')]);
  const reverse = analyzeEslintOutput(stdoutOf([record(1, 0), record(Number.MAX_SAFE_INTEGER, 0)]), '/repo', [sub('src/a.js')]);
  assert.equal(forward.anchors.errors.sum, null, 'forward: unrepresentable, not a retained subset');
  assert.equal(reverse.anchors.errors.sum, null, 'reverse: identical conclusion — order-independent');
  assert.equal(forward.anchors.errors.overflow, true);
  assert.equal(reverse.anchors.errors.overflow, true);

  // Additional records after overflow never resume the sum.
  const resumed = analyzeEslintOutput(stdoutOf([record(Number.MAX_SAFE_INTEGER, 0), record(1, 0), record(2, 0)]), '/repo', [sub('src/a.js')]);
  assert.equal(resumed.anchors.errors.sum, null, 'no order-dependent resume after overflow');

  // Unaffected counters keep their own evidence (both orders).
  const unaffectedForward = analyzeEslintOutput(stdoutOf([record(Number.MAX_SAFE_INTEGER, 2), record(1, 3)]), '/repo', [sub('src/a.js')]);
  const unaffectedReverse = analyzeEslintOutput(stdoutOf([record(1, 3), record(Number.MAX_SAFE_INTEGER, 2)]), '/repo', [sub('src/a.js')]);
  assert.equal(unaffectedForward.anchors.warnings.sum, 5, 'unaffected warning evidence preserved');
  assert.equal(unaffectedReverse.anchors.warnings.sum, 5);
  assert.equal(unaffectedForward.anchors.errors.sum, null);
  assert.equal(unaffectedReverse.anchors.errors.sum, null);
});

// ---------------------------------------------------------------------------
// T01 — semantic-context authority
// ---------------------------------------------------------------------------

test('T01: a single application diagnostic never establishes adequate semantic context', async () => {
  const clean = cleanRecord('__ROOT__/src/b.js');
  const appRecord = { filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 };
  const cases = [
    { name: 'attributed diagnostic, compatible execution', stdout: [appRecord], targets: ['src/a.js'], expected: { semanticContext: 'unknown', completeness: 'complete' } },
    { name: 'unattributed diagnostic with clean sibling', stdout: [{ filePath: '', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }, clean], targets: ['src/b.js'], expected: { semanticContext: 'unknown', completeness: 'unknown' } },
    { name: 'mixed files', stdout: [appRecord, clean], targets: ['src/a.js', 'src/b.js'], expected: { semanticContext: 'unknown', completeness: 'complete' } },
    { name: 'contradictory counters', stdout: [{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 0, fatalErrorCount: 1, warningCount: 0 }], targets: ['src/a.js'], expected: { semanticContext: 'unknown', completeness: 'unknown' } },
    { name: 'malformed sibling evidence', stdout: [{ ...appRecord, messages: [appMessage('no-unused-vars', 'x'), { ruleId: 'ok', severity: 9, message: 'bad' }] }], targets: ['src/a.js'], expected: { semanticContext: 'unknown', completeness: 'partial' } },
    { name: 'established rule-definition limitation', stdout: [{ filePath: '__ROOT__/src/a.js', messages: [missingRuleMessage('no-such-rule')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }], targets: ['src/a.js'], expected: { semanticContext: 'incomplete', completeness: 'partial' } },
  ];
  for (const c of cases) {
    const { result } = await runEslint({ responses: [{ status: 1, signal: null, stdout: stdoutOf(c.stdout) }], targets: c.targets });
    assert.equal(result.semanticContext, c.expected.semanticContext, `${c.name}: semanticContext`);
    assert.equal(result.completeness, c.expected.completeness, `${c.name}: completeness`);
  }
});

// ---------------------------------------------------------------------------
// T02 — successful-analysis evidence requires file-level counter reconciliation
// ---------------------------------------------------------------------------

test('T02: a clean record with a nonzero reported errorCount never establishes successful analysis', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([{ filePath: '/repo/src/a.js', messages: [], errorCount: 2, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.deepEqual(analysis.successfullyAnalyzedFiles, [], 'contradictory record evidence never establishes successful analysis');
  assert.equal(analysis.evidencedFiles.length, 1, 'the record is still output-record evidence');
});

test('T02: provider-level analyzedFiles distinguishes reconciled from contradictory files', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 0, signal: null, stdout: stdoutOf([
        cleanRecord('__ROOT__/src/a.js'),
        { filePath: '__ROOT__/src/b.js', messages: [], errorCount: 2, fatalErrorCount: 0, warningCount: 0 },
        cleanRecord('__ROOT__/src/c.js'),
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js', 'src/c.js'],
  });
  assert.equal(result.counts?.eligibleFiles, 3, 'all evidenced targets are eligible');
  assert.equal(result.counts?.analyzedFiles, 2, 'only the reconciled files are successfully analyzed');
  assert.equal(result.completeness, 'unknown', 'the contradictory file keeps coverage unverifiable');
  assert.ok((result.limitations ?? []).some((l) => /error counters do not reconcile with the admitted error population — aggregate discrepancy/.test(l)));
});

test('T02: missing counters, duplicate permutations and globally-canceling discrepancies never establish success', () => {
  const missingCounter = analyzeEslintOutput(
    stdoutOf([{ filePath: '/repo/src/a.js', messages: [], warningCount: 0, fatalErrorCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.deepEqual(missingCounter.successfullyAnalyzedFiles, [], 'unavailable counters block successful analysis');

  /**
   * @param {(records: Array<Record<string, unknown>>) => Array<Record<string, unknown>>} order
   */
  const canceled = (order) => analyzeEslintOutput(
    stdoutOf(order([
      { filePath: '/repo/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
      { filePath: '/repo/src/a.js', messages: [], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    ])),
    '/repo',
    [sub('src/a.js')],
  );
  const forward = canceled((x) => x);
  const reverse = canceled((x) => [...x].reverse());
  assert.deepEqual(forward.successfullyAnalyzedFiles, [], 'globally-canceling discrepancies never establish success');
  assert.deepEqual(reverse.successfullyAnalyzedFiles, [], 'duplicate-record permutations are order-independent');
});

// ---------------------------------------------------------------------------
// T03 — independent counter reconciliation
// ---------------------------------------------------------------------------

test('T03: an unavailable warning counter never masks a demonstrable error-counter discrepancy', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 2, fatalErrorCount: 0, warningCount: undefined }]) },
    ],
  });
  assert.equal(result.completeness, 'unknown');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /error counters do not reconcile with the admitted error population — aggregate discrepancy/.test(l)), 'the comparable error discrepancy is disclosed');
  assert.ok(limitations.some((l) => /warning counters unavailable/.test(l)), 'the unsupported comparison is disclosed');
  assert.ok(!limitations.some((l) => /fatal counters/.test(l)), 'the reconciled fatal counter stays silent');
});

test('T03: per-counter conclusions stay independent in one execution (reconciled, contradictory, unavailable)', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([
        { filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
        { filePath: '__ROOT__/src/b.js', messages: [{ ruleId: 'no-unused-vars', severity: 1, message: 'w', line: 1, column: 1 }], errorCount: 0, fatalErrorCount: 0, warningCount: 5 },
        { filePath: '__ROOT__/src/c.js', messages: [], errorCount: 0, fatalErrorCount: 2, warningCount: 0 },
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js', 'src/c.js'],
  });
  assert.equal(result.completeness, 'unknown');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /warning counters do not reconcile.*aggregate discrepancy/.test(l)), 'warning discrepancy disclosed');
  assert.ok(limitations.some((l) => /contradictory reported counters/.test(l)), 'contradictory counters disclosed');
  assert.ok(!limitations.some((l) => /error counters do not reconcile/.test(l)), 'the reconciled error counter stays silent');
});

test('S08: per-record counter discrepancies that cancel out globally still leave completeness UNKNOWN', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([
        { filePath: '__ROOT__/src/a.js', messages: [appMessage('no-unused-vars', 'x')], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
        { filePath: '__ROOT__/src/b.js', messages: [], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      ]) },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'unknown', 'per-record mismatches are disclosed even when the aggregate reconciles');
  assert.ok((result.limitations ?? []).some((l) => /error counters do not reconcile with the admitted error population — per-record discrepancy/.test(l)));
});

// ---------------------------------------------------------------------------
// S09 — structural validity versus representation bounds
// ---------------------------------------------------------------------------

test('S09: explicit-null, missing and invalid ruleIds are distinct classifications', () => {
  /** @param {unknown} message */
  const record = (message) => ({ filePath: '/repo/src/a.js', messages: [message], errorCount: 1, fatalErrorCount: 0, warningCount: 0 });

  const explicitNull = analyzeEslintOutput(stdoutOf([record({ ruleId: null, severity: 1, nodeType: null, message: 'ignored' })]), '/repo', [sub('src/a.js')]);
  assert.equal(explicitNull.unsupportedMessages, 1, 'explicit null ruleId → unsupported');
  assert.equal(explicitNull.missingRuleIdMessages, 0);

  const absent = analyzeEslintOutput(stdoutOf([record({ severity: 1, message: 'no rule id' })]), '/repo', [sub('src/a.js')]);
  assert.equal(absent.missingRuleIdMessages, 1, 'absent ruleId → distinct unsupported bucket');
  assert.equal(absent.unsupportedMessages, 0);
  assert.equal(absent.malformedMessages, 0, 'neither is malformed');

  const invalid = analyzeEslintOutput(stdoutOf([record({ ruleId: 42, severity: 2, message: 'x' })]), '/repo', [sub('src/a.js')]);
  assert.equal(invalid.malformedMessages, 1, 'invalid ruleId type → malformed');

  const scoped = analyzeEslintOutput(stdoutOf([record({ ruleId: '@typescript-eslint/no-unused-vars', severity: 2, message: 'x', line: 1, column: 1 })]), '/repo', [sub('src/a.js')]);
  assert.equal(scoped.application.length, 1, 'supported scoped identifiers are admitted');
});

test('S09: over-long text is classified on the original shape, admitted, and presentation-bounded', async () => {
  const longText = 'x'.repeat(400);
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: stdoutOf([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: longText, line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) },
    ],
  });
  assert.equal(result.findings.length, 1, 'the structurally valid diagnostic is admitted — never malformed');
  assert.equal(result.findings[0].title.length, 300, 'the persisted title is bounded');
  assert.ok((result.limitations ?? []).some((l) => /1 diagnostic title\(s\) truncated to 300 chars/.test(l)), 'the representation limitation is disclosed');
});

test('S09: malformed coordinates are refused, never coerced', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: -1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(analysis.malformedMessages, 1, 'non-positive coordinates are malformed');
  assert.equal(analysis.application.length, 0, 'never coerced into a finding');
});

test('S09: malformed message values stay malformed; valid siblings survive', () => {
  const analysis = analyzeEslintOutput(
    stdoutOf([{ filePath: '/repo/src/a.js', messages: [
      { ruleId: 'no-unused-vars', severity: 2, message: 42, line: 1, column: 1 },
      appMessage('no-unreachable', 'kept', 2, 1),
    ], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    [sub('src/a.js')],
  );
  assert.equal(analysis.malformedMessages, 1, 'non-string message text is malformed');
  assert.equal(analysis.application.length, 1, 'the valid sibling diagnostic survives');
});

// ---------------------------------------------------------------------------
// C2-R01/R02 legacy contracts (re-anchored to the S01–S09 semantics)
// ---------------------------------------------------------------------------

test('C2-R01: enumeration is independent of attribution — unattributed entries are excluded, never manufactured', () => {
  const stdout = stdoutOf([
    { filePath: '', messages: [appMessage('no-unused-vars', 'unattributed')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/a.js', messages: [appMessage('no-empty', 'attributed')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [sub('src/a.js')]);
  assert.equal(analysis.attributionFailures, 1);
  assert.equal(analysis.rawMessages, 2, 'both records enumerated');
  assert.equal(analysis.application.length, 1);
  assert.equal(analysis.unattributed.application, 1);
  assert.deepEqual(analysis.partition, { raw: 2, validApplication: 2, tooling: 0, malformed: 0, retained: 1, excluded: 1 });
  assert.equal(analysis.partitionReconciled, true);
});

test('C2-R01: missing messages arrays are non-enumerable; malformed entries are counted', () => {
  const missing = analyzeEslintOutput(stdoutOf([{ filePath: '/repo/src/a.js', errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]), '/repo', [sub('src/a.js')]);
  assert.equal(missing.enumerable, false);
  assert.equal(missing.partition, null);
  assert.equal(missing.malformedFileRecords, 1);

  const malformed = analyzeEslintOutput(stdoutOf([{ filePath: '/repo/src/a.js', messages: ['not-an-object'], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]), '/repo', [sub('src/a.js')]);
  assert.equal(malformed.malformedMessages, 1);
  assert.equal(malformed.enumerable, true, 'the array is enumerable even with a malformed entry');
});

test('C2-R02: order permutations produce identical file-level accounting', () => {
  const pairs = [
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, nodeType: null, message: 'x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: 'x', severity: 3, message: 'bad' }], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
    [
      { filePath: '/repo/src/a.js', messages: [missingRuleMessage('no-such-rule')], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
      cleanRecord('/repo/src/a.js'),
    ],
    [
      { filePath: '/repo/src/a.js', messages: [{ ruleId: null, severity: 1, nodeType: null, message: 'unsupported' }], errorCount: 0, fatalErrorCount: 0, warningCount: 1 },
      cleanRecord('/repo/src/a.js'),
    ],
  ];
  for (const [first, second] of pairs) {
    const forward = analyzeEslintOutput(stdoutOf([first, second]), '/repo', [sub('src/a.js')]);
    const reverse = analyzeEslintOutput(stdoutOf([second, first]), '/repo', [sub('src/a.js')]);
    assert.deepEqual(forward.successfullyAnalyzedFiles, reverse.successfullyAnalyzedFiles, 'successful-analysis classification is order-independent');
    assert.equal(forward.successfullyAnalyzedFiles.includes('src/a.js'), false, 'incomplete evidence is never erased by a clean duplicate');
  }
  const dupForward = analyzeEslintOutput(stdoutOf([cleanRecord('/repo/src/a.js'), cleanRecord('/repo/src/a.js')]), '/repo', [sub('src/a.js')]);
  assert.deepEqual(dupForward.successfullyAnalyzedFiles, ['src/a.js'], 'duplicate clean records still establish successful analysis');
});

test('C2-R02: duplicate file records preserve distinct diagnostics (explicit duplication uncertainty)', () => {
  const stdout = stdoutOf([
    { filePath: '/repo/src/a.js', messages: [appMessage('no-unused-vars', 'first', 1, 1)], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/a.js', messages: [appMessage('no-empty', 'second', 2, 1)], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [sub('src/a.js')]);
  assert.deepEqual(analysis.duplicateFiles, ['src/a.js']);
  assert.equal(analysis.rawMessages, 2);
  assert.equal(analysis.application.length, 2, 'distinct diagnostics survive the duplicate record');
});

// ---------------------------------------------------------------------------
// Persistence: real registry, assessment, identities, schema, round-trip,
// consumer normalization and remediation — production scoring selection
// verified against src/run.mjs.
// ---------------------------------------------------------------------------

test('persistence chain: real provider/registry/assessment/identities/schema/round-trip/remediation', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-persist-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'a.js'), '// fixture\n', 'utf8');

    const versionProbe = async () => ({ status: 0, stdout: '9.39.5', signal: null });

    // p1: established incompleteness + REAL application AND tooling findings
    // from the same provider execution (exit 1, counters consistent).
    const p1 = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return {
          status: 1,
          signal: null,
          stdout: JSON.stringify([{
            filePath: join(root, 'src', 'a.js'),
            messages: [
              { ruleId: 'no-unused-vars', severity: 2, message: "'unused' is never used.", line: 1, column: 7, nodeType: 'Identifier' },
              { ruleId: 'no-such-rule', severity: 2, nodeType: null, message: "Definition for rule 'no-such-rule' was not found.", line: 2, column: 1 },
            ],
            errorCount: 2,
            fatalErrorCount: 0,
            warningCount: 0,
          }]),
        };
      },
      probeRunner: versionProbe,
    });
    // p2: uncertainty (missing status) — findings preserved.
    const p2 = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return {
          stdout: JSON.stringify([{ filePath: join(root, 'src', 'a.js'), messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'kept', line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
        };
      },
      probeRunner: versionProbe,
    });
    // p3: genuinely executed zero-diagnostic result.
    const p3 = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return { status: 0, signal: null, stdout: JSON.stringify([{ filePath: join(root, 'src', 'a.js'), messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]) };
      },
      probeRunner: versionProbe,
    });
    // p4: non-execution (all requested targets missing) — never completed-zero.
    const p4 = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        throw new Error('the analyzer must not be invoked for non-execution');
      },
      probeRunner: versionProbe,
    });
    // p5 (T05): ISOLATED positive scoring control — exactly ONE real
    // application finding emitted by the provider, used alone as the control.
    const p5 = createEslintProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return {
          status: 1,
          signal: null,
          stdout: JSON.stringify([{ filePath: join(root, 'src', 'a.js'), messages: [{ ruleId: 'no-unreachable', severity: 2, message: 'Unreachable code.', line: 3, column: 5, nodeType: 'BlockStatement' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
        };
      },
      probeRunner: versionProbe,
    });

    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src', 'a.js')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const ctxMissing = /** @type {RunContext} */ ({ ...ctx, targets: [join(root, 'src', 'missing.js')] });

    const r1 = await runProviders([p1], makeConfig(), ctx);
    const r2 = await runProviders([p2], makeConfig(), ctx);
    const r3 = await runProviders([p3], makeConfig(), ctx);
    const r4 = await runProviders([p4], makeConfig(), ctxMissing);
    const r5 = await runProviders([p5], makeConfig(), ctx);

    const findings = [...r1.findings, ...r2.findings, ...r3.findings];
    const executions = [r1.executions[0], r2.executions[0], r3.executions[0], r4.executions[0]];
    assert.ok(executions.every((e) => e !== undefined));

    // Real assessment + identities.
    assessFindings(findings);
    for (const finding of findings) assignObservationIdentities(finding);
    for (const finding of findings) assignFindingIdentities(finding);

    // T05: the production scoring selection seam is INLINE in src/run.mjs and
    // NOT extracted during C2 (recorded for ARCH-01). The predicate below is
    // a REPRODUCED predicate with SOURCE-TEXT CONSISTENCY checks — it does not
    // claim behavioral equivalence with the production seam; the positive
    // scoring control (p5) exercises the reproduced predicate's behavior on a
    // real provider finding.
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
    const scores = computeScores(codeFindings);
    assert.ok(scores.total > 0, 'the REAL application finding retains scoring authority through the production selection');
    assert.ok(!codeFindings.some((f) => f.source.ruleId === 'eslint-tooling'), 'the tooling finding is never scored');

    // T05: ISOLATED positive scoring control — exactly one real application
    // finding through the reproduced predicate, assessed and scored alone.
    assessFindings(r5.findings);
    for (const finding of r5.findings) assignObservationIdentities(finding);
    for (const finding of r5.findings) assignFindingIdentities(finding);
    const controlFindings = r5.findings.filter(
      (finding) =>
        finding.kind !== 'dependency' &&
        !finding.inTests &&
        !finding.advisory &&
        finding.assessment?.disposition !== 'unsupported' &&
        finding.assessment?.disposition !== 'suppressed',
    );
    assert.equal(controlFindings.length, 1, 'the isolated control contains exactly one real application finding');
    assert.ok(computeScores(controlFindings).total > 0, 'the isolated application finding scores positively on its own');

    // T05: independent tooling exclusion and no-action remediation.
    const toolingFindings = findings.filter((f) => f.source.ruleId === 'eslint-tooling');
    assert.equal(toolingFindings.length, 1);
    assert.deepEqual(toolingFindings.map((f) => f.advisory), [true], 'the tooling finding is advisory — excluded from scoring');

    // Persistence chain: normalization → report → schema → JSON round-trip →
    // consumers → remediation.
    const normalized = executions.map((execution) => normalizeExecution(execution));
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-16T12:00:00Z',
      riskScore: { total: scores.total, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: scores.pillars,
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: normalized,
    }));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
    assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);

    const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
    const [ePartial, eUnknown, eZero, eNonExec] = read.providerExecution ?? [];
    assert.equal(ePartial?.status, 'partially-completed', 'established incompleteness survives persistence');
    assert.equal(ePartial?.completeness, 'partial');
    assert.equal(ePartial?.semanticContext, 'incomplete', 'semantic context remains independent');
    assert.equal(eUnknown?.status, 'partially-completed', 'unknown completeness survives persistence');
    assert.equal(eUnknown?.completeness, 'unknown');
    assert.equal(eUnknown?.semanticContext, 'unknown');
    assert.equal(eZero?.status, 'completed-without-findings', 'executed-zero stays completed-zero');
    assert.equal(eNonExec?.status, 'excluded-by-scope', 'non-execution never becomes completed-zero');
    assert.notEqual(eNonExec?.status, 'completed-without-findings');
    assert.equal(ePartial?.effectiveIdentity?.version, '9.39.5', 'identity evidence survives without overstatement');
    assert.ok((ePartial?.limitations ?? []).some((l) => /rule-definition diagnostic/.test(l)), 'limitations keep their meaning');
    const partialExec = /** @type {{ analyzedFiles?: number | null } | undefined} */ (/** @type {unknown} */ (ePartial));
    assert.equal(partialExec?.analyzedFiles, 0, 'counts keep their actual meaning');
    assert.equal(read.findings?.filter((f) => f.source?.ruleId === 'eslint-tooling').length, 1, 'the informational record survives persistence');
    assert.equal(read.findings?.filter((f) => f.source?.ruleId === 'no-unused-vars').length, 2, 'application findings survive persistence');

    const { markdown } = renderFixPrompts(read);
    assert.ok(markdown.includes('## Awareness-only observations'), 'the tooling finding renders in the awareness section');
    assert.match(markdown, /\*\*Mode:\*\* (Fix|Harden|Investigate|Review)/m, 'the application finding retains a real remediation mode');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Identity, config selection and legacy parse contract
// ---------------------------------------------------------------------------

test('identity: version-probe evidence with an ACTUAL signal observation yields no declaration', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: stdoutOf([cleanRecord('__ROOT__/src/a.js')]) }],
    probe: { status: null, signal: 'SIGKILL', stdout: '9.39.5' },
  });
  assert.equal(result.effectiveIdentity?.version, null, 'a signal-terminated probe yields no declaration');
  assert.ok((result.limitations ?? []).some((l) => /version declaration unavailable/.test(l)));
});

test('config selection: repo flat config for TS repos; shipped config provenance disclosed', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-cfg-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'a.ts'), '// fixture\n', 'utf8');
    writeFileSync(join(root, 'eslint.config.mjs'), 'export default [];\n', 'utf8');
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const provider = createEslintProvider({
      attemptRunner: async (_c, args, opts) => {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        if (args[0] === '--version') return { status: 0, stdout: '9.39.5', signal: null };
        return { status: 0, signal: null, stdout: JSON.stringify([{ filePath: join(root, 'src', 'a.ts'), messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]) };
      },
    });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src', 'a.ts')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {EslintResultRecord} */ (await provider.run({ ...makeConfig(), languages: ['typescript'] }, ctx));
    const attempt = invocationOf(calls);
    assert.ok(attempt);
    assert.equal(attempt.cwd, root);
    assert.equal(attempt.args[1], join(root, 'eslint.config.mjs'), 'repo flat config selected for a TS repo');
    assert.ok((result.limitations ?? []).some((l) => /config provenance: repo eslint\.config\.mjs/.test(l)));
    assert.equal(result.completeness, 'complete');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C2 legacy: parseEslintJson preserves the application-only raw-filePath contract', () => {
  const stdout = stdoutOf([{ filePath: '/repo/src/x.ts', messages: [{ fatal: true, severity: 2, message: 'Parsing error', nodeType: null, ruleId: null }] }]);
  assert.deepEqual(parseEslintJson(stdout), []);
  assert.deepEqual(parseEslintJson(''), []);
  assert.deepEqual(parseEslintJson('not json'), []);
});
