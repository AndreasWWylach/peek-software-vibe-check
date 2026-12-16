// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C C2 correction-round fixtures (C2-F01…F06) over the
 * accepted C1 contracts. Contract tier (pure analysis) + production tier
 * (real provider, real registry, real scoring, real remediation renderer)
 * with deterministic injected runners. No subprocesses, no real signals.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeEslintOutput, createEslintProvider, parseEslintJson } from '../src/providers/eslint.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { assessFindings } from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

/** @typedef {import('../src/types.mjs').RunContext} RunContext */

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

/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * The provider record shape the registry consumes (WP1-A §5).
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
 *   languages?: string[];
 *   repoConfig?: boolean;
 * }} input
 */
async function runEslint({ responses, probe = { status: 0, stdout: '9.39.5', signal: null }, targets = ['src/a.js'] }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-eslint-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    for (const target of targets) {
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
      // RAW observations pass through unchanged — missing stays missing (C2-F01).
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

// ---------------------------------------------------------------------------
// Contract tier
// ---------------------------------------------------------------------------

test('C2-F02 contract: per-file counter discrepancies that cancel globally still refuse completeness', () => {
  const stdout = JSON.stringify([
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], errorCount: 2, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/b.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'y' }, { ruleId: 'no-empty', severity: 2, message: 'z' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [{ path: 'src/a.js', directory: false }, { path: 'src/b.js', directory: false }]);
  assert.equal(analysis.anchors?.errors, 3, 'aggregate anchors equal the aggregate derived count');
  assert.equal(analysis.derived.errors, 3, 'aggregate equality exists — the per-file discrepancies cancel');
  assert.equal(analysis.perFileReconciled, false, 'per-file reconciliation is independent of the aggregate');
  assert.equal(analysis.reconciled?.errors, false, 'completeness is refused despite aggregate equality');
});

test('C2-F02 contract: contradictory reported counters are distinguished from unknown counters', () => {
  const contradictory = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 2, warningCount: 0 }]),
    '/repo',
    [{ path: 'src/a.js', directory: false }],
  );
  assert.equal(contradictory.contradictoryCounters, true, 'fatalErrorCount > errorCount is contradictory');
  const missing = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], warningCount: 0 }]),
    '/repo',
    [{ path: 'src/a.js', directory: false }],
  );
  assert.equal(missing.contradictoryCounters, false);
  assert.equal(missing.anchors, null, 'absent counters are UNKNOWN, not contradictory');
});

test('C2-F02 contract: C1 partition predicates are consumed verbatim', () => {
  const stdout = JSON.stringify([
    { filePath: '/repo/src/a.js', messages: [
      { ruleId: 'no-unused-vars', severity: 2, message: 'unused.', line: 1, column: 5 },
      { ruleId: null, fatal: true, severity: 2, message: 'Parsing error' },
    ], errorCount: 2, fatalErrorCount: 1, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [{ path: 'src/a.js', directory: false }]);
  assert.equal(analysis.enumerable, true);
  assert.equal(analysis.partitionReconciled, true, 'raw = valid + tooling + malformed and valid = retained');
  assert.deepEqual(analysis.partition, { raw: 2, validApplication: 1, tooling: 1, malformed: 0, retained: 1, excluded: 0 });
  // fatal counted exactly once: as tooling, and as a subset of errors
  assert.equal(analysis.fatalMessages, 1);
  assert.equal(analysis.toolingMessages, 0);
  assert.equal(analysis.derived.fatals, 1);
  assert.equal(analysis.derived.errors, 2);
});

test('C2-F03 contract: duplicate and malformed records never discard admissible diagnostics', () => {
  const stdout = JSON.stringify([
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'first', line: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    { filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'second', line: 2 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
    'not-an-object',
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', [{ path: 'src/a.js', directory: false }]);
  assert.deepEqual(analysis.duplicateFiles, ['src/a.js']);
  assert.equal(analysis.malformedFileRecords, 1);
  assert.equal(analysis.enumerable, false, 'the non-object record makes the population non-enumerable');
  assert.equal(analysis.application.length, 2, 'BOTH duplicate records contributed their unique diagnostics');
  assert.equal(analysis.partition, null, 'non-enumerable population stays unknown');
});

test('C2-F04 contract: malformed fields are classified, never coerced into valid evidence', () => {
  const cases = [
    { message: { ruleId: 'x', severity: 2, message: 'ok', line: 1.5 }, label: 'fractional line' },
    { message: { ruleId: 'x', severity: 2, message: 'ok', column: -1 }, label: 'negative column' },
    { message: { ruleId: 'x', severity: 3, message: 'ok' }, label: 'invalid severity' },
    { message: { ruleId: 'x', severity: 2 }, label: 'missing message text' },
    { message: { ruleId: 'x', severity: 2, message: 42 }, label: 'non-string message' },
    { message: { ruleId: null, fatal: true, severity: 1, message: 'x' }, label: 'fatal with warning severity' },
    { message: { ruleId: 'x', fatal: true, severity: 2, message: 'x' }, label: 'fatal with a ruleId' },
    { message: { ruleId: 'bad rule id', severity: 2, message: 'x' }, label: 'malformed rule identifier' },
  ];
  for (const { message, label } of cases) {
    const stdout = JSON.stringify([{ filePath: '/repo/src/a.js', messages: [message], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]);
    const analysis = analyzeEslintOutput(stdout, '/repo', [{ path: 'src/a.js', directory: false }]);
    assert.equal(analysis.application.length, 0, `${label} never admitted`);
    assert.equal(analysis.malformedMessages, 1, `${label} classified malformed`);
    assert.equal(analysis.reconciled?.errors, false, `${label} refuses completeness despite reported equality`);
  }
  // Empty file path → malformed file record.
  const empty = analyzeEslintOutput(JSON.stringify([{ filePath: '', messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 }]), '/repo', [{ path: 'src/a.js', directory: false }]);
  assert.equal(empty.malformedFileRecords, 1);
  // Legitimate optional fields stay admitted.
  const noCoords = analyzeEslintOutput(JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'ok' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]), '/repo', [{ path: 'src/a.js', directory: false }]);
  assert.equal(noCoords.application.length, 1);
  assert.equal(noCoords.application[0].line, null);
});

test('C2 legacy: parseEslintJson preserves the application-only contract', () => {
  const stdout = JSON.stringify([{ filePath: '/repo/src/x.ts', messages: [{ fatal: true, severity: 2, message: 'Parsing error' }] }]);
  assert.deepEqual(parseEslintJson(stdout), []);
  assert.deepEqual(parseEslintJson(''), []);
  assert.deepEqual(parseEslintJson('not json'), []);
});

// ---------------------------------------------------------------------------
// Production tier
// ---------------------------------------------------------------------------

test('C2-F01 production: missing status and missing signal never establish success', async () => {
  const missingStatus = await runEslint({
    responses: [{ stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }], // status MISSING
  });
  assert.equal(missingStatus.result.completeness, 'partial');
  assert.equal(missingStatus.result.status, 'partially-completed');
  assert.ok((missingStatus.result.limitations ?? []).some((l) => /invocation outcome: no process status observation/.test(l)));

  const missingSignal = await runEslint({
    responses: [{ status: 0, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }], // signal MISSING
  });
  assert.equal(missingSignal.result.completeness, 'partial');
  assert.equal(missingSignal.result.status, 'partially-completed');
  assert.ok((missingSignal.result.limitations ?? []).some((l) => /invocation outcome: exit status observed without a signal observation/.test(l)));

  // Explicit null observations remain the ordinary successful path.
  const explicitNull = await runEslint({ responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }] });
  assert.equal(explicitNull.result.completeness, 'complete');
  assert.equal(explicitNull.result.status, undefined);
});

test('C2-F02 production: per-file discrepancy that cancels globally establishes PARTIAL', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([
          { filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], errorCount: 2, fatalErrorCount: 0, warningCount: 0 },
          { filePath: '__ROOT__/src/b.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'y' }, { ruleId: 'no-empty', severity: 2, message: 'z' }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
        ]),
      },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /per-file counters do not reconcile/.test(l)));
});

test('C2-F03 production: unique diagnostics inside duplicate records survive the provider path', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([
          { filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'first', line: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
          { filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-empty', severity: 2, message: 'second', line: 2 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 },
        ]),
      },
    ],
  });
  const application = result.findings.filter((f) => f.source.ruleId !== 'eslint-tooling');
  assert.equal(application.length, 2, 'both unique diagnostics are preserved');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /1 duplicate file record/.test(l)));
});

test('C2-F04 production: otherwise-reconciled output with a malformed field refuses completeness', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'ok', line: 1.5 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
      },
    ],
  });
  assert.equal(result.findings.length, 0, 'the malformed entry is never admitted');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /1 malformed message entrie/.test(l)));
});

test('C2-F05 production: directory targets make eligibleFiles unknown and coverage UNVERIFIABLE', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/b.js')]) }],
    targets: ['src'],
  });
  assert.equal(result.counts.eligibleFiles, null, 'directory targets cannot support a reliable eligible-files proposition');
  assert.equal(result.counts.analyzedFiles, 2);
  assert.equal(result.counts.skippedFiles, null);
  assert.equal(result.completeness, 'unknown', 'directory coverage is never claimed complete');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /directory target coverage not independently verifiable/.test(l)));
});

test('C2-F05 production: unevidenced targets establish partial coverage — never an inferred skip', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'partial');
  assert.equal(result.counts.skippedFiles, null);
  assert.ok((result.limitations ?? []).some((l) => /not evidenced — no skip inference/.test(l)));
});

test('C2-F05 production: fatal records are never proof of successful analysis', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([
          { filePath: '__ROOT__/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
          { filePath: '__ROOT__/src/b.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 },
        ]),
      },
    ],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.counts.analyzedFiles, 1, 'only the clean record counts as successfully analyzed');
  assert.equal(result.completeness, 'partial');
});

test('C2-F06 production: real registry, scoring and remediation paths preserve the informational record as non-scoring', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-reg-'));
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
    // Real assessment (A0) + the EXACT production scoring filter from
    // src/run.mjs (advisory findings are flagged but never scored), then the
    // real risk calculation.
    assessFindings(findings);
    const codeFindings = findings.filter(
      (finding) =>
        finding.kind !== 'dependency' &&
        !finding.inTests &&
        !finding.advisory &&
        finding.assessment?.disposition !== 'unsupported' &&
        finding.assessment?.disposition !== 'suppressed',
    );
    const withTooling = computeScores(codeFindings);
    assert.equal(withTooling.total, 0, 'informational tooling records contribute zero risk through the real chain');
    const scored = /** @type {Finding} */ ({
      ...tooling[0],
      id: 'eslint:x:1:no-unused-vars',
      advisory: undefined,
      assessment: undefined,
      severity: 'medium',
      source: { provider: 'eslint', ruleId: 'no-unused-vars' },
      title: 'real finding',
    });
    assert.ok(computeScores([scored]).total > 0, 'control: a scored observation contributes risk');
    // Safe remediation through the ASSESSED, persisted-shaped report.
    const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-16T10:00:00Z',
      riskScore: { total: withTooling.total, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: executions,
    }));
    const { markdown } = renderFixPrompts(report);
    assert.ok(markdown.includes('**Mode:** No action'), 'no-action remediation');
    assert.ok(!markdown.includes('**Fix:**'), 'no mandatory fix');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C2-F06 production: invocation arguments, cwd and config selection are verified', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-args-'));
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
    assert.ok(attempt, 'analysis invocation recorded');
    assert.equal(attempt.cwd, root, 'cwd is the repo root');
    assert.equal(attempt.args[1], join(root, 'eslint.config.mjs'), 'repo flat config selected for a TS repo');
    assert.ok(attempt.args.includes('--format') && attempt.args.includes('json'));
    assert.ok(attempt.args.includes(join(root, 'src/a.ts')), 'the target is in the invocation');
    assert.ok((result.limitations ?? []).some((l) => /config provenance: repo eslint\.config\.mjs/.test(l)));
    assert.equal(result.completeness, 'complete');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C2-F06 production: version-probe evidence is classified — no successful declaration from bad observations', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    probe: { status: null, stdout: '9.39.5' }, // signal-terminated probe
  });
  assert.equal(result.effectiveIdentity.version, null, 'a non-zero-exit probe yields no declaration');
  assert.ok((result.limitations ?? []).some((l) => /version declaration unavailable/.test(l)));

  const okProbe = await runEslint({
    responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    probe: { status: 0, signal: null, stdout: '9.39.5' },
  });
  assert.equal(okProbe.result.effectiveIdentity.version, '9.39.5');
});

test('C2 regression: clean run positively establishes COMPLETE with explicit null observations', async () => {
  const { calls, result } = await runEslint({ responses: [{ status: 0, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }] });
  assert.equal(calls[0].cwd.length > 0, true);
  assert.equal(result.status, undefined);
  assert.equal(result.completeness, 'complete');
  assert.equal(result.semanticContext, 'unknown');
  assert.equal(result.counts.eligibleFiles, 1);
  assert.equal(result.counts.analyzedFiles, 1);
  assert.equal(result.counts.skippedFiles, null);
  assert.equal(result.effectiveIdentity.version, '9.39.5');
  assert.ok((result.limitations ?? []).some((l) => /config provenance: shipped core config/.test(l)));
});

test('C2 regression: exit 2 with empty stdout is a CONFIG FAILURE — never a clean lint', async () => {
  const { result } = await runEslint({ responses: [{ status: 2, signal: null, stdout: '' }] });
  assert.equal(result.status, 'failed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.semanticContext, 'incomplete');
  assert.ok((result.limitations ?? []).some((l) => /configuration\/tooling failure \(exit 2\)/.test(l)));
});

test('C2 regression: fatal parse error establishes PARTIAL, never a finding', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]) },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /1 fatal parse error/.test(l)));
});

test('C2 regression: unsupported exit status never establishes complete analysis (A03)', async () => {
  const { result } = await runEslint({
    responses: [{ status: 7, signal: null, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /unsupported exit status 7/.test(l)));
});

test('C2 regression: unavailable counters leave completeness UNKNOWN — never complete, never auto-partial', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 0, signal: null, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: 1, column: 1 }], warningCount: 0 }]) },
    ],
  });
  assert.equal(result.completeness, 'unknown', 'unverifiable reconciliation is neither complete nor established-incomplete');
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings.length, 1, 'valid diagnostics preserved');
  assert.ok((result.limitations ?? []).some((l) => /reconciliation not verifiable/.test(l)));
});
