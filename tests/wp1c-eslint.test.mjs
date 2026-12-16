// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C C2 fixtures — ESLint execution integrity (A03) over the
 * accepted C1 contracts. Two tiers:
 *  - contract: pure `analyzeEslintOutput` admission/reconciliation;
 *  - production path: the REAL `createEslintProvider` orchestration with
 *    deterministic injected runners + registry persistence + D02
 *    remediation-safety through the real fix-prompts renderer.
 * No subprocesses, no real signal delivery.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeEslintOutput, createEslintProvider, parseEslintJson } from '../src/providers/eslint.mjs';
import { executionRecord, normalizeExecution } from '../src/assessment.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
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

/** A JS-family scan config. */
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
 * Deterministic production-path harness over the REAL provider.
 * @param {{ responses: Array<{ status?: number | null; stdout?: string; signal?: string | null }>; probeStdout?: string; targets?: string[] }} input
 */
async function runEslint({ responses, probeStdout = '9.39.5', targets = ['src/a.js'] }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c2-eslint-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    for (const target of targets) writeFileSync(join(root, target), '// fixture\n', 'utf8');
    /** @type {string[]} */
    const calls = [];
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status: number | null; stdout: string; signal?: string | null }>} */ (async (_command, args, _opts) => {
      if (args[0] === '--version') {
        calls.push('probe');
        return { status: 0, stdout: probeStdout };
      }
      calls.push('attempt');
      const next = responses.shift();
      if (!next) throw new Error('no scripted response left');
      return { status: next.status === undefined ? 0 : next.status, stdout: (next.stdout ?? '').replaceAll('__ROOT__', root), signal: next.signal ?? null };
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
    /**
     * The provider record shape the registry consumes (WP1-A §5).
     * @typedef {Object} EslintResultRecord
     * @property {import('../src/assessment.mjs').ExecutionStatus | undefined} status
     * @property {'complete' | 'partial' | 'unknown'} completeness
     * @property {'adequate' | 'incomplete' | 'unknown'} semanticContext
     * @property {import('../src/types.mjs').Finding[]} findings
     * @property {string[] | undefined} limitations
     * @property {{ eligibleFiles: number; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null }} counts
     * @property {{ binary: string | null; version: string | null; provenance: 'path' | 'project-local' | 'declared' | 'unknown' }} effectiveIdentity
     */
    const result = /** @type {EslintResultRecord} */ (await provider.run(makeConfig(), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('C2 contract: full valid population reconciles; fatal is a SUBSET of errors, not an additional population', () => {
  const stdout = JSON.stringify([
    {
      filePath: '/repo/src/a.js',
      messages: [
        { ruleId: 'no-unused-vars', severity: 2, message: 'unused.', line: 1, column: 5 },
        { ruleId: 'no-empty', severity: 1, message: 'empty.', line: 2, column: 1 },
      ],
      errorCount: 1,
      fatalErrorCount: 0,
      warningCount: 1,
    },
    { filePath: '/repo/src/f.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', ['src/a.js', 'src/f.js']);
  assert.equal(analysis.parsed, true);
  assert.equal(analysis.application.length, 2, 'the ordinary error and warning are application observations');
  assert.equal(analysis.fatalMessages, 1, 'the fatal parse error is the tooling subset');
  assert.equal(analysis.derived.errors, 2, 'fatal counts toward the error population');
  assert.equal(analysis.derived.warnings, 1);
  assert.equal(analysis.derived.fatals, 1);
  assert.deepEqual(analysis.anchors, { errors: 2, warnings: 1, fatals: 1 });
  assert.deepEqual(analysis.reconciled, { errors: true, warnings: true, fatals: true });
  assert.equal(analysis.missingSubmitted.length, 0);
  assert.equal(parseEslintJson(stdout).length, 2, 'legacy parser exposes application observations only');
});

test('C2 contract: rule-definition diagnostic is TOOLING, never an application observation', () => {
  const stdout = JSON.stringify([
    {
      filePath: '/repo/src/a.js',
      messages: [
        { ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found.", line: 1, column: 13 },
        { ruleId: 'no-unused-vars', severity: 2, message: 'unused.', line: 2, column: 1 },
      ],
      errorCount: 2,
      fatalErrorCount: 0,
      warningCount: 0,
    },
  ]);
  const analysis = analyzeEslintOutput(stdout, '/repo', ['src/a.js']);
  assert.equal(analysis.application.length, 1);
  assert.equal(analysis.tooling.length, 1);
  assert.equal(analysis.tooling[0].ruleId, 'no-such-rule', 'bounded rule id is preserved');
  assert.equal(analysis.reconciled?.errors, true, 'tooling counts toward the error population');
  // unsafe rule id is never echoed
  const unsafe = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'x'.repeat(100), severity: 2, message: `Definition for rule '${'x'.repeat(100)}' was not found.` }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    ['src/a.js'],
  );
  assert.equal(unsafe.tooling[0].ruleId, null, 'unsafe rule id is not persisted');
});

test('C2 contract: malformed, duplicate, missing and contradictory structures are established incompleteness', () => {
  const duplicate = analyzeEslintOutput(
    JSON.stringify([
      { filePath: '/repo/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
      { filePath: '/repo/src/a.js', messages: [], errorCount: 0, fatalErrorCount: 0, warningCount: 0 },
    ]),
    '/repo',
    ['src/a.js'],
  );
  assert.deepEqual(duplicate.duplicateFiles, ['src/a.js']);
  assert.equal(duplicate.evidencedFiles.length, 1);

  const malformed = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'x', severity: 3, message: 'weird' }, 'not-an-object'], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    ['src/a.js'],
  );
  assert.equal(malformed.malformedMessages, 2, 'invalid severity and non-object entries are malformed');

  const missing = analyzeEslintOutput(JSON.stringify([cleanRecord('/repo/src/a.js')]), '/repo', ['src/a.js', 'src/b.js']);
  assert.deepEqual(missing.missingSubmitted, ['src/b.js']);

  const contradictory = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'x' }], errorCount: 1, fatalErrorCount: 2, warningCount: 0 }]),
    '/repo',
    ['src/a.js'],
  );
  assert.equal(contradictory.anchors, null, 'contradictory counters make anchors unreliable');
  assert.equal(contradictory.reconciled, null);

  const mismatch = analyzeEslintOutput(
    JSON.stringify([{ filePath: '/repo/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], errorCount: 2, fatalErrorCount: 0, warningCount: 0 }]),
    '/repo',
    ['src/a.js'],
  );
  assert.equal(mismatch.reconciled?.errors, false, 'counter mismatch refuses reconciliation');
});

test('C2 production: clean run positively establishes COMPLETE — never from zero exit alone', async () => {
  const { calls, result } = await runEslint({ responses: [{ status: 0, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }] });
  assert.deepEqual(calls, ['attempt', 'probe']);
  assert.equal(result.status, undefined, 'registry completed-* default only for the full proposition');
  assert.equal(result.completeness, 'complete');
  assert.equal(result.semanticContext, 'unknown');
  assert.equal(result.findings.length, 0);
  assert.equal(result.counts.eligibleFiles, 1);
  assert.equal(result.counts.analyzedFiles, 1);
  assert.equal(result.counts.skippedFiles, 0);
  assert.ok((result.limitations ?? []).some((l) => /config provenance: shipped core config/.test(l)));
  assert.equal(result.effectiveIdentity.version, '9.39.5');
  assert.ok(result.effectiveIdentity.binary !== null, 'launcher resolution recorded at its evidentiary strength');
  assert.equal(result.effectiveIdentity.provenance, 'path');
});

test('C2 production: exit 1 with reconciled findings is COMPLETE — findings do not mean incompleteness', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'unused.', line: 1, column: 5 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
      },
    ],
  });
  assert.equal(result.status, undefined);
  assert.equal(result.completeness, 'complete');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].source.ruleId, 'no-unused-vars');
});

test('C2 production: fatal parse error establishes PARTIAL analysis — never complete, never a finding', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.semanticContext, 'incomplete');
  assert.equal(result.findings.length, 0, 'fatal parse errors are tooling, never findings');
  assert.ok((result.limitations ?? []).some((l) => /1 fatal parse error/.test(l)));
});

test('C2 production: rule-definition diagnostic → PARTIAL + informational non-scoring record', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found.", line: 1, column: 13 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  const application = result.findings.filter((f) => f.source.ruleId !== 'eslint-tooling');
  const tooling = (/** @type {import('../src/types.mjs').Finding[]} */ (result.findings)).filter((f) => f.source.ruleId === 'eslint-tooling');
  assert.equal(application.length, 0, 'the rule-definition message is not an application finding');
  assert.equal(tooling.length, 1, 'one informational tooling record');
  assert.equal(tooling[0].advisory, true);
  assert.equal(tooling[0].assessment?.disposition, 'informational');
  assert.ok((result.limitations ?? []).some((l) => /1 rule-definition diagnostic/.test(l)));
});

test('C2 production: exit 2 with empty stdout is a CONFIG FAILURE — never a clean lint', async () => {
  const { result } = await runEslint({ responses: [{ status: 2, stdout: '' }] });
  assert.equal(result.status, 'failed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.semanticContext, 'incomplete');
  assert.equal(result.findings.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /configuration\/tooling failure \(exit 2\)/.test(l)));
});

test('C2 production: signal-terminated invocation with valid JSON → PARTIAL (admitted, capped)', async () => {
  const { result } = await runEslint({
    responses: [{ status: null, signal: 'SIGKILL', stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x', line: 1, column: 1 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1, 'independently valid diagnostics preserved');
  assert.ok((result.limitations ?? []).some((l) => /invocation outcome: null exit status with a signal observation/.test(l)));
});

test('C2 production: contradictory outcome (status 0 + signal) → PARTIAL, never complete', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, signal: 'SIGKILL', stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /contradictory process outcome/.test(l)));
});

test('C2 production: UNSUPPORTED exit status never establishes complete analysis (A03)', async () => {
  const { result } = await runEslint({
    responses: [{ status: 7, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /unsupported exit status 7/.test(l)));
});

test('C2 production: duplicate file records establish PARTIAL analysis', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js'), cleanRecord('__ROOT__/src/a.js')]) }],
  });
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /1 duplicate file record/.test(l)));
});

test('C2 production: an unevidenced submitted target establishes PARTIAL analysis', async () => {
  const { result } = await runEslint({
    responses: [{ status: 0, stdout: JSON.stringify([cleanRecord('__ROOT__/src/a.js')]) }],
    targets: ['src/a.js', 'src/b.js'],
  });
  assert.equal(result.completeness, 'partial');
  assert.equal(result.counts.skippedFiles, 1);
  assert.ok((result.limitations ?? []).some((l) => /1 submitted target\(s\) not evidenced/.test(l)));
});

test('C2 production: counter mismatch establishes PARTIAL analysis', async () => {
  const { result } = await runEslint({
    responses: [
      { status: 1, stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-unused-vars', severity: 2, message: 'x' }], errorCount: 2, fatalErrorCount: 0, warningCount: 0 }]) },
    ],
  });
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /counters do not reconcile/.test(l)));
});

test('C2 production: registry persistence preserves outcome, completeness, limitations and counts', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error' }], errorCount: 1, fatalErrorCount: 1, warningCount: 0 }]),
      },
    ],
  });
  const declared = executionRecord('eslint', result.status ?? 'partially-completed', {
    matches: result.findings.length,
    completeness: result.completeness,
    semanticContext: result.semanticContext,
    effectiveIdentity: result.effectiveIdentity,
    limitations: result.limitations,
    counts: result.counts,
  });
  const normalized = normalizeExecution(declared);
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-16T10:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [normalized],
  }));
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
  assert.equal(errors.length, 0, `report validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
  const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
  const execution = read.providerExecution?.[0];
  assert.equal(execution?.status, 'partially-completed');
  assert.equal(execution?.completeness, 'partial');
  assert.equal(execution?.semanticContext, 'incomplete');
  const execLimitations = /** @type {string[]} */ (execution?.limitations ?? []);
  assert.ok(execLimitations.some((l) => /1 fatal parse error/.test(l)), 'limitations survive persistence');
});

test('C2 D02: the informational tooling record renders REVIEW-class remediation, never a mandatory fix', async () => {
  const { result } = await runEslint({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify([{ filePath: '__ROOT__/src/a.js', messages: [{ ruleId: 'no-such-rule', severity: 2, message: "Definition for rule 'no-such-rule' was not found.", line: 1, column: 13 }], errorCount: 1, fatalErrorCount: 0, warningCount: 0 }]),
      },
    ],
  });
  const tooling = (/** @type {import('../src/types.mjs').Finding[]} */ (result.findings)).filter((f) => f.source.ruleId === 'eslint-tooling');
  assert.equal(tooling.length, 1);
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-16T10:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: tooling,
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [],
  }));
  const { markdown } = renderFixPrompts(report);
  assert.ok(markdown.includes('**Mode:** No action'), 'no-action mode for an informational tooling record');
  assert.ok(markdown.includes('recorded for awareness only'), 'awareness-only remediation');
  assert.ok(!markdown.includes('**Fix:**'), 'no mandatory fix for an informational tooling record');
});
