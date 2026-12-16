// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-B R03/E02 production-integration tier: the ACTUAL
 * orchestrator used by the provider, exercised through the injected-runner
 * seam. Scripted plain-object capture outcomes — no hazardous subprocesses
 * and no real signal delivery. Actual invocation counts, arguments and
 * timeout budgets are recorded by the injected runner and reconciled with the
 * persisted attempt evidence (never the sole proof).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProviderCaptureIncompleteError, ProviderTimeoutError } from '../src/proc.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { executionRecord, normalizeExecution } from '../src/assessment.mjs';
import { createPhpstanOrchestrator } from '../src/providers/phpstan.mjs';

/** Classic complete zero-diagnostic output. */
const CLASSIC_ZERO = JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] });
/** Classic complete one-diagnostic output. */
const CLASSIC_ONE = JSON.stringify({
  totals: { errors: 1, file_errors: 1 },
  files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method Foo::bar().', line: 1, identifier: 'method.notFound' }] } },
  errors: [],
});
/** 2.4 truncated diagnostic output. */
const TRUNCATED_24 = JSON.stringify({
  tool: 'phpstan',
  result: 'failed',
  errors: 819,
  truncated: true,
  hint: 'Pass -v to see all errors.',
  error_details: { '/repo/a.php': [{ message: 'Undefined method Foo::bar().', line: 1, identifier: 'method.notFound' }] },
});
/** 2.4 complete non-truncated two-diagnostic output. */
const COMPLETE_24 = JSON.stringify({
  tool: 'phpstan',
  result: 'failed',
  errors: 2,
  error_details: {
    '/repo/a.php': [
      { message: 'Undefined method Foo::bar().', line: 1, identifier: 'method.notFound' },
      { message: 'Undefined class Baz.', line: 2, identifier: 'class.notFound' },
    ],
  },
});

/**
 * Scripted-orchestration harness.
 * @param {{ responses: Array<{ status?: number | null; stdout?: string; signal?: string | null; throw?: unknown }>; stack?: Record<string, boolean>; measureElapsed?: (started: number) => number }} input
 */
async function runScenario({ responses, stack = {}, measureElapsed }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-orch-'));
  try {
    mkdirSync(join(root, 'vendor'), { recursive: true });
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'composer.json'), '{}\n', 'utf8');
    writeFileSync(join(root, 'vendor', 'autoload.php'), '<?php // minimal app autoload\n', 'utf8');
    writeFileSync(join(root, 'src', 'a.php'), '<?php\n', 'utf8');
    if (stack.symfony) mkdirSync(join(root, 'vendor', 'phpstan', 'phpstan-symfony'), { recursive: true });

    /** @type {Array<{ command: string; args: string[]; timeoutMs: number }>} */
    const calls = [];
    /** @type {typeof import('../src/proc.mjs').runCommandCapture} */
    const attemptRunner = /** @type {typeof import('../src/proc.mjs').runCommandCapture} */ (async (command, args, opts) => {
      calls.push({ command, args: [...args], timeoutMs: opts?.timeoutMs ?? 0 });
      const next = responses.shift();
      if (!next) throw new Error('no scripted response left');
      if (next.throw !== undefined) throw next.throw;
      return { status: next.status ?? null, stdout: next.stdout ?? '', stderr: '', signal: next.signal ?? null };
    });
    /** @type {typeof import('../src/proc.mjs').runCommandCapture} */
    const probeRunner = /** @type {typeof import('../src/proc.mjs').runCommandCapture} */ (async () => ({ status: 0, stdout: 'PHPStan - PHP Static Analysis Tool 2.3.1', stderr: '', signal: null }));
    const orchestrator = createPhpstanOrchestrator({
      attemptRunner,
      probeRunner,
      measureElapsed: measureElapsed ?? (() => 0),
    });
    /** @type {import('../src/types.mjs').RunContext} */
    const ctx = {
      repoRoot: root,
      targets: [join(root, 'src')],
      stack,
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    };
    const result = await orchestrator(/** @type {any} */ ({ languages: ['php'], exclude: [] }), /** @type {any} */ (ctx));
    /** @type {{ status?: string; completeness?: string; findings: any[]; limitations?: string[]; semanticContext?: any; effectiveIdentity?: any; executionEvidence?: any }} */
    const record = /** @type {any} */ (result);
    return { calls, result: record };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('ORCH-01: valid complete zero-diagnostic run', async () => {
  const { calls, result } = await runScenario({ responses: [{ status: 0, stdout: CLASSIC_ZERO }] });
  assert.equal(calls.length, 1, 'exactly one analysis-attempt invocation');
  assert.ok(calls[0].args.includes('analyse'));
  assert.equal(calls[0].timeoutMs, 300_000, 'full cumulative budget for attempt 1');
  assert.equal(result.status, undefined, 'clean complete conclusion reaches the registry completed-* default');
  assert.equal(result.completeness, 'complete');
  assert.equal(result.findings.length, 0);
  assert.equal(result.executionEvidence?.attempts[0].budgetMs, 300_000, 'persisted evidence matches the observed budget');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 1, reason: 'initial-retained' });
});

test('ORCH-02: valid complete non-empty diagnostic run — persisted through the registry/report chain', async () => {
  const { calls, result } = await runScenario({ responses: [{ status: 1, stdout: CLASSIC_ONE }] });
  assert.equal(calls.length, 1);
  assert.equal(result.completeness, 'complete');
  assert.equal(result.findings.length, 1);
  assert.equal(result.executionEvidence?.attempts[0].rawDiagnostics, 1);

  // Persistence through the registry/report chain.
  const declared = executionRecord('phpstan', result.findings.length > 0 ? 'completed-with-findings' : 'completed-without-findings', {
    matches: result.findings.length,
    completeness: result.completeness,
    semanticContext: result.semanticContext,
    effectiveIdentity: result.effectiveIdentity,
    executionEvidence: result.executionEvidence,
  });
  const normalized = normalizeExecution(declared);
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-15T10:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [normalized],
  }));
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
  assert.equal(errors.length, 0, `report must validate: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
  const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
  assert.equal(read.providerExecution?.[0]?.executionEvidence?.attempts[0].rawDiagnostics, 1);
});

test('ORCH-03: missing count anchor — completion withheld', async () => {
  const { result } = await runScenario({
    responses: [{ status: 1, stdout: JSON.stringify({ files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: [] }) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /no analyzer-reported count evidence/.test(l)));
});

test('ORCH-04: count mismatch — partial, findings retained', async () => {
  const { result } = await runScenario({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify({
          totals: { errors: 5, file_errors: 5 },
          files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
          errors: [],
        }),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1);
});

test('ORCH-05: malformed diagnostic entries — counted, valid findings retained', async () => {
  const { result } = await runScenario({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify({
          totals: { errors: 2, file_errors: 2 },
          files: { '/repo/a.php': { errors: 2, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }, null] } },
          errors: [],
        }),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.executionEvidence?.attempts[0].malformedDiagnostics, 1);
  assert.equal(result.findings.length, 1);
});

test('ORCH-06: malformed container with independently valid findings', async () => {
  const { result } = await runScenario({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify({
          tool: 'phpstan',
          result: 'failed',
          errors: 2,
          error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }], '/repo/b.php': 'not-an-array' },
        }),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.findings.length, 1, 'independently valid findings preserved (R01/E06 retention rule)');
});

test('ORCH-07: tool errors with findings — partially completed, findings retained', async () => {
  const { result } = await runScenario({
    responses: [
      {
        status: 1,
        stdout: JSON.stringify({
          totals: { errors: 2, file_errors: 1 },
          files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
          errors: ['Internal analysis error'],
        }),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1);
  assert.ok((result.limitations ?? []).some((l) => /tool-level errors/.test(l)));
});

test('ORCH-08: signal-terminated initial execution with recognized JSON — capped completeness', async () => {
  const { result } = await runScenario({ responses: [{ status: null, signal: 'SIGKILL', stdout: CLASSIC_ONE }] });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial', 'complete is capped to partial by the authoritative conclusion');
  assert.equal(result.executionEvidence?.attempts[0].completeness, 'partial');
  assert.equal(result.completeness, result.executionEvidence?.attempts[0].completeness, 'provider and attempt completeness cannot contradict');
  assert.equal(result.findings.length, 1);
  assert.ok((result.limitations ?? []).some((l) => /execution integrity/.test(l)));
});

test('ORCH-09: unexpected exit status with recognized JSON — capped completeness, findings retained', async () => {
  const { result } = await runScenario({ responses: [{ status: 255, stdout: CLASSIC_ONE }] });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1);
});

test('ORCH-10: failed capture — failed status, no selection', async () => {
  const { calls, result } = await runScenario({ responses: [{ throw: new ProviderTimeoutError('phpstan', ['analyse'], 300_000, true) }] });
  assert.equal(calls.length, 1);
  assert.equal(result.status, 'failed');
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.executionEvidence?.attempts[0].captureIntegrity, 'timeout');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: null, reason: 'no-valid-evidence' });
});

test('ORCH-11: eligible truncation with successful replacement — two invocations, accepted', async () => {
  const { calls, result } = await runScenario({
    responses: [
      { status: 1, stdout: TRUNCATED_24 },
      { status: 1, stdout: COMPLETE_24 },
    ],
  });
  assert.equal(calls.length, 2, 'successful retry = exactly two analysis-attempt invocations');
  assert.ok(calls[1].args.includes('-v'), 'the retry is the bounded -v invocation');
  assert.equal(calls[1].timeoutMs, 300_000, 'retry budget = remaining cumulative budget (deterministic measure)');
  assert.equal(result.completeness, 'complete');
  assert.equal(result.findings.length, 2, 'the complete retry population replaces the truncated sample');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 2, reason: 'retry-accepted' });
  assert.equal(result.executionEvidence?.attempts[1].budgetMs, calls[1].timeoutMs, 'persisted retry budget matches the observed budget');
});

test('ORCH-12: ineligible truncation (remaining budget below threshold) — exactly one invocation', async () => {
  let n = 0;
  const measureElapsed = () => (n++ === 0 ? 299_000 : 0);
  const { calls, result } = await runScenario({ responses: [{ status: 1, stdout: TRUNCATED_24 }], measureElapsed });
  assert.equal(calls.length, 1, 'NO second invocation when the remaining budget is below the threshold');
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'truncated');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 1, reason: 'retry-not-eligible' });
  assert.ok((result.limitations ?? []).some((l) => /below the retry eligibility threshold/.test(l)));
});

test('ORCH-13: rejected replacement preserves original evidence', async () => {
  const { calls, result } = await runScenario({
    responses: [
      { status: 1, stdout: TRUNCATED_24 },
      { throw: new ProviderCaptureIncompleteError('phpstan', { status: 1, signal: null, stdoutBytes: 0, stderrBytes: 0, drainMs: 0 }) },
    ],
  });
  assert.equal(calls.length, 2);
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'truncated');
  assert.equal(result.findings.length, 1, 'original truncated population preserved');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 1, reason: 'retry-rejected' });
});

test('ORCH-14 (E02/E03): successful retry with unresolved semantic context — two invocations, partial completion preserved', async () => {
  const { calls, result } = await runScenario({
    stack: { symfony: true },
    responses: [
      { status: 1, stdout: TRUNCATED_24 },
      { status: 1, stdout: COMPLETE_24 },
    ],
  });
  assert.equal(calls.length, 2, 'successful retry = exactly two analysis-attempt invocations');
  assert.equal(result.completeness, 'complete', 'diagnostic retrieval is complete');
  assert.equal(result.findings.length, 2);
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 2, reason: 'retry-accepted' });
  assert.equal(result.semanticContext, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /semantic context unknown: extension selected and included/.test(l)), 'semantic-context limitation preserved');
  // E03: complete retrieval does NOT establish semantic context — the
  // partially-completed status survives a successful retry.
  assert.equal(result.status, 'partially-completed');
});

test('ORCH-15 (mandatory): signal-terminated initial attempt carrying truncated JSON — no second invocation', async () => {
  const { calls, result } = await runScenario({ responses: [{ status: null, signal: 'SIGKILL', stdout: TRUNCATED_24 }] });
  assert.equal(calls.length, 1, 'NO unauthorized second invocation for a signal-terminated first attempt');
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'truncated');
  assert.equal(result.findings.length, 1, 'original evidence preserved');
  assert.deepEqual(result.executionEvidence?.populationSelection, { attempt: 1, reason: 'retry-not-eligible' });
  assert.ok((result.limitations ?? []).some((l) => /not retry-eligible/.test(l)));
});
