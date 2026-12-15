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
  classifySemanticContext,
  computeExecutedIdentity,
  deriveEffectiveIdentity,
  makeExecutionEvidence,
  parsePhpstanRun,
  planPhpstanRetry,
  replacementAuthority,
  sanitizePhpstanVersion,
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
    /controlled signal label/,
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
    /must reference an existing attempt/,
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
    /null only with reason no-valid-evidence/,
  );
});

// ---------------------------------------------------------------------------
// B02 — effective identity: evidence vs conclusions
// ---------------------------------------------------------------------------

test('B02: consistent launcher + output-family evidence establishes path provenance', () => {
  const executed = computeExecutedIdentity(
    { path: '/usr/local/bin/phpstan', provenance: 'path' },
    { version: '2.3.1', status: 'ok' },
    { family: 'classic-2.3', discriminator: 'files-map' },
    false,
  );
  assert.deepEqual(executed, { version: '2.3.1', provenance: 'path', unresolved: { version: false, provenance: false } });
  const triple = deriveEffectiveIdentity(VALID_EVIDENCE());
  assert.deepEqual(triple, { binary: '/usr/local/bin/phpstan', version: '2.3.1', provenance: 'path' });
});

test('B02: project-local delegation signal makes the executed identity unverifiable', () => {
  const executed = computeExecutedIdentity(
    { path: '/usr/local/bin/phpstan', provenance: 'path' },
    { version: '2.3.1', status: 'ok' },
    { family: 'classic-2.3', discriminator: 'files-map' },
    true,
  );
  assert.equal(executed.provenance, 'unknown');
  assert.equal(executed.unresolved.provenance, true);
});

test('B02: contradictory launcher/output-family evidence never verifies', () => {
  const executed = computeExecutedIdentity(
    { path: '/usr/local/bin/phpstan', provenance: 'path' },
    { version: '2.3.1', status: 'ok' },
    { family: '2.4-json', discriminator: 'error-details-field' },
    false,
  );
  assert.equal(executed.provenance, 'unknown');
  const evidence = makeExecutionEvidence({
    launcher: { path: '/usr/local/bin/phpstan', provenance: 'path' },
    launcherVersionProbe: { version: '2.3.1', status: 'ok' },
    outputShape: { family: '2.4-json', discriminator: 'error-details-field' },
    executedIdentity: executed,
    attempts: VALID_EVIDENCE().attempts,
    populationSelection: { attempt: 1, reason: 'initial-retained' },
  });
  const triple = deriveEffectiveIdentity(evidence);
  assert.deepEqual(triple, { binary: null, version: null, provenance: 'unknown' }, 'launcher attributes never substitute for unresolved identity');
});

test('B02: recognizable output family alone (no version/provenance) never verifies', () => {
  const executed = computeExecutedIdentity(null, { version: null, status: 'failed' }, { family: 'classic-2.3', discriminator: 'files-map' }, false);
  assert.equal(executed.provenance, 'unknown');
  assert.equal(executed.unresolved.version, true);
  const triple = deriveEffectiveIdentity(
    makeExecutionEvidence({
      launcher: null,
      launcherVersionProbe: { version: null, status: 'failed' },
      outputShape: { family: 'classic-2.3', discriminator: 'files-map' },
      executedIdentity: executed,
      attempts: VALID_EVIDENCE().attempts,
      populationSelection: { attempt: 1, reason: 'initial-retained' },
    }),
  );
  assert.deepEqual(triple, { binary: null, version: null, provenance: 'unknown' });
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
  assert.equal(parsed.reportedErrors, 3);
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
  assert.equal(complete.completeness, 'complete');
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
  assert.equal(mismatch.completeness, 'partial');

  const malformed = parsePhpstanRun(
    JSON.stringify({
      tool: 'phpstan',
      result: 'failed',
      errors: 1,
      error_details: { '/repo/a.php': 'not-an-array' },
    }),
    '/repo',
  );
  assert.equal(malformed.malformedEntries, 1);
  assert.equal(malformed.completeness, 'partial');

  const toolError = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 3 }), '/repo');
  assert.equal(toolError.toolError, true);
  assert.equal(toolError.completeness, 'unknown');

  const passed = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0 }), '/repo');
  assert.equal(passed.completeness, 'complete');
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
  assert.equal(parsed.completeness, 'unknown');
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
