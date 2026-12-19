// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C C1 contract fixtures — the shared execution-outcome
 * classifier (Revision 3 §5.2 + amendment A01) and the diagnostic accounting
 * partition vocabulary (Revision 3 §5.1 + C2-R06). All deterministic and
 * pure — no subprocesses, no signal delivery.
 *
 * Expected conclusions are stated EXPLICITLY per input cell (derived from the
 * accepted contract, never from the implementation) so a broken classifier
 * cannot agree with its own fixtures.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DIAGNOSTIC_POPULATIONS,
  REPRESENTATION_BOUNDS,
  SIGNAL_LABEL_RE,
  admissionPartitionReconciled,
  classifyProcessOutcome,
  classifySignalObservation,
  classifyStatusObservation,
  reconcilePopulations,
  retainedExcludedPartitionReconciled,
} from '../src/providers/execution-outcome.mjs';

/** @typedef {import('../src/providers/execution-outcome.mjs').ProcessConclusion} ProcessConclusion */
/** @typedef {import('../src/providers/execution-outcome.mjs').AnalyzerOutcome<{ code: string }>} ItemOutcome */

/**
 * R1-F01 helper: a typed acceptance boundary that exercises fresh-literal
 * checking — ONLY valid `AnalyzerOutcome` variants may pass this call.
 * @param {ItemOutcome} outcome
 * @returns {ItemOutcome}
 */
function acceptOutcome(outcome) {
  return outcome;
}

test('C1/A01: exhaustive cross-product matrix — every status × signal cell has its deterministic conclusion', () => {
  /** @type {Array<[unknown, unknown, ProcessConclusion]>} */
  const matrix = [
    // status missing × signal classes
    [undefined, undefined, 'missing-status'],
    [undefined, null, 'missing-status'],
    [undefined, 'SIGKILL', 'missing-status'],
    [undefined, 'SIG-1', 'missing-status'],
    // status malformed × signal classes (null status never malformed — A01)
    [-1, null, 'malformed-status'],
    [-1, undefined, 'malformed-status'],
    [-1, 'SIG-1', 'malformed-status'],
    [-1, 'SIGKILL', 'malformed-status'],
    [0.5, null, 'malformed-status'],
    [NaN, null, 'malformed-status'],
    [Infinity, null, 'malformed-status'],
    ['x', null, 'malformed-status'],
    [2 ** 53, null, 'malformed-status'],
    [{}, null, 'malformed-status'],
    [[], null, 'malformed-status'],
    // null status × signal classes
    [null, undefined, 'missing-outcome-evidence'],
    [null, null, 'missing-outcome-evidence'],
    [null, 'SIGKILL', 'signal-terminated'],
    [null, 'SIG-1', 'malformed-signal'],
    [null, 7, 'malformed-signal'],
    [null, {}, 'malformed-signal'],
    // valid status × signal classes
    [0, undefined, 'missing-signal-observation'],
    [1, undefined, 'missing-signal-observation'],
    [0, null, 'zero-exit'],
    [1, null, 'non-zero-exit'],
    [255, null, 'non-zero-exit'],
    [Number.MAX_SAFE_INTEGER, null, 'non-zero-exit'],
    // contradictory: ANY non-null status with a valid non-null signal
    [0, 'SIGKILL', 'contradictory-outcome'],
    [0, 'SIGFAKE', 'contradictory-outcome'],
    [1, 'SIGKILL', 'contradictory-outcome'],
    [7, 'SIG' + 'X'.repeat(29), 'contradictory-outcome'],
    // valid status × malformed signal
    [0, 'SIG-1', 'malformed-signal'],
    [1, 'SIG-1', 'malformed-signal'],
    [0, 'SIG' + 'X'.repeat(60), 'malformed-signal'],
    [0, 42, 'malformed-signal'],
    [1, [], 'malformed-signal'],
  ];
  for (const [status, signal, expected] of matrix) {
    const outcome = classifyProcessOutcome(status, signal);
    assert.equal(outcome.conclusion, expected, `cell status=${String(status)} signal=${String(signal)}`);
  }
});

test('C1/F02: complete 16-combination class matrix — explicit statusClass, signalClass, conclusion and successful', () => {
  // One representative input per (statusClass × signalClass) cell. All four
  // expected fields are stated independently of the implementation.
  /** @type {Array<[unknown, unknown, import('../src/providers/execution-outcome.mjs').ObservationClass, import('../src/providers/execution-outcome.mjs').ObservationClass, ProcessConclusion, boolean]>} */
  const cells = [
    // status missing
    [undefined, undefined, 'missing', 'missing', 'missing-status', false],
    [undefined, null, 'missing', 'null', 'missing-status', false],
    [undefined, 'SIG-1', 'missing', 'malformed', 'missing-status', false],
    [undefined, 'SIGKILL', 'missing', 'valid', 'missing-status', false],
    // status malformed
    [NaN, undefined, 'malformed', 'missing', 'malformed-status', false],
    [NaN, null, 'malformed', 'null', 'malformed-status', false],
    [NaN, 'SIG-1', 'malformed', 'malformed', 'malformed-status', false],
    [NaN, 'SIGKILL', 'malformed', 'valid', 'malformed-status', false],
    // status null
    [null, undefined, 'null', 'missing', 'missing-outcome-evidence', false],
    [null, null, 'null', 'null', 'missing-outcome-evidence', false],
    [null, 'SIG-1', 'null', 'malformed', 'malformed-signal', false],
    [null, 'SIGKILL', 'null', 'valid', 'signal-terminated', false],
    // status valid (0 / 1)
    [0, undefined, 'valid', 'missing', 'missing-signal-observation', false],
    [0, null, 'valid', 'null', 'zero-exit', true],
    [1, 'SIG-1', 'valid', 'malformed', 'malformed-signal', false],
    [1, 'SIGKILL', 'valid', 'valid', 'contradictory-outcome', false],
  ];
  for (const [status, signal, expectedStatusClass, expectedSignalClass, expectedConclusion, expectedSuccessful] of cells) {
    const outcome = classifyProcessOutcome(status, signal);
    assert.equal(outcome.statusClass, expectedStatusClass, `statusClass for status=${String(status)} signal=${String(signal)}`);
    assert.equal(outcome.signalClass, expectedSignalClass, `signalClass for status=${String(status)} signal=${String(signal)}`);
    assert.equal(outcome.conclusion, expectedConclusion, `conclusion for status=${String(status)} signal=${String(signal)}`);
    assert.equal(outcome.successful, expectedSuccessful, `successful for status=${String(status)} signal=${String(signal)}`);
  }
});

test('C1/F02: simultaneous malformed observations — neither malformed value is echoed', () => {
  const outcome = classifyProcessOutcome(-1, 'SIG-1');
  assert.equal(outcome.statusClass, 'malformed');
  assert.equal(outcome.signalClass, 'malformed');
  assert.equal(outcome.conclusion, 'malformed-status');
  assert.equal(outcome.successful, false);
  assert.equal(outcome.status, null, 'malformed status never echoed');
  assert.equal(outcome.signal, null, 'malformed signal never echoed');
  assert.ok(!outcome.reason.includes('-1'), 'reason carries no raw value');
});

test('C1/A01: successful is true ONLY for zero-exit — no invalid or contradictory observation succeeds', () => {
  const successful = classifyProcessOutcome(0, null);
  assert.equal(successful.successful, true);
  assert.equal(successful.conclusion, 'zero-exit');
  /** @type {Array<[unknown, unknown]>} */
  const neverSuccessful = [
    [1, null],
    [0, 'SIGKILL'],
    [1, 'SIGKILL'],
    [null, 'SIGKILL'],
    [null, null],
    [undefined, null],
    [-1, null],
    [0.5, null],
    [NaN, null],
    [Infinity, null],
    ['x', null],
    [2 ** 53, null],
    [{}, null],
    [0, 'SIG-1'],
    [0, 'SIG' + 'X'.repeat(60)],
  ];
  for (const [status, signal] of neverSuccessful) {
    assert.equal(classifyProcessOutcome(status, signal).successful, false, `status=${String(status)} signal=${String(signal)}`);
  }
});

test('C1/A01: null vs missing vs malformed observations are distinct classes (status)', () => {
  assert.equal(classifyStatusObservation(undefined), 'missing');
  assert.equal(classifyStatusObservation(null), 'null');
  assert.equal(classifyStatusObservation(-1), 'malformed');
  assert.equal(classifyStatusObservation(0.5), 'malformed');
  assert.equal(classifyStatusObservation(NaN), 'malformed');
  assert.equal(classifyStatusObservation(Infinity), 'malformed');
  assert.equal(classifyStatusObservation('0'), 'malformed');
  assert.equal(classifyStatusObservation({}), 'malformed');
  assert.equal(classifyStatusObservation(0), 'valid');
  assert.equal(classifyStatusObservation(1), 'valid');
  assert.equal(classifyStatusObservation(Number.MAX_SAFE_INTEGER), 'valid');
  assert.equal(classifyStatusObservation(Number.MAX_SAFE_INTEGER + 1), 'malformed', 'safe-integer upper bound');
});

test('C1/A01: null vs missing vs malformed observations are distinct classes (signal)', () => {
  assert.equal(classifySignalObservation(undefined), 'missing');
  assert.equal(classifySignalObservation(null), 'null');
  assert.equal(classifySignalObservation(7), 'malformed');
  assert.equal(classifySignalObservation({}), 'malformed');
  assert.equal(classifySignalObservation('sigterm'), 'malformed');
  assert.equal(classifySignalObservation('SIG-1'), 'malformed');
  assert.equal(classifySignalObservation('SIG' + 'X'.repeat(29)), 'valid', 'max-length label passes');
  assert.equal(classifySignalObservation('SIG' + 'X'.repeat(30)), 'malformed', 'over-length label fails');
  assert.equal(classifySignalObservation('SIGRTMIN+5'), 'malformed');
  assert.equal(classifySignalObservation('SIGKILL'), 'valid');
  assert.equal(classifySignalObservation('SIGFAKE'), 'valid', 'representability is syntactic — no label knowledge claim');
});

test('C1/A01: malformed values are never echoed; valid values are carried bounded', () => {
  const malformedStatus = classifyProcessOutcome(2 ** 53, null);
  assert.equal(malformedStatus.status, null, 'malformed status never echoed');
  assert.equal(malformedStatus.signal, null);
  const malformedSignal = classifyProcessOutcome(0, 'SIG' + 'X'.repeat(60));
  assert.equal(malformedSignal.signal, null, 'malformed signal never echoed');
  const valid = classifyProcessOutcome(0, 'SIGKILL');
  assert.equal(valid.status, 0);
  assert.equal(valid.signal, 'SIGKILL');
});

test('C1/A01: simultaneous observation facts are preserved via the class fields', () => {
  const missingStatusWithValidSignal = classifyProcessOutcome(undefined, 'SIGKILL');
  assert.equal(missingStatusWithValidSignal.conclusion, 'missing-status');
  assert.equal(missingStatusWithValidSignal.signalClass, 'valid', 'the valid signal observation survives the missing-status conclusion');
  const malformedStatusWithValidSignal = classifyProcessOutcome(-1, 'SIGKILL');
  assert.equal(malformedStatusWithValidSignal.conclusion, 'malformed-status');
  assert.equal(malformedStatusWithValidSignal.signalClass, 'valid');
  const malformedSignalWithValidStatus = classifyProcessOutcome(1, 'SIG-1');
  assert.equal(malformedSignalWithValidStatus.conclusion, 'malformed-signal');
  assert.equal(malformedSignalWithValidStatus.statusClass, 'valid', 'the valid status observation survives the malformed-signal conclusion');
  assert.equal(malformedSignalWithValidStatus.status, 1);
});

test('C1: the classifier never infers findings or completeness', () => {
  for (const [status, signal] of /** @type {Array<[unknown, unknown]>} */ ([[0, null], [1, null], [0, 'SIGKILL'], [null, 'SIGKILL']])) {
    const outcome = classifyProcessOutcome(status, signal);
    assert.ok(!('findings' in outcome), 'no findings field');
    assert.ok(!('findingsPresent' in outcome), 'no findings field');
    assert.ok(!('completeness' in outcome), 'no completeness field');
  }
});

test('C1: reasons are fixed bounded texts (no raw content)', () => {
  const weird = classifyProcessOutcome('secret-value-here', 'SIG-1');
  assert.equal(weird.reason, 'process status observation is outside the supported domain (value never echoed)');
  assert.ok(!weird.reason.includes('secret-value-here'));
});

test('C1: signal-label syntax establishes representability only — stated in the reason', () => {
  const terminated = classifyProcessOutcome(null, 'SIGKILL');
  assert.match(terminated.reason, /representability only/);
  assert.ok(terminated.signalClass === 'valid');
});

test('C1/C2-R06: accounting vocabulary is frozen and complete', () => {
  assert.deepEqual([...DIAGNOSTIC_POPULATIONS], ['raw', 'valid-application', 'tooling', 'malformed', 'excluded', 'retained']);
  assert.equal(Object.isFrozen(DIAGNOSTIC_POPULATIONS), true);
  assert.ok(SIGNAL_LABEL_RE.test('SIGSEGV') && !SIGNAL_LABEL_RE.test('SIG-1'));
});

test('C1/C2-R06: admission partition — every raw entry in exactly one mutually exclusive category', () => {
  assert.equal(admissionPartitionReconciled({ raw: 10, validApplication: 7, tooling: 2, malformed: 1 }), true);
  assert.equal(admissionPartitionReconciled({ raw: 10, validApplication: 8, tooling: 2, malformed: 1 }), false, 'over-accounted');
  assert.equal(admissionPartitionReconciled({ raw: 10, validApplication: 6, tooling: 2, malformed: 1 }), false, 'under-accounted');
  assert.equal(admissionPartitionReconciled({ raw: 0, validApplication: 0, tooling: 0, malformed: 0 }), true, 'empty enumerable population reconciles');
});

test('C1/C2-R06: unknown populations refuse reconciliation — never defaulted to zero', () => {
  for (const partition of [
    { raw: null, validApplication: 0, tooling: 0, malformed: 0 },
    { raw: 10, validApplication: null, tooling: 0, malformed: 0 },
    { raw: 10, validApplication: 7, tooling: null, malformed: 1 },
    { raw: 10, validApplication: 7, tooling: 2, malformed: null },
  ]) {
    assert.equal(admissionPartitionReconciled(partition), false, JSON.stringify(partition));
  }
});

test('C1/C2-R06: retained + excluded partition reconciles BEFORE normalization and deduplication', () => {
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 7, retained: 6, excluded: 1 }), true);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 7, retained: 7, excluded: 0 }), true);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 7, retained: 5, excluded: 1 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: null, retained: 6, excluded: 1 }), false, 'unknown valid population refuses reconciliation');
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 7, retained: null, excluded: 1 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 7, retained: 6, excluded: null }), false);
});

test('C1/F01: numerically invalid components refuse reconciliation — no coercion, rounding, clamping or defaulting', () => {
  // Values that would reconcile under equality-only arithmetic but must be
  // refused on the numeric domain (C1-F01).
  assert.equal(admissionPartitionReconciled({ raw: 0, validApplication: -1, tooling: 1, malformed: 0 }), false, 'negative component with matching arithmetic');
  assert.equal(admissionPartitionReconciled({ raw: 1, validApplication: 0.5, tooling: 0.5, malformed: 0 }), false, 'fractional components with matching arithmetic');
  assert.equal(admissionPartitionReconciled({ raw: 1, validApplication: NaN, tooling: 1, malformed: 0 }), false, 'NaN component');
  assert.equal(admissionPartitionReconciled({ raw: 1, validApplication: Infinity, tooling: 1, malformed: 0 }), false, 'positive Infinity');
  assert.equal(admissionPartitionReconciled({ raw: 1, validApplication: -Infinity, tooling: 1, malformed: 0 }), false, 'negative Infinity');
  assert.equal(admissionPartitionReconciled({ raw: 2 ** 53, validApplication: 2 ** 53, tooling: 0, malformed: 0 }), false, 'unsafe integers');
  assert.equal(admissionPartitionReconciled({ raw: '2', validApplication: 2, tooling: 0, malformed: 0 }), false, 'non-number raw is not coerced');
  assert.equal(admissionPartitionReconciled({ raw: 2, validApplication: 2, tooling: 0, malformed: {} }), false, 'non-number malformed is not coerced');
  assert.equal(admissionPartitionReconciled({ raw: 2, validApplication: 2, tooling: 0 }), false, 'missing component refuses reconciliation');
  assert.equal(admissionPartitionReconciled({ raw: 2, validApplication: 2, tooling: undefined, malformed: 0 }), false, 'undefined component refuses reconciliation');
  assert.equal(admissionPartitionReconciled({ raw: Number.MAX_SAFE_INTEGER, validApplication: Number.MAX_SAFE_INTEGER, tooling: 1, malformed: 0 }), false, 'aggregate overflow refuses reconciliation');

  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 0, retained: -1, excluded: 1 }), false, 'negative retained with matching arithmetic');
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 1, retained: 0.5, excluded: 0.5 }), false, 'fractional with matching arithmetic');
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 1, retained: NaN, excluded: 1 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 1, retained: Infinity, excluded: 1 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 2 ** 53, retained: 2 ** 53, excluded: 0 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 2, retained: '2', excluded: 0 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 2, retained: 2 }), false, 'missing excluded refuses reconciliation');
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 2, retained: undefined, excluded: 0 }), false);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: Number.MAX_SAFE_INTEGER, retained: Number.MAX_SAFE_INTEGER, excluded: 1 }), false, 'aggregate overflow');
});

test('C1/F01: valid safe-integer boundary populations reconcile', () => {
  assert.equal(admissionPartitionReconciled({ raw: Number.MAX_SAFE_INTEGER, validApplication: Number.MAX_SAFE_INTEGER, tooling: 0, malformed: 0 }), true);
  assert.equal(admissionPartitionReconciled({ raw: 0, validApplication: 0, tooling: 0, malformed: 0 }), true, 'empty population');
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: Number.MAX_SAFE_INTEGER, retained: Number.MAX_SAFE_INTEGER, excluded: 0 }), true);
  assert.equal(retainedExcludedPartitionReconciled({ validApplication: 0, retained: 0, excluded: 0 }), true, 'empty population');
});

// ---------------------------------------------------------------------------
// WP1-R1 shared contracts (accepted REV 2 + binding clarifications)
// ---------------------------------------------------------------------------

test('RC-1 type contract: enumerable, unavailable and not-applicable variants are distinguishable', () => {
  /** @type {ItemOutcome} */
  const enumerableZero = {
    output: 'valid',
    reason: null,
    enumeration: 'enumerable',
    entries: 0,
    malformed: 0,
    tooling: 0,
    unsupported: 0,
    unattributable: 0,
    retained: [],
    partitionReconciled: true,
  };
  /** @type {ItemOutcome} */
  const unavailable = {
    output: 'not-json',
    reason: 'analyzer output is not JSON',
    enumeration: 'unavailable',
    retained: [],
    partitionReconciled: 'not-applicable',
  };
  /** @type {ItemOutcome} */
  const notApplicable = {
    output: 'valid',
    reason: null,
    enumeration: 'not-applicable',
    retained: [],
    partitionReconciled: 'not-applicable',
  };
  // Runtime confirmation of the discriminated union's shape: the
  // non-enumerable variants carry NO counters — measured zero is
  // distinguishable from unavailability and non-applicability.
  assert.equal(enumerableZero.entries, 0, 'measured zero is a legitimate enumerable value');
  assert.ok(!('entries' in unavailable), 'unavailable carries no numeric counters');
  assert.ok(!('entries' in notApplicable), 'not-applicable carries no numeric counters');
  assert.deepEqual(unavailable.retained, []);
  assert.deepEqual(notApplicable.retained, []);
  assert.equal(unavailable.partitionReconciled, 'not-applicable');
  assert.equal(notApplicable.partitionReconciled, 'not-applicable');
  // Compile-time rejection of invalid combinations (e.g. an 'unavailable'
  // outcome WITH entries) is enforced by the type contract under
  // `npm run typecheck` — this fixture itself is the positive proof.
});

test('RC-2: accepted H01 population fixtures reconcile', () => {
  const resultsStream = {
    admission: { raw: 5, validApplication: 4, tooling: 0, malformed: 1 },
    retention: { validApplication: 4, retained: 2, excluded: 2 },
  };
  const errorsStream = {
    admission: { raw: 3, validApplication: 0, tooling: 2, malformed: 1 },
    retention: { validApplication: 0, retained: 0, excluded: 0 },
  };
  assert.deepEqual(reconcilePopulations([resultsStream]), { perStream: [true], reconciled: true });
  assert.deepEqual(reconcilePopulations([errorsStream]), { perStream: [true], reconciled: true });
  assert.deepEqual(reconcilePopulations([resultsStream, errorsStream]), {
    perStream: [true, true],
    reconciled: true,
  }, 'dual-stream topology works without naming streams');
});

test('RC-2: single-stream (hadolint-style) populations reconcile', () => {
  const stream = {
    admission: { raw: 3, validApplication: 1, tooling: 1, malformed: 1 },
    retention: { validApplication: 1, retained: 1, excluded: 0 },
  };
  assert.deepEqual(reconcilePopulations([stream]), { perStream: [true], reconciled: true });
});

test('RC-2: enumerable ZERO reconciles — distinct from unavailability', () => {
  const zeroStream = {
    admission: { raw: 0, validApplication: 0, tooling: 0, malformed: 0 },
    retention: { validApplication: 0, retained: 0, excluded: 0 },
  };
  assert.deepEqual(reconcilePopulations([zeroStream]), { perStream: [true], reconciled: true },
    'a measured zero population is a legitimate enumeration, not unavailability');
});

test('RC-2: failed reconciliation is distinct from not-applicable reconciliation', () => {
  const mismatched = {
    admission: { raw: 5, validApplication: 4, tooling: 0, malformed: 0 }, // one entry unaccounted
    retention: { validApplication: 4, retained: 2, excluded: 2 },
  };
  const valid = {
    admission: { raw: 5, validApplication: 4, tooling: 0, malformed: 1 },
    retention: { validApplication: 4, retained: 2, excluded: 2 },
  };
  assert.deepEqual(reconcilePopulations([mismatched]), { perStream: [false], reconciled: false });
  assert.deepEqual(reconcilePopulations([null]), { perStream: ['not-applicable'], reconciled: 'not-applicable' });
  assert.deepEqual(reconcilePopulations([valid, null]), {
    perStream: [true, 'not-applicable'],
    reconciled: true,
  });
  assert.deepEqual(reconcilePopulations([mismatched, null]), {
    perStream: [false, 'not-applicable'],
    reconciled: false,
  }, 'a failed stream is never masked by a not-applicable sibling');
  assert.deepEqual(reconcilePopulations([]), { perStream: [], reconciled: 'not-applicable' });
});

test('R1-F02: cross-partition disagreement refuses reconciliation — both predicates individually succeed', () => {
  const disagreeing = {
    admission: { raw: 5, validApplication: 4, tooling: 0, malformed: 1 },
    retention: { validApplication: 3, retained: 2, excluded: 1 },
  };
  // Discriminating pre-condition: EACH C1 predicate succeeds on its own
  // partition — only the shared application population disagrees (4 vs 3).
  assert.equal(admissionPartitionReconciled(disagreeing.admission), true);
  assert.equal(retainedExcludedPartitionReconciled(disagreeing.retention), true);
  assert.deepEqual(reconcilePopulations([disagreeing]), {
    perStream: [false],
    reconciled: false,
  }, 'cross-partition disagreement is never silently reconciled');
  const agreeing = {
    admission: { raw: 5, validApplication: 4, tooling: 0, malformed: 1 },
    retention: { validApplication: 4, retained: 2, excluded: 2 },
  };
  assert.deepEqual(reconcilePopulations([agreeing]), { perStream: [true], reconciled: true });
});

test('R1-F03: aggregate reconciliation preserves failed / reconciled / not-applicable', () => {
  const ok = {
    admission: { raw: 1, validApplication: 1, tooling: 0, malformed: 0 },
    retention: { validApplication: 1, retained: 1, excluded: 0 },
  };
  const bad = {
    admission: { raw: 2, validApplication: 1, tooling: 0, malformed: 0 },
    retention: { validApplication: 1, retained: 1, excluded: 0 },
  };
  // Any applicable stream fails → false (never masked by siblings).
  assert.deepEqual(reconcilePopulations([ok, bad]), { perStream: [true, false], reconciled: false });
  assert.deepEqual(reconcilePopulations([bad, null]), { perStream: [false, 'not-applicable'], reconciled: false });
  // At least one applicable stream, all applicable streams reconcile → true.
  assert.deepEqual(reconcilePopulations([ok]), { perStream: [true], reconciled: true });
  assert.deepEqual(reconcilePopulations([ok, null]), { perStream: [true, 'not-applicable'], reconciled: true });
  // No applicable streams → 'not-applicable' (never true).
  assert.deepEqual(reconcilePopulations([]), { perStream: [], reconciled: 'not-applicable' });
  assert.deepEqual(reconcilePopulations([null]), { perStream: ['not-applicable'], reconciled: 'not-applicable' });
  assert.deepEqual(reconcilePopulations([null, null]), {
    perStream: ['not-applicable', 'not-applicable'],
    reconciled: 'not-applicable',
  });
});

test('R1-F01: negative type contract — invalid variants and unsafe counter consumption are compile-time rejected', () => {
  // Compile-time-only evidence, verified by `npm run typecheck`.
  // This file is inside the typecheck scope (tsconfig.json:
  // "include": ["bin", "src", "tests"]). Every @ts-expect-error directive
  // below is self-verifying: if its line ever stops producing a compile
  // error, the directive becomes unused and the typecheck FAILS.
  /** @type {ItemOutcome} */
  const unavailableFixture = {
    output: 'not-json',
    reason: 'analyzer output is not JSON',
    enumeration: 'unavailable',
    retained: [],
    partitionReconciled: 'not-applicable',
  };
  /** @type {ItemOutcome} */
  const notApplicableFixture = {
    output: 'valid',
    reason: null,
    enumeration: 'not-applicable',
    retained: [],
    partitionReconciled: 'not-applicable',
  };

  // @ts-expect-error — unsafe consumption of a non-enumerable population's counters
  const unsafeEntries = unavailableFixture.entries;

  // @ts-expect-error — narrowed 'unavailable' variant still carries no counters
  const unavailableCounter = unavailableFixture.enumeration === 'unavailable' ? unavailableFixture.entries : -1;

  // @ts-expect-error — narrowed 'not-applicable' variant still carries no counters
  const notApplicableCounter = notApplicableFixture.enumeration === 'not-applicable' ? notApplicableFixture.entries : -1;

  // Invalid enumeration/counter combinations are rejected at the parameter
  // boundary (fresh-literal excess/missing-property checking).
  // @ts-expect-error — an 'unavailable' outcome can never carry an enumerated population
  acceptOutcome({ output: 'absent', reason: 'payload unusable', enumeration: 'unavailable', retained: [], partitionReconciled: 'not-applicable', entries: 1 });

  // @ts-expect-error — an 'enumerable' outcome missing its mandatory counters
  acceptOutcome({ output: 'valid', reason: null, enumeration: 'enumerable', retained: [] });

  // Runtime sanity only — the invalid accesses above are compile-time facts.
  // At runtime the non-enumerable variants carry no `entries` property, so
  // every rejected access evaluates to undefined.
  assert.equal(unsafeEntries, undefined);
  assert.equal(unavailableCounter, undefined);
  assert.equal(notApplicableCounter, undefined);
});

test('RC-2: C1-F01 safe-integer guards are preserved through the primitive', () => {
  const fractional = {
    admission: { raw: 5, validApplication: 4.5, tooling: 0, malformed: 0.5 },
    retention: { validApplication: 4.5, retained: 2, excluded: 2.5 },
  };
  assert.equal(reconcilePopulations([fractional]).reconciled, false, 'fractional components refuse');
  const negative = {
    admission: { raw: -1, validApplication: 0, tooling: 0, malformed: 0 },
    retention: { validApplication: 0, retained: 0, excluded: 0 },
  };
  assert.equal(reconcilePopulations([negative]).reconciled, false, 'negative components refuse');
  const overflow = {
    admission: { raw: Number.MAX_SAFE_INTEGER, validApplication: Number.MAX_SAFE_INTEGER, tooling: 1, malformed: 0 },
    retention: { validApplication: Number.MAX_SAFE_INTEGER, retained: Number.MAX_SAFE_INTEGER, excluded: 1 },
  };
  assert.equal(reconcilePopulations([overflow]).reconciled, false, 'aggregate overflow refuses');
});

test('RC-5: shared representation bounds carry exactly the approved policy', () => {
  assert.deepEqual(REPRESENTATION_BOUNDS, { title: 300, message: 1000, fixSummary: 1000 });
  assert.equal(Object.isFrozen(REPRESENTATION_BOUNDS), true, 'policy is immutable');
});
