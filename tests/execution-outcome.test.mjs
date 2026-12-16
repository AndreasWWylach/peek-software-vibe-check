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
  SIGNAL_LABEL_RE,
  admissionPartitionReconciled,
  classifyProcessOutcome,
  classifySignalObservation,
  classifyStatusObservation,
  retainedExcludedPartitionReconciled,
} from '../src/providers/execution-outcome.mjs';

/** @typedef {import('../src/providers/execution-outcome.mjs').ProcessConclusion} ProcessConclusion */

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
