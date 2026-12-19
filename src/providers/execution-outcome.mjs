// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C shared execution-outcome contract (C1, Revision 3 +
 * amendments A01/A05/A06).
 *
 * One bounded, pure foundation consumed by the external provider checkpoints
 * (C2–C7): a deterministic classifier for the RAW process observation pair
 * (exit status, signal) returned by `runCommandCapture`, plus the diagnostic
 * accounting vocabulary and partition invariants (Revision 3 §5.1, C2-R06).
 *
 * Contract boundaries:
 * - The classifier classifies PROCESS OBSERVATIONS ONLY. It never asserts the
 *   presence or absence of application findings, never infers completeness and
 *   never manufactures diagnostic populations. Provider interpretation stays
 *   in the provider modules.
 * - Signal-label syntax establishes REPRESENTABILITY only — it is not, and
 *   never claims to be, independent verification that an OS signal was
 *   actually delivered.
 * - Malformed observation values are NEVER echoed (not even bounded excerpts);
 *   only the fixed class label and reason are produced.
 * - No invalid or contradictory observation may produce a successful process
 *   conclusion (`successful` is true ONLY for `zero-exit`).
 */

/** Signal-label syntax contract (schema `peek-report.v2.schema.json`, maxLength 32, pattern `^SIG[A-Z0-9]{1,29}$`). */
export const SIGNAL_LABEL_RE = /^SIG[A-Z0-9]{1,29}$/;

/**
 * The diagnostic population vocabulary (Revision 3 §5.1 / C2-R06). For an
 * enumerable raw stream, every raw entry lands in EXACTLY ONE admission
 * category: valid-application | tooling | malformed. valid-application
 * partitions further into retained + intentionally-excluded, reconciled
 * BEFORE normalization and deduplication. Separately obtained
 * stderr/tool-level diagnostics are a DIFFERENT stream and never enter JSON
 * population equations. Unknown populations stay null — never inferred.
 * @type {readonly ['raw', 'valid-application', 'tooling', 'malformed', 'excluded', 'retained']}
 */
export const DIAGNOSTIC_POPULATIONS = /** @type {readonly ['raw', 'valid-application', 'tooling', 'malformed', 'excluded', 'retained']} */ (Object.freeze(['raw', 'valid-application', 'tooling', 'malformed', 'excluded', 'retained']));

/**
 * @typedef {'missing' | 'malformed' | 'null' | 'valid'} ObservationClass
 * @typedef {'zero-exit' | 'non-zero-exit' | 'signal-terminated' | 'contradictory-outcome' | 'malformed-status' | 'malformed-signal' | 'missing-status' | 'missing-signal-observation' | 'missing-outcome-evidence'} ProcessConclusion
 */

/**
 * Fixed, bounded reason texts (C2-R08/A06: controlled classifications — no
 * raw observation content, no stderr, no free-form text).
 * @type {Record<ProcessConclusion, string>}
 */
const REASONS = /** @type {Record<ProcessConclusion, string>} */ ({
  'zero-exit': 'process exited with status 0 and no signal observation',
  'non-zero-exit': 'process exited with a non-zero status and no signal observation',
  'signal-terminated': 'null exit status with a signal observation (label syntax establishes representability only — not OS signal delivery)',
  'contradictory-outcome': 'non-null exit status accompanied by a valid signal observation — contradictory process outcome',
  'malformed-status': 'process status observation is outside the supported domain (value never echoed)',
  'malformed-signal': 'signal observation is outside the supported domain (value never echoed)',
  'missing-status': 'no process status observation',
  'missing-signal-observation': 'exit status observed without a signal observation — process outcome not established',
  'missing-outcome-evidence': 'no exit status and no signal observation',
});

/**
 * Classify one status observation (A01: missing, malformed, null and valid
 * are DISTINCT classes; a legitimate null status never lands in malformed).
 * Valid = a safe nonnegative integer. Fractional, NaN, Infinity, out-of-range
 * and non-primitive values are malformed — and never echoed.
 * @param {unknown} status
 * @returns {ObservationClass}
 */
export function classifyStatusObservation(status) {
  if (status === undefined) return 'missing';
  if (status === null) return 'null';
  if (typeof status !== 'number' || !Number.isSafeInteger(status) || status < 0) return 'malformed';
  return 'valid';
}

/**
 * Classify one signal observation. Valid = a string matching the bounded
 * syntactic label contract. Undefined = missing; null = genuinely absent;
 * everything else (non-strings, labels outside the domain, non-primitives)
 * = malformed and never echoed.
 * @param {unknown} signal
 * @returns {ObservationClass}
 */
export function classifySignalObservation(signal) {
  if (signal === undefined) return 'missing';
  if (signal === null) return 'null';
  if (typeof signal === 'string' && SIGNAL_LABEL_RE.test(signal)) return 'valid';
  return 'malformed';
}

/**
 * A bounded process-outcome conclusion over the raw (status, signal) pair.
 * @typedef {Object} ProcessOutcome
 * @property {ProcessConclusion} conclusion — the single deterministic classification.
 * @property {ObservationClass} statusClass — the status observation class (simultaneous facts preserved).
 * @property {ObservationClass} signalClass — the signal observation class (simultaneous facts preserved).
 * @property {number | null} status — the validated safe nonnegative integer, or null when not valid (malformed values never echoed).
 * @property {string | null} signal — the bounded label when valid, else null.
 * @property {boolean} successful — true ONLY for `zero-exit`; invalid or contradictory observations are never successful.
 * @property {string} reason — fixed bounded text (never raw observation content).
 */

/**
 * The exhaustive, mutually exclusive process-outcome classifier
 * (Revision 3 §5.2, amendment A01). Evaluation is a deterministic mapping of
 * the 4 × 4 (statusClass × signalClass) cross product; every input
 * combination produces exactly one conclusion. Simultaneous invalid
 * observations are preserved via the class fields.
 * @param {unknown} status
 * @param {unknown} signal
 * @returns {ProcessOutcome}
 */
export function classifyProcessOutcome(status, signal) {
  const statusClass = classifyStatusObservation(status);
  const signalClass = classifySignalObservation(signal);

  /** @type {ProcessConclusion} */
  let conclusion;
  if (statusClass === 'missing') {
    conclusion = 'missing-status';
  } else if (statusClass === 'malformed') {
    conclusion = 'malformed-status';
  } else if (statusClass === 'null') {
    if (signalClass === 'valid') conclusion = 'signal-terminated';
    else if (signalClass === 'malformed') conclusion = 'malformed-signal';
    else conclusion = 'missing-outcome-evidence'; // signal null or missing
  } else {
    // statusClass === 'valid'
    if (signalClass === 'valid') conclusion = 'contradictory-outcome';
    else if (signalClass === 'malformed') conclusion = 'malformed-signal';
    else if (signalClass === 'missing') conclusion = 'missing-signal-observation';
    else if (status === 0) conclusion = 'zero-exit';
    else conclusion = 'non-zero-exit';
  }

  return {
    conclusion,
    statusClass,
    signalClass,
    status: statusClass === 'valid' ? /** @type {number} */ (status) : null,
    signal: signalClass === 'valid' ? /** @type {string} */ (signal) : null,
    successful: conclusion === 'zero-exit',
    reason: REASONS[conclusion],
  };
}

/**
 * Numeric-domain guard for accounting components (C1-F01): a component is
 * countable only as a safe nonnegative integer. Null, missing, negative,
 * fractional, NaN, Infinity and unsafe integers all refuse reconciliation —
 * no coercion, rounding, clamping or defaulting to zero.
 * @param {unknown} value
 * @returns {value is number}
 */
export function isSafeNonNegativeInteger(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Accounting partition invariants (C2-R06, C1 foundation). Components arrive
 * UNVALIDATED (`unknown`): null/undefined = unknown/missing, anything not a
 * safe nonnegative integer refuses reconciliation (C1-F01).
 * @typedef {Object} PopulationPartition
 * @property {unknown} [raw] - raw enumerated entries.
 * @property {unknown} [validApplication] - admitted application observations.
 * @property {unknown} [tooling] - admitted tooling diagnostics.
 * @property {unknown} [malformed] - unparseable entries counted before coercion.
 */

/**
 * Is the admission partition fully enumerable and reconciled?
 * raw === validApplication + tooling + malformed — every raw entry accounted
 * for through exactly one mutually exclusive category.
 *
 * C1-F01: every component must be a safe nonnegative integer BEFORE any
 * arithmetic; null/missing/malformed components refuse reconciliation
 * (never defaulted to zero, never coerced), and the aggregate arithmetic
 * must remain within the safe-integer domain. Reconciliation establishes
 * NUMERICAL CONSISTENCY ONLY — individual-entry admission and the mutually
 * exclusive classification of entries remain provider-specific obligations.
 * @param {PopulationPartition} partition
 * @returns {boolean}
 */
export function admissionPartitionReconciled(partition) {
  const { raw, validApplication, tooling, malformed } = partition;
  if (
    !isSafeNonNegativeInteger(raw) ||
    !isSafeNonNegativeInteger(validApplication) ||
    !isSafeNonNegativeInteger(tooling) ||
    !isSafeNonNegativeInteger(malformed)
  ) {
    return false;
  }
  const accounted = validApplication + tooling + malformed;
  if (!Number.isSafeInteger(accounted)) return false;
  return raw === accounted;
}

/**
 * Is the downstream partition of valid application observations reconciled
 * BEFORE normalization and deduplication?
 * validApplication === retained + excluded.
 *
 * C1-F01: the same safe-nonnegative-integer domain applies — unknown,
 * missing and numerically invalid components refuse reconciliation, and the
 * aggregate must remain within the safe-integer domain.
 * @param {{ validApplication?: unknown; retained?: unknown; excluded?: unknown }} partition
 * @returns {boolean}
 */
export function retainedExcludedPartitionReconciled(partition) {
  const { validApplication, retained, excluded } = partition;
  if (
    !isSafeNonNegativeInteger(validApplication) ||
    !isSafeNonNegativeInteger(retained) ||
    !isSafeNonNegativeInteger(excluded)
  ) {
    return false;
  }
  const accounted = retained + excluded;
  if (!Number.isSafeInteger(accounted)) return false;
  return validApplication === accounted;
}

// ---------------------------------------------------------------------------
// WP1-R1 shared infrastructure (accepted REV 2 + binding clarifications)
// ---------------------------------------------------------------------------

/**
 * Shared representation-bound policy (RC-5 — approved narrow scope): title
 * 300, message 1000, fixSummary 1000. C3-B precedent adopted by C4-B — these
 * are the ONLY shared policy constants. Tool-specific identifier regexes,
 * version parsing and severity mappings are deliberately NOT consolidated
 * (coincidentally equal values that must evolve independently).
 * Provider adoption (replacing provider-local duplicates) happens in R2/R3;
 * R1 introduces the policy only.
 * @type {Readonly<{ title: number; message: number; fixSummary: number }>}
 */
export const REPRESENTATION_BOUNDS = Object.freeze({ title: 300, message: 1000, fixSummary: 1000 });

/**
 * RC-1 — canonical analyzer-outcome shape (accepted REV 2 + binding
 * clarifications). Discriminated union on `enumeration`:
 *
 * - `'enumerable'` — the population was enumerated; numeric counters exist and
 *   are MEANINGFUL. Measured zero is a legitimate value and is NEVER
 *   representable as the other variants.
 * - `'unavailable'` — the payload was unusable (absent / not-json / non-array
 *   / non-object). No counters exist; the type prevents consuming a
 *   non-enumerable population as numeric zero (invalid state combinations are
 *   rejected at compile time).
 * - `'not-applicable'` — the provider's accepted contract does not enumerate
 *   this population (e.g. the legacy-mode errors stream, or a single-stream
 *   provider's absent second stream). No counters exist.
 *
 * `partitionReconciled: 'not-applicable'` is distinct from `false` (a FAILED
 * reconciliation). Provider-specific population and classification semantics
 * stay provider-local; providers MAY attach extension fields beside the
 * canonical core (e.g. semgrep's independent results/errors container
 * states). This is a TYPE contract only — no runtime representation or
 * conversion machinery.
 *
 * @template T — provider-specific admitted-item type.
 * @typedef {(
 *   {
 *     output: 'valid';
 *     reason: null;
 *     enumeration: 'enumerable';
 *     entries: number;
 *     malformed: number;
 *     tooling: number;
 *     unsupported: number;
 *     unattributable: number;
 *     retained: T[];
 *     partitionReconciled: boolean | 'not-applicable';
 *   } | {
 *     output: 'valid';
 *     reason: null;
 *     enumeration: 'not-applicable';
 *     retained: [];
 *     partitionReconciled: 'not-applicable';
 *   } | {
 *     output: 'absent' | 'not-json' | 'non-array' | 'non-object';
 *     reason: string;
 *     enumeration: 'unavailable';
 *     retained: [];
 *     partitionReconciled: 'not-applicable';
 *   }
 * )} AnalyzerOutcome
 */

/**
 * One enumerated stream's accepted C1 population record (RC-2, H01 mapping).
 * The admission components feed `admissionPartitionReconciled`; the retention
 * components feed `retainedExcludedPartitionReconciled`. The component values
 * are runtime-validated by the predicates' safe-integer guards (C1-F01).
 * @typedef {{
 *   admission: { raw: number; validApplication: number; tooling: number; malformed: number };
 *   retention: { validApplication: number; retained: number; excluded: number };
 * }} PopulationStream
 */

/**
 * RC-2 — smallest useful shared population-reconciliation primitive.
 *
 * Evaluates the ACCEPTED C1 predicates (byte-identical, still the semantic
 * core) for every enumerated stream the provider's contract produced.
 * `null` marks a stream whose reconciliation is NOT-APPLICABLE under the
 * provider's accepted contract — recorded distinctly from a FAILED
 * reconciliation (`false`). Single-stream providers pass one entry;
 * dual-stream providers pass two. No stream topology is encoded: entries are
 * ordered, unnamed stream records; stream identity stays provider-local.
 *
 * Cross-partition consistency (R1-F02): the shared `validApplication`
 * population must agree between a stream's admission and retention
 * partitions. A disagreement refuses reconciliation (`false`) — the accepted
 * C1 predicates are never called with a manufactured value and remain
 * byte-identical.
 *
 * Aggregate semantics (R1-F03): `reconciled` is `false` when ANY applicable
 * stream fails; `true` only when at least one applicable stream exists and
 * ALL applicable streams reconcile; `'not-applicable'` when NO applicable
 * stream exists. Per-stream results are preserved in `perStream`; a
 * not-applicable sibling never masks a failed stream and never upgrades an
 * entirely inapplicable aggregate to success.
 * @param {readonly (PopulationStream | null)[]} streams
 * @returns {{ perStream: (boolean | 'not-applicable')[]; reconciled: boolean | 'not-applicable' }}
 */
export function reconcilePopulations(streams) {
  const perStream = streams.map((stream) => {
    if (stream === null) return 'not-applicable';
    const { admission, retention } = stream;
    if (admission.validApplication !== retention.validApplication) return false;
    return (
      admissionPartitionReconciled(admission) &&
      retainedExcludedPartitionReconciled(retention)
    );
  });
  const applicable = perStream.filter((result) => result !== 'not-applicable');
  const reconciled =
    applicable.length === 0
      ? 'not-applicable'
      : applicable.every((result) => result === true);
  return { perStream, reconciled };
}
