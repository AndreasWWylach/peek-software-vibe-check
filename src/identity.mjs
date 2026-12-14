// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 identity contract (FND-01/FND-02, WP0-R01/R02, WP0-A01).
 *
 * Five explicitly separated identity concepts:
 *
 *  1. `observationId`   — a particular provider diagnostic (pre-dedupe). Full
 *     SHA-256 digest over the canonical observation tuple.
 *  2. `findingIdentity` — the normalized finding identity: the AUTHORITATIVE
 *     dedupe key. Includes the diagnostic proposition (normalized message) so
 *     distinct diagnostics never collapse even when kind, rule, file, line,
 *     column AND title coincide (binding addendum WP0-A01).
 *  3. Correlation identity — established by corroboration evidence
 *     (`corroboratedBy`, shared advisory groups, merged records). NEVER
 *     inferred merely from deduplication. (No derivation here by design.)
 *  4. `fingerprint` — best-effort cross-revision matcher. LOCATION-DEPENDENT
 *     (file:line:column + canonical title) and therefore NOT stable across
 *     incidental source movement. Explicitly NOT an authoritative dedupe key.
 *     Sophisticated location-independent matching is deferred (no delta
 *     engine in v0.2.0).
 *  5. Remediation grouping key — internal to `src/fix-prompts.mjs`, unchanged.
 *
 * Canonicalization: every tuple part is JSON-encoded before joining with
 * `\u0000`. JSON.stringify escapes control characters and quotes strings, so
 * a raw NUL can only ever appear as a SEPARATOR — delimiter ambiguity is
 * demonstrably prevented. `null`/`undefined` coordinates encode as the JSON
 * literal `null`, keeping MISSING coordinates distinguishable from actual
 * values (`0`, `""`, …).
 *
 * Collision contract: SHA-256 collisions between DISTINCT canonical tuples
 * FAIL normalization explicitly — `dedupeFindings` (src/findings.mjs) throws
 * with both tuples named, and observation identities are verified on the
 * production path (`verifyDistinctObservationIdentities`, run from
 * src/run.mjs). Exact duplicate observations (identical tuples) legitimately
 * share one identity; nothing else ever silently collapses or shares an id.
 * No mathematical collision-impossibility claim is made — full digests are
 * used to avoid avoidable truncation collisions, not to assert impossibility.
 */
import { createHash } from 'node:crypto';

/** @typedef {import('./types.mjs').Finding} Finding */

/** Tuple separator (NUL — cannot occur inside a JSON-encoded part). */
export const IDENTITY_SEPARATOR = '\u0000';

/** Canonical part encoder: JSON per part — unambiguous typed encoding. */
/**
 * Encode one tuple part unambiguously: `null`/`undefined` become the JSON
 * literal `null` (missing-coordinate marker, distinct from `0` and `""`).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalPart(value) {
  return JSON.stringify(value === undefined ? null : value) ?? 'null';
}

/**
 * Normalize free text for identity purposes: trim + collapse whitespace so
 * cosmetic differences do not split identities, while wording differences
 * (distinct diagnostic propositions) do.
 * @param {string} text
 * @returns {string}
 */
export function normalizeText(text) {
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * Normalize a repo-relative path for identity purposes: forward slashes,
 * no leading slash or `./` noise.
 * @param {string} file
 * @returns {string}
 */
export function normalizePath(file) {
  return file.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

/** Full SHA-256 hex digest.
 * @param {string} input
 * @returns {string}
 */
export function sha256(input) {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * Canonicalize one tuple: EVERY part is JSON-encoded via `canonicalPart`
 * before joining with `IDENTITY_SEPARATOR` (WP0-F01: one unambiguous typed
 * canonical tuple serializer, applied consistently to observation identities,
 * finding identities, fingerprints and collision comparisons).
 * @param {Array<string | number | null>} parts — the canonical (already normalized) tuple parts.
 * @returns {string} the unambiguous serialized tuple.
 */
export function canonicalTuple(parts) {
  return parts.map(canonicalPart).join(IDENTITY_SEPARATOR);
}

/**
 * The canonical observation tuple — the exact ordered identity inputs for one
 * provider diagnostic (WP0-R02 §3.1). All parts are JSON-encoded: a raw NUL
 * can only ever appear as a separator, so distinct tuples can never serialize
 * to the same input before hashing.
 * @param {Finding} finding
 * @returns {Array<string | number | null>}
 */
export function canonicalObservationTuple(finding) {
  return [
    'observation',
    finding.source.provider,
    finding.source.ruleId ?? '',
    normalizePath(finding.file),
    finding.line ?? null,
    finding.column ?? null,
    normalizeText(finding.message ?? ''),
  ];
}

/**
 * The canonical normalized-finding tuple — the dedupe-key inputs. Includes the
 * normalized diagnostic message as the proposition component per binding
 * addendum WP0-A01: distinct propositions must not collapse even when kind,
 * rule, file, line, column and title coincide.
 * @param {Finding} finding
 * @returns {Array<string | number | null>}
 */
export function canonicalFindingTuple(finding) {
  if (finding.kind === 'dependency') {
    // Dependency identity is package+ecosystem (CVEs merge per component),
    // independent of source location.
    return [
      'finding',
      'dependency',
      finding.dependency?.package ?? finding.title,
      finding.dependency?.ecosystem ?? '',
    ];
  }
  const idKey = finding.teardownId ?? finding.source.ruleId ?? finding.title;
  return [
    'finding',
    finding.kind,
    idKey,
    normalizePath(finding.file),
    finding.line ?? null,
    finding.column ?? null,
    normalizeText(finding.title),
    normalizeText(finding.message ?? ''),
  ];
}

/**
 * The canonical fingerprint tuple — LOCATION-DEPENDENT by contract.
 * @param {Finding} finding
 * @returns {Array<string | number | null>}
 */
export function canonicalFingerprintTuple(finding) {
  return [
    'fingerprint',
    normalizePath(finding.file),
    finding.line ?? null,
    finding.column ?? null,
    normalizeText(finding.title),
  ];
}

/**
 * Serialize a canonical tuple for hashing or collision comparison.
 * @param {Array<string | number | null>} parts
 * @returns {string}
 */
export function serializeTuple(parts) {
  return canonicalTuple(parts);
}

/**
 * Derive the provider observation identity (pre-dedupe). Deterministic for
 * equivalent input; distinct messages at the same coordinates produce
 * distinct ids (message is in the tuple).
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn] - injectable for collision fixtures.
 * @returns {string}
 */
export function deriveObservationIdentity(finding, hashFn = sha256) {
  return hashFn(serializeTuple(canonicalObservationTuple(finding)));
}

/**
 * Derive the normalized finding identity — the authoritative dedupe key.
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn] - injectable for collision fixtures.
 * @returns {string}
 */
export function deriveFindingIdentity(finding, hashFn = sha256) {
  return hashFn(serializeTuple(canonicalFindingTuple(finding)));
}

/**
 * Derive the best-effort cross-revision fingerprint (location-dependent;
 * documented limitation — not a dedupe key, not stable across source
 * movement).
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn] - injectable for collision fixtures.
 * @returns {string}
 */
export function deriveFingerprint(finding, hashFn = sha256) {
  return hashFn(serializeTuple(canonicalFingerprintTuple(finding)));
}

/**
 * Attach the pre-dedupe observation identities to a finding in place:
 * `observationId` (own diagnostic), `observationIds` (contributing
 * observations — starts as itself), `fingerprint` (best-effort).
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn] - injectable for collision fixtures.
 * @returns {Finding} the same finding (mutated).
 */
export function assignObservationIdentities(finding, hashFn = sha256) {
  finding.observationId = deriveObservationIdentity(finding, hashFn);
  finding.observationIds = [finding.observationId];
  finding.fingerprint = deriveFingerprint(finding, hashFn);
  return finding;
}

/**
 * Attach the AUTHORITATIVE normalized finding identity (the dedupe key).
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn]
 * @returns {Finding} the same finding (mutated).
 */
export function assignFindingIdentity(finding, hashFn = sha256) {
  finding.findingIdentity = deriveFindingIdentity(finding, hashFn);
  return finding;
}

/**
 * Attach every identity field (observation + finding) to a finding.
 * @param {Finding} finding
 * @param {(input: string) => string} [hashFn]
 * @returns {Finding}
 */
export function assignFindingIdentities(finding, hashFn = sha256) {
  assignObservationIdentities(finding, hashFn);
  assignFindingIdentity(finding, hashFn);
  return finding;
}
/**
 * WP0-F02 collision verification for OBSERVATION identities: two distinct
 * canonical observation tuples must never share an observationId. Exact
 * duplicate observations (identical tuples) legitimately share one id;
 * anything else sharing a digest is a collision and normalization FAILS
 * explicitly — evidence is never silently lost (WP0-A01).
 *
 * Runs on the actual production path (`src/run.mjs` after observation
 * identity assignment).
 * @param {Finding[]} findings
 * @param {(input: string) => string} [hashFn] - injectable for collision fixtures.
 * @returns {void}
 */
export function verifyDistinctObservationIdentities(findings, hashFn = sha256) {
  /** @type {Map<string, string>} */
  const byId = new Map();
  for (const finding of findings) {
    const tuple = serializeTuple(canonicalObservationTuple(finding));
    const id = deriveObservationIdentity(finding, hashFn);
    const prior = byId.get(id);
    if (prior !== undefined && prior !== tuple) {
      throw new Error(
        `Observation identity collision between distinct canonical tuples — normalization aborted rather than silently losing evidence (WP0-A01).\n` +
          `  observationId: ${id}\n  tuple A: ${prior}\n  tuple B: ${tuple}`,
      );
    }
    byId.set(id, tuple);
  }
}