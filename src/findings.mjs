// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Finding dedup + deterministic ordering.
 *
 * Multiple providers can flag the same problem (Semgrep and Bandit both flag
 * `subprocess`). Dedup collapses these into one finding, keeping the highest
 * severity and unioning CVE ids, per the design doc's "precision over volume"
 * requirement.
 *
 * WP0 identity contract (WP0-A01): dedup is keyed by the AUTHORITATIVE
 * normalized finding identity (`src/identity.mjs`), whose canonical tuple
 * includes the diagnostic message — distinct propositions NEVER collapse,
 * even when kind, rule, file, line, column and title coincide. Legitimate
 * merges preserve the contributing `observationIds` and provider attribution
 * (`corroboratedBy`). The provisional fingerprint is NOT used as a dedupe
 * key. Digest collisions between distinct tuples FAIL normalization
 * explicitly — evidence is never silently lost (WP0-F02).
 */
import { severityRank } from './scoring.mjs';
import {
  assignFindingIdentity,
  canonicalFindingTuple,
  deriveObservationIdentity,
  serializeTuple,
  sha256,
} from './identity.mjs';

/** @typedef {import('./types.mjs').Finding} Finding */
/** @typedef {import('./types.mjs').Pillar} Pillar */

/**
 * The contributing observation id(s) of a finding — its own when unmerged,
 * the full provenance set after legitimate merges (never derived from a
 * fingerprint, never dropped on merge).
 * @param {Finding} finding
 * @returns {string[]}
 */
function observationIdsOf(finding) {
  const own = finding.observationId ?? deriveObservationIdentity(finding);
  if (finding.observationIds && finding.observationIds.length > 0) {
    const set = new Set(finding.observationIds);
    set.add(own);
    return [...set].sort();
  }
  return [own];
}

/**
 * Merge `incoming` into `existing` (highest severity wins; CVE ids union;
 * cross-provider agreement recorded in `corroboratedBy`; contributing
 * observation identities preserved — WP0-A01).
 * @param {Finding} existing
 * @param {Finding} incoming
 */
function mergeInto(existing, incoming) {
  // Preserve contributing observation identities + provider attribution.
  const ids = new Set(observationIdsOf(existing));
  for (const id of observationIdsOf(incoming)) ids.add(id);
  existing.observationIds = [...ids].sort();

  if (existing.source?.provider !== incoming.source?.provider) {
    const others = new Set(existing.corroboratedBy ?? []);
    others.add(incoming.source?.provider ?? 'unknown');
    existing.corroboratedBy = [...others].sort();
  }
  if (severityRank(incoming.severity) > severityRank(existing.severity)) {
    existing.severity = incoming.severity;
    existing.title = incoming.title;
    existing.message = incoming.message;
    existing.fixSummary = incoming.fixSummary;
  }
  if (existing.dependency && incoming.dependency) {
    const union = new Set([...existing.dependency.cveIds, ...incoming.dependency.cveIds]);
    existing.dependency.cveIds = [...union].sort();
    // Preserve alias-relationship evidence across providers: when BOTH
    // records carry advisory-group metadata, merge groups by primary id and
    // union their identifiers (REG-015 — a merge must never silently drop
    // canonicalization evidence).
    if (incoming.dependency.groups?.length) {
      const byPrimary = new Map((existing.dependency.groups ?? []).map((g) => [g.primary, new Set(g.identifiers)]));
      for (const group of incoming.dependency.groups) {
        const set = byPrimary.get(group.primary);
        if (set) {
          for (const id of group.identifiers) set.add(id);
        } else {
          byPrimary.set(group.primary, new Set(group.identifiers));
        }
      }
      existing.dependency.groups = [...byPrimary].map(([primary, identifiers]) => ({ primary, identifiers: [...identifiers] }));
      const primaries = new Set([...(existing.dependency.primaryIds ?? []), ...(incoming.dependency.primaryIds ?? [])]);
      existing.dependency.primaryIds = [...primaries].sort();
    }
  }
}

/**
 * Correlate overlapping findings across providers BEFORE dedup: when gitleaks
 * and trivy both flag the same credential CLASS at the same file:line,
 * collapse them into one finding annotated with `corroboratedBy`
 * (cross-tool confirmation).
 *
 * WP0-F03: shared file+line alone is NOT sufficient equivalence — the
 * correlation key additionally requires the same credential class (provider
 * rule identity, normalized).
 *
 * WP0-F02/F03 permutation invariance: the merged record's PRIMARY (and thus
 * its authoritative finding identity and provenance) is chosen by a
 * deterministic canonical rule — curated teardown evidence outranks advisory
 * hygiene corroboration; ties resolve lexicographically on the canonical
 * tuple — so the result does not depend on input order.
 *
 * Dependency (CVE) overlap is handled by `dedupeFindings` instead — trivy and
 * osv-scanner findings for the same package+ecosystem already merge there.
 * @param {Finding[]} findings
 * @returns {Finding[]} findings with secret overlaps collapsed.
 */
export function corroborateFindings(findings) {
  /** @type {Map<string, number>} */
  const byKey = new Map();
  /** @type {Finding[]} */
  const out = [];
  for (const finding of findings) {
    const key = secretCorrelationKey(finding);
    if (!key) {
      out.push(finding);
      continue;
    }
    const existingIndex = byKey.get(key);
    if (existingIndex === undefined) {
      byKey.set(key, out.length);
      out.push(finding);
      continue;
    }
    const existing = out[existingIndex];
    if (existing.source?.provider === finding.source?.provider) {
      // Same provider, same class, same location: not a cross-provider
      // corroboration — dedup handles exact duplicates later.
      out.push(finding);
      continue;
    }
    const primary = canonicalPrimary(existing, finding);
    if (primary === existing) {
      mergeInto(existing, finding);
    } else {
      mergeInto(finding, existing);
      out[existingIndex] = finding;
    }
  }
  return out;
}

/**
 * Deterministic canonical primary for a corroboration merge (permutation
 * invariance): curated teardown evidence outranks advisory hygiene
 * corroboration; ties resolve lexicographically on the serialized canonical
 * finding tuple.
 * @param {Finding} a
 * @param {Finding} b
 * @returns {Finding}
 */
function canonicalPrimary(a, b) {
  /** @param {Finding} f */
  const rank = (f) => (f.kind === 'teardown' ? 0 : f.kind === 'hygiene' ? 1 : 2);
  const byKind = rank(a) - rank(b);
  if (byKind !== 0) return byKind < 0 ? a : b;
  const tupleA = serializeTuple(canonicalFindingTuple(a));
  const tupleB = serializeTuple(canonicalFindingTuple(b));
  return tupleA <= tupleB ? a : b;
}

/**
 * The cross-provider correlation key for a secret finding (null when N/A).
 *
 * WP0-F03 (pre-dedupe equivalence integrity): shared file+line alone is NOT
 * sufficient equivalence evidence for merging distinct credential
 * observations. The key additionally requires the same credential CLASS (the
 * provider rule identity, normalized) — gitleaks and trivy use the same
 * rule-id vocabulary (e.g. `aws-access-token`), so two providers flagging the
 * same credential class at the same location corroborate; distinct
 * credential observations on the same line remain separate findings.
 *
 * Without a credential class, no sufficient equivalence evidence exists and
 * the finding stays uncorrelated (conservative).
 *
 * @param {Finding} finding
 * @returns {string | null}
 */
function secretCorrelationKey(finding) {
  const provider = finding.source?.provider;
  if (provider !== 'gitleaks' && !(provider === 'trivy' && finding.kind === 'hygiene')) return null;
  const secretClass = String(finding.source?.ruleId ?? '').trim().toLowerCase();
  if (!secretClass) return null;
  return `secret:${finding.file}:${finding.line ?? 0}:${secretClass}`;
}

/**
 * Dedupe findings on the AUTHORITATIVE normalized finding identity (WP0-A01).
 * Stable, first-wins with merging.
 *
 * Collision contract (WP0-F02): an identical digest with a DIFFERENT canonical
 * tuple FAILS normalization explicitly — no disambiguation, no silent loss,
 * no duplicate authoritative identities, no incorrect duplicate resolution.
 * With the real SHA-256 hash this cannot occur in practice; the injectable
 * `hashFn` lets the contract fixture force the path and assert the failure
 * (including that three or more distinct colliding tuples fail the same way
 * under any input permutation). Explicit failure is deterministic and
 * permutation-invariant by construction. No collision-impossibility claim is
 * made.
 *
 * @param {Finding[]} findings
 * @param {{ hashFn?: (input: string) => string }} [options] - `hashFn` is
 *   injectable for the synthetic collision-path fixture.
 * @returns {Finding[]}
 */
export function dedupeFindings(findings, options = {}) {
  const hashFn = options.hashFn ?? sha256;
  /** @type {Map<string, { tuple: string; finding: Finding }>} */
  const byKey = new Map();
  /** @type {Finding[]} */
  const order = [];
  for (const finding of findings) {
    const tuple = serializeTuple(canonicalFindingTuple(finding));
    const digest = hashFn(tuple);
    const entry = byKey.get(digest);
    if (entry) {
      if (entry.tuple === tuple) {
        // Exact duplicate (identical canonical identity inputs) — merge.
        mergeInto(entry.finding, finding);
        continue;
      }
      // Digest collision on distinct tuples: FAIL normalization explicitly.
      // Evidence is never silently lost, and no record is ever assigned an
      // identity that collides with a distinct record's identity (WP0-A01).
      throw new Error(
        `Identity digest collision between distinct canonical finding tuples — normalization aborted rather than silently losing evidence (WP0-A01).\n` +
          `  digest: ${digest}\n  tuple A: ${entry.tuple}\n  tuple B: ${tuple}`,
      );
    }
    assignFindingIdentity(finding, hashFn);
    byKey.set(digest, { tuple, finding });
    order.push(finding);
  }
  return order;
}

/** Pillar sort order (security first). */
/** @type {Record<Pillar, number>} */
const PILLAR_SORT = { security: 0, runtime: 1, architecture: 2, qa: 3 };

/**
 * Sort findings deterministically: pillar order → severity desc → file → line.
 * @param {Finding[]} findings
 * @returns {Finding[]} a new sorted array.
 */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const pillar = PILLAR_SORT[a.pillar] - PILLAR_SORT[b.pillar];
    if (pillar !== 0) return pillar;
    const severity = severityRank(b.severity) - severityRank(a.severity);
    if (severity !== 0) return severity;
    const file = a.file.localeCompare(b.file);
    if (file !== 0) return file;
    return (a.line ?? 0) - (b.line ?? 0);
  });
}
