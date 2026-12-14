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
 * key. Digest collisions are detected and keep BOTH records — evidence is
 * never silently lost.
 */
import { severityRank } from './scoring.mjs';
import {
  IDENTITY_SEPARATOR,
  assignFindingIdentity,
  canonicalFindingTuple,
  deriveObservationIdentity,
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
 * and trivy both flag the same secret at the same file:line, collapse them into
 * one finding annotated with `corroboratedBy` (cross-tool confirmation).
 *
 * Dependency (CVE) overlap is handled by `dedupeFindings` instead — trivy and
 * osv-scanner findings for the same package+ecosystem already merge there.
 * @param {Finding[]} findings
 * @returns {Finding[]} findings with secret overlaps collapsed.
 */
export function corroborateFindings(findings) {
  /** @type {Map<string, Finding>} */
  const byKey = new Map();
  /** @type {Finding[]} */
  const out = [];
  for (const finding of findings) {
    const key = secretCorrelationKey(finding);
    if (!key) {
      out.push(finding);
      continue;
    }
    const existing = byKey.get(key);
    if (existing && existing.source?.provider !== finding.source?.provider) {
      mergeInto(existing, finding);
    } else {
      byKey.set(key, finding);
      out.push(finding);
    }
  }
  return out;
}

/**
 * The cross-provider correlation key for a secret finding (null when N/A).
 * @param {Finding} finding
 * @returns {string | null}
 */
function secretCorrelationKey(finding) {
  const provider = finding.source?.provider;
  if (provider === 'gitleaks') return `secret:${finding.file}:${finding.line ?? 0}`;
  if (provider === 'trivy' && finding.kind === 'hygiene') return `secret:${finding.file}:${finding.line ?? 0}`;
  return null;
}

/**
 * Dedupe findings on the AUTHORITATIVE normalized finding identity (WP0-A01).
 * Stable, first-wins with merging.
 *
 * Collision contract: an identical digest with a DIFFERENT canonical tuple
 * keeps BOTH records — the colliding record receives a deterministic
 * disambiguated key derived from its own tuple, and `onCollision` is invoked
 * so the caller can record the normalization note. Evidence is never
 * silently lost, and a collision is never merely warned away (WP0-A01).
 *
 * @param {Finding[]} findings
 * @param {{ hashFn?: (input: string) => string; onCollision?: (primary: Finding, colliding: Finding) => void }} [options] -
 *   `hashFn` is injectable for the synthetic collision-path fixture;
 *   `onCollision` reports each detected collision.
 * @returns {Finding[]}
 */
export function dedupeFindings(findings, options = {}) {
  const hashFn = options.hashFn ?? sha256;
  /** @type {Map<string, { key: string; tuple: string; finding: Finding }>} */
  const byKey = new Map();
  /** @type {Finding[]} */
  const order = [];
  for (const finding of findings) {
    const tuple = canonicalFindingTuple(finding).join(IDENTITY_SEPARATOR);
    const digest = hashFn(tuple);
    const entry = byKey.get(digest);
    let key = digest;
    if (entry) {
      if (entry.tuple === tuple) {
        // Exact duplicate (identical canonical identity inputs) — merge.
        mergeInto(entry.finding, finding);
        continue;
      }
      // Digest collision on distinct tuples: keep BOTH records. The
      // disambiguated key is deterministic (derived from the colliding
      // tuple), so a third duplicate of the colliding record still merges.
      key = `${digest}${IDENTITY_SEPARATOR}collision${IDENTITY_SEPARATOR}${hashFn(`collision${IDENTITY_SEPARATOR}${tuple}`)}`;
      options.onCollision?.(entry.finding, finding);
      const collidingEntry = byKey.get(key);
      if (collidingEntry && collidingEntry.tuple === tuple) {
        // Duplicate of the previously colliding record — merge with it.
        mergeInto(collidingEntry.finding, finding);
        continue;
      }
    }
    assignFindingIdentity(finding, hashFn);
    finding.findingIdentity = key;
    byKey.set(key, { key, tuple, finding });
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
