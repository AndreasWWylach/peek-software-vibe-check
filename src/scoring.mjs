// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Scoring model — frozen constants shared with the peek.software quiz.
 *
 * Direction: higher = riskier, matching the quiz. Findings contribute
 * severity-based points to their pillar; pillar scores are capped at the
 * quiz's pillar maxima and the total is capped at MAX_TOTAL_SCORE.
 * Criticals impose a hard floor: any critical finding prevents a "green" tier.
 *
 * NOTE: the quiz has no per-finding point value (points live on quiz options,
 * 0–10). SEVERITY_POINTS below is the scan-side calibration — a first cut to
 * be re-validated in Phase 2 once the golden rules show real distributions.
 */

/** @typedef {import('./types.mjs').Pillar} Pillar */
/** @typedef {import('./types.mjs').Severity} Severity */
/** @typedef {import('./types.mjs').Tier} Tier */
/** @typedef {import('./types.mjs').Finding} Finding */
/** @typedef {import('./types.mjs').PillarScore} PillarScore */

/** Maximum total risk score (0–350), shared with the quiz. */
export const MAX_TOTAL_SCORE = 350;

/** Human-readable labels per pillar, shared with the quiz. */
export const PILLAR_LABELS = Object.freeze({
  security: 'Security & Secret Hygiene',
  runtime: 'Runtime Behavior & Infrastructure',
  architecture: 'Software Design & Architecture',
  qa: 'Testing & Quality Assurance',
});

/** Max points per pillar, shared with the quiz. */
export const PILLAR_MAX_SCORES = Object.freeze({
  security: 90,
  runtime: 90,
  architecture: 90,
  qa: 80,
});

/** Pillar display order, shared with the quiz. */
export const PILLAR_ORDER = /** @type {const} */ (['security', 'runtime', 'architecture', 'qa']);

/** Risk tier thresholds (percentage ≤), shared with the quiz. */
/** @type {Array<{ tier: Tier; maxPercent: number }>} */
const TIER_THRESHOLDS = [
  { tier: 'green', maxPercent: 17 },
  { tier: 'amber', maxPercent: 46 },
  { tier: 'red', maxPercent: 100 },
];

/**
 * Scan-side severity → points calibration (see the module NOTE above).
 */
export const SEVERITY_POINTS = Object.freeze({
  critical: 20,
  high: 10,
  medium: 5,
  low: 2,
});

/** Ordinal rank per severity, for dedup/ordering (higher = worse). */
export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

/**
 * Ordinal severity rank (4 = critical … 1 = low).
 * @param {Severity} severity
 * @returns {number}
 */
export function severityRank(severity) {
  return SEVERITY_RANK[severity];
}

/**
 * Classify a risk percentage into green/amber/red.
 * @param {number} riskPercentage — 0–100.
 * @returns {Tier}
 */
export function getRiskTier(riskPercentage) {
  for (const { tier, maxPercent } of TIER_THRESHOLDS) {
    if (riskPercentage <= maxPercent) return tier;
  }
  return 'red';
}

/**
 * Points contributed by a single finding of the given severity.
 * @param {Severity} severity
 * @returns {number}
 */
export function severityPoints(severity) {
  return SEVERITY_POINTS[severity];
}

/**
 * Summarize dependency (CVE) findings by severity, keeping the four distinct
 * quantities apart (REG-002/REG-015):
 *
 *   - affected COMPONENTS: deduped package+ecosystem findings,
 *   - component–vulnerability relationships: implicit in each component's
 *     identifier list,
 *   - canonical VULNERABILITIES: advisory groups collapsed across aliases,
 *   - advisory IDENTIFIERS: every CVE/GHSA/GO/… id observed.
 *
 * Canonicalization is alias-aware: two advisory groups that share any
 * identifier (an id or an alias) are ONE vulnerability — one vuln affecting
 * two modules with three aliases is 1 vulnerability and 3 identifiers, never
 * 3 vulnerabilities.
 *
 * Dependencies are reported separately from the code risk score: a CVE is a
 * different remediation ("upgrade this package") than a code flaw ("rewrite
 * this logic"), and the quiz's self-report score has no dependency axis.
 * @param {Finding[]} findings — any findings; only `kind === 'dependency'` count.
 * @returns {{ total: number; components: number; vulnerabilities: number; identifiers: number; unresolved: number; critical: number; high: number; medium: number; low: number }}
 */
export function summarizeDependencies(findings) {
  /** @type {Record<Severity, number>} */
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  /** @type {Set<string>} */
  const identifiers = new Set();
  const dependencies = [];
  for (const finding of findings) {
    if (finding.kind !== 'dependency') continue;
    counts[finding.severity] += 1;
    dependencies.push(finding);
    for (const cve of finding.dependency?.cveIds ?? []) identifiers.add(cve);
  }
  const components = counts.critical + counts.high + counts.medium + counts.low;
  const canonical = countCanonicalVulnerabilities(dependencies);
  return {
    total: components,
    components,
    vulnerabilities: canonical.canonical,
    identifiers: identifiers.size,
    unresolved: canonical.unresolved,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
  };
}

/**
 * Count canonical vulnerabilities with alias-aware union-find: identifiers
 * that co-occur in one advisory group are linked; groups that share any
 * identifier merge into a single canonical vulnerability.
 *
 * REG-015 invariant: EVERY reported advisory identifier must be accounted
 * for. Identifiers with no group-relationship evidence (e.g. added by a
 * provider that does not expose alias groups) are retained as PROVISIONALLY
 * DISTINCT canonical roots — reported via `unresolved` — never silently
 * excluded.
 * @param {Finding[]} dependencies — dependency findings only.
 * @returns {{ canonical: number; unresolved: number }}
 */
function countCanonicalVulnerabilities(dependencies) {
  /** @type {Map<string, string>} */
  const parent = new Map();
  /**
   * Union-find root lookup with path compression.
   * @param {string} id
   * @returns {string}
   */
  const find = (id) => {
    let root = id;
    while (parent.get(root) !== undefined && parent.get(root) !== root) {
      root = /** @type {string} */ (parent.get(root));
    }
    // Path compression.
    let node = id;
    while (parent.get(node) !== undefined && parent.get(node) !== node) {
      const next = /** @type {string} */ (parent.get(node));
      parent.set(node, root);
      node = next;
    }
    parent.set(root, root);
    return root;
  };
  /**
   * Link two identifiers into one canonical set.
   * @param {string} a
   * @param {string} b
   */
  const union = (a, b) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };

  /** @type {string[]} */
  const primaries = [];
  /** @type {Set<string>} */
  const covered = new Set();
  /** @type {Set<string>} */
  const allIdentifiers = new Set();
  for (const finding of dependencies) {
    const dep = finding.dependency;
    if (!dep) continue;
    for (const id of dep.cveIds ?? []) allIdentifiers.add(id);
    // Relationship evidence comes in two shapes: per-advisory groups, or
    // canonical primary ids (self-identifying advisories). When NEITHER is
    // present the identifiers carry NO relationship evidence — they must NOT
    // be fabricated into covered singletons; the final pass below retains
    // them as provisionally distinct AND discloses them via `unresolved`.
    const groups = dep.groups?.length
      ? dep.groups
      : dep.primaryIds?.length
        ? dep.primaryIds.map((primary) => ({ primary, identifiers: [primary] }))
        : null;
    if (groups) {
      for (const group of groups) {
        primaries.push(group.primary);
        // Link the advisory id with ITS OWN identifiers only — identifiers from
        // a different advisory group must never merge through this one.
        for (const id of group.identifiers) {
          covered.add(id);
          union(group.primary, id);
        }
      }
    }
  }
  // Identifiers without relationship evidence stay visible: provisionally
  // distinct roots, disclosed to the caller via `unresolved`.
  let unresolved = 0;
  for (const id of allIdentifiers) {
    if (covered.has(id)) continue;
    primaries.push(id);
    unresolved += 1;
  }
  const roots = new Set(primaries.map((id) => find(id)));
  return { canonical: roots.size, unresolved };
}

/** Severity rank → points (inverse of SEVERITY_POINTS, keyed by rank). */
const POINTS_BY_RANK = Object.freeze({
  4: SEVERITY_POINTS.critical,
  3: SEVERITY_POINTS.high,
  2: SEVERITY_POINTS.medium,
  1: SEVERITY_POINTS.low,
});

/**
 * REG-005 risk-group key: repeated manifestations of the SAME underlying risk
 * (same teardown, or same provider rule, or same title) form one group.
 * Whether different teardowns share one architectural risk (ownership-based
 * grouping) is deferred — first iteration keys on the defect identity.
 * @param {Finding} finding
 * @returns {string}
 */
export function riskGroupKey(finding) {
  if (finding.teardownId) return `td:${finding.teardownId}`;
  if (finding.source?.ruleId) return `rule:${finding.source.ruleId}`;
  return `title:${finding.title}`;
}

/**
 * Compute per-pillar + total risk scores from findings.
 *
 * REG-005: the score reflects the ASSESSED ARCHITECTURAL RISK, not the number
 * of affected locations. Within a pillar, a risk group scores once at its
 * worst severity; each additional affected location adds ONE point — thirteen
 * repeated missing-RLS findings are one database-isolation gap (22 points),
 * not thirteen independent defects (130 points).
 *
 * Pillar scores are capped at their maxima; the total is capped at
 * MAX_TOTAL_SCORE. Any critical finding forces the tier above "green".
 * @param {Finding[]} findings
 * @returns {{ total: number; max: number; tier: Tier; riskPercentage: number; pillars: PillarScore[] }}
 */
export function computeScores(findings) {
  /** @type {Record<Pillar, number>} */
  const raw = { security: 0, runtime: 0, architecture: 0, qa: 0 };
  /** @type {Record<Pillar, Map<string, { maxRank: number; count: number }>>} */
  const groups = {
    security: new Map(),
    runtime: new Map(),
    architecture: new Map(),
    qa: new Map(),
  };
  for (const finding of findings) {
    const pillarGroups = groups[finding.pillar];
    if (!pillarGroups) continue;
    const key = riskGroupKey(finding);
    const group = pillarGroups.get(key) ?? { maxRank: 0, count: 0 };
    const rank = severityRank(finding.severity);
    if (rank > group.maxRank) group.maxRank = rank;
    group.count += 1;
    pillarGroups.set(key, group);
  }
  for (const pillar of PILLAR_ORDER) {
    for (const group of groups[pillar].values()) {
      raw[pillar] += /** @type {Record<number, number>} */ (POINTS_BY_RANK)[group.maxRank] + Math.max(0, group.count - 1);
    }
  }

  let total = 0;
  const pillars = PILLAR_ORDER.map((pillar) => {
    const score = Math.min(raw[pillar], PILLAR_MAX_SCORES[pillar]);
    total += score;
    return /** @type {PillarScore} */ ({
      pillar,
      label: PILLAR_LABELS[pillar],
      score,
      max: PILLAR_MAX_SCORES[pillar],
    });
  });

  total = Math.min(total, MAX_TOTAL_SCORE);
  const riskPercentage = Math.round((total / MAX_TOTAL_SCORE) * 100);
  let tier = getRiskTier(riskPercentage);

  // Hard floor: a critical finding must never produce a "green" readiness tier.
  if (findings.some((finding) => finding.severity === 'critical') && tier === 'green') {
    tier = 'amber';
  }

  return { total, max: MAX_TOTAL_SCORE, tier, riskPercentage, pillars };
}
