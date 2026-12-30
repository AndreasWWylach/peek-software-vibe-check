// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Go-live readiness verdict.
 *
 * The headline risk score answers "how defective is your code?" — it does NOT
 * answer "can I ship this?". This module answers the latter from signals the
 * engine already has (dependency CVE severity, CI pipeline maturity, App Check
 * enforcement, disabled checks), so the report leads with an honest go/no-go
 * call instead of burying those signals in appendices.
 *
 * Pure and deterministic — every signal is passed in, nothing is read here.
 */

/** @typedef {import('./types.mjs').Readiness} Readiness */
/** @typedef {import('./types.mjs').Finding} Finding */
/** @typedef {import('./types.mjs').Severity} Severity */
import { authorityOf } from './assessment.mjs';

/**
 * Stage 1B closure (S1B-F07) — the production readiness population selection,
 * consumed by run.mjs. Scoring eligibility is NOT readiness eligibility:
 *
 * - `defect` authority: counted for any pillar — the legitimate existing
 *   confirmed-defect readiness semantics (REG-013) are preserved.
 * - `unresolved` authority: counted ONLY for eligible code-SECURITY
 *   observations — pillar `security` and NOT an optional hardening
 *   disposition. Optional hardening, informational, unsupported, suppressed
 *   and unrelated non-security observations acquire no launch restriction
 *   through the unresolved-observation policy.
 * - `non-defect` / `excluded`: never counted (reported, not scored).
 *
 * Missing assessment is unresolved (assessment.mjs `authorityOf`).
 * @param {Finding[]} codeFindings — the scored code-finding population
 *   (dependency findings, test-file findings and policy-excluded findings
 *   already removed by the caller).
 * @returns {{ criticalDefects: number; highDefects: number; criticalUnresolved: number; highUnresolved: number }}
 */
export function countCodeReadiness(codeFindings) {
  /** @type {Record<Severity, { defect: number; unresolved: number }>} */
  const counts = {
    critical: { defect: 0, unresolved: 0 },
    high: { defect: 0, unresolved: 0 },
    medium: { defect: 0, unresolved: 0 },
    low: { defect: 0, unresolved: 0 },
  };
  // I5-01: repeated observations of the SAME defect identity (same teardown
  // or hygiene rule) are related locations, not independent defects — they
  // contribute ONE distinct defect identity per severity. Independent risk
  // contributions require an established basis.
  /** @type {Set<string>} */
  const defectIdentities = new Set();
  /** @type {Set<string>} */
  const unresolvedIdentities = new Set();
  for (const finding of codeFindings) {
    const authority = authorityOf(finding);
    const identity = finding.teardownId
      ? `td:${finding.teardownId}`
      : finding.source?.ruleId
        ? `hy:${finding.source.ruleId}`
        : `other:${finding.kind}:${finding.id}`;
    if (authority === 'defect') {
      defectIdentities.add(`${identity}@${finding.severity}`);
      continue;
    }
    if (authority !== 'unresolved') continue; // non-defect / excluded — no restriction
    // S1B-F07: unresolved observations are readiness-eligible only when they
    // are code-security observations (security pillar) and not optional
    // hardening (harden mode is an evaluate-don't-fix disposition).
    if (finding.pillar !== 'security') continue;
    if (finding.assessment?.disposition === 'hardening') continue;
    unresolvedIdentities.add(`${identity}@${finding.severity}`);
  }
  for (const key of defectIdentities) {
    const severity = /** @type {Severity} */ (key.slice(key.lastIndexOf('@') + 1));
    counts[severity].defect += 1;
  }
  for (const key of unresolvedIdentities) {
    const severity = /** @type {Severity} */ (key.slice(key.lastIndexOf('@') + 1));
    counts[severity].unresolved += 1;
  }
  return {
    criticalDefects: counts.critical.defect,
    highDefects: counts.high.defect,
    criticalUnresolved: counts.critical.unresolved,
    highUnresolved: counts.high.unresolved,
  };
}

/**
 * Compute the go-live readiness verdict.
 *
 * REG-013 (P0) + Stage 1B §6 policy:
 *   - evidence-supported critical code DEFECTS block launch exactly like
 *     critical dependency CVEs;
 *   - eligible unresolved critical code-security OBSERVATIONS block launch
 *     with an investigation requirement (never presented as established
 *     defects);
 *   - unresolved high observations require investigation (conditional);
 *   - evidence-supported non-defects contribute no blocker;
 *   - missing assessment is unresolved, never a confirmed defect.
 * Confirmed high-severity code defects keep the existing review condition.
 *
 * @param {{
 *   deps: { critical: number; high: number };
 *   code: { criticalDefects: number; highDefects: number; criticalUnresolved: number; highUnresolved: number };
 *   ci: { noPipeline: boolean; noTests: boolean; noCoverage: boolean };
 *   appCheckOff: boolean | null; // true = Firebase App Check off, false = on, null = n/a
 *   disabledCount: number;
 *   coverageConditions?: string[]; // Stage 1C: outstanding coverage-verification conditions (never blockers on their own)
 * }} input
 * @returns {Readiness}
 */
export function computeReadiness({ deps, code, ci, appCheckOff, disabledCount, coverageConditions }) {
  /** @type {string[]} */
  const conditions = [];

  // Dependency advisories are the strongest, most objective launch blocker.
  // The count is AFFECTED PACKAGES (REG-002) — never identifiers dressed up
  // as vulnerabilities.
  if (deps.critical > 0) {
    conditions.push(`${deps.critical} critical affected package(s) with advisories — patch before launch.`);
  }
  if (deps.high > 0) {
    conditions.push(`${deps.high} high affected package(s) with advisories — upgrade before launch.`);
  }

  // Stage 1B §6: demonstrated code defects require resolution; unresolved
  // code-security observations require investigation. The wording keeps the
  // two apart — an unresolved observation is never reported as a confirmed
  // defect.
  if (code.criticalDefects > 0) {
    conditions.push(`${code.criticalDefects} confirmed critical code defect(s) — resolve before launch.`);
  }
  if (code.highDefects > 0) {
    conditions.push(`${code.highDefects} confirmed high code defect(s) — review before launch.`);
  }
  if (code.criticalUnresolved > 0) {
    conditions.push(`${code.criticalUnresolved} unresolved critical code observation(s) — investigate before launch.`);
  }
  if (code.highUnresolved > 0) {
    conditions.push(`${code.highUnresolved} unresolved high code observation(s) — investigation required before launch.`);
  }

  // CI maturity (I5-03 / FND-16 measured-vs-enforced): absence of a
  // committed CI configuration is MEASURED, not enforcement — the conditions
  // never claim tests/checks are or are not enforced elsewhere.
  if (ci.noPipeline) {
    conditions.push('No CI pipeline — no CI configuration is committed; automated enforcement of tests and checks on every change is not established.');
  } else if (ci.noTests) {
    conditions.push('No recognized test invocation in the inspected CI configuration — test execution in CI is not established.');
  } else if (ci.noCoverage) {
    conditions.push('Configured test invocation without a recognized coverage reference — coverage enforcement is not established.');
  }

  // Firebase App Check verifies callers are the real client (not a forged SDK).
  if (appCheckOff === true) {
    conditions.push('App Check enforcement is off — callables do not verify the client.');
  }

  // Stage 1C (C03): materially unavailable or incomplete applicable analysis
  // becomes an outstanding VERIFICATION condition. It never establishes a
  // defect and never escalates to no-go on its own — the no-go precedence
  // below is computed from the existing blockers only. Positive
  // non-applicability and disabled checks produce no conditions here.
  for (const condition of coverageConditions ?? []) {
    conditions.push(condition);
  }

  // Opt-in checks left disabled are a COVERAGE note, never an incompleteness
  // verdict: an unconfigured architectural preference (e.g. TD-019 monolithic-
  // file detection) must not make an otherwise completed assessment look
  // unfinished, and must not block or condition go-live on its own.
  /** @type {string[]} */
  const notes = [];
  if (disabledCount > 0) {
    notes.push(`${disabledCount} opt-in check(s) left disabled — the score covers configured checks only; see the Disabled Checks section of the report.`);
  }

  // Stage 1B §6: critical dependency advisories, confirmed critical defects OR
  // unresolved critical observations are launch-blocking; anything else is
  // "ship with conditions"; a clean bill is "ready to go live".
  const status =
    deps.critical > 0 || code.criticalDefects > 0 || code.criticalUnresolved > 0
      ? 'no-go'
      : conditions.length > 0
        ? 'conditional'
        : 'go';
  return { status, conditions, notes };
}
