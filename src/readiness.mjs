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
 * }} input
 * @returns {Readiness}
 */
export function computeReadiness({ deps, code, ci, appCheckOff, disabledCount }) {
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

  // CI maturity: a pipeline that runs tests and enforces coverage catches
  // regressions before they reach production.
  if (ci.noPipeline) {
    conditions.push('No CI pipeline — tests and checks are not enforced on every change.');
  } else if (ci.noTests) {
    conditions.push('CI runs no tests.');
  } else if (ci.noCoverage) {
    conditions.push('CI runs tests without a coverage gate.');
  }

  // Firebase App Check verifies callers are the real client (not a forged SDK).
  if (appCheckOff === true) {
    conditions.push('App Check enforcement is off — callables do not verify the client.');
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
