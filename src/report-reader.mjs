// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 version-aware report reader (WP0-R03, D-WP0-2).
 *
 * `peek-report.json` exists in two schema generations:
 *
 *  - v1: the preserved historical schema (`schema/peek-report.schema.json`,
 *    unchanged, byte-identical) and all archived v1 reports.
 *  - v2: the foundation-contract schema (`schema/peek-report.v2.schema.json`)
 *    with finding identities, structured evidence and authoritative execution
 *    dimensions.
 *
 * Consumers read reports through this module: `schemaVersion` selects the
 * reader path, and fields that exist only in v2 are surfaced as UNKNOWN
 * (`null` / 'unknown' / empty arrays) on v1 inputs — NEVER fabricated, NEVER
 * inferred. The reverse direction is deliberately NOT claimed: v2 output is
 * not guaranteed to validate against strict v1 external consumers (documented
 * compatibility limitation).
 */
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createValidator, loadSchema, validate } from './schema-loader.mjs';
import { UNKNOWN_EVIDENCE } from './assessment.mjs';

/** @typedef {import('./types.mjs').Report} Report */
/** @typedef {import('./assessment.mjs').Evidence} Evidence */

/** Absolute path to the preserved v1 report schema. */
export const REPORT_SCHEMA_V1_PATH = fileURLToPath(new URL('../schema/peek-report.schema.json', import.meta.url));

/** Absolute path to the v2 report schema. */
export const REPORT_SCHEMA_V2_PATH = fileURLToPath(new URL('../schema/peek-report.v2.schema.json', import.meta.url));

/**
 * The schema file for a report's declared `schemaVersion`.
 * @param {number} schemaVersion
 * @returns {string} absolute schema path.
 */
export function reportSchemaPathFor(schemaVersion) {
  switch (schemaVersion) {
    case 1:
      return REPORT_SCHEMA_V1_PATH;
    case 2:
      return REPORT_SCHEMA_V2_PATH;
    default:
      throw new Error(
        `Unsupported peek-report schemaVersion ${schemaVersion} — this engine reads schema v1 (historical) and v2 (current).`,
      );
  }
}

/**
 * Surface v2-only fields on a finding read from a v1 report as UNKNOWN —
 * explicitly absent, never fabricated (WP0-R03).
 * @param {import('./types.mjs').Finding} finding
 * @returns {import('./types.mjs').Finding}
 */
function normalizeFindingForConsumers(finding) {
  finding.observationId = finding.observationId ?? null;
  finding.observationIds = finding.observationIds ?? null;
  finding.fingerprint = finding.fingerprint ?? null;
  finding.findingIdentity = finding.findingIdentity ?? null;
  if (finding.assessment && !finding.assessment.evidence) {
    finding.assessment.evidence = /** @type {Evidence} */ ({ ...UNKNOWN_EVIDENCE });
  }
  // WP0-F04: pre-contract assessments carry no confirmation level — surface
  // as UNKNOWN, never fabricated as defect confirmation.
  if (finding.assessment && !finding.assessment.confirmation) {
    finding.assessment.confirmation = 'unknown';
  }
  return finding;
}

/**
 * Surface v2-only execution fields on a v1 provider-execution record as
 * UNKNOWN (declaredStatus falls back to the persisted status; completeness
 * and semantic context are 'unknown', never inferred from success).
 * @param {import('./assessment.mjs').ProviderExecution} execution
 * @returns {import('./assessment.mjs').ProviderExecution}
 */
function normalizeExecutionForConsumers(execution) {
  execution.declaredStatus = execution.declaredStatus ?? execution.status;
  execution.completeness = execution.completeness ?? 'unknown';
  execution.semanticContext = execution.semanticContext ?? 'unknown';
  execution.effectiveIdentity = execution.effectiveIdentity ?? { binary: null, version: null, provenance: 'unknown' };
  execution.normalizationNote = execution.normalizationNote ?? null;
  // WP1-B Option B req 7: `executionEvidence` passes through untouched when
  // present and is NEVER fabricated when absent — historical reports keep
  // their exact evidence state.
  return execution;
}

/**
 * Normalize a parsed report for version-aware consumers: v2-only fields on a
 * v1 report become explicit unknowns; v2 reports pass through unchanged.
 * @param {Report} report
 * @param {number} schemaVersion
 * @returns {Report}
 */
export function normalizeForConsumers(report, schemaVersion) {
  for (const finding of report.findings ?? []) normalizeFindingForConsumers(finding);
  for (const execution of report.providerExecution ?? []) normalizeExecutionForConsumers(execution);
  report.schemaVersion = schemaVersion;
  return report;
}

/**
 * Read + validate + normalize a `peek-report.json` from disk. The version is
 * dispatched on the report's own `schemaVersion`, and the report must
 * validate against ITS OWN preserved schema (v1 archives against v1, v2
 * reports against v2).
 * @param {string} reportPath — absolute path to `peek-report.json`.
 * @param {{ validate?: boolean }} [options] - set `validate: false` to skip
 *   schema validation (plain parse + normalization only).
 * @returns {Promise<Report>}
 */
export async function readReportFile(reportPath, options = {}) {
  const raw = await readFile(reportPath, 'utf8');
  const report = /** @type {Report} */ (JSON.parse(raw));
  const schemaVersion = typeof report.schemaVersion === 'number' ? report.schemaVersion : NaN;
  const schemaPath = reportSchemaPathFor(schemaVersion);

  if (options.validate !== false) {
    const errors = validate(createValidator(), await loadSchema(schemaPath), report);
    if (errors.length > 0) {
      throw new Error(
        `peek-report.json (schema v${schemaVersion}) failed validation against ${schemaPath}:\n  - ${errors.join('\n  - ')}`,
      );
    }
  }

  return normalizeForConsumers(report, schemaVersion);
}
