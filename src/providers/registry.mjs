// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Provider registry — the pluggable analysis pipeline.
 *
 * Every analysis capability is a Provider emitting findings in the shared
 * `peek-report.json` shape. Two gates per provider (design doc §5.7):
 *   - `available()`  — binary installed? Missing → skipped, never a failure.
 *   - `applicable()` — does it fit this app's facets/languages?
 */
/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').SkipRecord} SkipRecord */
/** @typedef {import('../types.mjs').ProviderExecution} ProviderExecution */

import { paint } from '../color.mjs';
import { executionRecord, normalizeExecution } from '../assessment.mjs';

/**
 * Run every registered provider that is both installed and applicable.
 * @param {Provider[]} providers
 * @param {ScanConfig} config
 * @param {RunContext} ctx
 * @returns {Promise<{ findings: Finding[]; skipped: SkipRecord[]; executions: ProviderExecution[] }>}
 */
export async function runProviders(providers, config, ctx) {
  /** @type {Finding[]} */
  const findings = [];
  /** @type {SkipRecord[]} */
  const skipped = [];
  /** @type {ProviderExecution[]} */
  const executions = [];

  for (const provider of providers) {
    ctx.log(paint('36', `▸ ${provider.name} …`));

    if (!(await provider.available())) {
      skipped.push({
        id: provider.id,
        reason: 'not-installed',
        detail: `${provider.name} is not installed; install it to enable this check.`,
      });
      executions.push(executionRecord(provider.id, 'missing-prerequisite'));
      ctx.log(paint('90', '  skipped (not installed)'));
      continue;
    }

    if (!provider.applicable(config, ctx)) {
      skipped.push({
        id: provider.id,
        reason: 'not-applicable',
        detail: `${provider.name} does not apply to this app.`,
      });
      executions.push(executionRecord(provider.id, 'not-applicable'));
      ctx.log(paint('90', '  skipped (not applicable)'));
      continue;
    }

    try {
      const result = await provider.run(config, ctx);
      // Providers may return a bare findings array (legacy) or a record with
      // counts for the A5 execution telemetry. A record may also DECLARE a
      // non-completed execution status (missing prerequisite, unsupported
      // context, partial analysis) or execution DIMENSIONS (completeness,
      // semantic context, effective analyzer identity — WP0-R05): the registry
      // must honor them — a provider that did not execute must never be
      // recorded as completing with zero findings (REG-006/023), and a
      // contradictory declaration (completed-* with truncated output) is
      // normalized into an unambiguous effective state by `normalizeExecution`
      // (WP0-A02).
      const record = Array.isArray(result) ? null : /** @type {{ findings?: Finding[]; status?: import('../assessment.mjs').ProviderExecution['status']; reason?: string; limitations?: string[]; counts?: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null; executedRules?: number | null }; completeness?: import('../assessment.mjs').OutputCompleteness; semanticContext?: import('../assessment.mjs').SemanticContext; effectiveIdentity?: import('../assessment.mjs').EffectiveIdentity; executionEvidence?: import('../assessment.mjs').ExecutionEvidence | null }} */ (/** @type {unknown} */ (result));
      const found = Array.isArray(result) ? result : (record?.findings ?? []);
      const counts = record?.counts ?? null;
      findings.push(...found);

      const declared = record?.status;
      if (declared && declared !== 'completed-with-findings' && declared !== 'completed-without-findings') {
        /** @type {string[]} */
        const limitations = [];
        if (typeof record?.reason === 'string' && record.reason.length > 0) {
          limitations.push(record.reason);
        }
        for (const item of record?.limitations ?? []) {
          if (typeof item === 'string' && item.length > 0) limitations.push(item);
        }
        if (declared === 'not-applicable' || declared === 'missing-prerequisite' || declared === 'unsupported') {
          skipped.push({
            id: provider.id,
            reason: declared,
            detail: record?.reason ?? `${provider.name} did not execute (${declared}).`,
          });
        }
        executions.push(
          normalizeExecution(
            executionRecord(provider.id, declared, {
              matches: found.length,
              counts: counts ?? undefined,
              limitations,
              completeness: record?.completeness,
              semanticContext: record?.semanticContext,
              effectiveIdentity: record?.effectiveIdentity,
              executionEvidence: record?.executionEvidence,
            }),
          ),
        );
        ctx.log(paint('90', `  ${declared}${limitations.length > 0 ? ` — ${limitations[0]}` : ''}`));
        continue;
      }

      executions.push(
        normalizeExecution(
          executionRecord(provider.id, found.length > 0 ? 'completed-with-findings' : 'completed-without-findings', {
            matches: found.length,
            counts: counts ?? undefined,
            limitations: declaredLimitations(record),
            completeness: record?.completeness,
            semanticContext: record?.semanticContext,
            effectiveIdentity: record?.effectiveIdentity,
            executionEvidence: record?.executionEvidence,
          }),
        ),
      );
      // Positive counts stand out (yellow); zero is calm (dim).
      ctx.log(paint(found.length > 0 ? '33' : '90', `  ${found.length} finding(s)`));
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      skipped.push({ id: provider.id, reason: 'error', detail: message });
      executions.push(normalizeExecution(executionRecord(provider.id, 'failed', { limitations: [message] })));
      ctx.log(paint('31', `  error: ${message}`));
    }
  }

  return { findings, skipped, executions };
}

/**
 * Declared limitations from a provider result record (WP0-F05): preserved
 * across BOTH completed and non-completed execution paths — meaningful
 * semantic-context limitations survive into the persisted execution record.
 * @param {{ reason?: string; limitations?: string[] } | null} record
 * @returns {string[] | undefined} normalized limitation notes (undefined when none).
 */
function declaredLimitations(record) {
  if (!record) return undefined;
  /** @type {string[]} */
  const limitations = [];
  if (typeof record.reason === 'string' && record.reason.length > 0) {
    limitations.push(record.reason);
  }
  for (const item of record.limitations ?? []) {
    if (typeof item === 'string' && item.length > 0) limitations.push(item);
  }
  return limitations.length > 0 ? limitations : undefined;
}
