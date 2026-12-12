// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview A0 shared contracts — the finding assessment layer.
 *
 * Phase B backlog §1.1: one assessed finding feeds all developer-facing
 * artifacts. This module defines the contracts between what a provider
 * OBSERVES, what the engine ASSESSES it to mean, and what a coding agent
 * should DO about it.
 *
 * First-iteration scope (interfaces, not full classifiers):
 *   - disposition is derived from signals the engine already has
 *     (`advisory`, `inTests`); 'suspected'/'hardening'/'suppressed' become
 *     first-class in A3.
 *   - unknown context stays explicitly unknown (confidence 'unknown').
 *   - every disposition carries a `rationale` — suppression without a
 *     recorded reason is forbidden by contract.
 */
import { isAbsolute, join } from 'node:path';
import { readLine } from './secretClassify.mjs';
import { severityRank } from './scoring.mjs';

/** @typedef {import('./types.mjs').Finding} Finding */

/** @typedef {'confirmed' | 'suspected' | 'hardening' | 'informational' | 'unsupported' | 'suppressed'} Disposition */
/** @typedef {'fix' | 'investigate' | 'harden' | 'review' | 'none'} RemediationMode */
/** @typedef {'high' | 'medium' | 'low' | 'unknown'} Confidence */
/** @typedef {'production' | 'test' | 'build' | 'tooling' | 'unknown'} ArtifactRole */

/**
 * The assessment attached to every finding (additive to the public report
 * schema — `peek-report.schema.json` defines it as optional).
 * @typedef {Object} Assessment
 * @property {Disposition} disposition — what the finding means.
 * @property {RemediationMode} mode — what a coding agent should do about it.
 * @property {Confidence} confidence — how sure the assessment is.
 * @property {ArtifactRole} artifactRole — where the finding lives.
 * @property {string} rationale — WHY this disposition was chosen (recorded
 *   reason; mandatory — suppression without a reason is forbidden).
 */

/**
 * Disposition → remediation-mode mapping (Phase B §1.1). Not one-to-one with
 * disposition: a confirmed vulnerability may still need `investigate` before a
 * safe fix strategy exists (A1 falls back conservatively).
 * @type {Record<Disposition, RemediationMode>}
 */
export const DEFAULT_MODE_FOR_DISPOSITION = Object.freeze({
  confirmed: 'fix',
  suspected: 'investigate',
  hardening: 'harden',
  informational: 'none',
  unsupported: 'review',
  suppressed: 'none',
});

/**
 * First-iteration disposition: informational findings are the ones the engine
 * already classifies as advisory; everything else the provider pattern-verified
 * is treated as confirmed. A3 will add suspected/hardening/suppressed.
 * @param {Finding} finding
 * @returns {Assessment}
 */
export function assessFinding(finding) {
  if (finding.advisory === true) {
    return {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: finding.inTests === true ? 'test' : 'production',
      rationale: 'Provider observation, classified advisory by engine policy — reported, not scored.',
    };
  }

  const artifactRole = finding.inTests === true ? 'test' : 'production';

  // A3 uncertainty contract (ChatGPT review §6.1): a credential-like value in
  // a TEST fixture has unverified validity and context-dependent exposure.
  // The observation is retained and reported — but the disposition is
  // SUSPECTED with investigate mode, never a confirmed critical exposure.
  if (
    finding.inTests === true &&
    finding.source.provider === 'gitleaks' &&
    finding.teardownId === 'TD-016'
  ) {
    return {
      disposition: 'suspected',
      mode: 'investigate',
      confidence: 'medium',
      artifactRole,
      rationale: 'Credential-like value in a test fixture — validity and exposure context unverified. Establish whether it is a real credential before any rotation.',
    };
  }

  // Teardown findings are catalog-backed (curated pattern + editorial facts);
  // hygiene findings are provider heuristics; dependency findings are
  // advisory-database backed.
  const confidence = finding.kind === 'teardown' ? 'high' : finding.kind === 'dependency' ? 'high' : 'medium';

  // Dependency deployment roles are NOT established (REG-021 deferral): an
  // advisory match confirms the component is affected, not that it is
  // production-deployed or reachable — the role stays UNKNOWN, never assumed.
  const dependencyRole = finding.kind === 'dependency' ? 'unknown' : artifactRole;

  return {
    disposition: 'confirmed',
    mode: DEFAULT_MODE_FOR_DISPOSITION.confirmed,
    confidence,
    artifactRole: dependencyRole,
    rationale:
      finding.kind === 'dependency'
        ? 'Advisory-database match for an installed component. Deployment role (production/build/test/tooling) and reachability are NOT established — recorded as unknown.'
        : finding.kind === 'teardown'
          ? 'Curated teardown rule matched the pattern at the reported location.'
          : 'Provider rule matched the pattern at the reported location.',
  };
}

/**
 * Attach an assessment to every finding (mutates a fresh copy — callers pass
 * the sorted array before it is embedded in the report).
 * @param {Finding[]} findings
 * @returns {Finding[]} the same array (assessments attached in place).
 */
export function assessFindings(findings) {
  for (const finding of findings) {
    if (!finding.assessment) {
      finding.assessment = assessFinding(finding);
    }
  }
  return findings;
}

/**
 * A3 source-level context refinement (REG-009/REG-027, ChatGPT review §6.2):
 * evidence-based recognition of abstraction boundaries the rule layer cannot
 * see.
 *
 * A TD-008 query executed through a `.DB()` transaction accessor
 * (`tx.DB().Exec(...)`) runs inside a transaction wrapper whose scope
 * enforcement the engine cannot verify. The finding stays REPORTED, but the
 * disposition becomes 'unsupported' with review mode — the engine must not
 * assert a confirmed critical vulnerability it cannot establish. This is NOT
 * a type-name suppression: the `.DB()` accessor idiom is the observable
 * abstraction-boundary marker in the source itself.
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {Finding} the same finding, assessment refined in place.
 */
export function applySourceContext(finding, repoRoot) {
  if (finding.teardownId !== 'TD-008' || finding.line == null || finding.assessment) return finding;
  const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
  const lineText = readLine(abs, finding.line);
  if (!/\.DB\(\)\.(?:Query|QueryRow|Exec|Where)\b/.test(lineText)) return finding;
  finding.assessment = {
    disposition: 'unsupported',
    mode: 'review',
    confidence: 'medium',
    artifactRole: 'production',
    rationale: "Tenant isolation could not be established at this location: the query executes through an unsupported transaction abstraction (a `.DB()` accessor on a transaction wrapper). Review the transaction's scope enforcement manually.",
  };
  return finding;
}

/**
 * A3 Docker parser-compatibility context (REG-022/REG-024, ChatGPT response2
 * §4.4): `ADD --checksum=sha256:…` is integrity-verified by Docker itself, but
 * neither provider can see that control:
 *
 *   - hadolint's parser does not know the `--checksum` flag and reports
 *     DL1000 "invalid flag" — a compatibility limitation, not a defect;
 *   - checkov flags CKV_DOCKER_4 (COPY instead of ADD), and a naive
 *     ADD→COPY rewrite would SILENTLY REMOVE the digest verification, because
 *     COPY does not support `--checksum`.
 *
 * Both observations are assessed informational with REVIEW mode and an
 * explicit preservation rationale: the finding stays visible, never becomes a
 * mandatory rewrite, and any modification must keep the digest verification.
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {Finding} the same finding, assessment refined in place.
 */
export function applyDockerContext(finding, repoRoot) {
  if (finding.kind !== 'hygiene' || finding.assessment) return finding;
  const provider = finding.source.provider;
  const ruleId = finding.source.ruleId ?? '';
  const checksumConflict =
    (provider === 'checkov' && ruleId === 'CKV_DOCKER_4') ||
    (provider === 'hadolint' && ruleId === 'DL1000');
  if (!checksumConflict || finding.line == null) return finding;
  const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
  const lineText = readLine(abs, finding.line);
  const mentionsChecksum = /--checksum/i.test(lineText) || /--checksum/i.test(finding.message ?? '');
  if (!mentionsChecksum) return finding;
  finding.assessment = {
    disposition: 'informational',
    mode: 'review',
    confidence: 'high',
    artifactRole: 'build',
    rationale: 'Parser-compatibility limitation: this instruction uses `ADD --checksum` (Docker-verified digest). The provider cannot see that control — do not rewrite to COPY, which drops the checksum; preserve the digest verification if you modify this line.',
  };
  return finding;
}

/**
 * Provider execution status — the A0 telemetry contract (Phase B A5/B-08).
 * Distinguishes successful zero-match runs from partial runs and failures.
 * @typedef {'completed-with-findings' | 'completed-without-findings' | 'partially-completed' | 'excluded-by-scope' | 'not-applicable' | 'missing-prerequisite' | 'failed' | 'unsupported'} ExecutionStatus
 */

/**
 * One provider's execution record. Measurements the provider does not expose
 * are recorded as `null` (unknown) — NEVER invented as zero (B-08).
 * @typedef {Object} ProviderExecution
 * @property {string} provider — provider id.
 * @property {ExecutionStatus} status
 * @property {number} matches — findings emitted (0 is meaningful only for
 *   completed runs).
 * @property {number | null} eligibleFiles — unknown until A5.
 * @property {number | null} analyzedFiles — unknown until A5.
 * @property {number | null} skippedFiles — unknown until A5.
 * @property {number | null} executedRules — unknown until A5.
 * @property {string[]} limitations — machine-readable limitation notes.
 */

/**
 * Build a provider execution record.
 * @param {string} provider
 * @param {ExecutionStatus} status
 * @param {{ matches?: number; limitations?: string[]; counts?: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null; executedRules?: number | null } }} [options]
 * @returns {ProviderExecution}
 */
export function executionRecord(provider, status, options = {}) {
  return {
    provider,
    status,
    matches: options.matches ?? 0,
    eligibleFiles: options.counts?.eligibleFiles ?? null,
    analyzedFiles: options.counts?.analyzedFiles ?? null,
    skippedFiles: options.counts?.skippedFiles ?? null,
    executedRules: options.counts?.executedRules ?? null,
    limitations: options.limitations ?? [],
  };
}

/**
 * Severity-ordered disposition precedence for grouping (A1 uses the assessed
 * findings; higher severity assessment wins the group's severity).
 * @param {Disposition} disposition
 * @returns {number} rank (higher = worse).
 */
export function dispositionRank(disposition) {
  const order = /** @type {Record<Disposition, number>} */ ({
    confirmed: 4,
    suspected: 3,
    hardening: 2,
    informational: 1,
    unsupported: 1,
    suppressed: 0,
  });
  return order[disposition];
}

// Re-exported for consumers that group by severity rank without importing scoring.
export { severityRank };
