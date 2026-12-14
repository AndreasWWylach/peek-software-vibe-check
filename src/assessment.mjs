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
 *
 * WP0-F04 confirmation semantics: the disposition contract keeps its
 * established meaning — `confirmed` means the finding's disposition-class
 * claim (the defect class the provider verified for THIS code) is confirmed,
 * and the recorded `evidence.proposition` scopes EXACTLY which claim was
 * established. The contract distinguishes two levels:
 *   - proposition-scoped confirmation: `pattern-matched` / `component-affected`
 *     — establishes the observation's bounded claim, never exposure,
 *     exploitability, authorization failure, deployment or reachability
 *     (those limitations are recorded in the evidence);
 *   - defect-level confirmation: a stronger proposition (e.g.
 *     `defect-demonstrated`) requires the `application-evidence` origin —
 *     direct application-level supporting evidence, which pattern matching
 *     alone cannot supply.
 * Today's pipeline derives only the bounded propositions, so no disposition,
 * scoring, readiness or remediation semantics change. Establishing
 * application-level evidence and refining propositions remains the owning
 * packages' work (WP3…); WP0 does not resolve historical cohorts.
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
 * WP0 evidence contract (WP0-R04 / WP0-A03): where the evidence came from.
 * `unknown` is reserved for records that predate the evidence contract — a
 * missing origin must remain unknown, never fabricated. `application-evidence`
 * denotes direct application-level supporting evidence (WP0-F04: the only
 * origin that can justify defect-level confirmation of a stronger
 * proposition; assigning it is WP3 refinement work, not WP0).
 * @typedef {'pattern-match' | 'catalog' | 'advisory-database' | 'heuristic' | 'corroboration' | 'application-evidence' | 'unknown'} EvidenceOrigin
 */

/**
 * Three-value trust-boundary state — no ambiguous booleans: a boundary is
 * explicitly established, inferred, or unknown (WP0-R04).
 * @typedef {'established' | 'inferred' | 'unknown'} TrustBoundaryState
 */

/**
 * Structured evidence attached to every assessment (WP0-R04). Confidence and
 * disposition derive from EVIDENCE — never from hedged wording in the
 * diagnostic message or from the provider's name.
 * @typedef {Object} Evidence
 * @property {EvidenceOrigin} origin — where the evidence came from.
 * @property {string} proposition — the specific claim the evidence supports
 *   (e.g. `pattern-matched`, `component-affected`) — never a stronger claim
 *   than the observations establish.
 * @property {TrustBoundaryState} trustBoundary — established / inferred /
 *   unknown; never silently conflated.
 * @property {string[]} limitations — what this evidence cannot establish.
 */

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
 * @property {Evidence} [evidence] - structured evidence record (WP0-R04);
 *   absent only on reports predating the evidence contract — readers must
 *   surface it as UNKNOWN, never fabricated.
 */

/**
 * The unknown-evidence placeholder for historical records: every field is
 * explicitly unknown. Shared, frozen — never mutated.
 * @type {Readonly<Evidence>}
 */
export const UNKNOWN_EVIDENCE = Object.freeze({
  origin: 'unknown',
  proposition: 'unknown',
  trustBoundary: 'unknown',
  limitations: [],
});

/**
 * WP0-A03 / WP0-F04 proposition-aware confirmation contract: does the
 * available evidence justify the `confirmed` disposition FOR THE PROPOSITION
 * IT SUPPORTS?
 *
 * Confirmation is proposition-specific. Distinguish:
 * - Confirming an OBSERVATION (the pattern/component proposition actually
 *   established) from confirming the DEFECT asserted by stronger claims
 *   (exposure, exploitability, authorization failure, deployment,
 *   reachability, production relevance).
 * - `pattern-match` evidence confirms the bounded proposition
 *   `pattern-matched` — it never automatically confirms a stronger one.
 * - `advisory-database` evidence confirms the bounded proposition
 *   `component-affected` — it never establishes deployment, reachability or
 *   exploitability.
 * - HEURISTIC, CATALOG and CORROBORATION origins never confirm alone;
 *   corroboration supports the proposition actually established by the
 *   contributing observations, never a stronger one.
 * - `application-evidence` — direct application-level supporting evidence —
 *   may confirm the proposition it actually establishes, including
 *   defect-level propositions (WP0-F04).
 * - `unknown` (missing historical evidence) never confirms.
 *
 * Confirming a stronger proposition requires application-level supporting
 * evidence beyond these origins; establishing such evidence is the owning
 * packages' work (WP3…), not WP0.
 *
 * @param {Evidence} evidence
 * @returns {boolean} true when `confirmed` is justified for this proposition.
 */
export function canConfirm(evidence) {
  switch (evidence.origin) {
    case 'pattern-match':
      return evidence.proposition === 'pattern-matched';
    case 'advisory-database':
      return evidence.proposition === 'component-affected';
    case 'application-evidence':
      return true;
    case 'heuristic':
    case 'catalog':
    case 'corroboration':
    case 'unknown':
    default:
      return false;
  }
}

/**
 * The transition-rule explanation for a confirmation decision (used by the
 * contract fixtures and the recorded rationale).
 * @param {Evidence} evidence
 * @returns {string}
 */
export function confirmationRule(evidence) {
  switch (evidence.origin) {
    case 'pattern-match':
      return evidence.proposition === 'pattern-matched'
        ? 'Application-level pattern match: a provider matched the pattern in this code — confirms the pattern proposition, not exposure or exploitability.'
        : `Pattern-match evidence supports the proposition '${evidence.proposition}' — pattern matching alone does not justify confirming a proposition stronger than 'pattern-matched'.`;
    case 'advisory-database':
      return evidence.proposition === 'component-affected'
        ? 'Advisory-database match for an installed component — confirms the component is affected, not that it is deployed or reachable.'
        : `Advisory evidence supports the proposition '${evidence.proposition}' — advisory data alone does not justify confirming deployment, reachability or exploitability.`;
    case 'heuristic':
      return 'Heuristic inference without application-level supporting evidence — cannot reach confirmed.';
    case 'catalog':
      return 'Catalog knowledge is not evidence that this application exhibits the defect — cannot reach confirmed.';
    case 'corroboration':
      return 'Cross-tool agreement supports the proposition established by the contributing observations — it does not establish a stronger proposition.';
    case 'application-evidence':
      return `Application-level supporting evidence establishes the proposition '${evidence.proposition}' — the defect-level claim is confirmed by direct application evidence.`;
    default:
      return 'Evidence origin unknown (predates the evidence contract) — cannot reach confirmed.';
  }
}

/**
 * The single production disposition decision for evidence-gated findings:
 * `confirmed` only when `canConfirm(evidence)` holds for the proposition the
 * evidence actually supports; otherwise `suspected` with `investigate` mode
 * and a rationale that records the transition rule (WP0-F04: the confirmation
 * contract is part of the assessment DECISION PATH, not an isolated helper).
 *
 * @param {Evidence} evidence
 * @param {{ artifactRole: ArtifactRole; confidence: Confidence; confirmedRationale: string }} options —
 *   the assessment fields to use when confirmation is justified.
 * @returns {Assessment}
 */
export function resolveDisposition(evidence, options) {
  if (canConfirm(evidence)) {
    return {
      disposition: 'confirmed',
      mode: DEFAULT_MODE_FOR_DISPOSITION.confirmed,
      confidence: options.confidence,
      artifactRole: options.artifactRole,
      rationale: options.confirmedRationale,
      evidence,
    };
  }
  return {
    disposition: 'suspected',
    mode: 'investigate',
    confidence: options.confidence === 'high' ? 'medium' : options.confidence,
    artifactRole: options.artifactRole,
    rationale: `Evidence (origin ${evidence.origin}, proposition ${evidence.proposition}) does not justify confirmation — ${confirmationRule(evidence)}`,
    evidence,
  };
}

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
  const artifactRole = finding.inTests === true ? 'test' : 'production';
  const evidence = evidenceFor(finding, artifactRole);

  if (finding.advisory === true) {
    return {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole,
      rationale: 'Provider observation, classified advisory by engine policy — reported, not scored.',
      evidence,
    };
  }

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
      evidence,
    };
  }

  // WP0-A03: heuristic-only evidence cannot confirm a defect. The tests
  // provider's signals are engine heuristics (absence of RECOGNIZED
  // verification, not application-level evidence of a defect) — they stay
  // reported and scored, but are SUSPECTED with investigate mode until
  // supporting evidence exists.
  if (
    finding.source.provider === 'tests' &&
    (finding.teardownId === 'TD-017' || finding.source.ruleId === 'no-tests')
  ) {
    return {
      disposition: 'suspected',
      mode: 'investigate',
      confidence: 'medium',
      artifactRole,
      rationale:
        finding.source.ruleId === 'no-tests'
          ? 'Heuristic inference from absence: no test files were found under the scanned targets. Reported and scored, but the absence of recognized tests is not application-level evidence of a defect — investigate before treating it as a confirmed finding.'
          : 'Heuristic inference: no RECOGNIZED assertion pattern was found in this test file. The file may genuinely verify nothing, or it may use a verification pattern the heuristic does not know. Reported and scored, but investigated rather than confirmed.',
      evidence,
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

  // WP0-F04: the proposition-aware confirmation contract governs the general
  // confirmed fallback through the SAME production decision path. Today's
  // derived evidence propositions are bounded (`pattern-matched` /
  // `component-affected`), so they remain confirmable — legacy behavior is
  // preserved; the contract rejects stronger propositions should any arise.
  return resolveDisposition(evidence, {
    artifactRole: dependencyRole,
    confidence,
    confirmedRationale:
      finding.kind === 'dependency'
        ? 'Advisory-database match for an installed component. Deployment role (production/build/test/tooling) and reachability are NOT established — recorded as unknown.'
        : finding.kind === 'teardown'
          ? 'Curated teardown rule matched the pattern at the reported location.'
          : 'Provider rule matched the pattern at the reported location.',
  });
}

/**
 * Derive the structured evidence record for a finding (WP0-R04). The origin
 * and proposition record exactly what the available evidence establishes:
 *
 * - `teardown` matches are application-level pattern matches (`pattern-match`)
 *   with the bounded proposition `pattern-matched` — catalog facts accompany
 *   but are not themselves evidence of occurrence.
 * - `dependency` matches are advisory-database evidence with the bounded
 *   proposition `component-affected` (never deployment/reachability).
 * - `hygiene` provider matches are application-level pattern matches too.
 * - The tests provider's absence-based signals are engine heuristics.
 *
 * @param {Finding} finding
 * @param {ArtifactRole} artifactRole
 * @returns {Evidence}
 */
export function evidenceFor(finding, artifactRole) {
  const isTestsHeuristic =
    finding.source.provider === 'tests' &&
    (finding.teardownId === 'TD-017' || finding.source.ruleId === 'no-tests');
  if (isTestsHeuristic) {
    return {
      origin: 'heuristic',
      proposition: 'verification-absent',
      trustBoundary: 'unknown',
      limitations: [
        'Absence of RECOGNIZED verification is not proof the artifact verifies nothing — unrecognized patterns remain possible.',
      ],
    };
  }
  switch (finding.kind) {
    case 'dependency':
      return {
        origin: 'advisory-database',
        proposition: 'component-affected',
        trustBoundary: 'unknown',
        limitations: [
          'Advisory evidence establishes the affected component, NOT deployment role, reachability or exploitability.',
        ],
      };
    case 'teardown':
      return {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [
          'A pattern match establishes that the pattern occurs in this code — it does not by itself establish exposure, exploitability, authorization failure or production relevance.',
        ],
      };
    case 'hygiene':
    default:
      return {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [
          'A provider rule matched this location — the match is evidence of the pattern, not of downstream runtime consequences.',
        ],
      };
  }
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
    evidence: {
      origin: 'pattern-match',
      proposition: 'pattern-matched',
      trustBoundary: 'unknown',
      limitations: [
        'The query executes through an unsupported transaction abstraction — its tenant-scope enforcement is not statically verifiable by this engine.',
      ],
    },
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
    evidence: {
      origin: 'pattern-match',
      proposition: 'pattern-matched',
      trustBoundary: 'unknown',
      limitations: [
        'The provider parser cannot see the `--checksum` integrity control — the match is a parser-compatibility limitation, not evidence of a missing control.',
      ],
    },
  };
  return finding;
}

/**
 * Provider execution status — the A0 telemetry contract (Phase B A5/B-08).
 * Distinguishes successful zero-match runs from partial runs and failures.
 * @typedef {'completed-with-findings' | 'completed-without-findings' | 'partially-completed' | 'excluded-by-scope' | 'not-applicable' | 'missing-prerequisite' | 'failed' | 'unsupported'} ExecutionStatus
 */

/**
 * Output completeness — is the returned diagnostic population complete?
 * (WP0-R05/WP0-A02: independent from semantic context; `unsupported-context`
 * is deliberately NOT a completeness value.)
 * @typedef {'complete' | 'partial' | 'truncated' | 'unknown'} OutputCompleteness
 */

/**
 * Semantic-context adequacy — did the analyzer operate with the necessary
 * framework/project model? Independent from output completeness: a complete
 * diagnostic population does NOT establish adequate semantic context.
 * @typedef {'adequate' | 'incomplete' | 'unknown'} SemanticContext
 */

/**
 * Effective analyzer identity — which analyzer actually executed, and how
 * that identity was established (WP0-R05).
 * @typedef {Object} EffectiveIdentity
 * @property {string | null} binary — resolved binary path (null when unknown).
 * @property {string | null} version — effective analyzer version (null when unknown).
 * @property {'path' | 'project-local' | 'declared' | 'unknown'} provenance —
 *   how the identity was established: resolved from PATH, a project-local
 *   binary, the analyzer's own declaration, or not established.
 */

/**
 * One provider's execution record (WP0-R05/WP0-A02). `status` is the
 * AUTHORITATIVE effective execution status after normalization;
 * `declaredStatus` preserves the provider's original declaration for
 * provenance. Measurements the provider does not expose are recorded as
 * `null`/`unknown` — NEVER invented as zero or complete (B-08).
 * @typedef {Object} ProviderExecution
 * @property {string} provider — provider id.
 * @property {ExecutionStatus} status — authoritative effective status.
 * @property {ExecutionStatus} declaredStatus — the provider's original
 *   declaration (provenance; equal to `status` unless a contradiction was
 *   normalized).
 * @property {number} matches — findings emitted (0 is meaningful only for
 *   completed runs).
 * @property {number | null} eligibleFiles — unknown until A5.
 * @property {number | null} analyzedFiles — unknown until A5.
 * @property {number | null} skippedFiles — unknown until A5.
 * @property {number | null} executedRules — unknown until A5.
 * @property {string[]} limitations — machine-readable limitation notes.
 * @property {OutputCompleteness} completeness — output completeness
 *   (independent from semantic context; `unknown` until providers declare it — WP1).
 * @property {SemanticContext} semanticContext — semantic-context adequacy
 *   (independent from completeness).
 * @property {EffectiveIdentity} effectiveIdentity — effective analyzer
 *   identity + provenance.
 * @property {string | null} normalizationNote — recorded when a
 *   contradictory declaration was normalized into the effective state.
 */

/**
 * Build a provider execution record (the DECLARED state — `status` is the
 * provider's own declaration; normalization happens in `normalizeExecution`).
 * @param {string} provider
 * @param {ExecutionStatus} status
 * @param {{ matches?: number; limitations?: string[]; counts?: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null; executedRules?: number | null }; completeness?: OutputCompleteness; semanticContext?: SemanticContext; effectiveIdentity?: EffectiveIdentity }} [options]
 * @returns {ProviderExecution}
 */
export function executionRecord(provider, status, options = {}) {
  return {
    provider,
    status,
    declaredStatus: status,
    matches: options.matches ?? 0,
    eligibleFiles: options.counts?.eligibleFiles ?? null,
    analyzedFiles: options.counts?.analyzedFiles ?? null,
    skippedFiles: options.counts?.skippedFiles ?? null,
    executedRules: options.counts?.executedRules ?? null,
    limitations: options.limitations ?? [],
    completeness: options.completeness ?? 'unknown',
    semanticContext: options.semanticContext ?? 'unknown',
    effectiveIdentity: options.effectiveIdentity ?? { binary: null, version: null, provenance: 'unknown' },
    normalizationNote: null,
  };
}

/**
 * WP0-A02 execution normalization: derive the AUTHORITATIVE effective status
 * from the provider's declaration + declared dimensions, while preserving the
 * original declaration for provenance.
 *
 * Invariants (contract fixtures, not provider behavior changes):
 * - A `completed-*` declaration with `truncated` or `partial` output becomes
 *   `partially-completed` — a truncated analysis must never masquerade as a
 *   complete one. The contradiction is RECORDED in `normalizationNote`, never
 *   merely annotated away.
 * - Unknown dimensions stay unknown: a successful process does NOT imply
 *   complete output or adequate semantic context.
 * - Completeness and semantic context are independent: neither is derived
 *   from the other.
 *
 * @param {ProviderExecution} record
 * @returns {ProviderExecution} the normalized record (authoritative `status`).
 */
export function normalizeExecution(record) {
  const declared = record.declaredStatus ?? record.status;
  const completeness = record.completeness ?? 'unknown';
  const semanticContext = record.semanticContext ?? 'unknown';
  let status = record.status;
  let note = record.normalizationNote ?? null;

  if (
    (declared === 'completed-with-findings' || declared === 'completed-without-findings') &&
    (completeness === 'truncated' || completeness === 'partial')
  ) {
    status = 'partially-completed';
    note =
      `Contradictory execution declaration normalized: provider declared '${declared}' but output completeness is '${completeness}' ` +
      `— the diagnostic population is incomplete, so the effective status is 'partially-completed'. Original declaration preserved in declaredStatus.`;
  }

  return {
    ...record,
    status,
    declaredStatus: declared,
    completeness,
    semanticContext,
    effectiveIdentity: record.effectiveIdentity ?? { binary: null, version: null, provenance: 'unknown' },
    normalizationNote: note,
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
