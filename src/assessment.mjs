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
 * WP0-F04 confirmation semantics (final): every assessment carries a
 * machine-readable `confirmation` level — `observation` | `defect` |
 * `transitional` | `unknown` — never interchangeable, never inferred from
 * rationale strings or provider names:
 *   - `observation`: the assessment confirms only that the observation
 *     occurred (bounded evidence proposition); no defect claim.
 *   - `defect`: the assessment confirms an application defect — the asserted
 *     defect proposition is supported by direct application-level evidence
 *     (`application-evidence` origin + a known defect proposition).
 *   - `transitional`: LEGACY assessment behavior preserved for operational
 *     compatibility (e.g. the historical `confirmed` + `fix` on a pattern
 *     match) — explicitly NOT evidence-supported defect confirmation;
 *     WP3 establishes application evidence, WP5/WP6 adopt the authoritative
 *     assessment.
 *   - `unknown`: records predating the evidence contract.
 * Today's pipeline produces bounded propositions, so no disposition, scoring,
 * readiness or remediation semantics change — the transitional label makes
 * the legacy status explicit until the owning packages adopt the
 * authoritative assessment.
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
 * WP0-F04 confirmation level — the machine-readable distinction between the
 * three confirmation states (never interchangeable, never inferred from
 * rationale strings or provider names):
 * - `observation`: the assessment confirms ONLY that the observation occurred
 *   (the bounded evidence proposition is established); no defect-level claim
 *   and no mandatory action.
 * - `defect`: the assessment confirms an application DEFECT — the asserted
 *   defect proposition is supported by direct application-level evidence.
 * - `transitional`: LEGACY assessment behavior that has not yet undergone
 *   evidence-based semantic refinement. Disposition/mode are preserved for
 *   operational compatibility, but must NOT be represented or consumed as
 *   evidence-supported defect confirmation.
 * - `unknown`: no evidence basis (records predating the evidence contract).
 * @typedef {'observation' | 'defect' | 'transitional' | 'unknown'} ConfirmationLevel
 */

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
 * @property {ConfirmationLevel} [confirmation] - WP0-F04 confirmation level
 *   (observation | defect | transitional | unknown); absent only on reports
 *   predating the contract — readers surface it as `unknown`.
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
 * Defect-level propositions: propositions whose confirmation asserts an
 * application defect based on direct application-level evidence.
 *
 * - `defect-demonstrated`: generic injected-contract proposition (downstream
 *   contract tests; no production producer).
 * - `tls-verification-disabled` (Stage 1D): the application source literally
 *   sets `InsecureSkipVerify: true` on a TLS client configuration — the
 *   configuration property is established by the source expression itself.
 * @type {ReadonlySet<string>}
 */
export const DEFECT_PROPOSITIONS = Object.freeze(new Set(['defect-demonstrated', 'tls-verification-disabled']));

/**
 * WP0-F04 DEFECT-level confirmation: the asserted defect proposition is
 * supported by DIRECT APPLICATION-LEVEL evidence. The evidence origin alone
 * is NOT proof of the proposition — the proposition must be a known defect
 * proposition; unknown, unsupported or mismatched propositions never qualify
 * (principal review of 9b9028a).
 * @param {Evidence} evidence
 * @returns {boolean}
 */
export function canConfirmDefect(evidence) {
  return evidence.origin === 'application-evidence' && DEFECT_PROPOSITIONS.has(evidence.proposition);
}

/**
 * S1B-F02: application-evidence propositions that explicitly establish
 * NON-defect (the asserted concern is demonstrated not to hold). No
 * production evidence producer currently emits these — the downstream
 * contract test exercises the class; policy exclusions (advisory,
 * informational, unsupported, suppressed) are NOT in this set.
 * @type {ReadonlySet<string>}
 */
export const NON_DEFECT_PROPOSITIONS = Object.freeze(new Set(['non-credential-constant']));

/**
 * WP0-F04 OBSERVATION-level confirmation: the bounded observation proposition
 * the evidence actually establishes. A confirmed pattern occurrence is NOT an
 * evidence-supported defect confirmation.
 * @param {Evidence} evidence
 * @returns {boolean}
 */
export function canConfirmObservation(evidence) {
  switch (evidence.origin) {
    case 'pattern-match':
      return evidence.proposition === 'pattern-matched';
    case 'advisory-database':
      return evidence.proposition === 'component-affected';
    default:
      return false;
  }
}

/**
 * Either confirmation level is justified for this evidence (observation-level
 * only, or defect-level) — see `canConfirmObservation` / `canConfirmDefect`
 * for the distinct contracts.
 * @param {Evidence} evidence
 * @returns {boolean}
 */
export function canConfirm(evidence) {
  return canConfirmObservation(evidence) || canConfirmDefect(evidence);
}

/**
 * Stage 1B closure (S1B-F02/F03) — the single derived authority
 * classification for downstream consumers (NOT persisted; derived from the
 * existing assessment contract fields — no parallel representation). Four
 * classes with distinct semantics:
 *
 * - `defect`: `confirmation === 'defect'` AND the attached evidence actually
 *   qualifies under the existing evidence contract (`canConfirmDefect`).
 *   The confirmation label alone never authorizes defect treatment
 *   (S1B-F03): a defect label with missing or incompatible evidence is
 *   unresolved. Only this class authorizes defect-language treatment
 *   (readiness resolve-conditions, fix-mode remediation, fix-strategy
 *   presentation).
 * - `unresolved`: everything else that remains a code-security risk signal —
 *   transitional/observation/unknown confirmations, suspected/hardening
 *   dispositions, MISSING assessment, and defect labels whose evidence does
 *   not qualify (missing assessment or unqualifying evidence is unresolved,
 *   never defect).
 * - `non-defect`: the assessment evidence actually ESTABLISHES non-defect —
 *   application-level evidence with an explicit non-defect proposition
 *   (S1B-F02: unscored does not by itself establish non-defect; no
 *   production producer currently emits these propositions — this class is
 *   exercised by the downstream contract test only).
 * - `excluded`: policy-based exclusion from scoring/readiness — advisory,
 *   informational, unsupported and suppressed treatment (reported, not
 *   scored, review/no-action — existing contract). Exclusion is a policy
 *   decision about scoring and launch restrictions, NOT evidence that the
 *   observation is safe (S1B-F02).
 *
 * Disposition alone cannot express any of this: the transitional contract
 * keeps disposition `confirmed` for compatibility, so consumers must read
 * `confirmation` and the evidence record. A single shared predicate
 * prevents duplicated authority logic with divergent semantics in each
 * consumer.
 * @param {Finding} finding
 * @returns {'defect' | 'unresolved' | 'non-defect' | 'excluded'}
 */
export function authorityOf(finding) {
  const assessment = finding.assessment;
  if (!assessment) return 'unresolved'; // missing assessment never defect
  if (assessment.confirmation === 'defect') {
    // S1B-F03: the confirmation label is not authority — the attached
    // evidence must qualify under the existing evidence contract. A defect
    // label with missing or incompatible evidence is unresolved.
    return assessment.evidence && canConfirmDefect(assessment.evidence)
      ? 'defect'
      : 'unresolved';
  }
  if (
    assessment.evidence?.origin === 'application-evidence' &&
    assessment.evidence.proposition !== null &&
    NON_DEFECT_PROPOSITIONS.has(assessment.evidence.proposition)
  ) {
    return 'non-defect'; // evidence explicitly establishes non-defect
  }
  if (
    finding.advisory === true ||
    assessment.disposition === 'informational' ||
    assessment.disposition === 'unsupported' ||
    assessment.disposition === 'suppressed'
  ) {
    // Policy-based exclusion from scoring/readiness — reported, not scored
    // (S1B-F02: exclusion never establishes non-defect).
    return 'excluded';
  }
  return 'unresolved';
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
      return DEFECT_PROPOSITIONS.has(evidence.proposition)
        ? `Direct application-level evidence supports the asserted defect proposition '${evidence.proposition}' — defect confirmation is justified.`
        : `Application evidence with an unknown, unsupported or mismatched proposition ('${evidence.proposition}') does NOT justify defect confirmation — the evidence origin alone is not proof of the proposition.`;
    default:
      return 'Evidence origin unknown (predates the evidence contract) — cannot reach confirmed.';
  }
}

/**
 * The single production disposition decision for evidence-gated findings
 * (WP0-F04): the confirmation CONTRACT is part of the assessment decision
 * path, not an isolated helper. Three distinct outcomes, machine-readable via
 * `assessment.confirmation`:
 *
 * - `canConfirmDefect(evidence)` → disposition `confirmed`, mode `fix`,
 *   confirmation **`defect`** — evidence-supported defect confirmation.
 * - `canConfirmObservation(evidence)` → disposition `confirmed`,
 *   confirmation **`transitional`** — LEGACY assessment preserved for
 *   operational compatibility; the confirmed pattern occurrence is NOT an
 *   evidence-supported defect confirmation. Mode is `investigate` for
 *   pattern matches (Stage 1B — the authorized action is investigation,
 *   never mandatory correction); `advisory-database` evidence keeps mode
 *   `fix` (the component-affected proposition is established and the
 *   universal upgrade remediation remains appropriate).
 * - otherwise → disposition `suspected`, mode `investigate`, confirmation
 *   `transitional` (legacy), `observation` (application evidence observed but
 *   proposition unsupported) or `unknown` (missing evidence).
 *
 * @param {Evidence} evidence
 * @param {{ artifactRole: ArtifactRole; confidence: Confidence; confirmedRationale: string }} options -
 *   the assessment fields to use when confirmation is justified.
 * @returns {Assessment}
 */
export function resolveDisposition(evidence, options) {
  if (canConfirmDefect(evidence)) {
    return {
      disposition: 'confirmed',
      mode: DEFAULT_MODE_FOR_DISPOSITION.confirmed,
      confidence: options.confidence,
      artifactRole: options.artifactRole,
      rationale: options.confirmedRationale,
      evidence,
      confirmation: 'defect',
    };
  }
  if (canConfirmObservation(evidence)) {
    // Transitional legacy assessment: disposition/confirmation preserved for
    // contract compatibility, but the observation does NOT establish the
    // defect suggested by its analyzer rule. Authorized action is therefore
    // investigation, never mandatory correction (Stage 1B — assessment
    // authority is set here, at the assessment boundary, not in renderers).
    const mode =
      evidence.origin === 'advisory-database'
        ? 'fix' // dependency advisories: the component-affected proposition IS
        // established; the universal upgrade remediation remains appropriate.
        : 'investigate';
    return {
      disposition: 'confirmed',
      mode,
      confidence: options.confidence,
      artifactRole: options.artifactRole,
      rationale: options.confirmedRationale,
      evidence,
      // Transitional legacy assessment: disposition/mode preserved for
      // compatibility; NOT evidence-supported defect confirmation.
      confirmation: 'transitional',
    };
  }
  const rejectedConfirmation = evidence.origin === 'unknown' ? 'unknown' : evidence.origin === 'application-evidence' ? 'observation' : 'transitional';
  return {
    disposition: 'suspected',
    mode: 'investigate',
    confidence: options.confidence === 'high' ? 'medium' : options.confidence,
    artifactRole: options.artifactRole,
    rationale: `Evidence (origin ${evidence.origin}, proposition ${evidence.proposition}) does not justify confirmation — ${confirmationRule(evidence)}`,
    evidence,
    confirmation: rejectedConfirmation,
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
      // Observation-level confirmation only: the assessment records the
      // observation and prescribes NO action and NO defect claim.
      confirmation: 'observation',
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
      confirmation: 'transitional',
    };
  }

  // WP0-A03: heuristic-only evidence cannot confirm a defect. The tests
  // provider's signals are engine heuristics (absence of RECOGNIZED
  // verification, not application-level evidence of a defect) — they stay
  // reported and scored, but are SUSPECTED with investigate mode until
  // supporting evidence exists.
  const heuristic = finding.source.provider === 'tests' &&
    (finding.teardownId === 'TD-017' || finding.source.ruleId === 'no-tests');
  if (heuristic) {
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
      confirmation: 'transitional',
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
 * the sorted array before it is embedded in the report). S1B-F03/F06: the
 * authoritative assessment and effective action are established BEFORE
 * scoring, readiness, grouping and persistence — pre-attached assessments
 * are validated for authority consistency and conservatively reconciled
 * where the label is not supported by the attached evidence:
 *
 * - `confirmation === 'defect'` without qualifying evidence
 *   (`canConfirmDefect`) → confirmation `transitional`, mode `investigate`
 *   (a defect label never authorizes correction by itself; no supporting
 *   evidence is invented).
 * - recorded mode `fix` without defect confirmation (non-dependency) →
 *   mode `investigate` (dependency advisory-database fix authority is
 *   preserved).
 *
 * Valid provider-attached assessments (REG-004, DEF-CHECKOV-01, unsupported
 * TD-008, …) are preserved untouched. The persisted assessment mode and the
 * downstream action therefore agree by construction.
 * @param {Finding[]} findings
 * @returns {Finding[]} the same array (assessments attached/reconciled in place).
 */
export function assessFindings(findings) {
  for (const finding of findings) {
    if (!finding.assessment) {
      finding.assessment = assessFinding(finding);
      continue;
    }
    reconcileAssessmentAuthority(finding);
  }
  return findings;
}

/**
 * S1B-F03/F06 conservative reconciliation of a pre-attached assessment:
 * the recorded authority must agree with the attached evidence — a
 * contradictory record is treated as an unresolved observation and the
 * limitation is disclosed in the recorded rationale. Valid assessments are
 * never rewritten.
 * @param {Finding} finding
 */
function reconcileAssessmentAuthority(finding) {
  const assessment = finding.assessment;
  if (!assessment) return;
  if (assessment.confirmation === 'defect') {
    const qualifies = assessment.evidence !== undefined && canConfirmDefect(assessment.evidence);
    if (!qualifies) {
      const reason =
        assessment.evidence === undefined
          ? 'no evidence record is attached'
          : `the attached evidence (origin ${assessment.evidence.origin}, proposition ${assessment.evidence.proposition}) does not qualify as defect confirmation`;
      assessment.confirmation = 'transitional';
      assessment.mode = 'investigate';
      assessment.rationale = `${assessment.rationale} Recorded defect confirmation is not supported: ${reason} — treated conservatively as an unresolved observation (no supporting evidence is invented).`;
      // S1B-TC02: NO early return here — the non-defect normalization below
      // must still apply when the attached evidence actually establishes a
      // non-defect: an invalid defect label with qualifying non-defect
      // evidence ends as no-action, never as an investigation obligation.
    }
  }
  // S1B-MC03: established non-defect evidence cannot authorize correction
  // and must not create an investigation obligation — a contradictory
  // recorded mode (fix/investigate/harden) is normalized to no-action
  // (recorded for awareness). Checked before the fix-mode rule so a
  // non-defect record with a contradictory fix label never becomes an
  // investigation.
  if (
    assessment.evidence?.origin === 'application-evidence' &&
    assessment.evidence.proposition !== null &&
    NON_DEFECT_PROPOSITIONS.has(assessment.evidence.proposition) &&
    assessment.mode !== 'none'
  ) {
    assessment.mode = 'none';
    assessment.rationale = `${assessment.rationale} Established non-defect evidence cannot authorize correction or investigation — the recorded action is normalized to no-action.`;
    return;
  }
  if (assessment.mode === 'fix' && assessment.confirmation !== 'defect' && finding.kind !== 'dependency') {
    assessment.mode = 'investigate';
    assessment.rationale = `${assessment.rationale} Fix mode requires evidence-supported defect confirmation — treated conservatively as an unresolved observation.`;
  }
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
  // S1B-F01: the Stage 1B lexical G101 non-defect classifier has been REMOVED
  // (principal rejection): a quoted lowercase letters/underscores value is not
  // evidence-supported non-credential material — a genuinely weak hardcoded
  // credential can have exactly the same lexical shape. G101 observations now
  // flow through the standard transitional assessment path (reported, scored,
  // investigate — never mandatory correction, never non-defect). Contextual
  // G101 classification (Vergo/PlatformKit) remains an unresolved obligation.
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
    confirmation: 'transitional',
  };
  return finding;
}

/**
 * Stage 1D (D01-D03) — genuine production-path defect confirmation, part of
 * the A3 source-context refinement. The gosec G402 observation becomes an
 * evidence-supported DEFECT only when the application source itself
 * establishes the configuration property.
 *
 * Empirical contract (gosec 2.30.0, captured in the Stage 1D probes,
 * archived with the delivery): G402 reports `InsecureSkipVerify` on a
 * `tls.Config` for a literal `true` ("set to true"), for non-literal values
 * (variables/fields) and for compound Boolean expressions ("may be set to
 * true"), but is SILENT on a literal `false` and on string content. Only the
 * literal `true` directly establishes "certificate verification is disabled
 * for this configuration" — the confirmation predicate (S1D-F01-B closure)
 * therefore requires the deliberately restricted supported shape: exactly
 * ONE flag key on the physical line, evaluated on executable text only
 * (strings and comments removed), whose value token is exactly `true`
 * terminated by `,` or `}`. Compound expressions, comment/string content,
 * ambiguous same-line keys, unreadable source and test files
 * (`inTests`) never confirm — they keep the conservative
 * transitional/investigate assessment.
 *
 * No analyzer label, severity, confidence or rule id authorizes this by
 * itself: confirmation rests on the engine's own bounded read of the
 * application source line, using the existing assessment representation and
 * the Stage 1B authority mechanism (`assessFindings` reconciles and preserves
 * only defect labels whose evidence satisfies `canConfirmDefect`).
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {Finding} the same finding, assessment attached in place when the
 *   literal-true configuration property is established within the supported
 *   shape.
 */
export function applyTlsVerificationContext(finding, repoRoot) {
  if (
    finding.source.provider !== 'gosec' ||
    finding.source.ruleId !== 'G402' ||
    finding.line == null ||
    finding.assessment !== undefined ||
    finding.inTests === true
  ) {
    return finding;
  }
  const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
  const lineText = readLine(abs, finding.line);
  // S1D-F01-B: confirmation is evaluated ONLY on executable field-expression
  // text — Go string literals (quoted + raw) and `//` comments are removed
  // first, so comment or string content containing the flag sequence can
  // never authorize confirmation.
  const executable = stripGoStringsAndComments(lineText);
  const keyCount = (executable.match(/\bInsecureSkipVerify\b/g) ?? []).length;
  // The deliberately restricted supported source shape: exactly ONE flag key
  // on the physical line whose value token is exactly the literal `true`,
  // terminated by a comma or a closing brace. Everything else is OUTSIDE the
  // supported shape and stays unresolved:
  //   - compound Boolean expressions (`InsecureSkipVerify: true && enabled`)
  //     — the value is not the literal `true` token alone;
  //   - multiple same-line flag keys — line-level attribution is ambiguous;
  //   - unreadable source — no evidence is fabricated.
  const literalTrueField =
    keyCount === 1 && /InsecureSkipVerify\s*:\s*true(?=\s*[,}])/.test(executable);
  if (!literalTrueField) return finding;
  finding.assessment = {
    disposition: 'confirmed',
    mode: 'fix',
    confidence: 'high',
    artifactRole: 'production',
    rationale:
      'Direct application-level evidence: this source line sets the TLS client configuration field `InsecureSkipVerify` to the literal `true` — normal TLS server-certificate verification is disabled for this configuration. Whether this configuration is actually used for a connection, to which host it connects, and whether any other verification mechanism applies, is not established by this evidence.',
    evidence: {
      origin: 'application-evidence',
      proposition: 'tls-verification-disabled',
      trustBoundary: 'unknown',
      limitations: [
        'The literal field value establishes the configuration property (verification disabled) — not that the configuration is used, nor which hosts it connects to, nor that every presented certificate would necessarily be accepted.',
      ],
    },
    confirmation: 'defect',
  };
  return finding;
}

/**
 * Bounded pre-pass for S1D-F01-B: removes Go string literals (double-quoted
 * with backslash escapes, plus raw backtick strings) and `//` line comments
 * from one physical source line, so confirmation evidence is evaluated only
 * on executable field-expression text. This is a textual sanitizer, NOT a Go
 * lexer or parser — no syntax recognition is claimed beyond these three
 * removals.
 * @param {string} line
 * @returns {string}
 */
function stripGoStringsAndComments(line) {
  return line
    .replace(/(^|[^\\])"(?:[^"\\]|\\.)*"/g, '$1""')
    .replace(/`[^`]*`/g, '``')
    .replace(/\/\/.*$/, '');
}

/**
 * A3 Docker preservation context (REG-022/REG-024), under the four-grade
 * evidence model (D01). Three distinct fact classes are kept apart:
 *
 *  - Dockerfile feature semantics: `--checksum` is documented as a BuildKit
 *    content digest for ADD sources (Dockerfile syntax ≥ 1.6). This is a
 *    feature fact, not a claim about what either analyzer does or does not
 *    parse.
 *  - Hadolint diagnostic evidence: DL1000 diagnostics may report
 *    `invalid flag: --checksum` rejections for specific submitted lines.
 *    This is recorded evidence of a reported diagnostic, not a universal
 *    claim about the analyzer's parsing capabilities.
 *  - Checkov policy recommendation: CKV_DOCKER_4 recommends COPY instead of
 *    ADD — a policy observation, not a statement about checksum handling.
 *
 * This refinement applies ONLY to the preservation-relevant provider/rule
 * combinations — hadolint `DL1000` and checkov `CKV_DOCKER_4`:
 *
 *  - Grade A (bounded lexical evidence): the reported physical source line
 *    matches an ADD instruction carrying a `--checksum` option in the
 *    initial option position. This is LEXICAL evidence only — it does not
 *    establish complete instruction semantics (identical text could occur
 *    inside another construct, e.g. heredoc content). No instruction parser
 *    is introduced.
 *  - Grade B (diagnostic-only evidence): the hadolint message reports an
 *    exact `--checksum` flag rejection (`invalid flag: --checksum`). The
 *    source instruction is NOT established. Independent of source
 *    coordinates.
 *  - Grade C (ambiguous evidence): checksum-related text on the reported
 *    line coincides with a preservation-relevant diagnostic; the
 *    relationship is unresolved.
 *  - Grade D: no checksum-related evidence recognized within the supported
 *    observation scope — NOT proof of absence of an integrity control.
 *
 * Grades A/B/C receive informational/review assessments with
 * evidence-bounded confidence. Grade D with `advisory === true` keeps the
 * shared default informational/none path. Grade D with `advisory !== true`
 * receives a preservation-safe authority restriction
 * (informational/review/low): the bounded recognizer cannot exclude an
 * intended integrity control, so review-only authority is retained and any
 * existing integrity control must be preserved before an ADD-to-COPY
 * transformation. No compatibility, instruction-semantics or effectiveness
 * claim is made anywhere. The original observation, severity, advisory
 * flag, message and attribution are never modified.
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {Finding} the same finding, assessment refined in place.
 */
export function applyDockerContext(finding, repoRoot) {
  if (finding.kind !== 'hygiene' || finding.assessment) return finding;
  const provider = finding.source.provider;
  const ruleId = finding.source.ruleId ?? '';
  const preservationRelevant =
    (provider === 'checkov' && ruleId === 'CKV_DOCKER_4') ||
    (provider === 'hadolint' && ruleId === 'DL1000');
  if (!preservationRelevant) return finding;

  const line = finding.line;
  const message = String(finding.message ?? '');
  // readLine returns '' when the source is unavailable — that yields no A/C
  // match naturally; no source text is ever fabricated.
  let lineText = null;
  if (line != null) {
    const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
    lineText = readLine(abs, line);
  }
  // Grade A: option-slot lexical evidence (single physical line; flag in the
  // initial option position, boundary-enforced so `--checksum-extra` fails).
  const gradeA = lineText !== null && /^\s*ADD\s+--checksum(?:=[^\s]|\s)/i.test(lineText);
  // Grade B: exact reported checksum-flag rejection (hadolint-only wording).
  const gradeB = provider === 'hadolint' && /invalid flag:\s*--checksum(?![\-A-Za-z0-9])/i.test(message);
  // Grade C: ambiguous checksum-related line evidence without A/B.
  const gradeC = !gradeA && !gradeB && lineText !== null && /--checksum/i.test(lineText);

  if (gradeA) {
    finding.assessment = {
      disposition: 'informational',
      mode: 'review',
      confidence: 'medium',
      artifactRole: 'build',
      rationale: 'Preservation directive: the reported physical source line lexically resembles an ADD instruction carrying a `--checksum` option in the initial option position (bounded lexical recognition). `--checksum` is documented as a BuildKit content digest for ADD sources (Dockerfile syntax ≥ 1.6). Whether the intended Dockerfile frontend supports this construct is not established — no compatibility claim is made. Before any ADD-to-COPY transformation, preserve the digest verification; COPY does not carry a `--checksum` option.',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [
          'Option-slot recognition is lexical and single-physical-line; actual instruction semantics, frontend applicability and control effectiveness are not established by this evidence.',
        ],
      },
      confirmation: 'transitional',
    };
    return finding;
  }
  if (gradeB) {
    finding.assessment = {
      disposition: 'informational',
      mode: 'review',
      confidence: 'low',
      artifactRole: 'build',
      rationale: 'Preservation directive under uncertainty: the analyzer reported rejecting a `--checksum` flag (Hadolint DL1000 \'invalid flag: --checksum\'). The corresponding source instruction is not established from the diagnostic alone. If this source uses `ADD --checksum`, preserve the digest verification before any ADD-to-COPY transformation.',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: ['Diagnostic-only evidence; the source instruction is unestablished.'],
      },
      confirmation: 'transitional',
    };
    return finding;
  }
  if (gradeC) {
    finding.assessment = {
      disposition: 'informational',
      mode: 'review',
      confidence: 'low',
      artifactRole: 'build',
      rationale: 'Preservation directive under ambiguity: checksum-related text on the reported line coincides with a preservation-relevant diagnostic; the relationship is unresolved. Before any ADD-to-COPY-style rewrite, verify whether a `--checksum` integrity control is present and preserve it.',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: ['Ambiguous evidence; no compatibility, effectiveness or instruction-shape claim is made.'],
      },
      confirmation: 'transitional',
    };
    return finding;
  }
  if (finding.advisory !== true) {
    // Grade D, non-advisory: preservation-safe authority restriction.
    finding.assessment = {
      disposition: 'informational',
      mode: 'review',
      confidence: 'low',
      artifactRole: 'build',
      rationale: 'Preservation-restricted authority: no checksum-related evidence was recognized by the bounded recognizer for this preservation-relevant rule, and the absence of recognized evidence is not proof of absence. Review-only authority is retained; before any ADD-to-COPY transformation, verify and preserve any existing integrity control.',
      evidence: {
        origin: 'unknown',
        proposition: 'unrecognized-evidence',
        trustBoundary: 'unknown',
        limitations: [
          'No checksum-related evidence was recognized within the supported observation scope; this does not establish the absence of an integrity control.',
        ],
      },
      confirmation: 'transitional',
    };
    return finding;
  }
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

// ---------------------------------------------------------------------------
// WP1-B execution evidence (Option B) — pure bounded EVIDENCE, never conclusions
// ---------------------------------------------------------------------------

/** @typedef {'classic-2.3' | '2.4-json' | 'unknown'} PhpstanShapeFamily */
/** @typedef {'path' | 'project-local' | 'declared' | 'unknown' | null} IdentityProvenance */
/** @typedef {{ path: string | null; provenance: IdentityProvenance }} LauncherEvidence */
/** @typedef {{ version: string | null; status: 'ok' | 'failed' | 'skipped' }} LauncherVersionProbeEvidence */
/** @typedef {{ family: PhpstanShapeFamily; discriminator: string | null }} OutputShapeEvidence */
/** @typedef {{ version: string | null; provenance: IdentityProvenance; unresolved: { version: boolean; provenance: boolean } }} ExecutedIdentityEvidence */
/** @typedef {'ok' | 'tool-error' | 'analyzer-failure'} ExecutionAttemptStatus */
/** @typedef {'ok' | 'timeout' | 'incomplete-capture' | 'buffer-exhausted' | 'spawn-failed'} CaptureIntegrity */
/**
 * One bounded execution-attempt record (E01/E02/C06): enums + typed nullables
 * only — never raw output, environment values, credentials or command lines.
 * Capture integrity, analyzer execution status and diagnostic completeness
 * are THREE INDEPENDENT dimensions (C02): a successful capture may carry an
 * analyzer failure; a failed capture always leaves completeness unresolved.
 *
 * Diagnostic accounting (C06/D03/D04): every quantity distinguishes measured
 * zero from unknown (null). The reconciliation equation when
 * `populationEnumerated` is true:
 *   rawDiagnostics = retainedDiagnostics + excludedDiagnostics + malformedDiagnostics.
 * `reportedDiagnostics` and `toolErrors` survive independently even when the
 * population cannot be enumerated (D03). Accounting equality alone never
 * establishes completeness.
 * @typedef {Object} ExecutionAttemptEvidence
 * @property {1 | 2} attempt — unique, ordered, contiguous.
 * @property {PhpstanShapeFamily} shapeFamily
 * @property {ExecutionAttemptStatus} executionStatus
 * @property {CaptureIntegrity} captureIntegrity
 * @property {'complete' | 'partial' | 'truncated' | 'unknown'} completeness
 * @property {number | null} exitStatus
 * @property {string | null} signal — bounded lifecycle signal label (max 32 chars).
 * @property {boolean} [malformedSignalObserved] - true = an observation was
 *   received but could not be represented in the bounded signal domain
 *   (signal stays null); false = the corrected implementation observed no
 *   malformed signal; ABSENT on historical records (absence is never
 *   normalized to false).
 * @property {number | null} budgetMs
 * @property {number | null} [reportedDiagnostics] - analyzer-reported count anchor (non-negative safe integer or null).
 * @property {number | null} [rawDiagnostics] - observed raw entries before filtering (null when not enumerable).
 * @property {number | null} [retainedDiagnostics] - retained valid entries after the scanner filter, BEFORE deduplication.
 * @property {number | null} [excludedDiagnostics] - intentionally excluded valid entries.
 * @property {number | null} [malformedDiagnostics] - malformed entries counted before coercion.
 * @property {number | null} [toolErrors] - tool-level errors, separately accounted.
 * @property {boolean} [populationEnumerated] - whether the raw population was fully enumerable.
 */
/**
 * The evidence-handling decision (E03): which attempt supplies the final
 * persisted diagnostic population. Selection confers NO defect-confirmation
 * or remediation authority. Populations are never merged.
 * @typedef {Object} EvidencePopulationSelection
 * @property {1 | 2 | null} attempt — null only with `no-valid-evidence`.
 * @property {'initial-retained' | 'retry-accepted' | 'retry-rejected' | 'retry-not-eligible' | 'no-valid-evidence'} reason
 */
/**
 * WP1-B structured execution evidence (Option B, rev 4 §12). Bounded typed
 * contract; `verified` is a derived in-memory conclusion and is NOT part of
 * this structure (evidence ≠ conclusions).
 * @typedef {Object} ExecutionEvidence
 * @property {LauncherEvidence | null} launcher
 * @property {LauncherVersionProbeEvidence | null} launcherVersionProbe
 * @property {OutputShapeEvidence | null} outputShape
 * @property {ExecutedIdentityEvidence | null} executedIdentity
 * @property {ExecutionAttemptEvidence[]} attempts
 * @property {EvidencePopulationSelection} populationSelection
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
 * @property {ExecutionEvidence | null | undefined} [executionEvidence] - optional
 *   structured execution evidence (WP1-B, Option B). ABSENT on historical
 *   records; readers must never fabricate it.
 * @property {string | null} normalizationNote — recorded when a
 *   contradictory declaration was normalized into the effective state.
 */

/**
 * Build a provider execution record (the DECLARED state — `status` is the
 * provider's own declaration; normalization happens in `normalizeExecution`).
 * @param {string} provider
 * @param {ExecutionStatus} status
 * @param {{ matches?: number; limitations?: string[]; counts?: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null; executedRules?: number | null }; completeness?: OutputCompleteness; semanticContext?: SemanticContext; effectiveIdentity?: EffectiveIdentity; executionEvidence?: ExecutionEvidence | null }} [options]
 * @returns {ProviderExecution}
 */
export function executionRecord(provider, status, options = {}) {
  /** @type {ProviderExecution} */
  const record = {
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
  // Option B req 7: the property is OPTIONAL — omitted (never fabricated)
  // when no evidence is provided. JSON serialization drops undefined keys.
  if (options.executionEvidence !== undefined) {
    record.executionEvidence = options.executionEvidence;
  }
  return record;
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
