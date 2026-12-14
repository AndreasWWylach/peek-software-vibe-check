// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 evidence-contract fixtures (FND-01, WP0-R04, WP0-A03):
 * a heuristic alone cannot establish a confirmed defect; catalog knowledge
 * alone cannot establish an application defect; corroboration supports the
 * proposition actually established, never a stronger one; sufficient
 * application-level evidence may justify confirmation; and confidence never
 * derives from diagnostic wording.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { corroborateFindings } from '../src/findings.mjs';
import { assignFindingIdentities } from '../src/identity.mjs';
import {
  UNKNOWN_EVIDENCE,
  assessFinding,
  assessFindings,
  canConfirm,
  confirmationRule,
  evidenceFor,
  resolveDisposition,
} from '../src/assessment.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */
/** @typedef {import('../src/assessment.mjs').Evidence} Evidence */

/** @param {Partial<Finding>} overrides */
function finding(overrides) {
  return /** @type {Finding} */ ({
    id: 'ev:1',
    kind: 'hygiene',
    file: 'src/app.mjs',
    line: 1,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: null,
    title: 'Test finding',
    message: null,
    fixSummary: null,
    source: { provider: 'test', ruleId: 'R1' },
    dependency: null,
    ...overrides,
  });
}

/** @param {Partial<Evidence>} overrides */
function evidence(overrides) {
  return /** @type {Evidence} */ ({
    origin: 'heuristic',
    proposition: 'verification-absent',
    trustBoundary: 'unknown',
    limitations: [],
    ...overrides,
  });
}

test('transition contract: heuristic-only evidence cannot reach confirmed', () => {
  assert.equal(canConfirm(evidence({ origin: 'heuristic' })), false);
  assert.match(confirmationRule(evidence({ origin: 'heuristic' })), /cannot reach confirmed/i);
});

test('transition contract: catalog-only evidence cannot reach confirmed', () => {
  assert.equal(canConfirm(evidence({ origin: 'catalog', proposition: 'catalog-describes-teardown' })), false);
  assert.match(confirmationRule(evidence({ origin: 'catalog' })), /not evidence that this application/i);
});

test('transition contract: corroboration alone does not establish a stronger proposition', () => {
  assert.equal(canConfirm(evidence({ origin: 'corroboration', proposition: 'pattern-matched' })), false);
  assert.match(confirmationRule(evidence({ origin: 'corroboration' })), /does not establish a stronger proposition/i);
});

test('transition contract: unknown (pre-contract) evidence never confirms', () => {
  assert.equal(canConfirm({ ...UNKNOWN_EVIDENCE }), false);
});

test('transition contract: application-level pattern-match evidence justifies confirmation of the bounded proposition', () => {
  assert.equal(canConfirm(evidence({ origin: 'pattern-match', proposition: 'pattern-matched' })), true);
});

test('transition contract: advisory-database evidence justifies confirmation of component-affected', () => {
  assert.equal(canConfirm(evidence({ origin: 'advisory-database', proposition: 'component-affected' })), true);
});

test('pipeline: the TD-017 test-quality heuristic is SUSPECTED with investigate, never confirmed', () => {
  const assessment = assessFinding(
    finding({
      kind: 'teardown',
      teardownId: 'TD-017',
      title: 'Test file with no recognizable assertions',
      source: { provider: 'tests', ruleId: 'no-assertions' },
    }),
  );
  assert.equal(assessment.disposition, 'suspected');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.evidence?.origin, 'heuristic');
  assert.equal(assessment.evidence?.proposition, 'verification-absent');
});

test('pipeline: the tests-provider no-tests signal is heuristic and SUSPECTED', () => {
  const assessment = assessFinding(
    finding({
      title: 'No unit tests detected',
      source: { provider: 'tests', ruleId: 'no-tests' },
    }),
  );
  assert.equal(assessment.disposition, 'suspected');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.evidence?.origin, 'heuristic');
});

test('pipeline: curated teardown pattern matches remain confirmed — application-level evidence', () => {
  const assessment = assessFinding(finding({ kind: 'teardown', teardownId: 'TD-033' }));
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.evidence?.origin, 'pattern-match');
  assert.equal(assessment.evidence?.proposition, 'pattern-matched');
  assert.match(assessment.evidence?.limitations[0] ?? '', /does not by itself establish/i);
});

test('pipeline: dependency matches remain confirmed for the bounded component-affected proposition', () => {
  const assessment = assessFinding(
    finding({
      kind: 'dependency',
      dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
    }),
  );
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.evidence?.origin, 'advisory-database');
  assert.equal(assessment.evidence?.proposition, 'component-affected');
});

test('corroboration supports the established proposition — it never strengthens it into exposure', () => {
  const gitleaks = finding({
    kind: 'teardown',
    teardownId: 'TD-016',
    file: 'src/config.ts',
    line: 7,
    column: 4, // occurrence-level start-position evidence (WP0-F03)
    title: 'Detected secret',
    message: 'aws_secret_access_key',
    source: { provider: 'gitleaks', ruleId: 'aws-access-token' },
  });
  const trivy = finding({
    ...gitleaks,
    id: 'ev:2',
    kind: 'hygiene',
    teardownId: null,
    source: { provider: 'trivy', ruleId: 'aws-access-token' },
  });
  assignFindingIdentities(gitleaks);
  assignFindingIdentities(trivy);
  const merged = corroborateFindings([gitleaks, trivy]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].source.provider, 'gitleaks');
  assert.deepEqual(merged[0].corroboratedBy, ['trivy'], 'the corroborating provider is recorded');
  assert.equal(merged[0].observationIds?.length, 2, 'both distinct provider observations preserved');
  assessFindings(merged);
  const assessment = /** @type {NonNullable<typeof merged[0]['assessment']>} */ (merged[0].assessment);
  // Two pattern observations corroborate the pattern — they do NOT establish
  // that the string is a real, exposed production credential.
  assert.equal(assessment.evidence?.proposition, 'pattern-matched');
  assert.notEqual(assessment.evidence?.proposition, 'credential-exposed');
  assert.equal(assessment.disposition, 'confirmed', 'the pattern itself is confirmed present');
});

test('confidence never derives from diagnostic wording (no hedged-wording mechanism)', () => {
  const hedged = finding({ message: 'This may possibly be a security weakness.' });
  const assertive = finding({ message: 'This is definitely a critical security weakness.' });
  const a = assessFinding(hedged);
  const b = assessFinding(assertive);
  assert.equal(a.disposition, b.disposition);
  assert.equal(a.confidence, b.confidence);
  assert.equal(a.mode, b.mode);
});

test('every pipeline assessment carries a structured evidence record', () => {
  for (const sample of [
    finding({ kind: 'teardown', teardownId: 'TD-008' }),
    finding({ kind: 'dependency', dependency: { package: 'x', version: null, ecosystem: null, cveIds: [] } }),
    finding({ advisory: true }),
  ]) {
    const assessment = assessFinding(sample);
    assert.ok(assessment.evidence, 'evidence record present');
    assert.ok(['pattern-match', 'advisory-database', 'heuristic', 'catalog', 'corroboration', 'application-evidence', 'unknown'].includes(assessment.evidence.origin));
    assert.ok(['established', 'inferred', 'unknown'].includes(assessment.evidence.trustBoundary));
  }
});

test('transition contract: pattern-match evidence does NOT confirm a proposition stronger than pattern-matched', () => {
  assert.equal(canConfirm(evidence({ origin: 'pattern-match', proposition: 'defect-demonstrated' })), false);
  assert.equal(canConfirm(evidence({ origin: 'pattern-match', proposition: 'exposure-established' })), false);
  assert.match(confirmationRule(evidence({ origin: 'pattern-match', proposition: 'defect-demonstrated' })), /stronger than 'pattern-matched'/i);
});

test('transition contract: advisory evidence does NOT establish deployment, reachability or exploitability', () => {
  assert.equal(canConfirm(evidence({ origin: 'advisory-database', proposition: 'deployment-affected' })), false);
  assert.equal(canConfirm(evidence({ origin: 'advisory-database', proposition: 'exploitable' })), false);
  assert.match(confirmationRule(evidence({ origin: 'advisory-database', proposition: 'deployment-affected' })), /deployment, reachability or exploitability/i);
});

test('decision path: resolveDisposition confirms ONLY the proposition the evidence supports', () => {
  const confirmed = resolveDisposition(evidence({ origin: 'pattern-match', proposition: 'pattern-matched' }), {
    artifactRole: 'production',
    confidence: 'high',
    confirmedRationale: 'application-level pattern match',
  });
  assert.equal(confirmed.disposition, 'confirmed');
  assert.equal(confirmed.mode, 'fix');

  const notConfirmed = resolveDisposition(evidence({ origin: 'pattern-match', proposition: 'defect-demonstrated' }), {
    artifactRole: 'production',
    confidence: 'high',
    confirmedRationale: 'x',
  });
  assert.equal(notConfirmed.disposition, 'suspected');
  assert.equal(notConfirmed.mode, 'investigate');
  assert.match(notConfirmed.rationale, /does not justify confirmation/i);
  assert.match(notConfirmed.rationale, /defect-demonstrated/, 'the rejected proposition is named in the recorded rationale');
});

test('decision path: assessFinding routes through the proposition-aware confirmation contract (production integration)', () => {
  // Sufficient application-level evidence (a provider matched THIS code) with
  // the bounded proposition 'pattern-matched' justifies confirmation — the
  // exact assessFinding → resolveDisposition → canConfirm chain.
  const teardown = assessFinding(finding({ kind: 'teardown', teardownId: 'TD-033' }));
  assert.equal(teardown.disposition, 'confirmed');
  assert.equal(teardown.evidence?.proposition, 'pattern-matched');

  const dependency = assessFinding(
    finding({
      kind: 'dependency',
      dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
    }),
  );
  assert.equal(dependency.disposition, 'confirmed');
  assert.equal(dependency.evidence?.proposition, 'component-affected');

  // The heuristic class is rejected by the SAME decision path.
  const heuristic = assessFinding(
    finding({ kind: 'teardown', teardownId: 'TD-017', source: { provider: 'tests', ruleId: 'no-assertions' } }),
  );
  assert.equal(heuristic.disposition, 'suspected');
});

test('legacy behavior boundary: disposition semantics are preserved; the evidence proposition scopes the confirmed claim', () => {
  const assessment = assessFinding(finding({ kind: 'teardown', teardownId: 'TD-008', severity: 'critical' }));
  // The disposition contract keeps its established meaning (Phase B):
  // confirmed + fix for a provider-verified teardown match.
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'fix');
  // The EVIDENCE scopes exactly which claim was confirmed — the bounded
  // pattern proposition, never exposure/exploitability/authorization
  // (semantic refinement of stronger propositions remains WP3 work).
  assert.equal(assessment.evidence?.proposition, 'pattern-matched');
  assert.match(assessment.evidence?.limitations[0] ?? '', /does not by itself establish/i);
});

test('WP0-F04 decision path: application-evidence justifies defect-level confirmation; pattern matching alone does not', () => {
  // Defect-level confirmation requires the application-evidence origin with a
  // defect-level proposition — sufficient application-level evidence DOES
  // confirm the defect (contract capability; assignment is WP3 refinement).
  const defectConfirmed = resolveDisposition(evidence({ origin: 'application-evidence', proposition: 'defect-demonstrated' }), {
    artifactRole: 'production',
    confidence: 'high',
    confirmedRationale: 'direct application-level evidence establishes the defect',
  });
  assert.equal(defectConfirmed.disposition, 'confirmed');
  assert.equal(defectConfirmed.mode, 'fix');
  assert.equal(canConfirm(evidence({ origin: 'application-evidence', proposition: 'defect-demonstrated' })), true);

  // Pattern-match evidence with the SAME strong proposition cannot confirm it
  // (unsupported transition from observation confirmation to defect-level).
  assert.equal(canConfirm(evidence({ origin: 'pattern-match', proposition: 'defect-demonstrated' })), false);
  const notConfirmed = resolveDisposition(evidence({ origin: 'pattern-match', proposition: 'defect-demonstrated' }), {
    artifactRole: 'production',
    confidence: 'high',
    confirmedRationale: 'x',
  });
  assert.equal(notConfirmed.disposition, 'suspected');
  assert.equal(notConfirmed.mode, 'investigate');
});

test('evidenceFor: the tests-provider heuristic reports its limitation, never claims the tests are fake', () => {
  const record = evidenceFor(
    finding({ kind: 'teardown', teardownId: 'TD-017', source: { provider: 'tests', ruleId: 'no-assertions' } }),
    'production',
  );
  assert.equal(record.origin, 'heuristic');
  assert.match(record.limitations[0] ?? '', /not proof/i);
});
