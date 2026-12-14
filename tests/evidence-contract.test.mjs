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
    title: 'Detected secret',
    message: 'aws_secret_access_key',
    source: { provider: 'gitleaks', ruleId: 'aws-access-token' },
  });
  const trivy = finding({
    ...gitleaks,
    id: 'ev:2',
    kind: 'hygiene',
    teardownId: null,
    source: { provider: 'trivy', ruleId: 'secret' },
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
    assert.ok(['pattern-match', 'advisory-database', 'heuristic', 'catalog', 'corroboration', 'unknown'].includes(assessment.evidence.origin));
    assert.ok(['established', 'inferred', 'unknown'].includes(assessment.evidence.trustBoundary));
  }
});

test('evidenceFor: the tests-provider heuristic reports its limitation, never claims the tests are fake', () => {
  const record = evidenceFor(
    finding({ kind: 'teardown', teardownId: 'TD-017', source: { provider: 'tests', ruleId: 'no-assertions' } }),
    'production',
  );
  assert.equal(record.origin, 'heuristic');
  assert.match(record.limitations[0] ?? '', /not proof/i);
});
