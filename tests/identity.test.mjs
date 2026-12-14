// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 identity-contract fixtures (FND-02, WP0-R01/R02, WP0-A01):
 * distinct diagnostics survive observation AND finding normalization, exact
 * duplicates merge with preserved provenance, the fingerprint is never a
 * dedupe key, digest collisions never silently lose evidence, and identity
 * derivation is deterministic and permutation-invariant.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { corroborateFindings, dedupeFindings } from '../src/findings.mjs';
import {
  IDENTITY_SEPARATOR,
  assignFindingIdentities,
  canonicalPart,
  deriveFindingIdentity,
  deriveFingerprint,
  deriveObservationIdentity,
} from '../src/identity.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * Minimal finding builder.
 * @param {Partial<Finding>} [overrides]
 * @returns {Finding}
 */
function finding(overrides = {}) {
  return /** @type {Finding} */ ({
    id: 't:1',
    kind: 'hygiene',
    file: 'src/app.ts',
    line: 41,
    column: null,
    severity: 'medium',
    pillar: 'qa',
    teardownId: null,
    title: 'Test finding',
    message: 'Test message',
    fixSummary: null,
    source: { provider: 'eslint', ruleId: 'no-unused-vars' },
    dependency: null,
    ...overrides,
  });
}

test('canonicalPart distinguishes missing from actual coordinates (null vs 0 vs "")', () => {
  assert.equal(canonicalPart(null), 'null');
  assert.equal(canonicalPart(0), '0');
  assert.equal(canonicalPart(''), '""');
  assert.notEqual(canonicalPart(null), canonicalPart(0));
  assert.notEqual(canonicalPart(undefined), canonicalPart(0));
});

test('same-line same-column distinct PHPStan messages produce distinct observation ids (OpnForm IdTokenVerifier)', () => {
  const a = finding({
    kind: 'teardown',
    file: 'api/app/Services/IdTokenVerifier.php',
    line: 111,
    column: 12,
    teardownId: 'TD-045',
    title: 'Access to an undefined property',
    message: 'Access to an undefined property IdTokenVerifier::$id.',
    source: { provider: 'phpstan', ruleId: 'phpstan:property.notFound' },
  });
  const b = finding({
    ...a,
    message: 'Access to an undefined property IdTokenVerifier::$issuer.',
  });
  assert.notEqual(deriveObservationIdentity(a), deriveObservationIdentity(b), '$id and $issuer are distinct diagnostics');
  assignFindingIdentities(a);
  assignFindingIdentities(b);
  const deduped = dedupeFindings([a, b]);
  assert.equal(deduped.length, 2, 'two observations must survive as two normalized findings');
  for (const out of deduped) {
    assert.equal(out.observationIds?.length, 1);
  }
});

test('same-line multi-column distinct ESLint messages survive normalization (Twenty C2-05 class)', () => {
  const a = finding({
    file: 'packages/twenty-server/src/modules/message/message.module.ts',
    line: 40,
    column: 3,
    title: 'Unused variable',
    message: "'unusedId' is assigned a value but never used.",
    source: { provider: 'eslint', ruleId: '@typescript-eslint/no-unused-vars' },
  });
  const b = finding({ ...a, column: 21, message: "'unusedIssuer' is assigned a value but never used." });
  const c = finding({ ...b, severity: 'critical' }); // exact duplicate of b, higher severity
  assert.notEqual(deriveObservationIdentity(a), deriveObservationIdentity(b));
  for (const item of [a, b, c]) assignFindingIdentities(item);
  const deduped = dedupeFindings([a, b, c]);
  assert.equal(deduped.length, 2, 'two distinct diagnostics + one duplicate → two findings');
  const bRecord = deduped.find((f) => f.message?.includes('unusedIssuer'));
  assert.equal(bRecord?.severity, 'critical', 'the duplicate merged into its finding (max severity wins)');
  assert.equal(bRecord?.observationIds?.length, 1, 'an exact duplicate shares the observation identity of its twin');
});

test('exact duplicates merge and preserve contributing observation identities + provider attribution', () => {
  const a = finding({ source: { provider: 'trivy', ruleId: 'secret' }, kind: 'hygiene' });
  const b = finding({ ...a, source: { provider: 'gitleaks', ruleId: 'secret' } });
  assignFindingIdentities(a);
  assignFindingIdentities(b);
  const out = dedupeFindings([a, b]);
  assert.equal(out.length, 1);
  assert.equal(out[0].source.provider, 'trivy');
  assert.deepEqual(out[0].corroboratedBy, ['gitleaks'], 'the corroborating provider is recorded');
  assert.equal(out[0].observationIds?.length, 2, 'both provider observations preserved');
  assert.ok(out[0].findingIdentity, 'authoritative identity assigned');
});

test('corroboration merge (gitleaks + trivy secret) preserves observation provenance', () => {
  const secret = (/** @type {Partial<Finding>} */ overrides) =>
    finding({
      kind: 'hygiene',
      file: 'src/config.ts',
      line: 7,
      title: 'Detected secret',
      message: 'aws_secret_access_key',
      ...overrides,
    });
  const gitleaks = secret({ source: { provider: 'gitleaks', ruleId: 'aws-access-token' } });
  const trivy = secret({ source: { provider: 'trivy', ruleId: 'secret' } });
  assignFindingIdentities(gitleaks);
  assignFindingIdentities(trivy);
  const merged = dedupeFindings(corroborateFindings([gitleaks, trivy]));
  assert.equal(merged.length, 1);
  assert.equal(merged[0].source.provider, 'gitleaks');
  assert.deepEqual(merged[0].corroboratedBy, ['trivy']);
  assert.equal(merged[0].observationIds?.length, 2, 'both distinct provider observations preserved');
});

test('the fingerprint is NOT the dedupe key: same-location same-title findings of different kind/rule do not merge', () => {
  const a = finding({
    kind: 'teardown',
    teardownId: 'TD-045',
    file: 'src/a.ts',
    line: 9,
    title: 'Unvalidated input',
    source: { provider: 'semgrep', ruleId: 'peek.td045' },
  });
  const b = finding({
    kind: 'hygiene',
    teardownId: null,
    file: 'src/a.ts',
    line: 9,
    title: 'Unvalidated input',
    source: { provider: 'eslint', ruleId: 'some-rule' },
  });
  assert.equal(deriveFingerprint(a), deriveFingerprint(b), 'fingerprints coincide');
  assert.notEqual(deriveFindingIdentity(a), deriveFindingIdentity(b), 'identities differ');
  const out = dedupeFindings([a, b]);
  assert.equal(out.length, 2, 'a shared fingerprint must never collapse distinct findings');
});

test('identity derivation is deterministic and order-independent', () => {
  const a = finding({});
  const b = finding({ message: 'distinct diagnostic' });
  const idA1 = deriveObservationIdentity(a);
  const idA2 = deriveObservationIdentity(a);
  assert.equal(idA1, idA2);
  assert.notEqual(idA1, deriveObservationIdentity(b));

  const perm1 = dedupeFindings([a, b]);
  const perm2 = dedupeFindings([b, a]);
  assert.equal(perm1.length, perm2.length);
  assert.deepEqual(
    perm1.map((f) => f.findingIdentity).sort(),
    perm2.map((f) => f.findingIdentity).sort(),
    'dedupe output is permutation-invariant',
  );
});

test('synthetic collision path: identical digests on distinct tuples keep BOTH records (never silently lost)', () => {
  /** Constant hasher — forces digest collisions between distinct tuples. */
  const constantHash = () => 'c0ffee'.padEnd(64, '0');
  const a = finding({ file: 'src/a.ts', message: 'diagnostic A' });
  const b = finding({ file: 'src/b.ts', message: 'diagnostic B' });
  /** @type {Array<[Finding, Finding]>} */
  const collisions = [];
  const onCollision = (/** @type {Finding} */ primary, /** @type {Finding} */ colliding) =>
    collisions.push([primary, colliding]);

  const forward = dedupeFindings([a, b], { hashFn: constantHash, onCollision });
  assert.equal(forward.length, 2, 'both distinct records survive the collision');
  assert.equal(collisions.length, 1, 'the collision was detected and reported');
  assert.equal(
    deriveFindingIdentity(a, constantHash),
    deriveFindingIdentity(b, constantHash),
    'primary digests collide as forced',
  );
  const keys = new Set(forward.map((f) => f.findingIdentity));
  assert.equal(keys.size, 2, 'disambiguated keys keep the records distinct');

  // Permutation invariance of the RECORD SET under collision.
  const reverse = dedupeFindings([b, a], { hashFn: constantHash });
  assert.equal(reverse.length, 2);
  assert.deepEqual(
    forward.map((f) => f.message).sort(),
    reverse.map((f) => f.message).sort(),
  );

  // A third duplicate of either record still merges with its twin (exact
  // duplicate semantics under the disambiguated key).
  const dup = dedupeFindings([a, b, { ...a, severity: 'critical' }], { hashFn: constantHash });
  assert.equal(dup.length, 2);
  const aRecord = dup.find((f) => f.message === 'diagnostic A');
  assert.equal(aRecord?.severity, 'critical', 'duplicate merged into the disambiguated record (max severity wins)');

  // A duplicate of the COLLIDING record (the one stored under the
  // disambiguated key) must also merge, never replace its twin.
  const dupB = dedupeFindings([a, b, { ...b, severity: 'critical' }], { hashFn: constantHash });
  assert.equal(dupB.length, 2, 'the colliding record is not duplicated by its own duplicate');
  const bRecord = dupB.find((f) => f.message === 'diagnostic B');
  assert.equal(bRecord?.severity, 'critical', 'colliding duplicate merged into its record');
});

test('fingerprint is location-dependent (documented limitation, not claimed stable across movement)', () => {
  const at41 = finding({ file: 'src/service.ts', line: 41, title: 'SQL construction' });
  const at43 = finding({ ...at41, line: 43 });
  const same41 = finding({ ...at41 });
  assert.equal(deriveFingerprint(at41), deriveFingerprint(same41), 'identical inputs → identical fingerprint');
  assert.notEqual(deriveFingerprint(at41), deriveFingerprint(at43), 'line movement changes the location-dependent fingerprint');
  // No cross-revision stability claim beyond identical inputs (WP0-R01).
});

test('finding identity includes the message so same-location same-title distinct propositions do not collapse', () => {
  const a = finding({ file: 'src/api.ts', line: 12, column: 4, title: 'Access to an undefined property', message: 'property $id' });
  const b = finding({ ...a, message: 'property $issuer' });
  assert.notEqual(deriveFindingIdentity(a), deriveFindingIdentity(b));
  const out = dedupeFindings([a, b]);
  assert.equal(out.length, 2);
});

test('canonical tuple serialization is unambiguous (delimiter cannot be smuggled into a part)', () => {
  const sneaky = finding({ message: `x${IDENTITY_SEPARATOR}y` });
  const clean = finding({ message: 'xy' });
  assert.notEqual(deriveObservationIdentity(sneaky), deriveObservationIdentity(clean));
  // JSON encoding escapes the NUL inside the part, so the separator only ever
  // delimits parts — a part containing the separator byte cannot alias another
  // part (WP0-A01: delimiter ambiguity demonstrably prevented).
  const tuple = JSON.stringify(sneaky.message);
  assert.ok(!tuple?.includes(IDENTITY_SEPARATOR), 'JSON encoding keeps raw NUL out of parts');
});
