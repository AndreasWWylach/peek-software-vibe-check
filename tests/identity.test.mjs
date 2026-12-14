// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 identity-contract fixtures (FND-02, WP0-R01/R02, WP0-A01,
 * WP0-F01, WP0-F02): distinct diagnostics survive observation AND finding
 * normalization, exact duplicates merge with preserved provenance, the
 * fingerprint is never a dedupe key, digest collisions between distinct
 * tuples FAIL normalization explicitly, the canonical tuple serializer is
 * unambiguous and applied uniformly, and identity derivation is
 * deterministic and permutation-invariant.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { corroborateFindings, dedupeFindings } from '../src/findings.mjs';
import {
  IDENTITY_SEPARATOR,
  assignFindingIdentities,
  assignObservationIdentities,
  canonicalFingerprintTuple,
  canonicalFindingTuple,
  canonicalObservationTuple,
  canonicalPart,
  deriveFindingIdentity,
  deriveFingerprint,
  deriveObservationIdentity,
  serializeTuple,
  verifyDistinctObservationIdentities,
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
      column: 4, // occurrence-level start-position evidence (WP0-F03)
      title: 'Detected secret',
      message: 'aws_secret_access_key',
      ...overrides,
    });
  const gitleaks = secret({ source: { provider: 'gitleaks', ruleId: 'aws-access-token' } });
  const trivy = secret({ source: { provider: 'trivy', ruleId: 'aws-access-token' } });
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

test('synthetic collision path: identical digests on distinct tuples FAIL normalization explicitly (no silent loss)', () => {
  /** Constant hasher — forces digest collisions between distinct tuples. */
  const constantHash = () => 'c0ffee'.padEnd(64, '0');
  const a = finding({ file: 'src/a.ts', message: 'diagnostic A' });
  const b = finding({ file: 'src/b.ts', message: 'diagnostic B' });
  const c = finding({ file: 'src/c.ts', message: 'diagnostic C' });

  // Two distinct colliding tuples: explicit failure with both tuples named.
  assert.throws(
    () => dedupeFindings([a, b], { hashFn: constantHash }),
    (err) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /collision between distinct canonical finding tuples/i);
      assert.match(err.message, /diagnostic A/);
      assert.match(err.message, /diagnostic B/);
      return true;
    },
    'collision must fail normalization with the colliding evidence in the error',
  );

  // Three or more distinct colliding tuples fail identically.
  assert.throws(() => dedupeFindings([a, b, c], { hashFn: constantHash }), /collision between distinct canonical finding tuples/i);

  // Permutation invariance of the failure: every order fails, never silently
  // drops or mis-merges a record.
  assert.throws(() => dedupeFindings([b, a], { hashFn: constantHash }), /collision/i);
  assert.throws(() => dedupeFindings([c, a, b], { hashFn: constantHash }), /collision/i);
});

test('collision path is exercised through the production normalization code (no optional callback)', () => {
  const constantHash = () => 'c0ffee'.padEnd(64, '0');
  const a = finding({ file: 'x.ts', message: 'A' });
  const b = finding({ file: 'y.ts', message: 'B' });
  // dedupeFindings' DEFAULT path (no options other than the injectable
  // hasher) is the production code — the collision check lives in the
  // function body, not in a test-only hook.
  assert.throws(() => dedupeFindings([a, b], { hashFn: constantHash }));
  // Duplicates of identical tuples still merge under a constant hasher
  // (exact-duplicate semantics remain well-defined).
  const dup = dedupeFindings([a, { ...a, severity: 'critical' }], { hashFn: constantHash });
  assert.equal(dup.length, 1);
  assert.equal(dup[0].severity, 'critical');
});

test('observation identities are verified on distinct tuples sharing a digest (explicit failure)', () => {
  const constantHash = () => 'c0ffee'.padEnd(64, '0');
  const a = finding({ file: 'x.ts', message: 'A' });
  const b = finding({ file: 'y.ts', message: 'B' });
  assignObservationIdentities(a, constantHash);
  assignObservationIdentities(b, constantHash);
  assert.equal(a.observationId, b.observationId, 'constant hasher forces the digest collision');
  assert.throws(
    () => verifyDistinctObservationIdentities([a, b], constantHash),
    /Observation identity collision between distinct canonical tuples/i,
    'distinct observations sharing an observationId must fail normalization',
  );
  // Exact duplicates legitimately share one observation identity — no failure.
  assert.doesNotThrow(() => verifyDistinctObservationIdentities([a, { ...a }], constantHash));
});

test('WP0-F01 adversarial serialization: distinct tuples that aliased under delimiter-joining are distinguished by the production serializer', () => {
  // Two genuinely distinct observations whose raw (unencoded) tuple parts
  // alias under a naive delimiter join:
  //   A: provider 'a', ruleId 'b', file 'c<NUL>x'
  //   B: provider 'a', ruleId 'b<NUL>c', file 'x'
  // Both naive joins equal 'observation<NUL>a<NUL>b<NUL>c<NUL>x<NUL>"1"<NUL>null<NUL>d'.
  const a = finding({ source: { provider: 'a', ruleId: 'b' }, file: `c${IDENTITY_SEPARATOR}x`, message: 'd' });
  const b = finding({ source: { provider: 'a', ruleId: `b${IDENTITY_SEPARATOR}c` }, file: 'x', message: 'd' });

  // Demonstrate the original defect: naive joining of unencoded parts aliases.
  /** @param {string[]} parts */
  const naiveJoin = (parts) => parts.join(IDENTITY_SEPARATOR);
  const naiveA = naiveJoin(['observation', 'a', 'b', `c${IDENTITY_SEPARATOR}x`, 'null', 'null', 'd']);
  const naiveB = naiveJoin(['observation', 'a', `b${IDENTITY_SEPARATOR}c`, 'x', 'null', 'null', 'd']);
  assert.equal(naiveA, naiveB, 'fixture precondition: the two tuples alias under the previous delimiter-joining implementation');

  // The production identity derivation must distinguish them (F01 fix).
  assert.notEqual(
    deriveObservationIdentity(a),
    deriveObservationIdentity(b),
    'production serializer distinguishes tuples that the old joining aliased',
  );
  assert.notEqual(
    deriveFindingIdentity(a),
    deriveFindingIdentity(b),
    'finding identity uses the same unambiguous serializer',
  );
});

test('the shared canonical tuple serializer is applied to observation, finding and fingerprint tuples', () => {
  const crafted = finding({
    source: { provider: `p${IDENTITY_SEPARATOR}q`, ruleId: `r${IDENTITY_SEPARATOR}s` },
    file: `f${IDENTITY_SEPARATOR}g.ts`,
    message: `m${IDENTITY_SEPARATOR}n`,
    title: `t${IDENTITY_SEPARATOR}u`,
  });
  for (const [name, parts] of /** @type {Array<[string, Array<string | number | null>]>} */ ([
    ['observation', canonicalObservationTuple(crafted)],
    ['finding', canonicalFindingTuple(crafted)],
    ['fingerprint', canonicalFingerprintTuple(crafted)],
  ])) {
    const serialized = serializeTuple(parts);
    const segments = serialized.split(IDENTITY_SEPARATOR);
    assert.equal(segments.length, parts.length, `${name}: raw NUL appears only as separator`);
    for (let i = 0; i < segments.length; i++) {
      assert.deepEqual(JSON.parse(segments[i]), parts[i] ?? null, `${name}: part ${i} round-trips through JSON encoding`);
    }
  }
  // A crafted finding is identity-stable: identical inputs derive identical ids.
  const same = JSON.parse(JSON.stringify(crafted));
  assert.equal(deriveObservationIdentity(crafted), deriveObservationIdentity(same));
  assert.equal(deriveFindingIdentity(crafted), deriveFindingIdentity(same));
  assert.equal(deriveFingerprint(crafted), deriveFingerprint(same));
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
