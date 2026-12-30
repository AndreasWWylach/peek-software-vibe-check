// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Increment 5 engineering-judgment discriminating controls.
 *
 * - severity and analyzer confidence never establish defect authority;
 * - weak/uncertain credential evidence is retained (never silently dropped
 *   by advisory policy) and is never lexically promoted;
 * - PHPStan application-correctness diagnostics receive PROPORTIONATE review
 *   consideration without blanket defect promotion or runtime conclusions;
 * - readiness counts OCCURRENCES (category-level dedup withdrawn in the
 *   I5 correctness closure);
 * - dependency guidance uses established fixed-version evidence only;
 * - SQL remediation separates value parameterization from identifier
 *   allowlisting;
 * - tenant remediation never assumes an unestablished tenant model;
 * - CI observations stay measured, never enforcement claims;
 * - awareness-only observations never appear as numbered remediation tasks.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { authorityOf, assessFinding } from '../src/assessment.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';
import { renderFixPrompts, groupRemediationFindings } from '../src/fix-prompts.mjs';
import { parseTrivyJson } from '../src/providers/trivy.mjs';

/** Build a minimal finding for contract fixtures.
 * @param {Record<string, unknown>} overrides
 * @returns {import('../src/types.mjs').Finding}
 */
function finding(overrides = {}) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: 'f1',
    kind: 'teardown',
    file: 'src/a.ts',
    line: 1,
    column: null,
    severity: 'critical',
    pillar: 'security',
    teardownId: 'TD-016',
    title: 'Hardcoded secret',
    message: 'x',
    fixSummary: 'y',
    source: { provider: 'gitleaks', ruleId: 'x' },
    dependency: null,
    advisory: false,
    ...overrides,
  });
}

test('I5-01: informational credential observations are excluded policy, never non-defect and never defect (no lexical promotion)', () => {
  const f = finding({
    advisory: true,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'unknown',
      rationale: 'observation',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'observation',
    },
  });
  assert.equal(authorityOf(f), 'excluded');
  const assessed = assessFinding({ ...f, assessment: undefined, inTests: false, source: { provider: 'gitleaks', ruleId: 'aws-access-token' } });
  assert.equal(assessed.mode, 'none', 'advisory stays no-action — but is NEVER dropped from the report population');
});

test('I5-01: severity and confidence never establish defect authority (defect label + unqualifying evidence = unresolved)', () => {
  const f = finding({
    severity: 'critical',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'x',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'defect',
    },
  });
  // pattern-match evidence does NOT qualify under canConfirmDefect — the
  // label alone never authorizes defect treatment regardless of severity.
  assert.equal(authorityOf(f), 'unresolved');
});

test('I5-01: PHPStan correctness diagnostics are meaningful review signals — never defect authority, never runtime conclusions', () => {
  const f = finding({
    kind: 'hygiene',
    teardownId: null,
    title: 'Call to an undefined method X::y().',
    severity: 'medium',
    pillar: 'qa',
    advisory: true,
    source: { provider: 'phpstan', ruleId: 'method.notFound' },
    assessment: undefined,
  });
  const assessed = assessFinding(f);
  assert.equal(assessed.disposition, 'informational', 'no defect disposition');
  assert.equal(assessed.mode, 'review', 'proportionate consideration: a review obligation');
  assert.equal(authorityOf(finding({ ...f, assessment: assessed })), 'excluded', 'never scored as a defect');
  assert.match(assessed.rationale ?? '', /does not establish runtime behavior/, 'no runtime conclusion');
  // …and it renders as a numbered REVIEW task (engineering consideration),
  // not as an awareness-only entry.
  const { markdown, count } = renderFixPrompts(/** @type {import('../src/types.mjs').Report} */ ({ engine: { name: 'vibe-check', version: '0.1.0', commit: 't' }, generatedAt: '2026-12-29T00:00:00Z', findings: [{ ...f, assessment: assessed }] }));
  assert.equal(count, 1, 'one actionable review item');
  assert.ok(markdown.includes('— REVIEW'), 'rendered as a review task');
  assert.ok(!markdown.includes('Awareness-only'), 'not an awareness-only entry');
});

test('I5-01 (I5-F01 corrected): readiness counts OCCURRENCES — category identity never conflates distinct findings', () => {
  const confirmed = {
    disposition: 'confirmed',
    mode: 'fix',
    confidence: 'high',
    artifactRole: 'production',
    rationale: 'x',
    evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'unknown', limitations: [] },
    confirmation: 'defect',
  };
  const ev = () => ({ ...confirmed, evidence: { ...confirmed.evidence } });
  // Two independent findings sharing one teardown ID remain distinct
  // occurrences — the withdrawn category-level dedup must not re-enter.
  const sharedTd = [
    finding({ id: 'a1', file: 'a.ts', teardownId: 'TD-008', assessment: ev() }),
    finding({ id: 'a2', file: 'b.ts', teardownId: 'TD-008', assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sharedTd)).criticalDefects, 2, 'same teardown, two occurrences');
  // Two independent hygiene findings sharing one analyzer rule ID remain distinct.
  const sharedRule = [
    finding({ id: 'h1', file: 'a.ts', teardownId: null, source: { provider: 'gosec', ruleId: 'G101' }, assessment: ev() }),
    finding({ id: 'h2', file: 'b.ts', teardownId: null, source: { provider: 'gosec', ruleId: 'G101' }, assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sharedRule)).criticalDefects, 2, 'same rule, two occurrences');
  // Distinct occurrences within the same file remain distinct.
  const sameFile = [
    finding({ id: 's1', file: 'a.ts', line: 1, teardownId: 'TD-008', assessment: ev() }),
    finding({ id: 's2', file: 'a.ts', line: 2, teardownId: 'TD-008', assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sameFile)).criticalDefects, 2, 'same file, two occurrences');
  const mixed = [...sharedTd, finding({ id: 'a3', teardownId: 'TD-002', assessment: ev() })];
  assert.equal(countCodeReadiness(/** @type {any} */ (mixed)).criticalDefects, 3, 'distinct teardowns are distinct defects');
});

test('I5-02: dependency guidance communicates established fixed-version evidence only (trivy FixedVersion persisted, absent = disclosed)', () => {
  const report = JSON.stringify({
    Results: [
      {
        Target: '/repo/composer.lock',
        Type: 'composer',
        Vulnerabilities: [
          { VulnerabilityID: 'CVE-1', PkgName: 'known/pkg', InstalledVersion: '1.0.0', FixedVersion: '1.2.0', Severity: 'HIGH', Title: 't', Description: 'd' },
          { VulnerabilityID: 'CVE-2', PkgName: 'unknown/pkg', InstalledVersion: '2.0.0', Severity: 'HIGH', Title: 't', Description: 'd' },
        ],
      },
    ],
  });
  const findings = parseTrivyJson(report, '/repo');
  const known = findings.find((f) => f.dependency?.package === 'known/pkg');
  const unknown = findings.find((f) => f.dependency?.package === 'unknown/pkg');
  assert.equal(known?.dependency?.fixedVersion, '1.2.0', 'established fixed version persisted');
  assert.equal(unknown?.dependency?.fixedVersion, null, 'absent fixed version is null, never fabricated');
  const { markdown } = renderFixPrompts(/** @type {import('../src/types.mjs').Report} */ ({ engine: { name: 'vibe-check', version: '0.1.0', commit: 't' }, generatedAt: '2026-12-29T00:00:00Z', findings }));
  assert.ok(markdown.includes('advisory-record fixed version: 1.2.0'), 'established evidence communicated');
  assert.ok(markdown.includes('advisory-record fixed version: not established'), 'absence disclosed, never guessed');
  assert.ok(!markdown.includes('same major range'), 'no fabricated compatible upgrade targeting');
  assert.ok(markdown.includes('Exploitability and reachability'), 'exploitability/reachability uncertainty preserved');
});

test('I5-03: SQL remediation separates value parameterization from identifier allowlisting (catalog + every rule variant)', () => {
  const catalog = JSON.parse(readFileSync(new URL('../catalog/teardowns.json', import.meta.url), 'utf8'));
  const td033 = /** @type {{ id: string; fixSummary: string }} */ (catalog.teardowns.find((/** @type {any} */ t) => t.id === 'TD-033'));
  assert.ok(td033, 'TD-033 in catalog');
  assert.match(td033.fixSummary, /cannot be parameterized/, 'identifier caveat present');
  assert.match(td033.fixSummary, /allowlist/i, 'allowlisting advice present');
  assert.doesNotMatch(td033.fixSummary, /%s placeholder/, 'the PHP-specific prepare() text class is eliminated');
  for (const lang of ['go', 'php', 'python', 'typescript']) {
    const rule = readFileSync(new URL(`../rules/peek/TD-033/${lang}.yaml`, import.meta.url), 'utf8');
    assert.match(rule, /fixSummary: '?Bind VALUE inputs as query parameters/, `${lang}: value-parameterization wording`);
    assert.match(rule, /cannot be parameterized/, `${lang}: identifier caveat present`);
    assert.doesNotMatch(rule, /%s placeholder/, `${lang}: no PHP-specific prepare() class`);
  }
});

test('I5-03: tenant remediation never assumes an unestablished tenant model (catalog TD-008 is conditional)', () => {
  const catalog = JSON.parse(readFileSync(new URL('../catalog/teardowns.json', import.meta.url), 'utf8'));
  const td008 = /** @type {{ id: string; fixSummary: string }} */ (catalog.teardowns.find((/** @type {any} */ t) => t.id === 'TD-008'));
  assert.ok(td008);
  assert.match(td008.fixSummary, /Establish the identifier's provenance/, 'investigation-first');
  assert.match(td008.fixSummary, /where the object is tenant-owned/, 'tenant scoping is conditional on an established tenant model');
});

test('I5-03: CI observations are measured, never enforcement claims', () => {
  const { markdown } = renderFixPrompts(/** @type {import('../src/types.mjs').Report} */ ({
    engine: { name: 'vibe-check', version: '0.1.0', commit: 't' },
    generatedAt: '2026-12-29T00:00:00Z',
    findings: [
      finding({
        kind: 'hygiene',
        teardownId: null,
        pillar: 'qa',
        severity: 'medium',
        title: 'No CI pipeline detected',
        message: 'No CI config file was found in the inspected repository — automated enforcement of tests and checks on every change is not established by this repository.',
        fixSummary: 'Add a CI pipeline that installs dependencies and runs the test suite on every push.',
        source: { provider: 'ci', ruleId: 'no-pipeline' },
        assessment: {
          disposition: 'suspected',
          mode: 'investigate',
          confidence: 'medium',
          artifactRole: 'production',
          rationale: 'CI absence observed.',
          evidence: { origin: 'heuristic', proposition: 'observation-occurred', trustBoundary: 'unknown', limitations: [] },
          confirmation: 'transitional',
        },
      }),
    ],
  }));
  assert.ok(markdown.includes('is not established'), 'measured, never claimed absent-enforcement');
  assert.ok(!markdown.includes('not enforced on every change'), 'no unsupported non-enforcement claim');
});

test('I5-03: mixed actionable and awareness-only populations — checklist counts only engineering assignments', () => {
  const actionable = finding({
    kind: 'teardown',
    assessment: {
      disposition: 'suspected',
      mode: 'investigate',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'x',
      evidence: { origin: 'heuristic', proposition: 'observation-occurred', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'transitional',
    },
  });
  const awareness = finding({
    id: 'aw1',
    kind: 'hygiene',
    teardownId: null,
    title: 'Advisory observation',
    advisory: true,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'build',
      rationale: 'advisory',
      evidence: { origin: 'heuristic', proposition: 'observation-occurred', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'observation',
    },
  });
  const report = /** @type {import('../src/types.mjs').Report} */ ({ engine: { name: 'vibe-check', version: '0.1.0', commit: 't' }, generatedAt: '2026-12-29T00:00:00Z', findings: [actionable, awareness] });
  const { markdown, count } = renderFixPrompts(report);
  assert.equal(count, 1);
  assert.ok(markdown.includes('## Checklist (1 remediation items)'), 'checklist counts only the actionable item');
  assert.ok(markdown.includes('## Awareness-only observations'), 'awareness section rendered');
  assert.ok(!markdown.includes('- [ ] 2.'), 'awareness entry never numbered');
  const groups = groupRemediationFindings([actionable, awareness]);
  assert.equal(groups.length, 2, 'both populations remain in the assessment grouping evidence');
});
