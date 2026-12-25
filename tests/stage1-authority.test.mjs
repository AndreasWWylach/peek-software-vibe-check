// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 1B acceptance tests (T01–T15) — assessment authority,
 * updated for the Stage 1B bounded correctness closure (S1B-F01–F08).
 *
 * These tests exercise the REAL production path — assessFinding/
 * resolveDisposition/applySourceContext, authorityOf, computeScores,
 * computeReadiness/countCodeReadiness, groupRemediationFindings/
 * renderFixPrompts, renderMarkdown — and pin the corrected contract:
 *
 *   - pattern matches are transitional risk observations (investigate, never
 *     mandatory correction);
 *   - defect authority requires `confirmation === 'defect'` AND qualifying
 *     application evidence (`canConfirmDefect`) — the label alone never
 *     authorizes correction (S1B-F03);
 *   - lexical shape never establishes non-defect (S1B-F01); policy
 *     exclusions (advisory/informational/unsupported/suppressed) are
 *     `excluded`, not non-defect (S1B-F02);
 *   - missing or incomplete assessments are unresolved and reconciled to
 *     investigate before persistence (S1B-F06);
 *   - grouping identities use the effective authorized per-finding action
 *     (S1B-F04/F05) — no cross-member authority transfer.
 *
 * Where a test injects an assessment labeled `confirmation: 'defect'` or a
 * non-defect proposition, the injection verifies the DOWNSTREAM contract
 * only — it is explicitly NOT a claim that the engine can detect such a
 * defect or non-defect end-to-end (no production evidence producer exists).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  applySourceContext,
  assessFinding,
  assessFindings,
  authorityOf,
  resolveDisposition,
} from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { computeReadiness, countCodeReadiness } from '../src/readiness.mjs';
import { groupRemediationFindings, renderFixPrompts } from '../src/fix-prompts.mjs';
import { renderMarkdown } from '../src/report.mjs';
import { lookupTeardown } from '../src/catalog.mjs';
import { selectScoredCodeFindings } from '../src/run.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */
/** @typedef {import('../src/types.mjs').Report} Report */

/**
 * Build a minimal teardown finding.
 * @param {Partial<Finding>} overrides
 * @returns {Finding}
 */
function finding(overrides) {
  return /** @type {Finding} */ ({
    id: 'test:1',
    kind: 'teardown',
    teardownId: 'TD-016',
    file: 'src/app.go',
    line: 3,
    column: null,
    severity: 'critical',
    pillar: 'security',
    title: 'Hardcoded credential',
    message: null,
    fixSummary: 'Establish whether the matched value is an actual credential.',
    source: { provider: 'gitleaks', ruleId: 'generic-api-key' },
    dependency: null,
    ...overrides,
  });
}

/**
 * A minimal report for renderFixPrompts / renderMarkdown.
 * @param {Finding[]} findings
 */
function reportWith(findings) {
  return /** @type {Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-17T00:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings,
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  }));
}

/**
 * A VALID evidence-supported defect assessment (S1B-F03): the defect
 * confirmation is backed by application-level evidence with the asserted
 * defect proposition. Downstream-contract injection only.
 * @param {string} [rationale]
 * @returns {NonNullable<Finding['assessment']>}
 */
function defectAssessment(rationale = 'Direct application evidence (injected).') {
  return {
    disposition: 'confirmed',
    mode: 'fix',
    confidence: 'high',
    artifactRole: 'production',
    rationale,
    confirmation: 'defect',
    evidence: {
      origin: 'application-evidence',
      proposition: 'defect-demonstrated',
      trustBoundary: 'inferred',
      limitations: [],
    },
  };
}

/**
 * The PRODUCTION readiness population selection (readiness.mjs
 * countCodeReadiness — the same function run.mjs consumes) plus the pure
 * verdict. Findings must already be the scored code population (the caller
 * removes dependency/in-test/policy-excluded findings, mirroring run.mjs).
 * @param {Finding[]} codeFindings
 * @param {{ deps?: { critical: number; high: number }; ci?: { noPipeline: boolean; noTests: boolean; noCoverage: boolean } }} [overrides]
 * @returns {import('../src/types.mjs').Readiness}
 */
function readinessFrom(codeFindings, overrides = {}) {
  return computeReadiness({
    deps: overrides.deps ?? { critical: 0, high: 0 },
    code: countCodeReadiness(codeFindings),
    ci: overrides.ci ?? CLEAN_CI,
    appCheckOff: null,
    disabledCount: 0,
  });
}

const CLEAN_CI = { noPipeline: false, noTests: false, noCoverage: false };

test('T01: a transitional credential observation investigates — consistent across JSON, AUDIT and FIX-PROMPTS, no rotation instruction', () => {
  // The V-WP1-05 authority-failure class: a gitleaks/gosec pattern match for a
  // credential-like value promoted to a confirmed critical credential defect
  // with rotation prompts. Stage 1B corrects this at the assessment boundary.
  const f = finding({
    teardownId: 'TD-016',
    severity: 'critical',
    file: 'src/app.go',
    line: 3,
    source: { provider: 'gitleaks', ruleId: 'generic-api-key' },
    fixSummary: 'Rotate the leaked key immediately and move it to a secret store.',
  });

  const assessment = assessFinding(f);
  f.assessment = assessment;

  // Normalized JSON: confirmed (legacy disposition) but TRANSITIONAL — the
  // authoritative action is investigation, never mandatory correction.
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.confirmation, 'transitional');
  assert.equal(authorityOf(f), 'unresolved', 'pattern matches are unresolved risk observations');

  // AUDIT: the finding block renders the transitional note and no fix strategy.
  const audit = renderMarkdown(reportWith([f]));
  assert.match(audit, /Transitional confirmation/);
  assert.ok(!audit.includes('🔧 Fix:'), 'no fix strategy for a transitional observation');
  assert.ok(
    !audit.includes('Rotate the leaked key immediately'),
    'no unconditional rotation instruction in the audit',
  );

  // FIX-PROMPTS: investigate directive, evidence first; never a Fix block.
  const prompts = renderFixPrompts(reportWith([f])).markdown;
  assert.match(prompts, /\*\*Investigate:\*\*/);
  assert.ok(!prompts.includes('**Fix:**'), 'no mandatory fix block');
  assert.ok(
    !prompts.includes('Rotate the leaked key immediately'),
    'no rotation instruction in the remediation prompts',
  );

  // Readiness: an unresolved CRITICAL observation blocks launch with an
  // investigation requirement — never reported as a confirmed defect.
  const readiness = readinessFrom([f]);
  assert.equal(readiness.status, 'no-go');
  assert.ok(
    readiness.conditions.some((c) => c.includes('unresolved critical code observation')),
    'investigate wording, not defect wording',
  );
  assert.ok(
    !readiness.conditions.some((c) => c.includes('confirmed critical code defect')),
    'never reported as a confirmed defect',
  );
});

test('T02 (S1B-F01): lexical shape never establishes non-defect — identifier-shaped, credential-shaped and digit/case G101 values all stay unresolved', () => {
  // The rejected Stage 1B lexical classifier (principal S1B-F01) is REMOVED:
  // a quoted lowercase letters/underscores value is not evidence-supported
  // non-credential material — a genuinely weak hardcoded credential can have
  // exactly the same lexical shape. All three controls must stay unresolved
  // risk observations through the corrected transitional path.
  const controls = [
    // Identifier-shaped context-key constant (Vergo class).
    { name: 'identifier-shaped', file: 'src/ctx.go', line: 'const ctxAPIKeyAuth = "api_key_auth"\n', title: 'identifier-shaped context-key constant' },
    // Inert credential-shaped constant with the SAME lowercase word-list shape.
    { name: 'credential-shaped', file: 'src/inert.go', line: 'const apiSecretKey = "keep_this_secret_private"\n', title: 'credential-shaped lowercase constant' },
    // Existing digit/case-bearing control.
    { name: 'digit-case control', file: 'src/real.go', line: 'const apiKey = "AKIA1A2B3C4D5E6F7G8H"\n', title: 'digit/case-bearing control' },
  ];
  for (const control of controls) {
    const root = mkdtempSync(join(tmpdir(), 'vibe-s1b-f01-'));
    try {
      mkdirSync(join(root, 'src'), { recursive: true });
      writeFileSync(join(root, control.file), control.line, 'utf8');
      const f = finding({
        teardownId: 'TD-016',
        file: control.file,
        line: 1,
        source: { provider: 'gosec', ruleId: 'G101' },
      });

      // The lexical classifier no longer exists: source context never refines.
      applySourceContext(f, root);
      assert.ok(f.advisory === undefined, `${control.name}: never advisory from lexical shape`);
      assert.ok(f.assessment === undefined, `${control.name}: no source-context refinement`);

      // The standard transitional assessment path preserves the observation:
      // original evidence/severity, unresolved authority, investigation mode.
      assessFindings([f]);
      const a = /** @type {NonNullable<Finding['assessment']>} */ (
        /** @type {unknown} */ (f.assessment)
      );
      assert.equal(a.disposition, 'confirmed', `${control.name}: confirmed (legacy disposition)`);
      assert.equal(a.mode, 'investigate', `${control.name}: investigation, never mandatory correction`);
      assert.equal(a.confirmation, 'transitional', `${control.name}: transitional`);
      assert.equal(f.severity, 'critical', `${control.name}: original severity preserved`);
      assert.equal(authorityOf(f), 'unresolved', `${control.name}: unresolved authority`);

      // No mandatory rotation instruction anywhere downstream.
      const prompts = renderFixPrompts(reportWith([f])).markdown;
      assert.match(prompts, /\*\*Investigate:\*\*/, `${control.name}: investigate directive`);
      assert.ok(!prompts.includes('**Fix:**'), `${control.name}: no fix block`);

      // Existing eligible score contribution retained.
      const eligible = [f].filter(
        (x) => x.kind !== 'dependency' && !x.inTests && !x.advisory &&
          x.assessment?.disposition !== 'unsupported' && x.assessment?.disposition !== 'suppressed',
      );
      assert.equal(eligible.length, 1, `${control.name}: remains score-eligible`);
      assert.ok(computeScores(eligible).total > 0, `${control.name}: keeps its score contribution`);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('T03 (S1B-F02): genuinely sufficient non-defect evidence receives the appropriate downstream treatment (contract test — no production producer)', () => {
  // S1B-F02: established non-defect is a distinct authority class, exercised
  // here through an INJECTED assessment whose application-level evidence
  // carries an explicit non-defect proposition. No production evidence
  // producer emits this today — this pins the downstream contract only.
  const f = finding({
    severity: 'critical',
    advisory: true, // reported, not scored — the scoring eligibility filter
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct source evidence establishes the value is not credential material (injected).',
      evidence: {
        origin: 'application-evidence',
        proposition: 'non-credential-constant',
        trustBoundary: 'inferred',
        limitations: ['Injected contract evidence — no production producer emits this.'],
      },
      confirmation: 'observation',
    },
  });

  assert.equal(authorityOf(f), 'non-defect', 'evidence explicitly establishes non-defect');

  // No blocker, no score, no correction — reported for awareness.
  assert.equal(readinessFrom([f]).status, 'go', 'non-defect contributes no blocker');
  const scored = computeScores(
    [f].filter((x) => x.kind !== 'dependency' && !x.inTests && !x.advisory),
  );
  assert.equal(scored.total, 0, 'advisory/informational non-defect is not scored');

  const prompts = renderFixPrompts(reportWith([f])).markdown;
  assert.match(prompts, /\*\*No action:\*\*/);
  assert.ok(!prompts.includes('**Fix:**'));
  assert.ok(!prompts.includes('**Investigate:**'));

  // S1B-F02 control: the SAME shape WITHOUT the non-defect proposition is a
  // policy exclusion (excluded), never evidence-established non-defect.
  const policyOnly = finding({
    severity: 'critical',
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Policy-based informational classification.',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [],
      },
      confirmation: 'observation',
    },
  });
  assert.equal(authorityOf(policyOnly), 'excluded');
});

test('T04: an injected DEFECT confirmation with qualifying evidence exercises the authorized downstream contract (downstream verification only)', () => {
  // The injection verifies that an evidence-supported defect-confirmed
  // assessment flows through fix mode, fix presentation and resolve-
  // conditions — NOT that the engine can produce such a confirmation
  // end-to-end (production-path positive control remains separately
  // authorized).
  const f = finding({
    severity: 'critical',
    fixSummary: 'Use parameterized queries.',
    assessment: defectAssessment(),
  });

  assert.equal(authorityOf(f), 'defect');

  const prompts = renderFixPrompts(reportWith([f])).markdown;
  assert.match(prompts, /\*\*Fix:\*\*/);
  assert.match(prompts, /Use parameterized queries\./);

  const audit = renderMarkdown(reportWith([f]));
  assert.ok(audit.includes('🔧 Fix: Use parameterized queries.'), 'defect-confirmed fix strategy rendered');

  const readiness = readinessFrom([f]);
  assert.equal(readiness.status, 'no-go');
  assert.ok(readiness.conditions.some((c) => c.includes('confirmed critical code defect(s) — resolve before launch.')));
});

test('T05: mixed remediation population — defect and unresolved members of one teardown never share a group or a strategy', () => {
  const defect = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/a.go',
    line: 1,
    fixSummary: 'Move the secret to the environment and rotate it.',
    assessment: defectAssessment(),
  });
  const unresolved = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/b.go',
    line: 2,
    fixSummary: 'Move the secret to the environment and rotate it.',
  });
  unresolved.assessment = assessFinding(unresolved);

  const groups = groupRemediationFindings([defect, unresolved]);
  assert.equal(groups.length, 2, 'no authority transfer — separate groups');
  assert.deepEqual(
    groups.map((g) => g.mode).sort(),
    ['fix', 'investigate'],
  );

  const prompts = renderFixPrompts(reportWith([defect, unresolved])).markdown;
  const fixBlocks = (prompts.match(/^\*\*Fix:\*\*/gm) ?? []).length;
  const investigateBlocks = (prompts.match(/^\*\*Investigate:\*\*/gm) ?? []).length;
  assert.equal(fixBlocks, 1, 'exactly one fix directive (the defect member)');
  assert.equal(investigateBlocks, 1, 'exactly one investigate directive (the unresolved member)');
});

test('T06: missing or incomplete assessment is unresolved — never defect, never mandatory correction', () => {
  // Missing assessment: authorityOf unresolved; deriveMode investigate even
  // with a catalog fixSummary.
  const noAssessment = finding({ fixSummary: 'Use parameterized queries.' });
  assert.equal(authorityOf(noAssessment), 'unresolved');
  const noAssessmentGroup = groupRemediationFindings([noAssessment]);
  assert.equal(noAssessmentGroup[0].mode, 'investigate');

  // Incomplete assessment: mode 'fix' but NO confirmation — the old persisted
  // shape must not authorize mandatory correction (authorityOf-consistent).
  const incomplete = finding({
    fixSummary: 'Use parameterized queries.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Legacy persisted assessment without confirmation.',
      // confirmation omitted — incomplete.
    },
  });
  assert.equal(authorityOf(incomplete), 'unresolved');
  const incompleteGroup = groupRemediationFindings([incomplete]);
  assert.equal(incompleteGroup[0].mode, 'investigate', 'mode fix without defect confirmation never fixes');
  const prompts = renderFixPrompts(reportWith([incomplete])).markdown;
  assert.match(prompts, /\*\*Investigate:\*\*/);
  assert.ok(!prompts.includes('**Fix:**'));

  // Control: the same shape WITH defect confirmation AND qualifying evidence
  // stays fix (T04/T11).
  const complete = finding({
    fixSummary: 'Use parameterized queries.',
    assessment: defectAssessment(),
  });
  assert.equal(authorityOf(complete), 'defect');
  assert.equal(groupRemediationFindings([complete])[0].mode, 'fix');

  // S1B-F06: assessFindings reconciles a defect label WITHOUT evidence — the
  // persisted assessment and the downstream action must agree.
  const labeled = finding({
    fixSummary: 'Use parameterized queries.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Label only, no evidence.',
      confirmation: 'defect',
    },
  });
  assessFindings([labeled]);
  const la = /** @type {NonNullable<Finding['assessment']>} */ (labeled.assessment);
  assert.equal(la.confirmation, 'transitional', 'defect label without evidence reconciled');
  assert.equal(la.mode, 'investigate', 'no mandatory correction from a bare label');
  assert.match(la.rationale, /not supported/i, 'limitation disclosed in the rationale');
  assert.equal(authorityOf(labeled), 'unresolved');
});

test('T07: readiness decision matrix — defects, unresolved observations, dependencies and CI', () => {
  /** @param {Partial<Parameters<typeof computeReadiness>[0]>} overrides */
  const ready = (overrides) =>
    computeReadiness({
      deps: { critical: 0, high: 0 },
      code: { criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 },
      ci: CLEAN_CI,
      appCheckOff: null,
      disabledCount: 0,
      ...overrides,
    });

  // Clean bill → go.
  assert.equal(ready({}).status, 'go');

  // Critical defect → no-go, resolve wording.
  const cd = ready({ code: { criticalDefects: 1, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 } });
  assert.equal(cd.status, 'no-go');
  assert.ok(cd.conditions.some((c) => c.includes('1 confirmed critical code defect(s) — resolve before launch.')));

  // High defect → conditional, review wording.
  const hd = ready({ code: { criticalDefects: 0, highDefects: 2, criticalUnresolved: 0, highUnresolved: 0 } });
  assert.equal(hd.status, 'conditional');
  assert.ok(hd.conditions.some((c) => c.includes('2 confirmed high code defect(s) — review before launch.')));

  // Unresolved critical observation → no-go, investigate wording.
  const cu = ready({ code: { criticalDefects: 0, highDefects: 0, criticalUnresolved: 1, highUnresolved: 0 } });
  assert.equal(cu.status, 'no-go');
  assert.ok(cu.conditions.some((c) => c.includes('1 unresolved critical code observation(s) — investigate before launch.')));

  // Unresolved high observation → conditional, investigation wording.
  const hu = ready({ code: { criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 3 } });
  assert.equal(hu.status, 'conditional');
  assert.ok(hu.conditions.some((c) => c.includes('3 unresolved high code observation(s) — investigation required before launch.')));

  // Dependency critical → no-go (unchanged); high deps + CI gap → conditional.
  assert.equal(ready({ deps: { critical: 1, high: 0 } }).status, 'no-go');
  const ciGap = ready({ ci: { noPipeline: false, noTests: false, noCoverage: true } });
  assert.equal(ciGap.status, 'conditional');
  assert.ok(ciGap.conditions.some((c) => c.includes('coverage')));

  // S1B-F02: policy exclusions (unsupported/suppressed) are 'excluded', not
  // non-defect — unscored/unsupported does not establish non-defect; they
  // contribute no blockers either way.
  const unsupported = finding({
    severity: 'critical',
    assessment: {
      disposition: 'unsupported',
      mode: 'review',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Unsupported abstraction.',
    },
  });
  const suppressed = finding({
    severity: 'critical',
    assessment: {
      disposition: 'suppressed',
      mode: 'none',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Suppressed.',
    },
  });
  assert.equal(authorityOf(unsupported), 'excluded');
  assert.equal(authorityOf(suppressed), 'excluded');
  assert.equal(readinessFrom([unsupported, suppressed]).status, 'go');
});

test('T08: TD-016 cross-surface consistency — no PaymentIntent wording, no unconditional rotation', async () => {
  const fact = await lookupTeardown('TD-016');
  assert.ok(fact, 'TD-016 catalog fact present');
  const wording = fact?.fixSummary ?? '';
  assert.ok(!wording.includes('PaymentIntent'), 'no Stripe-specific wording in the shared catalog fact');
  assert.match(wording, /Establish whether the matched value is an actual credential/i);
  assert.match(wording, /If confirmed/i, 'rotation guidance is conditional on confirmation');

  // A transitional TD-016 finding renders no fix strategy and no rotation
  // instruction in either developer-facing artifact.
  const f = finding({
    teardownId: 'TD-016',
    severity: 'critical',
    fixSummary: wording,
  });
  f.assessment = assessFinding(f);

  const prompts = renderFixPrompts(reportWith([f])).markdown;
  assert.match(prompts, /\*\*Investigate:\*\*/);
  assert.ok(!prompts.includes('**Fix:**'));
  assert.ok(!prompts.includes('PaymentIntent'));
  assert.ok(!prompts.includes('revoke or rotate'), 'conditional catalog wording never reaches a non-defect prompt as a directive');

  const audit = renderMarkdown(reportWith([f]));
  assert.ok(!audit.includes('PaymentIntent'));
  assert.match(audit, /Transitional confirmation/);
});

test('T09: accepted semantic controls preserved — unsupported-abstraction review and advisory handling', () => {
  // TD-008 `.DB()` accessor: reported but unsupported → review, non-defect,
  // never mandatory correction.
  const root = mkdtempSync(join(tmpdir(), 'vibe-s1b-t09-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'tx.go'), 'tx.DB().Exec("SELECT 1")\n', 'utf8');
    const td008 = /** @type {Finding} */ ({
      ...finding({ teardownId: 'TD-008', title: 'Missing tenant isolation' }),
      file: 'src/tx.go',
      line: 1,
    });
    applySourceContext(td008, root);
    assert.equal(td008.assessment?.disposition, 'unsupported');
    assert.equal(td008.assessment?.mode, 'review');
    assert.equal(authorityOf(td008), 'excluded', 'unsupported is a policy exclusion, not non-defect');
    const groups = groupRemediationFindings([td008]);
    assert.equal(groups[0].mode, 'review');
    assert.equal(groups[0].unsupported, true);
    const prompts = renderFixPrompts(reportWith([td008])).markdown;
    assert.match(prompts, /\*\*Review:\*\*/);
    assert.ok(!prompts.includes('**Fix:**'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }

  // Advisory findings (e.g. a secret in a conventional config file): reported,
  // not scored, review mode — unchanged.
  const advisory = finding({ kind: 'hygiene', advisory: true, source: { provider: 'gitleaks', ruleId: 'conventional-config' } });
  const a = assessFinding(advisory);
  assert.equal(a.disposition, 'informational');
  assert.equal(a.mode, 'none');
  assert.equal(a.confirmation, 'observation');
  advisory.assessment = a;
  assert.equal(authorityOf(advisory), 'excluded', 'advisory is a policy exclusion, not non-defect');
  const advisoryGroups = groupRemediationFindings([advisory]);
  assert.equal(advisoryGroups[0].mode, 'none', 'informational advisories record no action');
  const advisoryPrompts = renderFixPrompts(reportWith([advisory])).markdown;
  assert.match(advisoryPrompts, /\*\*No action:\*\*/);
  assert.ok(!advisoryPrompts.includes('**Fix:**'));

  // Dependency advisories keep their fix authority (advisory-database branch).
  const dep = /** @type {Finding} */ ({
    ...finding({ kind: 'dependency', teardownId: null, title: 'left-pad CVE' }),
    dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
  });
  const d = assessFinding(dep);
  assert.equal(d.disposition, 'confirmed');
  assert.equal(d.mode, 'fix', 'dependency advisories keep universal-upgrade fix authority');
  assert.equal(d.confirmation, 'transitional');
});

test('T10: score integrity — assessment authority never reweights contributions', () => {
  // The same severity contributes the same points regardless of confirmation
  // class — authority governs ACTION and READINESS, not score weights.
  const defect = finding({
    severity: 'critical',
    assessment: defectAssessment('Injected.'),
  });
  const transitional = finding({
    teardownId: 'TD-008',
    title: 'Missing tenant isolation',
    severity: 'critical',
    file: 'src/b.go',
    line: 4,
  });
  transitional.assessment = assessFinding(transitional);

  const single = computeScores([defect]);
  const paired = computeScores([defect, transitional]);
  assert.equal(paired.total, single.total + single.total, 'transitional and defect confirmations score identically');
  assert.ok(single.total > 0);

  // The disposition/eligibility filter is unchanged: unsupported and advisory
  // findings are excluded, transitional observations are included.
  const advisory = finding({ severity: 'critical', file: 'src/c.go', line: 5, advisory: true });
  advisory.assessment = assessFinding(advisory);
  const unsupported = finding({
    severity: 'critical',
    file: 'src/d.go',
    line: 6,
    assessment: {
      disposition: 'unsupported',
      mode: 'review',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'x',
    },
  });
  const eligible = [defect, transitional, advisory, unsupported].filter(
    (x) => x.kind !== 'dependency' && !x.inTests && !x.advisory &&
      x.assessment?.disposition !== 'unsupported' && x.assessment?.disposition !== 'suppressed',
  );
  assert.deepEqual(eligible.map((x) => x.file).sort(), ['src/app.go', 'src/b.go']);
  assert.equal(computeScores(eligible).total, single.total * 2);

  // The defect-confirmation decision itself is bounded: only
  // application-evidence with the asserted defect proposition can reach it.
  const defectDecision = resolveDisposition(
    {
      origin: 'application-evidence',
      proposition: 'defect-demonstrated',
      trustBoundary: 'inferred',
      limitations: [],
    },
    { artifactRole: 'production', confidence: 'high', confirmedRationale: 'direct evidence' },
  );
  assert.equal(defectDecision.confirmation, 'defect');
  const patternDecision = resolveDisposition(
    {
      origin: 'pattern-match',
      proposition: 'pattern-matched',
      trustBoundary: 'unknown',
      limitations: [],
    },
    { artifactRole: 'production', confidence: 'high', confirmedRationale: 'pattern match' },
  );
  assert.equal(patternDecision.confirmation, 'transitional');
  assert.equal(patternDecision.mode, 'investigate');
});

test('T11 (S1B-F03/F06): the evidence contract governs defect authority — discriminating matrix', () => {
  // Valid defect confirmation with qualifying application evidence.
  const valid = finding({ assessment: defectAssessment() });
  assert.equal(authorityOf(valid), 'defect');
  assessFindings([valid]);
  assert.equal(valid.assessment?.confirmation, 'defect', 'valid evidence never rewritten');
  assert.equal(valid.assessment?.mode, 'fix');

  // Defect label with MISSING evidence → reconciled, unresolved.
  const missingEvidence = finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Label only.',
      confirmation: 'defect',
    },
  });
  assert.equal(authorityOf(missingEvidence), 'unresolved');
  assessFindings([missingEvidence]);
  assert.equal(missingEvidence.assessment?.confirmation, 'transitional');
  assert.equal(missingEvidence.assessment?.mode, 'investigate');
  assert.equal(authorityOf(missingEvidence), 'unresolved');

  // Defect label with INCOMPATIBLE evidence origin/proposition → reconciled.
  const incompatible = finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Pattern match.',
      confirmation: 'defect',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [],
      },
    },
  });
  assert.equal(authorityOf(incompatible), 'unresolved');
  assessFindings([incompatible]);
  assert.equal(incompatible.assessment?.confirmation, 'transitional');
  assert.equal(incompatible.assessment?.mode, 'investigate');
  assert.match(incompatible.assessment?.rationale ?? '', /does not qualify as defect confirmation/);

  // Fix mode with missing confirmation → investigate (already covered in T06;
  // here the assessFindings reconciliation path).
  const fixNoConfirmation = finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Persisted legacy shape.',
    },
  });
  assessFindings([fixNoConfirmation]);
  assert.equal(fixNoConfirmation.assessment?.mode, 'investigate');
  assert.equal(authorityOf(fixNoConfirmation), 'unresolved');

  // Transitional confirmation with an incompatible fix mode → investigate.
  const transitionalFix = finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Pattern match.',
      confirmation: 'transitional',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [],
      },
    },
  });
  assessFindings([transitionalFix]);
  assert.equal(transitionalFix.assessment?.mode, 'investigate');

  // Valid dependency advisory-database fix mode is preserved.
  const dep = /** @type {Finding} */ ({
    ...finding({ kind: 'dependency', teardownId: null, title: 'left-pad CVE' }),
    dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
  });
  const d = assessFinding(dep);
  assert.equal(d.mode, 'fix');
  assert.equal(d.confirmation, 'transitional');
  dep.assessment = d;
  assessFindings([dep]);
  assert.equal(dep.assessment?.mode, 'fix', 'dependency advisory fix authority preserved');

  // Valid existing provider-attached assessment is preserved untouched
  // (REG-004 unsupported class).
  const providerAttached = finding({
    teardownId: 'TD-008',
    title: 'Missing tenant isolation',
    assessment: {
      disposition: 'unsupported',
      mode: 'review',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Unsupported transaction abstraction.',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: ['Unsupported abstraction.'],
      },
      confirmation: 'transitional',
    },
  });
  const before = JSON.stringify(providerAttached.assessment);
  assessFindings([providerAttached]);
  assert.equal(JSON.stringify(providerAttached.assessment), before, 'valid provider assessment byte-identical');
});

test('T12 (S1B-F07): readiness eligibility — the production population selection restricts unresolved observations to security signals', () => {
  // countCodeReadiness IS the production function run.mjs consumes.
  const eligibleCritical = finding({ severity: 'critical' }); // teardown security, unassessed → unresolved
  const eligibleHigh = finding({ severity: 'high', file: 'src/b.go', line: 4 });
  const counts = countCodeReadiness([eligibleCritical, eligibleHigh]);
  assert.deepEqual(counts, { criticalDefects: 0, highDefects: 0, criticalUnresolved: 1, highUnresolved: 1 });
  assert.equal(readinessFrom([eligibleCritical]).status, 'no-go');
  assert.equal(readinessFrom([eligibleHigh]).status, 'conditional');

  // Optional hardening observations (high/critical) acquire no restriction.
  const hardeningAssessment = /** @type {NonNullable<Finding['assessment']>} */ ({
    disposition: 'hardening',
    mode: 'harden',
    confidence: 'medium',
    artifactRole: 'production',
    rationale: 'Optional defense-in-depth.',
    confirmation: 'observation',
    evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
  });
  const hardeningCritical = finding({
    severity: 'critical',
    file: 'src/h.go',
    line: 5,
    assessment: hardeningAssessment,
  });
  const hardeningHigh = finding({
    severity: 'high',
    file: 'src/h2.go',
    line: 6,
    assessment: hardeningAssessment,
  });
  assert.deepEqual(countCodeReadiness([hardeningCritical, hardeningHigh]), {
    criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0,
  });
  assert.equal(readinessFrom([hardeningCritical, hardeningHigh]).status, 'go');

  // Unresolved NON-security observations (other pillars) acquire no restriction.
  const nonSecurityCritical = finding({
    severity: 'critical',
    pillar: 'runtime',
    teardownId: 'TD-002',
    title: 'LLM call without a token cap',
    file: 'src/llm.go',
    line: 7,
  });
  const nonSecurityHigh = finding({
    severity: 'high',
    pillar: 'architecture',
    teardownId: 'TD-019',
    title: 'Monolithic file',
    file: 'src/big.go',
    line: 8,
  });
  assert.deepEqual(countCodeReadiness([nonSecurityCritical, nonSecurityHigh]), {
    criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0,
  });

  // Missing assessment within an otherwise eligible population is unresolved.
  const missingAssessment = finding({ severity: 'critical', file: 'src/m.go', line: 9 });
  assert.equal(authorityOf(missingAssessment), 'unresolved');
  assert.equal(countCodeReadiness([missingAssessment]).criticalUnresolved, 1);

  // Existing legitimate confirmed-defect control (any pillar) — preserved.
  const defect = finding({
    severity: 'critical',
    pillar: 'runtime',
    assessment: defectAssessment(),
  });
  assert.equal(countCodeReadiness([defect]).criticalDefects, 1);
  assert.equal(readinessFrom([defect]).status, 'no-go');

  // Combined dependency and CI conditions — strongest outcome wins.
  const combined = readinessFrom([], {
    deps: { critical: 1, high: 0 },
    ci: { noPipeline: false, noTests: false, noCoverage: true },
  });
  assert.equal(combined.status, 'no-go');
  assert.ok(combined.conditions.some((c) => c.includes('critical affected package')));
  assert.ok(combined.conditions.some((c) => c.includes('coverage')));
});

test('T13 (S1B-F04): per-finding effective action drives grouping — no cross-member authority transfer in either permutation', () => {
  // Identical rule, title, strategy and RECORDED fix mode; one member carries
  // a valid defect confirmation, the other an incomplete confirmation (fix
  // label without defect confirmation). The effective authorized action must
  // split them into distinct groups regardless of input order.
  const makeDefect = () => finding({
    teardownId: 'TD-008',
    title: 'Query without tenant scope',
    file: 'a.go',
    line: 1,
    fixSummary: 'Scope the query.',
    assessment: defectAssessment(),
  });
  const makeIncomplete = () => finding({
    teardownId: 'TD-008',
    title: 'Query without tenant scope',
    file: 'b.go',
    line: 2,
    fixSummary: 'Scope the query.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Recorded fix label without defect confirmation.',
      // confirmation omitted — incomplete.
    },
  });

  const forward = groupRemediationFindings([makeDefect(), makeIncomplete()]);
  const reverse = groupRemediationFindings([makeIncomplete(), makeDefect()]);
  assert.equal(forward.length, 2, 'distinct authorized-action groups');
  assert.equal(reverse.length, 2);
  assert.deepEqual(forward.map((g) => g.mode).sort(), ['fix', 'investigate']);
  assert.deepEqual(reverse.map((g) => g.mode).sort(), ['fix', 'investigate']);

  // Identical deterministic output under permutation — no first-member policy.
  assert.equal(
    renderFixPrompts(reportWith([makeDefect(), makeIncomplete()])).markdown,
    renderFixPrompts(reportWith([makeIncomplete(), makeDefect()])).markdown,
  );

  // No cross-member authority transfer: exactly one fix directive, and the
  // unresolved member never inherits the defect member's strategy as a mandate.
  const prompts = renderFixPrompts(reportWith([makeDefect(), makeIncomplete()])).markdown;
  assert.equal((prompts.match(/^\*\*Fix:\*\*/gm) ?? []).length, 1);
  assert.equal((prompts.match(/^\*\*Investigate:\*\*/gm) ?? []).length, 1);
});

test('T14 (S1B-F05): AUDIT grouping distinguishes assessment authority — no location inherits another location\'s assessment', () => {
  // Identical pillar, teardown, title and message; different actual authority.
  const defect = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/a.go',
    line: 1,
    message: 'A credential-like value matched.',
    fixSummary: 'Rotate and move to a secret store.',
    assessment: defectAssessment(),
  });
  const unresolved = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/b.go',
    line: 2,
    message: 'A credential-like value matched.',
    fixSummary: 'Rotate and move to a secret store.',
  });
  unresolved.assessment = assessFinding(unresolved);

  for (const findings of [[defect, unresolved], [unresolved, defect]]) {
    const audit = renderMarkdown(reportWith(findings));
    assert.ok(audit.includes('src/a.go'), 'defect location present');
    assert.ok(audit.includes('src/b.go'), 'unresolved location present');
    // The defect keeps its corrective guidance…
    assert.ok(audit.includes('🔧 Fix: Rotate and move to a secret store.'));
    // …and the unresolved location is attributable to the transitional note,
    // never presented as carrying the defect's fix strategy.
    assert.match(audit, /Transitional confirmation/);
    // Exactly one fix directive — the unresolved location never inherits one.
    assert.equal(
      (audit.match(/🔧 Fix: Rotate and move to a secret store\./g) ?? []).length,
      1,
      'exactly one fix strategy rendered (the defect member only)',
    );
  }

  // Compact grouping is preserved for genuinely compatible findings.
  const twin = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/c.go',
    line: 3,
    message: 'A credential-like value matched.',
    fixSummary: 'Rotate and move to a secret store.',
  });
  twin.assessment = assessFinding(twin);
  const grouped = renderMarkdown(reportWith([unresolved, twin]));
  assert.ok(grouped.includes('(2)'), 'compatible unresolved findings stay grouped');

  // --- S1B-MC02 discriminating cases ---
  // 1. Same rule, title, message and unresolved authority, but different
  //    hardening/investigation modes and rationales — never grouped.
  const investigateMode = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/i.go',
    line: 4,
    message: 'Same message.',
    fixSummary: 'Same strategy.',
  });
  investigateMode.assessment = assessFinding(investigateMode);
  const hardenMode = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/h.go',
    line: 5,
    message: 'Same message.',
    fixSummary: 'Same strategy.',
    assessment: {
      disposition: 'hardening',
      mode: 'harden',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Optional defense-in-depth rationale.',
      confirmation: 'observation',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
    },
  });
  for (const findings of [[investigateMode, hardenMode], [hardenMode, investigateMode]]) {
    const audit = renderMarkdown(reportWith(findings));
    assert.ok(audit.includes('src/i.go') && audit.includes('src/h.go'), 'both locations present');
    assert.ok(!audit.includes('(2)'), 'different modes/rationales never share a group');
  }

  // 2. Same authority but different displayed severity, fix strategy or
  //    corroboration — never grouped.
  const highVariant = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/s.go',
    line: 6,
    severity: 'high',
    message: 'Same message.',
    fixSummary: 'Same strategy.',
  });
  highVariant.assessment = assessFinding(highVariant);
  const criticalVariant = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/c2.go',
    line: 7,
    message: 'Same message.',
    fixSummary: 'Same strategy.',
  });
  criticalVariant.assessment = assessFinding(criticalVariant);
  assert.ok(!renderMarkdown(reportWith([highVariant, criticalVariant])).includes('(2)'), 'different severity never shares a group');

  const differentStrategy = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/f.go',
    line: 8,
    message: 'Same message.',
    fixSummary: 'Different strategy.',
  });
  differentStrategy.assessment = assessFinding(differentStrategy);
  assert.ok(!renderMarkdown(reportWith([unresolved, differentStrategy])).includes('(2)'), 'different strategy never shares a group');

  const corroborated = finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/k.go',
    line: 9,
    message: 'Same message.',
    fixSummary: 'Same strategy.',
    corroboratedBy: ['gitleaks'],
  });
  corroborated.assessment = assessFinding(corroborated);
  const corroborationAudit = renderMarkdown(reportWith([unresolved, corroborated]));
  assert.ok(!corroborationAudit.includes('(2)'), 'different corroboration never shares a group');
  assert.ok(corroborationAudit.includes('🤝 Confirmed by gitleaks'), 'corroboration attributed to its own location');

  // 3. Genuinely compatible findings remain compactly grouped (already
  //    asserted above with `(2)` — both permutations render both locations).
  for (const findings of [[unresolved, twin], [twin, unresolved]]) {
    assert.ok(renderMarkdown(reportWith(findings)).includes('(2)'), 'compatible findings stay grouped in both permutations');
  }

  // --- S1B-TC01 discriminating controls ---
  // 1. Otherwise identical findings (same severity, confirmation, mode, fix
  //    summary, rationale) with DIFFERENT derived authority: a valid defect
  //    (qualifying evidence) vs a bare defect label (pattern evidence).
  //    Rendered directly (no reconciliation) the grouping identity itself
  //    must keep them apart in both permutations.
  const makeQualifiedDefect = () => finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/qa.go',
    line: 20,
    message: 'Identical message.',
    fixSummary: 'Identical strategy.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Identical rationale.',
      confirmation: 'defect',
      evidence: {
        origin: 'application-evidence',
        proposition: 'defect-demonstrated',
        trustBoundary: 'inferred',
        limitations: [],
      },
    },
  });
  const makeBareLabel = () => finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/ql.go',
    line: 21,
    message: 'Identical message.',
    fixSummary: 'Identical strategy.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Identical rationale.',
      confirmation: 'defect',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [],
      },
    },
  });
  assert.equal(authorityOf(makeQualifiedDefect()), 'defect');
  assert.equal(authorityOf(makeBareLabel()), 'unresolved');
  for (const findings of [[makeQualifiedDefect(), makeBareLabel()], [makeBareLabel(), makeQualifiedDefect()]]) {
    const audit = renderMarkdown(reportWith(findings));
    assert.ok(audit.includes('src/qa.go') && audit.includes('src/ql.go'), 'both locations present');
    assert.ok(!audit.includes('(2)'), 'different derived authority never shares a group');
    assert.equal(
      (audit.match(/🔧 Fix: Identical strategy\./g) ?? []).length,
      1,
      'exactly one fix directive (the qualifying defect member only)',
    );
    assert.match(audit, /Transitional confirmation/, 'the bare label renders its own transitional note');
  }

  // 2. Otherwise identical findings with DIFFERENT assessment dispositions
  //    (confirmed-transitional vs suspected-transitional, same mode/rationale).
  const makeConfirmed = () => finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/dc.go',
    line: 22,
    message: 'Identical message.',
    fixSummary: 'Identical strategy.',
    assessment: {
      disposition: 'confirmed',
      mode: 'investigate',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Identical rationale.',
      confirmation: 'transitional',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
    },
  });
  const makeSuspected = () => finding({
    teardownId: 'TD-016',
    title: 'Hardcoded credential',
    file: 'src/ds.go',
    line: 23,
    message: 'Identical message.',
    fixSummary: 'Identical strategy.',
    assessment: {
      disposition: 'suspected',
      mode: 'investigate',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Identical rationale.',
      confirmation: 'transitional',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
    },
  });
  for (const findings of [[makeConfirmed(), makeSuspected()], [makeSuspected(), makeConfirmed()]]) {
    const audit = renderMarkdown(reportWith(findings));
    assert.ok(audit.includes('src/dc.go') && audit.includes('src/ds.go'), 'both locations present');
    assert.ok(!audit.includes('(2)'), 'different disposition never shares a group');
    assert.match(audit, /\*\*suspected\*\*/, 'the suspected disposition is attributed to its own location');
  }
});

test('T15 (S1B-F08): the audit explains that the score can include unresolved observations', () => {
  const audit = renderMarkdown(reportWith([]));
  assert.match(
    audit,
    /not a count or measurement of confirmed defects/,
    'score-interpretation note present',
  );
});

test('T16 (S1B-MC01): the production scoring selection excludes established non-defect authority without policy markers', () => {
  // selectScoredCodeFindings IS the production eligibility filter run.mjs
  // consumes — not a reconstructed filter.
  const nonDefect = finding({
    severity: 'critical',
    // No advisory flag, no policy-exclusion disposition — the only signal is
    // the qualifying application-level non-defect evidence.
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct source evidence establishes non-credential material (injected).',
      evidence: {
        origin: 'application-evidence',
        proposition: 'non-credential-constant',
        trustBoundary: 'inferred',
        limitations: ['Injected contract evidence.'],
      },
      confirmation: 'observation',
    },
  });
  assert.equal(authorityOf(nonDefect), 'non-defect');
  const selected = selectScoredCodeFindings([nonDefect]);
  assert.deepEqual(selected, [], 'non-defect contributes no risk points');
  assert.equal(computeScores(selected).total, 0);

  // Contrast: an otherwise comparable unresolved observation keeps its
  // existing severity-based contribution.
  const unresolved = finding({ severity: 'critical', file: 'src/u.go', line: 10 });
  unresolved.assessment = assessFinding(unresolved);
  const unresolvedSelected = selectScoredCodeFindings([unresolved]);
  assert.equal(unresolvedSelected.length, 1, 'unresolved observation remains eligible');
  assert.ok(computeScores(unresolvedSelected).total > 0);

  // Valid defect, hardening and policy-exclusion controls.
  const defect = finding({ severity: 'critical', assessment: defectAssessment() });
  assert.equal(selectScoredCodeFindings([defect]).length, 1, 'valid defect remains eligible');
  const hardening = finding({
    severity: 'high',
    file: 'src/hd.go',
    line: 11,
    assessment: {
      disposition: 'hardening',
      mode: 'harden',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'Optional.',
      confirmation: 'observation',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
    },
  });
  assert.equal(selectScoredCodeFindings([hardening]).length, 1, 'hardening contribution preserved');
  const advisory = finding({ severity: 'critical', advisory: true, file: 'src/adv.go', line: 12 });
  advisory.assessment = assessFinding(advisory);
  const unsupported = finding({
    severity: 'critical',
    file: 'src/uns.go',
    line: 13,
    assessment: { disposition: 'unsupported', mode: 'review', confidence: 'medium', artifactRole: 'production', rationale: 'x' },
  });
  const suppressed = finding({
    severity: 'critical',
    file: 'src/sup.go',
    line: 14,
    assessment: { disposition: 'suppressed', mode: 'none', confidence: 'medium', artifactRole: 'production', rationale: 'x' },
  });
  const inTests = finding({ severity: 'critical', inTests: true, file: 'src/t.go', line: 15 });
  inTests.assessment = assessFinding(inTests);
  const dep = /** @type {Finding} */ ({
    ...finding({ kind: 'dependency', teardownId: null, title: 'left-pad CVE' }),
    dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
  });
  assert.deepEqual(
    selectScoredCodeFindings([advisory, unsupported, suppressed, inTests, dep]),
    [],
    'policy exclusions preserved',
  );
});

test('T17 (S1B-MC03): finalized JSON, AUDIT and FIX-PROMPTS agree on authorized action', () => {
  // Unreconciled defect LABEL (incompatible evidence) rendered directly —
  // the derived authority gate must refuse correction everywhere.
  const rawLabel = finding({
    fixSummary: 'Rotate immediately.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Label only.',
      confirmation: 'defect',
      evidence: {
        origin: 'pattern-match',
        proposition: 'pattern-matched',
        trustBoundary: 'unknown',
        limitations: [],
      },
    },
  });
  assert.equal(authorityOf(rawLabel), 'unresolved');
  const rawAudit = renderMarkdown(reportWith([rawLabel]));
  assert.ok(!rawAudit.includes('🔧 Fix:'), 'AUDIT never authorizes correction from a bare label');
  const rawPrompts = renderFixPrompts(reportWith([rawLabel])).markdown;
  assert.match(rawPrompts, /\*\*Investigate:\*\*/);
  assert.ok(!rawPrompts.includes('**Fix:**'), 'FIX-PROMPTS never authorizes correction from a bare label');

  // Established non-defect evidence carrying a contradictory recorded action
  // is finalized to no-action — no correction, no investigation obligation.
  const contradictory = finding({
    severity: 'critical',
    assessment: {
      disposition: 'informational',
      mode: 'fix', // contradictory recorded action
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Non-defect evidence.',
      confirmation: 'observation',
      evidence: {
        origin: 'application-evidence',
        proposition: 'non-credential-constant',
        trustBoundary: 'inferred',
        limitations: ['Injected contract evidence.'],
      },
    },
  });
  assessFindings([contradictory]);
  const ca = /** @type {NonNullable<Finding['assessment']>} */ (contradictory.assessment);
  assert.equal(ca.mode, 'none', 'finalized JSON: contradictory action normalized to no-action');
  assert.match(ca.rationale, /normalized to no-action/);
  const cPrompts = renderFixPrompts(reportWith([contradictory])).markdown;
  assert.match(cPrompts, /\*\*No action:\*\*/);
  assert.ok(!cPrompts.includes('**Fix:**') && !cPrompts.includes('**Investigate:**'), 'no correction or investigation obligation');
  const cAudit = renderMarkdown(reportWith([contradictory]));
  assert.ok(!cAudit.includes('🔧 Fix:'), 'AUDIT agrees');

  // The same record rendered WITHOUT reconciliation (e.g. an old persisted
  // report) must still refuse correction and investigation — the effective
  // action derives from authority, never from the contradictory label.
  const rawContradictory = finding({
    severity: 'critical',
    assessment: {
      disposition: 'informational',
      mode: 'fix', // contradictory recorded action, not yet reconciled
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Non-defect evidence.',
      confirmation: 'observation',
      evidence: {
        origin: 'application-evidence',
        proposition: 'non-credential-constant',
        trustBoundary: 'inferred',
        limitations: ['Injected contract evidence.'],
      },
    },
  });
  const rawContradictoryPrompts = renderFixPrompts(reportWith([rawContradictory])).markdown;
  assert.match(rawContradictoryPrompts, /\*\*No action:\*\*/);
  assert.ok(
    !rawContradictoryPrompts.includes('**Fix:**') && !rawContradictoryPrompts.includes('**Investigate:**'),
    'unreconciled contradictory action never creates an obligation',
  );

  // S1B-TC02 exact counterexample: recorded confirmation 'defect' + mode
  // 'fix' + QUALIFYING application-level non-defect evidence. The invalid
  // defect label must not survive, and the non-defect normalization must
  // still complete — finalized action is no-action, never an investigation.
  const labeledNonDefect = finding({
    severity: 'critical',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Recorded defect claim.',
      confirmation: 'defect',
      evidence: {
        origin: 'application-evidence',
        proposition: 'non-credential-constant',
        trustBoundary: 'inferred',
        limitations: ['Injected contract evidence.'],
      },
    },
  });
  assessFindings([labeledNonDefect]);
  const la = /** @type {NonNullable<Finding['assessment']>} */ (labeledNonDefect.assessment);
  assert.equal(la.confirmation, 'transitional', 'invalid defect label does not survive');
  assert.equal(la.mode, 'none', 'finalized JSON: non-defect normalization completed — no-action');
  assert.match(la.rationale, /normalized to no-action/);
  assert.equal(authorityOf(labeledNonDefect), 'non-defect');
  assert.deepEqual(selectScoredCodeFindings([labeledNonDefect]), [], 'scoring eligibility: non-defect contributes no risk points');
  const laAudit = renderMarkdown(reportWith([labeledNonDefect]));
  assert.ok(!laAudit.includes('🔧 Fix:'), 'AUDIT: no correction');
  const laPrompts = renderFixPrompts(reportWith([labeledNonDefect])).markdown;
  assert.match(laPrompts, /\*\*No action:\*\*/);
  assert.ok(
    !laPrompts.includes('**Fix:**') && !laPrompts.includes('**Investigate:**'),
    'FIX-PROMPTS: no correction or investigation obligation',
  );

  // Valid dependency advisory remediation preserved (upgrade exception).
  const dep = /** @type {Finding} */ ({
    ...finding({ kind: 'dependency', teardownId: null, title: 'left-pad CVE' }),
    dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
  });
  dep.assessment = assessFinding(dep);
  assessFindings([dep]);
  assert.equal(dep.assessment?.mode, 'fix');
  const depGroups = groupRemediationFindings([dep]);
  assert.equal(depGroups[0].mode, 'fix', 'dependency advisory upgrade exception preserved');
});
