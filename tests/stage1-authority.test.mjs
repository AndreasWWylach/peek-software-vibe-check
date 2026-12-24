// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 1B acceptance tests (T01–T10) — assessment authority.
 *
 * "GO — Stage 1B: Authoritative Assessment and Downstream Decision Consistency"
 * (principal-qualified implementation increment). These tests exercise the
 * REAL production path — assessFinding/resolveDisposition/applySourceContext,
 * authorityOf, computeScores, computeReadiness, groupRemediationFindings/
 * renderFixPrompts, renderMarkdown — and pin the corrected authority contract:
 *
 *   - pattern matches are transitional risk observations (investigate, never
 *     mandatory correction);
 *   - only `confirmation === 'defect'` authorizes defect-language treatment
 *     (fix mode, fix strategy presentation, resolve-conditions in readiness);
 *   - missing or incomplete assessments are unresolved;
 *   - bounded source-context evidence can establish non-defect, while
 *     non-qualifying credential-like values stay unresolved and scored.
 *
 * Where a test injects an assessment labeled `confirmation: 'defect'`, the
 * injection verifies the DOWNSTREAM contract only — it is explicitly NOT a
 * claim that the engine can detect such a defect end-to-end.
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
import { computeReadiness } from '../src/readiness.mjs';
import { groupRemediationFindings, renderFixPrompts } from '../src/fix-prompts.mjs';
import { renderMarkdown } from '../src/report.mjs';
import { lookupTeardown } from '../src/catalog.mjs';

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
 * Mirror the production counting in run.mjs (authority × severity) so the
 * readiness assertions exercise the same classification the CLI uses.
 * @param {Finding[]} findings
 * @returns {import('../src/types.mjs').Readiness}
 */
function readinessFrom(findings) {
  /**
   * @param {'defect' | 'unresolved'} authority
   * @param {import('../src/types.mjs').Severity} severity
   */
  const count = (authority, severity) =>
    findings.filter(
      (f) => f.kind !== 'dependency' && f.severity === severity && authorityOf(f) === authority,
    ).length;
  return computeReadiness({
    deps: { critical: 0, high: 0 },
    code: {
      criticalDefects: count('defect', 'critical'),
      highDefects: count('defect', 'high'),
      criticalUnresolved: count('unresolved', 'critical'),
      highUnresolved: count('unresolved', 'high'),
    },
    ci: { noPipeline: false, noTests: false, noCoverage: false },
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

test('T02: bounded source-context evidence establishes non-defect — the observation is reported, not scored, and never corrected', () => {
  // Vergo/PlatformKit class: `const ctxAPIKeyAuth = "api_key_auth"` matched by
  // gosec G101. The real matched line is read from the scanned file and only
  // the narrowest reliable identifier shape qualifies.
  const root = mkdtempSync(join(tmpdir(), 'vibe-s1b-t02-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'ctx.go'), 'const ctxAPIKeyAuth = "api_key_auth"\n', 'utf8');
    const f = finding({
      teardownId: 'TD-016',
      file: 'src/ctx.go',
      line: 1,
      source: { provider: 'gosec', ruleId: 'G101' },
    });

    applySourceContext(f, root);
    assert.equal(f.advisory, true, 'reported as advisory');
    assert.ok(f.assessment, 'assessment attached by source context');
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'none');
    assert.equal(f.assessment?.confirmation, 'observation');
    assert.equal(f.assessment?.artifactRole, 'production');
    assert.equal(f.assessment?.evidence?.proposition, 'non-credential-constant');

    // The shared assessment pass must not overwrite the refined assessment.
    assessFindings([f]);
    assert.equal(f.assessment?.disposition, 'informational');

    // Authority classification: non-defect — no blocker, no correction.
    assert.equal(authorityOf(f), 'non-defect');
    const readiness = readinessFrom([f]);
    assert.equal(readiness.status, 'go', 'non-defect contributes no blocker');

    // FIX-PROMPTS: informational — recorded for awareness only; never fix,
    // never investigate.
    const prompts = renderFixPrompts(reportWith([f])).markdown;
    assert.match(prompts, /\*\*No action:\*\*/);
    assert.ok(!prompts.includes('**Fix:**'));
    assert.ok(!prompts.includes('**Investigate:**'));

    // Scoring eligibility: advisory findings are excluded from the score.
    const scored = computeScores(
      [f].filter((x) => x.kind !== 'dependency' && !x.inTests && !x.advisory),
    );
    assert.equal(scored.total, 0, 'non-defect contributes nothing to the score');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('T03: a credential-like value OUTSIDE the narrow shape stays unresolved and scored — no blanket suppression', () => {
  // Control for T02: digits/case variation disqualify the value from the
  // bounded refinement. Such values remain unresolved risk observations —
  // reported, scored, and investigated — never silently suppressed.
  const root = mkdtempSync(join(tmpdir(), 'vibe-s1b-t03-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'real.go'), 'const apiKey = "AKIA1A2B3C4D5E6F7G8H"\n', 'utf8');
    const f = finding({
      teardownId: 'TD-016',
      file: 'src/real.go',
      line: 1,
      source: { provider: 'gosec', ruleId: 'G101' },
    });

    applySourceContext(f, root);
    assert.ok(f.advisory === undefined, 'not advisory — the value does not qualify');
    assert.ok(f.assessment === undefined, 'no refinement — stays an unresolved observation');

    assessFindings([f]);
    const a = /** @type {NonNullable<Finding['assessment']>} */ (
      /** @type {unknown} */ (f.assessment)
    );
    assert.equal(a.disposition, 'confirmed');
    assert.equal(a.mode, 'investigate');
    assert.equal(a.confirmation, 'transitional');
    assert.equal(authorityOf(f), 'unresolved');

    const readiness = readinessFrom([f]);
    assert.equal(readiness.status, 'no-go', 'unresolved critical observation blocks launch');

    // Still scored: the observation remains eligible (not advisory, not test).
    const eligible = [f].filter(
      (x) => x.kind !== 'dependency' && !x.inTests && !x.advisory &&
        x.assessment?.disposition !== 'unsupported' && x.assessment?.disposition !== 'suppressed',
    );
    assert.equal(eligible.length, 1);
    assert.ok(computeScores(eligible).total > 0, 'unresolved observation keeps its score contribution');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('T04: an injected DEFECT confirmation exercises the authorized downstream contract (downstream verification only)', () => {
  // The injection verifies that a defect-confirmed assessment flows through
  // fix mode, fix presentation and resolve-conditions — NOT that the engine
  // can produce such a confirmation end-to-end (production-path positive
  // control remains separately authorized).
  const f = finding({
    severity: 'critical',
    fixSummary: 'Use parameterized queries.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct application evidence demonstrates the defect (injected).',
      confirmation: 'defect',
    },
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
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct application evidence (injected).',
      confirmation: 'defect',
    },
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

  // Control: the same shape WITH defect confirmation stays fix (T04).
  const complete = finding({
    fixSummary: 'Use parameterized queries.',
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct application evidence (injected).',
      confirmation: 'defect',
    },
  });
  assert.equal(authorityOf(complete), 'defect');
  assert.equal(groupRemediationFindings([complete])[0].mode, 'fix');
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

  // Non-defect classes contribute no blockers: the run.mjs counting classifies
  // them outside defect/unresolved, so their counts stay zero.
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
  assert.equal(authorityOf(unsupported), 'non-defect');
  assert.equal(authorityOf(suppressed), 'non-defect');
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
    assert.equal(authorityOf(td008), 'non-defect');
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
  assert.equal(authorityOf(advisory), 'non-defect');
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
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Injected.',
      confirmation: 'defect',
    },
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
