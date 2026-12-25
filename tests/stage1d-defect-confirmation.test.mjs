// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 1D — genuine production-path defect confirmation
 * (gosec G402, `InsecureSkipVerify: true` on a tls.Config).
 *
 * The G402 empirical contract (gosec 2.30.0, Stage 1D probe archived with the
 * delivery): fires on a literal `true` AND on non-literal values, SILENT on a
 * literal `false`. Only the literal `true` establishes the configuration
 * property — `applyTlsVerificationContext` confirms the defect proposition
 * from the application source itself; analyzer labels/severity/confidence/
 * rule ids alone never do (D-T02/D-T04).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  applyTlsVerificationContext,
  assessFindings,
  authorityOf,
  canConfirmDefect,
  DEFECT_PROPOSITIONS,
} from '../src/assessment.mjs';
import { selectScoredCodeFindings } from '../src/run.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';
import { renderMarkdown } from '../src/report.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';
import { createGosecProvider } from '../src/providers/gosec.mjs';

/** Stable prefix of the production G402 remediation (gosec.mjs). */
const G402_FIX_PREFIX = 'Set InsecureSkipVerify to false';

/**
 * A tmp Go file whose line 3 is the target expression.
 * @param {string} targetLine
 * @returns {string} the repo root.
 */
function writeMainGo(targetLine) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s1d-'));
  writeFileSync(
    join(root, 'main.go'),
    ['package main', 'import "crypto/tls"', targetLine, ''].join('\n'),
  );
  return root;
}

/**
 * A typed G402 finding fixture (the production gosec shape).
 * @param {Record<string, any>} [overrides]
 * @returns {import('../src/types.mjs').Finding}
 */
function g402Finding(overrides = {}) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: 'gosec:G402:main.go:3',
    kind: 'hygiene',
    file: 'main.go',
    line: 3,
    column: null,
    severity: 'high',
    pillar: 'security',
    teardownId: null,
    // S1D-F03: the normalized G402 title/message never assert an
    // unestablished Boolean value.
    title: 'TLS certificate verification potentially disabled (InsecureSkipVerify)',
    message: 'The analyzer observed an InsecureSkipVerify field on a TLS client configuration. Whether certificate verification is disabled is not established from the observation alone — the assessment records what the application evidence establishes.',
    fixSummary: `${G402_FIX_PREFIX} (production provider text).`,
    source: { provider: 'gosec', ruleId: 'G402' },
    dependency: null,
    advisory: false,
    ...overrides,
  });
}

/** @param {any[]} findings */
function makeReport(findings) {
  return {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-12-24T00:00:00.000Z',
    riskScore: { total: 10, max: 350, tier: 'amber', riskPercentage: 3 },
    pillars: [],
    findings,
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [],
    disabledChecks: [],
    notStaticallyVerifiable: [],
  };
}

test('D-T01: literal InsecureSkipVerify: true establishes the defect proposition through the authority chain', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    assert.ok(DEFECT_PROPOSITIONS.has('tls-verification-disabled'));
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    const assessment = finding.assessment;
    assert.ok(assessment, 'assessment attached by the production evidence producer');
    assert.equal(assessment.confirmation, 'defect');
    assert.equal(assessment.disposition, 'confirmed');
    assert.equal(assessment.mode, 'fix');
    assert.equal(assessment.confidence, 'high');
    assert.equal(assessment.artifactRole, 'production');
    const evidence = assessment.evidence;
    assert.ok(evidence, 'evidence attached');
    assert.equal(evidence.origin, 'application-evidence');
    assert.equal(evidence.proposition, 'tls-verification-disabled');
    assert.ok(canConfirmDefect(evidence));
    // assessFindings reconciles a valid provider-attached assessment untouched.
    const before = JSON.stringify(assessment);
    assessFindings([finding]);
    assert.equal(JSON.stringify(finding.assessment), before, 'valid defect assessment preserved byte-identical');
    assert.equal(authorityOf(finding), 'defect');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
test('S1D-F01 control: compound Boolean expression is never confirmed', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true && enabled}');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'compound expression outside the supported shape');
    assessFindings([finding]);
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.equal(assessment.mode, 'investigate');
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S1D-F01 control: misleading trailing comment never authorizes confirmation', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: enabled} // InsecureSkipVerify: true');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'comment content is not executable evidence');
    assessFindings([finding]);
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S1D-F01 control: string content never authorizes confirmation', () => {
  const root = writeMainGo('var _ = "tls.Config{InsecureSkipVerify: true}"');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'string content is not executable evidence');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S1D-F01 control: ambiguous same-line attribution (two flag keys) stays unresolved', () => {
  const root = writeMainGo('a := &tls.Config{InsecureSkipVerify: true}; b := &tls.Config{InsecureSkipVerify: false}');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'multiple same-line keys are ambiguous');
    assessFindings([finding]);
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S1D-F03: normalized G402 wording never asserts an unestablished value', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: enabled}');
  try {
    const finding = g402Finding();
    assert.doesNotMatch(finding.title, /set to true/);
    assert.doesNotMatch(finding.message ?? '', /set to true/);
    applyTlsVerificationContext(finding, root);
    assessFindings([finding]);
    const report = makeReport([finding]);
    const audit = renderMarkdown(/** @type {any} */ (report));
    const prompts = renderFixPrompts(/** @type {any} */ (report)).markdown;
    assert.doesNotMatch(audit, /set to true/);
    assert.doesNotMatch(prompts, /set to true/);
    // The unresolved assessment states the bounded uncertainty.
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.equal(assessment.confirmation, 'transitional');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S1D-F01/F03: the confirmed assessment records the literal-true establishment', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.equal(assessment.confirmation, 'defect');
    // S1D-F01-C: bounded property — the literal-true establishment, with
    // usage/host/other-mechanism unknowns preserved, and NO unconditional
    // claim that every certificate would be accepted.
    assert.match(assessment.rationale, /literal `true`/);
    assert.match(assessment.rationale, /not established by this evidence/);
    assert.doesNotMatch(assessment.rationale, /every presented server certificate would be accepted|any presented server certificate/);
    const evidence = assessment.evidence;
    assert.ok(evidence);
    // The limitation explicitly DENIES the unconditional acceptance claim
    // (S1D-F01-C): it is not asserted that every presented certificate
    // would necessarily be accepted.
    assert.match((evidence.limitations ?? []).join(' '), /nor that every presented certificate would necessarily be accepted/);
    assessFindings([finding]);
    assert.equal(authorityOf(finding), 'defect');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
test('D-T02: a non-literal flag value is observed but never confirms — analyzer match alone is not authority', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: skipVerify}');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'no confirmation without literal-true evidence');
    assessFindings([finding]);
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.equal(assessment.confirmation, 'transitional');
    assert.equal(assessment.mode, 'investigate');
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D-T03: hardened literal false is never promoted (producer no-op; gosec is silent on it)', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: false}');
  try {
    const finding = g402Finding();
    applyTlsVerificationContext(finding, root);
    assert.equal(finding.assessment === undefined, true, 'hardened control never confirmed');
    assessFindings([finding]);
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.notEqual(assessment.confirmation, 'defect');
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D-T04: insufficient trust-boundary evidence stays unresolved (test-file role; unreadable source)', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    // Same literal, but in a TEST file — not production application code.
    const inTests = g402Finding({ inTests: true });
    applyTlsVerificationContext(inTests, root);
    assert.equal(inTests.assessment === undefined, true, 'test-file observation never confirmed');
    assessFindings([inTests]);
    assert.equal(authorityOf(inTests), 'unresolved');
    const inTestsAssessment = inTests.assessment;
    assert.ok(inTestsAssessment);
    assert.equal(inTestsAssessment.mode, 'investigate');

    // Unreadable source → no evidence → no confirmation, never fabricated.
    const missing = g402Finding({ file: 'generated.go' });
    applyTlsVerificationContext(missing, root);
    assert.equal(missing.assessment, undefined, 'unreadable source never confirms');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D-T05: attribution and finalization stay consistent (identity preserved; invalid labels reconciled)', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    const finding = g402Finding();
    const before = { id: finding.id, source: { ...finding.source }, file: finding.file, line: finding.line };
    applyTlsVerificationContext(finding, root);
    assert.deepEqual({ id: finding.id, source: finding.source, file: finding.file, line: finding.line }, before, 'observation identity and attribution untouched');
    assessFindings([finding]);
    assert.equal(finding.id, before.id);
    assert.equal(finding.source.ruleId, 'G402');

    // A defect LABEL without qualifying evidence never survives (S1B-F03).
    const bogus = g402Finding({
      assessment: {
        disposition: 'confirmed',
        mode: 'fix',
        confidence: 'high',
        artifactRole: 'production',
        rationale: 'x',
        confirmation: 'defect',
      },
    });
    assessFindings([bogus]);
    const bogusAssessment = bogus.assessment;
    assert.ok(bogusAssessment);
    assert.equal(bogusAssessment.confirmation, 'transitional');
    assert.equal(bogusAssessment.mode, 'investigate');
    assert.equal(authorityOf(bogus), 'unresolved');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D-T06: production scoring selection and readiness consume the authoritative assessment', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    const defect = g402Finding();
    applyTlsVerificationContext(defect, root);
    assessFindings([defect]);
    const scored = selectScoredCodeFindings([defect]);
    assert.equal(scored.length, 1, 'confirmed G402 defect is score-eligible (not advisory)');
    const readiness = countCodeReadiness(scored);
    assert.equal(readiness.highDefects, 1);
    assert.equal(readiness.highUnresolved, 0);

    // The non-literal variant scores too, but as an UNRESOLVED observation.
    const unresolved = g402Finding();
    assessFindings([unresolved]);
    const readiness2 = countCodeReadiness(selectScoredCodeFindings([unresolved]));
    assert.equal(readiness2.highDefects, 0);
    assert.equal(readiness2.highUnresolved, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D-T07: AUDIT and FIX-PROMPTS preserve the same authority — fix only for the confirmed defect', () => {
  const root = writeMainGo('var _ = &tls.Config{InsecureSkipVerify: true}');
  try {
    const defect = g402Finding();
    applyTlsVerificationContext(defect, root);
    assessFindings([defect]);
    const defectReport = makeReport([defect]);
    const audit = renderMarkdown(/** @type {any} */ (defectReport));
    assert.ok(audit.includes('🔧 Fix:'), audit);
    assert.ok(audit.includes(G402_FIX_PREFIX), audit);
    const prompts = renderFixPrompts(/** @type {any} */ (defectReport)).markdown;
    assert.ok(prompts.includes('**Mode:** Fix'), prompts);
    assert.ok(prompts.includes('**Fix:**'), prompts);
    assert.ok(prompts.includes(G402_FIX_PREFIX), prompts);

    // The insufficient-evidence variant must NOT receive the same
    // unconditional corrective instruction (D06).
    const unresolved = g402Finding();
    assessFindings([unresolved]);
    const unresolvedReport = makeReport([unresolved]);
    const audit2 = renderMarkdown(/** @type {any} */ (unresolvedReport));
    assert.ok(!audit2.includes('🔧 Fix:'), audit2);
    const prompts2 = renderFixPrompts(/** @type {any} */ (unresolvedReport)).markdown;
    assert.ok(prompts2.includes('**Mode:** Investigate'), prompts2);
    assert.ok(prompts2.includes('**Investigate:**'), prompts2);
    assert.ok(!prompts2.includes(G402_FIX_PREFIX), 'no corrective instruction for the unresolved observation');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('D1D-3 (production path): the gosec provider normalizes G402 to neutral wording', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s1d-prov-'));
  try {
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.18\n');
    const doc = JSON.stringify({
      'Golang errors': {},
      Issues: [{
        severity: 'HIGH',
        confidence: 'HIGH',
        rule_id: 'G402',
        details: 'TLS InsecureSkipVerify may be set to true.',
        file: `${root}/main.go`,
        line: 7,
        column: 9,
      }],
      Stats: { files: 1, lines: 5, nosec: 0, found: 1 },
      GosecVersion: '2.30.0',
    });
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (
      async (_command, args) => {
        if (args[0] === '--version' || args[0] === '-version') {
          return { status: 0, stdout: 'Version: 2.30.0\n', signal: null };
        }
        return { status: 1, stdout: doc, stderr: '', signal: null };
      }
    );
    const provider = createGosecProvider({ attemptRunner, probeRunner: attemptRunner });
    const ctx = /** @type {import('../src/types.mjs').RunContext} */ ({
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const config = /** @type {import('../src/types.mjs').ScanConfig} */ ({
      version: 1,
      engine: '>=0.1.0',
      targets: ['src/'],
      languages: ['go'],
      enabledRules: [],
      ruleParams: {},
      exclude: [],
      scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
      quiz: undefined,
    });
    const result = await provider.run(config, ctx);
    const findings = Array.isArray(result) ? result : (result.findings ?? []);
    const g402 = findings.find((f) => f.source?.ruleId === 'G402');
    assert.ok(g402, 'G402 finding produced through the production path');
    // S1D-F03: the normalized wording never asserts an unestablished value.
    assert.doesNotMatch(g402.title, /set to true/);
    assert.match(g402.title, /potentially disabled/);
    assert.doesNotMatch(g402.message ?? '', /set to true/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
