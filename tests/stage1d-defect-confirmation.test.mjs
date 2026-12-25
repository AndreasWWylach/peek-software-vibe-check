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

/** @param {Record<string, any>} [overrides] */
function g402Finding(overrides = {}) {
  return {
    id: 'gosec:G402:main.go:3',
    kind: 'hygiene',
    file: 'main.go',
    line: 3,
    column: null,
    severity: 'high',
    pillar: 'security',
    teardownId: null,
    title: 'TLS InsecureSkipVerify set to true.',
    message: 'TLS InsecureSkipVerify set to true. (confidence: HIGH)',
    fixSummary: `${G402_FIX_PREFIX} (production provider text).`,
    source: { provider: 'gosec', ruleId: 'G402' },
    dependency: null,
    advisory: false,
    ...overrides,
  };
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
    assert.ok(finding.assessment, 'assessment attached by the production evidence producer');
    assert.equal(finding.assessment.confirmation, 'defect');
    assert.equal(finding.assessment.disposition, 'confirmed');
    assert.equal(finding.assessment.mode, 'fix');
    assert.equal(finding.assessment.confidence, 'high');
    assert.equal(finding.assessment.artifactRole, 'production');
    assert.equal(finding.assessment.evidence.origin, 'application-evidence');
    assert.equal(finding.assessment.evidence.proposition, 'tls-verification-disabled');
    assert.ok(canConfirmDefect(finding.assessment.evidence));
    // assessFindings reconciles a valid provider-attached assessment untouched.
    const before = JSON.stringify(finding.assessment);
    assessFindings([finding]);
    assert.equal(JSON.stringify(finding.assessment), before, 'valid defect assessment preserved byte-identical');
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
    assert.equal(finding.assessment, undefined, 'no confirmation without literal-true evidence');
    assessFindings([finding]);
    assert.equal(finding.assessment.confirmation, 'transitional');
    assert.equal(finding.assessment.mode, 'investigate');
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
    assert.equal(finding.assessment, undefined, 'hardened control never confirmed');
    assessFindings([finding]);
    assert.notEqual(finding.assessment.confirmation, 'defect');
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
    assert.equal(inTests.assessment, undefined, 'test-file observation never confirmed');
    assessFindings([inTests]);
    assert.equal(authorityOf(inTests), 'unresolved');
    assert.equal(inTests.assessment.mode, 'investigate');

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
    assert.equal(bogus.assessment.confirmation, 'transitional');
    assert.equal(bogus.assessment.mode, 'investigate');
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
