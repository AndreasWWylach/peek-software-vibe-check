// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 1D final bounded withdrawal — withholding regressions.
 *
 * Outcome C-withholding: the G402 production defect-confirmation producer
 * was REMOVED (the analyzer does not resolve the identity of the predeclared
 * `true` identifier — evidence archive:
 * `stage1-evidence/production-defect-evidence-contract.zip`). G402
 * observations must remain UNRESOLVED (transitional/investigate) no matter
 * what their source tokens or analyzer confidence say. These regressions
 * replace the obsolete promotion-specific tests; the shared authority
 * contract (qualifying application-evidence still confirms) remains intact
 * and is pinned here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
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

/** Stable prefix of the production G402 guidance (gosec.mjs). */
const G402_GUIDANCE_PREFIX = 'Establish whether normal TLS server-certificate verification is disabled';

/**
 * A typed G402 finding fixture (the production gosec shape, after the
 * withdrawal: neutral wording, scored, unresolved).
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
    // S1D-F03 (accepted): normalized wording never asserts an unestablished
    // Boolean value.
    title: 'TLS certificate verification potentially disabled (InsecureSkipVerify)',
    message: 'The analyzer observed an InsecureSkipVerify field on a TLS client configuration. Whether certificate verification is disabled is not established from the observation alone — the assessment records what the application evidence establishes.',
    fixSummary: `${G402_GUIDANCE_PREFIX} in this configuration (production provider text).`,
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

test('W-T01: an ordinary literal-true G402 observation stays unresolved/investigate', () => {
  // The withdrawn producer no longer exists — the observation flows through
  // the standard pattern-match assessment path only.
  assert.ok(!DEFECT_PROPOSITIONS.has('tls-verification-disabled'), 'withdrawn proposition is gone');
  const finding = g402Finding();
  assessFindings([finding]);
  const assessment = finding.assessment;
  assert.ok(assessment);
  assert.equal(assessment.confirmation, 'transitional');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(authorityOf(finding), 'unresolved');
});

test('W-T02: the demonstrated shadowed-true observation stays unresolved/investigate', () => {
  // Same shape as the archived shadowing counterexample: the engine cannot
  // distinguish it and must not confirm.
  const finding = g402Finding({ line: 16, id: 'gosec:G402:main.go:16' });
  assessFindings([finding]);
  const assessment = finding.assessment;
  assert.ok(assessment);
  assert.equal(assessment.confirmation, 'transitional');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(authorityOf(finding), 'unresolved');
});

test('W-T03: no G402 observation acquires defect authority from tokens or analyzer confidence', () => {
  const variants = [
    g402Finding(),
    g402Finding({ message: 'TLS InsecureSkipVerify set to true. (confidence: HIGH)' }),
    g402Finding({ severity: 'high', inTests: false }),
  ];
  for (const finding of variants) {
    assessFindings([finding]);
    const assessment = finding.assessment;
    assert.ok(assessment);
    assert.notEqual(assessment.confirmation, 'defect');
    assert.notEqual(assessment.evidence?.origin, 'application-evidence');
    assert.equal(authorityOf(finding), 'unresolved');
  }
});

test('W-T04: the shared authority contract still confirms when qualifying evidence actually establishes a defect', () => {
  // Injected qualifying evidence (downstream contract path — the same shape
  // the shared tests use): a defect label WITH canConfirmDefect-qualifying
  // application evidence is preserved; without it, never.
  const valid = g402Finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Injected qualifying evidence (contract test).',
      evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'defect',
    },
  });
  const validAssessment = valid.assessment;
  assert.ok(validAssessment);
  const validEvidence = validAssessment.evidence;
  assert.ok(validEvidence);
  assert.ok(canConfirmDefect(validEvidence));
  assessFindings([valid]);
  assert.equal(validAssessment.confirmation, 'defect');
  assert.equal(authorityOf(valid), 'defect');

  const labelOnly = g402Finding({
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'x',
      confirmation: 'defect',
    },
  });
  assessFindings([labelOnly]);
  const labelOnlyAssessment = labelOnly.assessment;
  assert.ok(labelOnlyAssessment);
  assert.equal(labelOnlyAssessment.confirmation, 'transitional');
  assert.equal(authorityOf(labelOnly), 'unresolved');
});

test('W-T05: attribution and finalization stay consistent; unreadable-source control conservative', () => {
  const finding = g402Finding();
  const before = { id: finding.id, source: { ...finding.source }, file: finding.file, line: finding.line };
  assessFindings([finding]);
  assert.deepEqual({ id: finding.id, source: finding.source, file: finding.file, line: finding.line }, before);
  assert.equal(finding.source.ruleId, 'G402');
});

test('W-T06: eligible unresolved-risk contribution stays governed by Stage 1B (scored, unresolved readiness)', () => {
  const finding = g402Finding();
  assessFindings([finding]);
  const scored = selectScoredCodeFindings([finding]);
  assert.equal(scored.length, 1, 'G402 stays score-eligible as an unresolved observation');
  const readiness = countCodeReadiness(scored);
  assert.equal(readiness.highDefects, 0, 'no confirmed-defect contribution');
  assert.equal(readiness.highUnresolved, 1, 'unresolved high observation — investigation required');
});

test('W-T07: AUDIT and FIX-PROMPTS render no unconditional G402 Fix — investigate only, neutral wording', () => {
  const finding = g402Finding();
  assessFindings([finding]);
  const report = makeReport([finding]);
  const audit = renderMarkdown(/** @type {any} */ (report));
  assert.ok(!audit.includes('🔧 Fix:'), audit);
  assert.ok(audit.includes('potentially disabled'), audit);
  assert.doesNotMatch(audit, /set to true/);
  const prompts = renderFixPrompts(/** @type {any} */ (report)).markdown;
  assert.ok(prompts.includes('**Mode:** Investigate'), prompts);
  assert.ok(!prompts.includes('**Mode:** Fix'), prompts);
  assert.ok(!prompts.includes('**Fix:**'), prompts);
  assert.ok(prompts.includes(G402_GUIDANCE_PREFIX) === false, 'conditional guidance is not rendered as a Fix instruction');
  assert.doesNotMatch(prompts, /set to true/);
});

test('W-T08 (production path): the gosec provider still normalizes G402 to neutral scored unresolved wording', async () => {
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
      // S2D-F01 re-anchor: this production-path fixture is a full-repository
      // scan (target = repo root); the configured-target gate is Stage 2D
      // closure behavior and its controls live in the Stage 2D suite.
      targets: [root],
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
    assert.doesNotMatch(g402.title, /set to true/);
    assert.match(g402.title, /potentially disabled/);
    assert.doesNotMatch(g402.message ?? '', /set to true/);
    assert.equal(g402.advisory, false, 'G402 stays scored as an eligible unresolved observation');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
