// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP0 schema-compatibility fixtures (WP0-R03, D-WP0-2): v1
 * archives validate against the PRESERVED v1 schema, v2 reports against v2,
 * updated consumers read both (missing fields stay UNKNOWN, never
 * fabricated), and `fix-prompts --report` works on both generations.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import {
  REPORT_SCHEMA_V1_PATH,
  REPORT_SCHEMA_V2_PATH,
  normalizeForConsumers,
  readReportFile,
  reportSchemaPathFor,
} from '../src/report-reader.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';
import { UNKNOWN_EVIDENCE } from '../src/assessment.mjs';

/** @typedef {import('../src/types.mjs').Report} Report */

/**
 * A minimal but schema-conformant HISTORICAL v1 report (no WP0 fields —
 * exactly what an archive from c0e27c1 contains).
 * @returns {Report}
 */
function v1Report() {
  return /** @type {Report} */ (/** @type {unknown} */ ({
    schemaVersion: 1,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'c0e27c1' },
    generatedAt: '2026-12-13T10:00:00Z',
    riskScore: { total: 5, max: 350, tier: 'green', riskPercentage: 1 },
    pillars: [{ pillar: 'security', label: 'Security', score: 5, max: 100 }],
    findings: [
      {
        id: 'eslint:src/a.ts:1:no-unused-vars',
        kind: 'hygiene',
        file: 'src/a.ts',
        line: 1,
        column: null,
        severity: 'low',
        pillar: 'qa',
        teardownId: null,
        title: 'Unused variable',
        message: null,
        fixSummary: null,
        source: { provider: 'eslint', ruleId: 'no-unused-vars' },
        dependency: null,
        assessment: {
          disposition: 'confirmed',
          mode: 'fix',
          confidence: 'medium',
          artifactRole: 'production',
          rationale: 'Provider rule matched the pattern at the reported location.',
        },
      },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [
      {
        provider: 'eslint',
        status: 'completed-with-findings',
        matches: 1,
        eligibleFiles: null,
        analyzedFiles: null,
        skippedFiles: null,
        executedRules: null,
        limitations: [],
      },
    ],
  }));
}

/**
 * The same report as current v2 output (WP0 fields present).
 * @returns {Report}
 */
function v2Report() {
  const report = v1Report();
  report.schemaVersion = 2;
  const finding = /** @type {import('../src/types.mjs').Finding} */ (report.findings[0]);
  finding.observationId = 'a'.repeat(64);
  finding.observationIds = ['a'.repeat(64)];
  finding.fingerprint = 'b'.repeat(64);
  finding.findingIdentity = 'c'.repeat(64);
  if (finding.assessment) {
    finding.assessment.evidence = {
      origin: 'pattern-match',
      proposition: 'pattern-matched',
      trustBoundary: 'unknown',
      limitations: ['bounded proposition'],
    };
    finding.assessment.confirmation = 'transitional';
  }
  const execution = /** @type {import('../src/assessment.mjs').ProviderExecution} */ (report.providerExecution?.[0]);
  execution.declaredStatus = 'completed-with-findings';
  execution.completeness = 'complete';
  execution.semanticContext = 'unknown';
  execution.effectiveIdentity = { binary: null, version: null, provenance: 'unknown' };
  execution.normalizationNote = null;
  return report;
}

test('historical v1 report validates against the PRESERVED v1 schema', async () => {
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V1_PATH), v1Report());
  assert.deepEqual(errors, []);
});

test('new v2 report validates against the v2 schema', async () => {
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), v2Report());
  assert.deepEqual(errors, []);
});

test('documented limitation: a v2 report does NOT validate against the strict v1 schema', async () => {
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V1_PATH), v2Report());
  assert.ok(errors.length > 0, 'v1 schema must reject schemaVersion 2 — no unsubstantiated compatibility claim');
});

test('a v1 report does not validate against the v2 schema (dispatch is by schemaVersion)', async () => {
  const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), v1Report());
  assert.ok(errors.length > 0);
});

test('unsupported schema versions are rejected explicitly', () => {
  assert.throws(() => reportSchemaPathFor(3), /Unsupported peek-report schemaVersion/);
  assert.throws(() => reportSchemaPathFor(Number.NaN), /Unsupported peek-report schemaVersion/);
});

test('updated consumers read v1 reports: missing v2 fields surface as UNKNOWN, never fabricated', () => {
  const normalized = normalizeForConsumers(v1Report(), 1);
  const finding = normalized.findings[0];
  assert.equal(finding.observationId, null);
  assert.equal(finding.observationIds, null);
  assert.equal(finding.fingerprint, null);
  assert.equal(finding.findingIdentity, null);
  assert.deepEqual(finding.assessment?.evidence, { ...UNKNOWN_EVIDENCE });
  assert.equal(
    finding.assessment?.confirmation,
    'unknown',
    'pre-contract assessments are unknown — never fabricated as defect confirmation (WP0-F04)',
  );
  const execution = normalized.providerExecution?.[0];
  assert.equal(execution?.declaredStatus, 'completed-with-findings');
  assert.equal(execution?.completeness, 'unknown');
  assert.equal(execution?.semanticContext, 'unknown');
  assert.deepEqual(execution?.effectiveIdentity, { binary: null, version: null, provenance: 'unknown' });
  assert.equal(execution?.normalizationNote, null);
});

test('updated consumers read v2 reports: v2 fields are preserved, never re-derived', () => {
  const normalized = normalizeForConsumers(v2Report(), 2);
  const finding = normalized.findings[0];
  assert.equal(finding.observationId, 'a'.repeat(64));
  assert.equal(finding.observationIds?.length, 1);
  assert.equal(finding.fingerprint, 'b'.repeat(64));
  assert.equal(finding.findingIdentity, 'c'.repeat(64));
  assert.equal(finding.assessment?.evidence?.origin, 'pattern-match');
  assert.equal(finding.assessment?.confirmation, 'transitional', 'confirmation level survives the reader');
  assert.equal(normalized.providerExecution?.[0]?.completeness, 'complete');
});

test('readReportFile dispatches on schemaVersion and validates against the report\u2019s own schema', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-report-reader-'));
  try {
    writeFileSync(join(dir, 'v1.json'), JSON.stringify(v1Report(), null, 2), 'utf8');
    writeFileSync(join(dir, 'v2.json'), JSON.stringify(v2Report(), null, 2), 'utf8');

    const v1 = await readReportFile(join(dir, 'v1.json'));
    assert.equal(v1.schemaVersion, 1);
    assert.equal(v1.findings[0].observationId, null, 'v1 missing fields remain unknown');

    const v2 = await readReportFile(join(dir, 'v2.json'));
    assert.equal(v2.schemaVersion, 2);
    assert.equal(v2.findings[0].findingIdentity, 'c'.repeat(64));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('readReportFile rejects reports that fail their own schema', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-report-bad-'));
  try {
    const bad = v2Report();
    const finding = /** @type {any} */ (bad.findings[0]);
    delete finding.observationId; // required in v2
    writeFileSync(join(dir, 'bad.json'), JSON.stringify(bad, null, 2), 'utf8');
    await assert.rejects(() => readReportFile(join(dir, 'bad.json')), /failed validation/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fix-prompts consumption is version-aware: identical rendering path for v1 and v2 reports', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-fixprompts-'));
  try {
    writeFileSync(join(dir, 'v1.json'), JSON.stringify(v1Report(), null, 2), 'utf8');
    writeFileSync(join(dir, 'v2.json'), JSON.stringify(v2Report(), null, 2), 'utf8');

    // The exact path the `fix-prompts --report` CLI command uses.
    const fromV1 = renderFixPrompts(await readReportFile(join(dir, 'v1.json')));
    const fromV2 = renderFixPrompts(await readReportFile(join(dir, 'v2.json')));

    assert.ok(fromV1.count > 0);
    assert.ok(fromV2.count > 0);
    assert.ok(fromV1.markdown.includes('Unused variable'));
    assert.ok(fromV2.markdown.includes('Unused variable'));
    // Both generations feed the same rendering pipeline — the output is
    // consistent regardless of schemaVersion.
    assert.equal(fromV1.markdown, fromV2.markdown);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
