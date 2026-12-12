// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview A0 shared-contract tests — disposition/mode mapping, recorded
 * rationale, execution-record unknown-vs-zero semantics (Phase B backlog §1.1,
 * B-01/B-08).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assessFinding,
  assessFindings,
  applySourceContext,
  DEFAULT_MODE_FOR_DISPOSITION,
  executionRecord,
} from '../src/assessment.mjs';

/** @param {Partial<import('../src/types.mjs').Finding>} overrides */
function finding(overrides) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: 'test:1',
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

test('advisory findings assess as informational with mode none and a recorded rationale', () => {
  const assessment = assessFinding(finding({ advisory: true }));
  assert.equal(assessment.disposition, 'informational');
  assert.equal(assessment.mode, 'none');
  assert.equal(assessment.confidence, 'high');
  assert.equal(assessment.artifactRole, 'production');
  assert.match(assessment.rationale, /advisory/i);
});

test('teardown findings assess as confirmed with mode fix and high confidence', () => {
  const assessment = assessFinding(finding({ kind: 'teardown', teardownId: 'TD-033' }));
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'fix');
  assert.equal(assessment.confidence, 'high');
  assert.match(assessment.rationale, /teardown rule/i);
});

test('hygiene findings are confirmed but at medium confidence', () => {
  const assessment = assessFinding(finding({}));
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'fix');
  assert.equal(assessment.confidence, 'medium');
});

test('dependency findings are confirmed from advisory-database evidence', () => {
  const assessment = assessFinding(
    finding({
      kind: 'dependency',
      dependency: { package: 'left-pad', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-2020-0001'] },
    }),
  );
  assert.equal(assessment.disposition, 'confirmed');
  assert.match(assessment.rationale, /advisory-database/i);
});

test('test-file findings keep the test artifact role (not a suppression)', () => {
  const assessment = assessFinding(finding({ inTests: true, kind: 'teardown', teardownId: 'TD-033' }));
  assert.equal(assessment.artifactRole, 'test');
  // Test-file location alone must not suppress: the disposition stays confirmed.
  assert.equal(assessment.disposition, 'confirmed');
});

test('every disposition maps to a remediation mode (no unmapped state)', () => {
  for (const disposition of Object.keys(DEFAULT_MODE_FOR_DISPOSITION)) {
    const mode = DEFAULT_MODE_FOR_DISPOSITION[/** @type {keyof typeof DEFAULT_MODE_FOR_DISPOSITION} */ (disposition)];
    assert.ok(['fix', 'investigate', 'harden', 'review', 'none'].includes(mode), `${disposition} → ${mode}`);
  }
});

test('assessFindings attaches assessments in place without overwriting', () => {
  const preassessed = finding({ teardownId: null });
  preassessed.assessment = { disposition: 'suppressed', mode: 'none', confidence: 'high', artifactRole: 'production', rationale: 'explicit user suppression' };
  const items = [preassessed, finding({})];
  assessFindings(items);
  assert.equal(/** @type {NonNullable<typeof items[0]['assessment']>} */ (items[0].assessment).disposition, 'suppressed');
  assert.equal(items[1].assessment?.disposition, 'confirmed');
});

test('execution records keep unknown measurements null — never invented zeros', () => {
  const completed = executionRecord('semgrep', 'completed-without-findings');
  assert.equal(completed.matches, 0);
  assert.equal(completed.eligibleFiles, null);
  assert.equal(completed.analyzedFiles, null);
  assert.equal(completed.skippedFiles, null);
  assert.equal(completed.executedRules, null);
  assert.deepEqual(completed.limitations, []);
});

test('execution records carry matches and limitations when provided', () => {
  const record = executionRecord('gosec', 'failed', { limitations: ['go.mod missing'] });
  assert.equal(record.status, 'failed');
  assert.equal(record.matches, 0);
  assert.deepEqual(record.limitations, ['go.mod missing']);
});

test('A3: unverified credential in a test fixture is SUSPECTED, never confirmed', () => {
  const assessment = assessFinding(
    finding({
      inTests: true,
      kind: 'teardown',
      teardownId: 'TD-016',
      severity: 'critical',
      source: { provider: 'gitleaks', ruleId: 'generic-api-key' },
    }),
  );
  assert.equal(assessment.disposition, 'suspected');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.confidence, 'medium');
  assert.equal(assessment.artifactRole, 'test');
  assert.match(assessment.rationale, /unverified/i);
});

test('A3: a real secret in production code stays confirmed', () => {
  const assessment = assessFinding(
    finding({ kind: 'teardown', teardownId: 'TD-016', source: { provider: 'gitleaks', ruleId: 'generic-api-key' } }),
  );
  assert.equal(assessment.disposition, 'confirmed');
});

test('A3: `.DB()` transaction accessor makes TD-008 unsupported, not confirmed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-assess-'));
  try {
    writeFileSync(
      join(dir, 'service.go'),
      'package svc\n\nfunc Purge(tx *Tx) {\n\ttx.DB().Exec("DELETE FROM sessions WHERE expires_at <= now()")\n}\n',
      'utf8',
    );
    const wrapped = finding({ file: 'service.go', line: 4, kind: 'teardown', teardownId: 'TD-008' });
    applySourceContext(wrapped, dir);
    assert.equal(wrapped.assessment?.disposition, 'unsupported');
    assert.equal(wrapped.assessment?.mode, 'review');
    assert.match(wrapped.assessment?.rationale ?? '', /transaction abstraction/i);

    // A plain database/sql query keeps the default (no refinement).
    writeFileSync(
      join(dir, 'plain.go'),
      'package svc\n\nfunc Find(db *sql.DB) {\n\tdb.Query("SELECT * FROM projects WHERE id = $1", id)\n}\n',
      'utf8',
    );
    const plain = finding({ file: 'plain.go', line: 4, kind: 'teardown', teardownId: 'TD-008' });
    applySourceContext(plain, dir);
    assert.equal(plain.assessment, undefined, 'plain queries are not refined');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
