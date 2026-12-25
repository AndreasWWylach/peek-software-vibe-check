// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 2B — gosec range-coordinate (span) admission.
 *
 * B01: the established analyzer span representation (`start-end`, upstream
 * gosec v2.30.0 issue.GetLine) is admitted for the LINE field only; the
 * START line is persisted; scalar admission is unchanged; columns keep
 * scalar admission only. B02: admitted spans are an attribute of the
 * observation (disclosed, never malformed); population equations,
 * attribution, module membership and identity behavior are preserved.
 * B03: newly admitted observations flow through the Stage 1
 * assessment-authority contract — no new classifier, no automatic
 * G101 non-defect or G201 defect confirmation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeGosecOutput, createGosecProvider } from '../src/providers/gosec.mjs';
import { assessFindings, authorityOf } from '../src/assessment.mjs';
import { selectScoredCodeFindings } from '../src/run.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

/** @param {any[]} findings */
function makeReport(findings) {
  return {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-12-25T00:00:00.000Z',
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

/** @param {Record<string, any>} [overrides] */
function issue(overrides = {}) {
  return {
    rule_id: 'G101',
    severity: 'HIGH',
    confidence: 'LOW',
    details: 'Hardcoded credentials',
    file: '/repo/main.go',
    line: '5',
    column: '7',
    ...overrides,
  };
}

/** @param {string} root @param {any[]} issues */
function analyze(root, issues) {
  return analyzeGosecOutput(
    JSON.stringify({ 'Golang errors': {}, Issues: issues, Stats: { files: 1, lines: 5, nosec: 0, found: issues.length } }),
    root,
  );
}

/** @param {string} repoRoot */
function makeContext(repoRoot) {
  return /** @type {import('../src/types.mjs').RunContext} */ ({
    repoRoot,
    targets: [join(repoRoot, 'src')],
    stack: {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  });
}

function makeConfig() {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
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
}

test('S2B-T01: scalar line admission is preserved (string digits + defensive safe integer)', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-scalar-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const a = analyze(root, [issue({ line: '5', file: join(root, 'src', 'main.go') })]);
    assert.equal(a.malformed, 0);
    assert.equal(a.retained.length, 1);
    assert.equal(a.retained[0].line, 5);
    assert.equal(a.span, 0, 'scalar admission never counts as a span');
    const b = analyze(root, [issue({ line: 9, file: join(root, 'src', 'main.go') })]);
    assert.equal(b.malformed, 0);
    assert.equal(b.retained[0].line, 9);
    assert.equal(b.span, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T02: representative captured spans are admitted and persisted at the span START line', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-spans-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const cases = [
      ['74-78', 74],
      ['251-255', 251],
      ['28-41', 28],
      ['274-277', 274],
      ['14-18', 14],
    ];
    const a = analyze(
      root,
      cases.map(([line]) => issue({ line, file: join(root, 'src', 'main.go'), rule_id: 'G201' })),
    );
    assert.equal(a.malformed, 0, 'admitted spans are never malformed');
    assert.equal(a.retained.length, cases.length);
    for (let i = 0; i < cases.length; i += 1) {
      assert.equal(a.retained[i].line, cases[i][1], `span ${cases[i][0]} persists start line ${cases[i][1]}`);
    }
    assert.equal(a.span, cases.length);
    assert.equal(a.partitionReconciled, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T03: malformed, reversed, equal-endpoint, zero, negative, excessive-length and ambiguous spans are rejected', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-bad-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const invalid = [
      '78-74', // reversed
      '74-74', // equal endpoint
      '0-5', // zero start
      '74-0', // zero end
      '-1-5', // negative token
      '12345678901-5', // excessive-length start token
      '74-12345678901', // excessive-length end token
      '74-78-99', // ambiguous (two hyphens)
      '74--78', // empty second token
      '74 - 78', // embedded spaces
      '', // empty
      'abc-def', // non-decimal tokens
    ];
    const a = analyze(root, invalid.map((line) => issue({ line, file: join(root, 'src', 'main.go') })));
    assert.equal(a.malformed, invalid.length);
    assert.equal(a.retained.length, 0);
    assert.equal(a.span, 0);
    assert.equal(a.partitionReconciled, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T04: span admission applies to the LINE field only — a span-form column is malformed', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-col-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const bad = analyze(root, [issue({ line: '74-78', column: '7-9', file: join(root, 'src', 'main.go') })]);
    assert.equal(bad.malformed, 1, 'span-form column is rejected');
    assert.equal(bad.retained.length, 0);
    assert.equal(bad.span, 0, 'the rejected entry is never counted as an admitted span');
    const good = analyze(root, [issue({ line: '74-78', column: '7', file: join(root, 'src', 'main.go') })]);
    assert.equal(good.malformed, 0);
    assert.equal(good.retained[0].line, 74);
    assert.equal(good.retained[0].column, 7, 'scalar column validation is preserved');
    assert.equal(good.span, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T05: mixed population admission and reconciliation — span is an attribute, not a separate population', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-mixed-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    mkdirSync(join(root, 'sub'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    writeFileSync(join(root, 'sub', 'go.mod'), 'module m/sub\n\ngo 1.23\n');
    const a = analyze(root, [
      issue({ line: '5', rule_id: 'G104', file: join(root, 'src', 'a.go') }),
      issue({ line: '74-78', rule_id: 'G101', file: join(root, 'src', 'b.go') }),
      issue({ line: '78-74', file: join(root, 'src', 'c.go') }),
      issue({ line: '9', file: '/outside/app.go' }),
      issue({ line: '12-14', file: join(root, 'sub', 'nested.go') }),
    ]);
    assert.equal(a.entries, 5);
    assert.equal(a.retained.length, 2);
    assert.equal(a.malformed, 1);
    assert.equal(a.unattributable, 1);
    assert.equal(a.outOfScope, 1, 'nested-module membership exclusion is preserved for spans');
    assert.equal(a.span, 1, 'only the RETAINED span is counted');
    assert.equal(a.partitionReconciled, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T06: span disclosure is emitted and span admission alone never establishes incomplete analysis', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-disclose-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const doc = JSON.stringify({
      'Golang errors': {},
      Issues: [
        { severity: 'HIGH', confidence: 'LOW', rule_id: 'G101', details: 'Hardcoded credentials', file: `${root}/src/a.go`, line: '74-78', column: '7' },
        { severity: 'MEDIUM', confidence: 'HIGH', rule_id: 'G201', details: 'SQL string formatting', file: `${root}/src/b.go`, line: '274-277', column: '9' },
      ],
      Stats: { files: 2, lines: 10, nosec: 0, found: 2 },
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
    const result = /** @type {import('../src/types.mjs').ProviderResult} */ (await provider.run(makeConfig(), makeContext(root)));
    const findings = result.findings ?? [];
    assert.equal(findings.length, 2);
    assert.equal(findings[0].line, 74);
    assert.equal(findings[1].line, 274);
    assert.equal(result.status, undefined, 'span admission alone never establishes incomplete analysis');
    assert.ok(!(result.limitations ?? []).some((l) => l.includes('malformed')), 'admitted spans are never disclosed as malformed');
    assert.ok(
      (result.limitations ?? []).some(
        (l) => l === 'gosec 2 span-coordinate issue entrie(s) attributed to the span start line — end-line precision not represented',
      ),
      `span disclosure missing: ${JSON.stringify(result.limitations)}`,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T07: same-start-line span collisions keep the existing identity contract — no invented distinct occurrence precision', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-collide-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    const doc = JSON.stringify({
      'Golang errors': {},
      Issues: [
        { severity: 'HIGH', confidence: 'LOW', rule_id: 'G101', details: 'Hardcoded credentials', file: `${root}/src/a.go`, line: '5-9', column: '7' },
        { severity: 'HIGH', confidence: 'LOW', rule_id: 'G101', details: 'Hardcoded credentials', file: `${root}/src/a.go`, line: '5-12', column: '7' },
      ],
      Stats: { files: 1, lines: 12, nosec: 0, found: 2 },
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
    const result = /** @type {import('../src/types.mjs').ProviderResult} */ (await provider.run(makeConfig(), makeContext(root)));
    const findings = result.findings ?? [];
    assert.equal(findings.length, 2, 'both observations are admitted — no destructive admission-time merge');
    const ids = new Set(findings.map((f) => f.id));
    assert.equal(ids.size, 1, 'same file/rule/start line collapse into one identity under the existing contract');
    assert.equal(findings[0].line, 5);
    assert.equal(findings[1].line, 5);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T08: out-of-repo and nested-module span entries keep the existing exclusion accounting', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-scope-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    mkdirSync(join(root, 'sub'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    writeFileSync(join(root, 'sub', 'go.mod'), 'module m/sub\n\ngo 1.23\n');
    const a = analyze(root, [
      issue({ line: '74-78', file: join(root, 'sub', 'nested.go') }),
      issue({ line: '12-14', file: '/outside/app.go' }),
    ]);
    assert.equal(a.outOfScope, 1);
    assert.equal(a.unattributable, 1);
    assert.equal(a.retained.length, 0);
    assert.equal(a.span, 0, 'excluded span entries are not counted as admitted spans');
    assert.equal(a.partitionReconciled, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T09 (production path): representative G101 and G201 range records normalize without invented authority', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2b-norm-'));
  try {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'go.mod'), 'module m\n\ngo 1.23\n');
    // G101 near-line window: no quoted secret literal anywhere in the file.
    writeFileSync(join(root, 'src', 'sqlc.go'), 'package sqlc\n\nconst queryUsers = `SELECT * FROM users`\n');
    const doc = JSON.stringify({
      'Golang errors': {},
      Issues: [
        { severity: 'HIGH', confidence: 'LOW', rule_id: 'G101', details: 'Hardcoded credentials', file: `${root}/src/sqlc.go`, line: '74-78', column: '7' },
        { severity: 'MEDIUM', confidence: 'HIGH', rule_id: 'G201', details: 'SQL string formatting', file: `${root}/src/backfill.go`, line: '274-277', column: '9' },
      ],
      Stats: { files: 2, lines: 20, nosec: 0, found: 2 },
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
    const result = /** @type {import('../src/types.mjs').ProviderResult} */ (await provider.run(makeConfig(), makeContext(root)));
    const normFindings = result.findings ?? [];
    const g101 = normFindings.find((f) => f.source.ruleId === 'G101');
    const g201 = normFindings.find((f) => f.source.ruleId === 'G201');
    assert.ok(g101, 'G101 span admitted');
    assert.equal(g101.kind, 'hygiene', 'no automatic G101 teardown authority from span admission');
    assert.equal(g101.teardownId, null);
    assert.equal(g101.advisory, true);
    assert.equal(g101.line, 74);
    assert.ok(g201, 'G201 span admitted');
    assert.equal(g201.kind, 'teardown');
    assert.equal(g201.teardownId, 'TD-033');
    assert.equal(g201.severity, 'critical', 'catalog TD-033 severity is preserved by enrichment');
    assert.equal(g201.line, 274);
    assert.equal(g201.assessment, undefined, 'provider attaches no defect confirmation — authority is Stage 1');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2B-T10: downstream authority, scoring selection, readiness and remediation stay on the Stage 1 contract', () => {
  /** @type {import('../src/types.mjs').Finding} */
  const g201 = {
    id: 'gosec:G201:kit/db/backfill_window.go:274',
    kind: 'teardown',
    file: 'kit/db/backfill_window.go',
    line: 274,
    column: null,
    severity: 'high',
    pillar: 'security',
    teardownId: 'TD-033',
    title: 'SQL string formatting',
    message: null,
    fixSummary: 'Pass raw values as placeholder arguments — never concatenate input into the SQL string.',
    source: { provider: 'gosec', ruleId: 'G201' },
    dependency: null,
    advisory: false,
  };
  assessFindings([g201]);
  assert.equal(g201.assessment?.confirmation, 'transitional', 'no automatic G201 defect confirmation');
  assert.equal(authorityOf(g201), 'unresolved');
  const scored = selectScoredCodeFindings([g201]);
  assert.equal(scored.length, 1, 'G201 span-admitted observation keeps scoring eligibility under unchanged policy');
  const readiness = countCodeReadiness(scored);
  assert.equal(readiness.highDefects, 0, 'no confirmed-defect contribution');
  assert.equal(readiness.highUnresolved, 1, 'unresolved high observation — investigation required');
  const prompts = renderFixPrompts(/** @type {any} */ (makeReport([g201]))).markdown;
  assert.ok(prompts.includes('**Mode:** Investigate'), prompts);
  assert.ok(!prompts.includes('**Mode:** Fix'), 'no unconditional remediation from analyzer labels');
  assert.ok(!prompts.includes('**Fix:**'), prompts);
});
