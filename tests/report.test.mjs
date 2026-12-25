// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for the report renderer (Markdown + LastMile deep-link).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { coverageConditions, coverageSummary, fixPath, renderMarkdown } from '../src/report.mjs';

test('fixPath builds a finding-ID deep-link (no code, no secrets)', () => {
  assert.equal(fixPath(['TD-008', 'TD-016']), 'https://peek.software/fix?findings=TD-008,TD-016');
  assert.equal(fixPath([]), 'https://peek.software/fix?findings=');
});

test('renderMarkdown links each teardown finding to its peek.software page', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 15, max: 350, tier: 'green', riskPercentage: 4 },
    pillars: [],
    findings: [
      { kind: 'teardown', teardownId: 'TD-008', pillar: 'security', severity: 'critical', file: 'src/a.ts', line: 1, title: 'lookup by id', source: { provider: 'semgrep', ruleId: 'r1' } },
      { kind: 'teardown', teardownId: 'TD-016', pillar: 'security', severity: 'critical', file: 'src/b.ts', line: 2, title: 'hardcoded secret', source: { provider: 'gitleaks', ruleId: 'generic-api-key' } },
      { kind: 'hygiene', teardownId: null, pillar: 'qa', severity: 'low', file: 'src/c.ts', line: 3, title: 'unused var', source: { provider: 'eslint', ruleId: 'no-unused-vars' } },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('https://peek.software/teardowns/TD-008'), markdown);
  assert.ok(markdown.includes('https://peek.software/teardowns/TD-016'), markdown);
  // The Last Mile hand-off block was removed from the report.
  assert.ok(!markdown.includes('https://peek.software/fix?findings='), markdown);
});

test('renderMarkdown lists dependency CVEs in a separate section, not in the code score', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      {
        kind: 'dependency',
        severity: 'critical',
        pillar: 'security',
        file: 'package-lock.json',
        line: null,
        title: 'proxy-addr vulnerable to IP spoofing',
        fixSummary: 'Upgrade proxy-addr beyond 2.0.7',
        source: { provider: 'osv', ruleId: 'CVE-2026-90711' },
        dependency: { package: 'proxy-addr', version: '2.0.7', ecosystem: 'npm', cveIds: ['CVE-2026-90711'] },
      },
    ],
    dependencies: { total: 1, critical: 1, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('## External Dependencies (advisories)'), markdown);
  assert.ok(markdown.includes('proxy-addr'), markdown);
  assert.ok(markdown.includes('CVE-2026-90711'), markdown);
  // The dependency must NOT contribute to the code risk score.
  assert.ok(markdown.includes('Your code:** 0 / 350'), markdown);
});

test('renderMarkdown no longer emits a Next Steps block', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(!markdown.includes('## Next Steps'), markdown);
  assert.ok(!markdown.includes('Get It Fixed by Last Mile'), markdown);
});

test('renderMarkdown explains each finding with its message and fix', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 2, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      {
        kind: 'teardown',
        teardownId: 'TD-002',
        file: 'src/ai.ts',
        line: 4,
        severity: 'critical',
        pillar: 'runtime',
        title: 'LLM call without a token cap',
        message: 'Output is unbounded and spend is unconstrained.',
        fixSummary: 'Cap max_tokens, require auth, and rate-limit per user.',
        source: { provider: 'semgrep', ruleId: 'peek-td-002' },
        // Stage 1B: the finding block only renders a fix strategy for an
        // evidence-supported DEFECT confirmation.
        assessment: {
          disposition: 'confirmed',
          mode: 'fix',
          confidence: 'high',
          artifactRole: 'production',
          rationale: 'Direct application evidence demonstrates the defect.',
          confirmation: 'defect',
          evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'inferred', limitations: [] },
        },
      },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('Output is unbounded and spend is unconstrained.'), markdown);
  assert.ok(markdown.includes('Fix: Cap max_tokens, require auth, and rate-limit per user.'), markdown);
});

test('renderMarkdown reports test-file findings separately and unscored', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      {
        kind: 'teardown',
        teardownId: 'TD-016',
        file: 'src/app.ts',
        line: 2,
        severity: 'critical',
        pillar: 'security',
        title: 'Hardcoded secret (aws-access-token)',
        source: { provider: 'gitleaks', ruleId: 'aws-access-token' },
      },
      {
        kind: 'teardown',
        teardownId: 'TD-016',
        file: 'src/keys.test.ts',
        line: 3,
        severity: 'critical',
        pillar: 'security',
        title: 'Hardcoded secret (aws-access-token)',
        source: { provider: 'gitleaks', ruleId: 'aws-access-token' },
        inTests: true,
      },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('## Findings in test files (not scored)'), markdown);
  assert.ok(markdown.includes('keys.test.ts'), markdown);
  // The summary table must attribute the test-file count to its provider.
  assert.ok(markdown.includes('| gitleaks | 1 · 1 in tests | TD-016 ×1 · test files: TD-016 ×1 |'), markdown);
});

test('renderMarkdown reports advisory findings separately and unscored', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      {
        kind: 'teardown',
        teardownId: 'TD-016',
        file: 'src/keys.ts',
        line: 2,
        severity: 'critical',
        pillar: 'security',
        title: 'Hardcoded secret (aws-access-token)',
        source: { provider: 'gitleaks', ruleId: 'aws-access-token' },
      },
      {
        kind: 'hygiene',
        teardownId: null,
        file: 'config/parameters.yaml',
        line: 2,
        severity: 'low',
        pillar: 'security',
        title: 'Committed secret in config',
        source: { provider: 'gitleaks', ruleId: 'generic-api-key' },
        advisory: true,
      },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('## Advisories (not scored)'), markdown);
  assert.ok(markdown.includes('Committed secret in config'), markdown);
  assert.ok(markdown.includes('parameters.yaml'), markdown);
  // The advisory must NOT appear in the scored "Findings (your code)" section —
  // it is its own unscored section. Verify by checking the section order.
  assert.ok(markdown.indexOf('## Advisories (not scored)') > markdown.indexOf('## Findings (your code)'), markdown);
});

test('renderMarkdown groups same-rule advisories under one message with the files listed', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      { kind: 'hygiene', teardownId: null, file: 'a.php', line: 1, severity: 'low', pillar: 'security', title: 'Use of exec() function.', source: { provider: 'semgrep', ruleId: 'vendored.exec-use' }, advisory: true },
      { kind: 'hygiene', teardownId: null, file: 'b.php', line: 2, severity: 'low', pillar: 'security', title: 'Use of exec() function.', source: { provider: 'semgrep', ruleId: 'vendored.exec-use' }, advisory: true },
      { kind: 'hygiene', teardownId: null, file: 'c.php', line: 3, severity: 'low', pillar: 'security', title: 'Use of exec() function.', source: { provider: 'semgrep', ruleId: 'vendored.exec-use' }, advisory: true },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  // One grouped bullet, not three: header with title + count, then compact file
  // locations.
  assert.ok(markdown.includes('- 💡 **vendored.exec-use** — Use of exec() function. (3)'), markdown);
  assert.ok(markdown.includes('`a.php:1`'), markdown);
  assert.ok(markdown.includes('`b.php:2`'), markdown);
  assert.ok(markdown.includes('`c.php:3`'), markdown);
});

test('renderMarkdown renders a brief App Stack summary from detected markers', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
    stack: { firebase: true, firestore: true, cloudFunctions: true, react: true, stripe: true },
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('## App Stack'), markdown);
  assert.ok(markdown.includes('Firestore database'), markdown);
  assert.ok(markdown.includes('Cloud Functions'), markdown);
  assert.ok(markdown.includes('Stripe payments'), markdown);
});

test('renderMarkdown names the Go backend when the go marker is set', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
    stack: { go: true, sql: true },
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('Go backend'), markdown);
  assert.ok(markdown.includes('SQL migrations'), markdown);
});

test('renderMarkdown omits the App Stack section when no markers were detected', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(!markdown.includes('## App Stack'), markdown);
});

test('renderMarkdown surfaces disabled checks so a low score is not read as all-clear', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    disabledChecks: [{ id: 'scc:TD-019', detail: 'monolithic-file detection is opt-in — set `ruleParams.maxFileLines`.' }],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('## Disabled Checks'), markdown);
  assert.ok(markdown.includes('scc:TD-019'), markdown);
  assert.ok(markdown.includes('were not scored'), markdown);
});

test('renderMarkdown reports Pimcore as Twig, not React (admin UI is not the frontend)', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
    stack: { pimcore: true, symfony: true, doctrine: true, react: true },
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('Pimcore (Symfony)'), markdown);
  assert.ok(markdown.includes('Twig templates'), markdown);
  assert.ok(markdown.includes('Doctrine ORM'), markdown);
  assert.ok(!markdown.includes('React frontend'), markdown);
});

test('renderMarkdown discloses unsupported-context findings instead of hiding them', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-11-13T00:00:00.000Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [
      {
        kind: 'teardown',
        teardownId: 'TD-008',
        title: 'Missing tenant isolation',
        severity: 'critical',
        file: 'internal/service.go',
        line: 447,
        message: 'Unscoped DELETE',
        inTests: false,
        advisory: false,
        source: { provider: 'semgrep', ruleId: 'td-008-go' },
        assessment: {
          disposition: 'unsupported',
          mode: 'review',
          confidence: 'medium',
          artifactRole: 'production',
          rationale: 'Unsupported transaction abstraction (.DB() accessor).',
        },
      },
    ],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('Unsupported abstraction context'), markdown);
  assert.ok(markdown.includes('not scored'), markdown);
  assert.ok(markdown.includes('Missing tenant isolation'), markdown);
  assert.ok(markdown.includes('transaction abstraction'), markdown);
});

test('F02 provider-execution limitations are surfaced in the rendered audit report', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-12-22T00:00:00.000Z',
    riskScore: { total: 15, max: 350, tier: 'green', riskPercentage: 4 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
    providerExecution: [
      {
        provider: 'trivy',
        status: 'completed-with-findings',
        matches: 1,
        analyzedFiles: 5,
        limitations: [
          'trivy reported 2 secret observation(s) at app.js:1 (rule github-pat) sharing indistinguishable line-level coordinates — the number of distinct credentials at that location cannot be established from coordinates alone; observations are preserved conservatively',
        ],
      },
      {
        provider: 'gitleaks',
        status: 'completed-with-findings',
        matches: 2,
        analyzedFiles: 5,
        limitations: ['gitleaks identity: version declaration unavailable'],
      },
    ],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.match(markdown, /### Provider Limitations/);
  assert.match(markdown, /\*\*trivy:\*\* trivy reported 2 secret observation\(s\) at app\.js:1 \(rule github-pat\)/);
  assert.match(markdown, /cannot be established from coordinates alone/);
  assert.match(markdown, /Observation counts are analyzer counts/);
  assert.match(markdown, /\*\*gitleaks:\*\* gitleaks identity: version declaration unavailable/);
});

test('F02 single-observation control renders no spurious multiplicity disclosure', () => {
  const report = {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-12-22T00:00:00.000Z',
    riskScore: { total: 15, max: 350, tier: 'green', riskPercentage: 4 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    notStaticallyVerifiable: [],
    providerExecution: [
      {
        provider: 'trivy',
        status: 'completed-with-findings',
        matches: 1,
        analyzedFiles: 5,
        limitations: [],
      },
    ],
  };

  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.doesNotMatch(markdown, /Provider Limitations/);
  assert.doesNotMatch(markdown, /indistinguishable line-level coordinates/);
});

// ---------------------------------------------------------------------------
// Stage 1C — coverage-aware product verdicts (GO §8 T-C01…T-C09).
// ---------------------------------------------------------------------------

/** @param {Record<string, any>} [overrides] */
function s1cReport(overrides = {}) {
  return {
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'abc1234' },
    generatedAt: '2026-12-24T00:00:00.000Z',
    riskScore: { total: 5, max: 350, tier: 'green', riskPercentage: 1 },
    pillars: [],
    findings: [],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [],
    disabledChecks: [],
    notStaticallyVerifiable: [],
    ...overrides,
  };
}

/** @param {Record<string, any>} [overrides] */
function s1cFinding(overrides = {}) {
  return {
    id: 'f1',
    kind: 'teardown',
    teardownId: 'TD-008',
    pillar: 'security',
    severity: 'medium',
    file: 'src/app.go',
    line: 1,
    column: null,
    title: 'lookup by id',
    message: 'lookup by id',
    fixSummary: 'scope the query',
    source: { provider: 'semgrep', ruleId: 'r1' },
    dependency: null,
    advisory: false,
    inTests: false,
    ...overrides,
  };
}

test('S1C coverageSummary: classification matrix over execution statuses', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'a', status: 'completed-with-findings' },
      { provider: 'b', status: 'completed-without-findings' },
      { provider: 'c', status: 'partially-completed' },
      { provider: 'd', status: 'failed' },
      { provider: 'e', status: 'missing-prerequisite' },
      { provider: 'f', status: 'unsupported' },
      { provider: 'g', status: 'not-applicable' },
      { provider: 'h', status: 'excluded-by-scope' },
    ]),
    [],
    [],
  );
  assert.deepEqual(summary.successful, ['a', 'b']);
  assert.deepEqual(summary.materialIncomplete, [
    { provider: 'c', state: 'completed partially' },
    { provider: 'd', state: 'failed' },
    { provider: 'e', state: 'missing prerequisite' },
    { provider: 'f', state: 'unsupported' },
  ]);
  // S1C-F01-A: not-applicable and excluded-by-scope are DISTINCT populations.
  assert.equal(summary.notApplicableCount, 1);
  assert.equal(summary.scopeExcludedCount, 1);
  assert.equal(summary.coverageUnestablished, false);
  assert.equal(summary.hasMaterialGap, true);
});

test('S1C coverageSummary: skip + execution double-emission is counted once (T-C09)', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([{ provider: 'gitleaks', status: 'missing-prerequisite' }]),
    [
      { id: 'gitleaks', reason: 'not-installed', detail: null },
      { id: 'trivy', reason: 'error', detail: 'spawn failed' },
      { id: 'eslint', reason: 'not-applicable', detail: null },
      { id: 'phpstan', reason: 'not-installed', detail: null },
    ],
    [],
  );
  assert.deepEqual(summary.materialIncomplete, [
    { provider: 'gitleaks', state: 'missing prerequisite' }, // execution record wins
    { provider: 'trivy', state: 'could not execute' },
    { provider: 'phpstan', state: 'not installed' },
  ]);
  assert.equal(summary.notApplicableCount, 1);
  assert.equal(summary.materialIncomplete.filter((entry) => entry.provider === 'gitleaks').length, 1);
});

test('S1C coverageSummary: disabled checks are reported but never a gap (T-C05)', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([{ provider: 'gosec', status: 'completed-without-findings' }]),
    [],
    [{ id: 'scc:TD-019', detail: 'opt-in monolithic-file check' }],
  );
  assert.deepEqual(summary.disabled, ['scc:TD-019']);
  assert.deepEqual(summary.successful, ['gosec']);
  assert.equal(summary.hasMaterialGap, false);
  assert.equal(summary.materialIncomplete.length, 0);
});

test('S1C coverageSummary: no records at all → coverage unestablished (T-C06)', () => {
  const summary = coverageSummary(undefined, [], undefined);
  assert.equal(summary.coverageUnestablished, true);
  assert.equal(summary.hasMaterialGap, true);
  assert.deepEqual(coverageConditions(summary), [
    'Analysis coverage is unestablished — verify that the intended checks actually ran before launch.',
  ]);
});

test('S1C T-C01: complete applicable analysis keeps the bounded observed-risk verdict', () => {
  const report = s1cReport({
    findings: [s1cFinding()],
    providerExecution: [
      { provider: 'gosec', status: 'completed-without-findings', matches: 0 },
      { provider: 'gitleaks', status: 'completed-with-findings', matches: 2 },
    ],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.doesNotMatch(markdown, /Coverage limitation/);
  // S1C-F02: observed-risk terminology — never 'Looks Solid', never
  // comprehensive-security language.
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 Low observed risk'), markdown);
  assert.ok(markdown.includes('Your code scores **5/350** — Low observed risk;'), markdown);
  assert.doesNotMatch(markdown, /Looks Solid|Needs Hardening|comprehensive security|production safety|absence of defects/);
});

test('S1C T-C02 (MC01): failed + missing-prerequisite + unsupported, no usable analysis → observed risk not established', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'gosec', status: 'failed' },
      { provider: 'trivy', status: 'missing-prerequisite' },
      { provider: 'phpstan', status: 'unsupported' },
    ]),
    [],
    [],
  );
  assert.equal(summary.coverageUnestablished, true);
  assert.equal(summary.unestablishedCause, 'known-failure');
  assert.deepEqual(summary.materialIncomplete.map((e) => e.provider), ['gosec', 'trivy', 'phpstan']);
  // Actual known limitations keep their per-provider conditions; no redundant
  // generic condition for the same failures.
  assert.deepEqual(coverageConditions(summary), [
    'gosec failed — verify this analysis separately before launch.',
    'trivy missing prerequisite — verify this analysis separately before launch.',
    'phpstan unsupported — verify this analysis separately before launch.',
  ]);

  const report = s1cReport({
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    providerExecution: [
      { provider: 'gosec', status: 'failed', matches: 0 },
      { provider: 'trivy', status: 'missing-prerequisite', matches: 0 },
      { provider: 'phpstan', status: 'unsupported', matches: 0 },
    ],
    readiness: {
      status: 'conditional',
      conditions: ['gosec failed — verify this analysis separately before launch.'],
      notes: [],
    },
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('- **Your code:** 0 / 350 — 🟢 observed risk not established'), markdown);
  assert.ok(markdown.includes('Your code scores **0/350** — observed risk not established.'), markdown);
  assert.ok(
    markdown.includes('- ⚠️ **Coverage limitation:** relevant analysis was unavailable or incomplete (gosec failed; trivy missing prerequisite; phpstan unsupported) — the score does not establish observed risk.'),
    markdown,
  );
  // Known failures are never described as missing execution records.
  assert.doesNotMatch(markdown, /no provider execution records/);
  // Persisted readiness conditions render verbatim — JSON and AUDIT agree.
  assert.ok(markdown.includes('gosec failed — verify this analysis separately before launch.'), markdown);
  // Numerical accounting unchanged.
  assert.ok(markdown.includes('- **Your code:** 0 / 350'), markdown);
});

test('S1C MC01 control 2: successful zero-match alongside failed execution → observed within the available analysis', () => {
  const report = s1cReport({
    providerExecution: [
      { provider: 'gosec', status: 'completed-without-findings', matches: 0 },
      { provider: 'checkov', status: 'failed', matches: 0 },
    ],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 Low observed risk within the available analysis'), markdown);
  assert.ok(markdown.includes('Your code scores **5/350** — Low observed risk within the available analysis.'), markdown);
  assert.ok(markdown.includes('(checkov failed)'), markdown);
  assert.doesNotMatch(markdown, /observed risk not established/);
});

test('S1C T-C03 (MC01): partial analysis with usable evidence → qualified observed-risk conclusion', () => {
  const report = s1cReport({
    findings: [s1cFinding()],
    providerExecution: [{ provider: 'bandit', status: 'partially-completed', matches: 3 }],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('lookup by id'), markdown); // findings intact
  assert.ok(markdown.includes('- **Your code:** 5 / 350'), markdown); // score unchanged
  assert.ok(markdown.includes('(bandit completed partially)'), markdown);
  assert.ok(markdown.includes('**TD-008**'), markdown); // finding block still rendered
  // MC01: partial completion with usable evidence = a LIMITED observation
  // basis — qualified observed-risk conclusion, never 'not established'.
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 Low observed risk within the available analysis'), markdown);
  assert.ok(markdown.includes('Your code scores **5/350** — Low observed risk within the available analysis;'), markdown);
  assert.doesNotMatch(markdown, /observed risk not established/);
});

test('S1C T-C04: positive non-applicability and scope exclusions alongside success are never limitations', () => {
  const report = s1cReport({
    providerExecution: [
      { provider: 'gosec', status: 'completed-without-findings', matches: 0 },
      { provider: 'eslint', status: 'not-applicable', matches: 0 },
      { provider: 'semgrep', status: 'excluded-by-scope', matches: 0 },
    ],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.doesNotMatch(markdown, /Coverage limitation|Coverage unestablished|No applicable analysis/);
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 Low observed risk'), markdown);
  assert.ok(markdown.includes('## Provider Execution'), markdown);
});

test('S1C T-C05: disabled checks stay distinguishable from unsuccessful execution', () => {
  const report = s1cReport({
    disabledChecks: [{ id: 'scc:TD-019', detail: 'opt-in monolithic-file check — enable via enabledRules' }],
    providerExecution: [{ provider: 'gosec', status: 'completed-without-findings', matches: 0 }],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.doesNotMatch(markdown, /Coverage limitation/);
  assert.ok(markdown.includes('## Disabled Checks'), markdown);
  assert.ok(markdown.includes('**scc:TD-019**'), markdown);
});

test('S1C T-C06: missing execution evidence never reads as complete coverage', () => {
  const report = s1cReport();
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(
    markdown.includes('- ⚠️ **Coverage unestablished:** analysis coverage is unestablished — no provider execution records are available for this scan — the score does not establish observed risk.'),
    markdown,
  );
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 observed risk not established'), markdown);
  assert.ok(markdown.includes('Your code scores **5/350** — observed risk not established.'), markdown);
  // No fabricated provider failure is named.
  assert.doesNotMatch(markdown, /gosec failed|trivy missing prerequisite/);
});

test('S1C T-C08: Self-Report vs. Scan is qualified under a gap, silent without one', () => {
  const calibration = {
    selfReport: 10,
    scan: 20,
    pillars: [{ pillar: 'security', selfReport: 5, scan: 15 }],
    moments: [],
  };
  const withGap = s1cReport({
    calibration,
    providerExecution: [{ provider: 'checkov', status: 'failed', matches: 0 }],
  });
  const gapMarkdown = renderMarkdown(/** @type {any} */ (withGap));
  // MC01: failed execution alone establishes no observation basis — the scan
  // tier is 'observed risk not established' in the calibration overlay too.
  assert.ok(
    gapMarkdown.includes('- ⚠️ **Coverage limitation:** relevant analysis was unavailable or incomplete (checkov failed) — the comparison does not establish observed risk.'),
    gapMarkdown,
  );
  // S1C-F02: scan = observed-risk label; self-report = claimed, distinguishable.
  assert.ok(gapMarkdown.includes('- Scan: 20 / 350 — 🟢 observed risk not established'), gapMarkdown);
  assert.ok(gapMarkdown.includes('- Self-reported: 10 / 350 — 🟢 Low self-reported risk'), gapMarkdown);
  assert.doesNotMatch(gapMarkdown, /Self-reported: 10 \/ 350 — 🟢 Low observed risk/);

  const withoutGap = s1cReport({
    calibration,
    providerExecution: [{ provider: 'checkov', status: 'completed-without-findings', matches: 0 }],
  });
  const cleanMarkdown = renderMarkdown(/** @type {any} */ (withoutGap));
  assert.doesNotMatch(cleanMarkdown, /Coverage limitation/);
  assert.ok(cleanMarkdown.includes('- Scan: 20 / 350 — 🟢 Low observed risk'), cleanMarkdown);
});

test('S1C T-C09: unchanged accounting — dependency section and finding records intact under a gap', () => {
  const report = s1cReport({
    findings: [
      s1cFinding(),
      {
        id: 'f2',
        kind: 'dependency',
        severity: 'critical',
        pillar: 'security',
        file: 'go.mod',
        line: null,
        column: null,
        title: 'affected package',
        fixSummary: 'upgrade',
        source: { provider: 'osv', ruleId: 'CVE-2026-0001' },
        dependency: { package: 'pkg', version: '1.0.0', ecosystem: 'gomod', cveIds: ['CVE-2026-0001'] },
        advisory: true,
        inTests: false,
      },
    ],
    dependencies: { total: 1, critical: 1, high: 0, medium: 0, low: 0, components: 1, vulnerabilities: 1, identifiers: 1 },
    providerExecution: [{ provider: 'gosec', status: 'failed', matches: 0 }],
  });
  const markdown = renderMarkdown(/** @type {any} */ (report));
  assert.ok(markdown.includes('- **Dependencies:** 1 affected package(s), 1 canonical vulnerability'), markdown);
  assert.ok(markdown.includes('CVE-2026-0001'), markdown);
  assert.ok(markdown.includes('- **Your code:** 5 / 350'), markdown); // score unchanged
  assert.ok(markdown.includes('(gosec failed)'), markdown); // gap visible exactly via the summary
  // The same gap is not repeated through Skipped Checks (skip record absent).
  assert.equal(markdown.match(/gosec failed/g)?.length ?? 0, 2, 'gap named once in Overall Risk + once in Verdict, never duplicated per record');
});

// ---------------------------------------------------------------------------
// Stage 1C closure (S1C-F01) — coverage-state interpretation controls.
// ---------------------------------------------------------------------------

test('S1C-F01 control 2: exclusively scope-excluded records → coverage unestablished, never a failure', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'semgrep', status: 'excluded-by-scope' },
      { provider: 'hadolint', status: 'excluded-by-scope' },
    ]),
    [],
    [],
  );
  assert.equal(summary.scopeExcludedCount, 2);
  assert.equal(summary.notApplicableCount, 0);
  assert.deepEqual(summary.materialIncomplete, []);
  assert.equal(summary.coverageUnestablished, true);
  assert.equal(summary.unestablishedCause, 'scope-excluded');
  assert.equal(summary.hasMaterialGap, true);
  // Conditional-readiness mechanism preserved, with scope-aware wording.
  assert.deepEqual(coverageConditions(summary), [
    'No applicable analysis completed within the configured scan scope — verify the scan configuration covers the intended code before launch.',
  ]);

  const markdown = renderMarkdown(/** @type {any} */ (s1cReport({
    providerExecution: [{ provider: 'semgrep', status: 'excluded-by-scope' }],
  })));
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 observed risk not established'), markdown);
  assert.ok(
    markdown.includes('- ⚠️ **Coverage unestablished:** no applicable analysis completed within the configured scan scope — every record was scope-excluded — the score does not establish observed risk.'),
    markdown,
  );
  assert.ok(markdown.includes('Your code scores **5/350** — observed risk not established.'), markdown);
  // Scope exclusion is NEVER presented as a failure or a material gap.
  assert.doesNotMatch(markdown, /Coverage limitation|\bfailed\b/);
});

test('S1C-F01 control 3: exclusively non-applicable records → positive distinction, no condition, no failure', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'eslint', status: 'not-applicable' },
      { provider: 'phpstan', status: 'not-applicable' },
    ]),
    [],
    [],
  );
  assert.equal(summary.notApplicableCount, 2);
  assert.equal(summary.scopeExcludedCount, 0);
  assert.equal(summary.coverageUnestablished, true);
  assert.equal(summary.unestablishedCause, 'non-applicable');
  // Positively established non-applicability NEVER invents a verification
  // condition for a failed analysis.
  assert.deepEqual(coverageConditions(summary), []);

  const markdown = renderMarkdown(/** @type {any} */ (s1cReport({
    providerExecution: [{ provider: 'eslint', status: 'not-applicable' }],
  })));
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 observed risk not established'), markdown);
  assert.ok(
    markdown.includes('- ℹ️ **No applicable analysis:** no applicable analysis was established — all checks were positively non-applicable for this app/configuration — the score does not reflect any executed checks.'),
    markdown,
  );
  assert.doesNotMatch(markdown, /⚠️|Coverage unestablished|Coverage limitation|\bfailed\b/);
});

test('S1C-F01 control 4: mixed scope-exclusion + non-applicability without success → no unsupported assurance', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'eslint', status: 'not-applicable' },
      { provider: 'semgrep', status: 'excluded-by-scope' },
    ]),
    [],
    [],
  );
  assert.equal(summary.coverageUnestablished, true);
  assert.equal(summary.unestablishedCause, 'mixed');
  assert.deepEqual(coverageConditions(summary), [
    'No applicable analysis completed within the configured scan scope — verify the scan configuration covers the intended code before launch.',
  ]);

  const markdown = renderMarkdown(/** @type {any} */ (s1cReport({
    providerExecution: [
      { provider: 'eslint', status: 'not-applicable' },
      { provider: 'semgrep', status: 'excluded-by-scope' },
    ],
  })));
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 observed risk not established'), markdown);
  assert.ok(
    markdown.includes('- ⚠️ **Coverage unestablished:** no applicable analysis completed within the configured scan scope — all records were non-applicable or scope-excluded — the score does not establish observed risk.'),
    markdown,
  );
});

test('S1C-F01 control 5: successful applicable analysis alongside scope exclusions and non-applicability → no gap', () => {
  const summary = coverageSummary(
    /** @type {any} */ ([
      { provider: 'gosec', status: 'completed-without-findings' },
      { provider: 'eslint', status: 'not-applicable' },
      { provider: 'semgrep', status: 'excluded-by-scope' },
    ]),
    [],
    [],
  );
  assert.equal(summary.hasMaterialGap, false);
  assert.equal(summary.scopeExcludedCount, 1);
  assert.equal(summary.notApplicableCount, 1);
  assert.deepEqual(summary.successful, ['gosec']);

  const markdown = renderMarkdown(/** @type {any} */ (s1cReport({
    providerExecution: [
      { provider: 'gosec', status: 'completed-without-findings', matches: 0 },
      { provider: 'eslint', status: 'not-applicable', matches: 0 },
      { provider: 'semgrep', status: 'excluded-by-scope', matches: 0 },
    ],
  })));
  assert.ok(markdown.includes('- **Your code:** 5 / 350 — 🟢 Low observed risk'), markdown);
  assert.ok(markdown.includes('Your code scores **5/350** — Low observed risk.'), markdown);
  assert.doesNotMatch(markdown, /Coverage limitation|Coverage unestablished|No applicable analysis/);
});
