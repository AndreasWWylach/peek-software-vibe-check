// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Tests for the AI remediation-prompt generator.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { groupRemediationFindings, renderFixPrompts } from '../src/fix-prompts.mjs';

/** @type {import('../src/types.mjs').Report} */
const BASE_REPORT = {
  schemaVersion: 1,
  engine: { name: 'vibe-check', version: '0.1.0', commit: null },
  generatedAt: '2026-11-22T12:00:00.000Z',
  riskScore: { total: 30, max: 350, tier: 'amber', riskPercentage: 9 },
  pillars: [],
  findings: [],
  dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
  skippedProviders: [],
  disabledChecks: [],
  notStaticallyVerifiable: [],
  calibration: undefined,
};

/**
 * Build a minimal finding.
 * @param {Partial<import('../src/types.mjs').Finding> & Pick<import('../src/types.mjs').Finding, 'kind' | 'title'>} input
 * @returns {import('../src/types.mjs').Finding}
 */
function finding(input) {
  return {
    id: input.id ?? `id-${Math.random()}`,
    file: input.file ?? 'src/x.ts',
    line: input.line ?? null,
    column: null,
    severity: input.severity ?? 'medium',
    pillar: input.pillar ?? 'security',
    teardownId: input.teardownId ?? null,
    message: input.message ?? null,
    fixSummary: input.fixSummary ?? null,
    source: input.source ?? { provider: 'semgrep', ruleId: 'rule-x' },
    dependency: input.dependency ?? null,
    ...input,
  };
}

test('groupRemediationFindings groups teardown findings by (teardownId, title)', () => {
  const groups = groupRemediationFindings([
    finding({ kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'src/a.ts', line: 10 }),
    finding({ kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'src/b.ts', line: 20 }),
    finding({ kind: 'teardown', teardownId: 'TD-042', title: 'Command injection', file: 'src/c.ts', line: 5 }),
  ]);
  assert.equal(groups.length, 2);
  assert.deepEqual(groups.map((g) => g.teardownId).sort(), ['TD-033', 'TD-042']);
  assert.equal(groups.find((g) => g.teardownId === 'TD-033')?.locations.length, 2);
});

test('groupRemediationFindings collapses dependency CVEs into one group', () => {
  const groups = groupRemediationFindings([
    finding({
      kind: 'dependency', title: 'CVE-1', severity: 'critical', file: 'package-lock.json',
      dependency: { package: 'undici', version: '6.0.0', ecosystem: 'npm', cveIds: ['CVE-A'] },
    }),
    finding({
      kind: 'dependency', title: 'CVE-2', severity: 'high', file: 'package-lock.json',
      dependency: { package: 'axios', version: '1.0.0', ecosystem: 'npm', cveIds: ['CVE-B', 'CVE-C'] },
    }),
    finding({ kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret', severity: 'high', file: 'src/k.ts', line: 3 }),
  ]);
  assert.equal(groups.length, 2);
  const dep = groups.find((g) => g.kind === 'dependency');
  assert.ok(dep);
  assert.equal(dep.packages.length, 2);
  assert.equal(dep.severity, 'critical'); // highest wins
  assert.equal(dep.title, 'Upgrade dependencies with known advisories'); // not the first CVE's title
  // Severity ordering: critical dependency group first.
  assert.equal(groups[0].kind, 'dependency');
});

test('groupRemediationFindings groups hygiene by ruleId and keeps advisory flags', () => {
  const groups = groupRemediationFindings([
    finding({ kind: 'hygiene', title: 'XSS dom write', source: { provider: 'semgrep', ruleId: 'xss-dom-write' }, advisory: true }),
    finding({ kind: 'hygiene', title: 'XSS dom write', source: { provider: 'semgrep', ruleId: 'xss-dom-write' }, advisory: true }),
  ]);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].advisory, true);
  assert.equal(groups[0].locations.length, 2);
});

test('renderFixPrompts includes evidence, fix, teardown link and verification', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat',
        severity: 'critical', file: 'src/db/users.ts', line: 45,
        message: 'SQL assembled by string concatenation.',
        fixSummary: 'Pass values as placeholders.',
        // Stage 1B: fix-mode rendering requires an explicit evidence-supported
        // DEFECT confirmation — a bare pattern match only investigates.
        assessment: {
          disposition: 'confirmed',
          mode: 'fix',
          confidence: 'high',
          artifactRole: 'production',
          rationale: 'Direct application evidence demonstrates the injection.',
          confirmation: 'defect',
          // S1B-F03: defect confirmation requires qualifying application evidence.
          evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'inferred', limitations: [] },
        },
      }),
    ],
  };
  const { markdown, count } = renderFixPrompts(report);
  assert.equal(count, 1);
  assert.ok(markdown.includes('TD-033: SQL concat'), 'group heading with TD id');
  assert.ok(markdown.includes('src/db/users.ts:45'), 'file:line evidence');
  assert.ok(markdown.includes('Pass values as placeholders.'), 'fixSummary');
  assert.ok(markdown.includes('https://peek.software/teardowns/TD-033'), 'teardown deep link');
  assert.ok(markdown.includes('vibe-check run --config'), 're-run verification instruction');
  assert.ok(markdown.includes('## Checklist (1 remediation items)'), 'master checklist');
});

test('renderFixPrompts handles reports without findings', () => {
  const { markdown, count } = renderFixPrompts({ ...BASE_REPORT, findings: [] });
  assert.equal(count, 0);
  assert.ok(markdown.includes('No actionable findings'));
});
test('A1: incompatible strategies never share a group (REG-018)', () => {
  const groups = groupRemediationFindings([
    finding({
      kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret', file: 'src/a.ts', line: 1,
      fixSummary: 'Rotate the Stripe key in the dashboard and move it to the Stripe secret store.',
    }),
    finding({
      kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret', file: 'src/b.ts', line: 2,
      fixSummary: 'Move the secret to the environment and rotate it.',
    }),
    finding({
      kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret', file: 'src/c.ts', line: 3,
      fixSummary: 'Move the secret to the environment and rotate it.',
    }),
  ]);
  assert.equal(groups.length, 2, 'Stripe-specific and generic strategies split');
  assert.equal(groups.find((g) => g.fixSummary?.includes('Stripe'))?.locations.length, 1);
  assert.equal(groups.find((g) => !g.fixSummary?.includes('Stripe'))?.locations.length, 2);
});

test('A1: mode derivation — fix, investigate (safe fallback), review', () => {
  const groups = groupRemediationFindings([
    finding({ kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'a.ts', fixSummary: 'Use placeholders.' }),
    finding({ kind: 'hygiene', title: 'Opaque thing', file: 'b.ts', fixSummary: null }),
    finding({ kind: 'hygiene', title: 'Conventional config secret', file: 'c.ts', advisory: true }),
  ]);
  const byTitle = new Map(groups.map((g) => [g.title, g]));
  // Stage 1B §4.4: a catalog fixSummary without an assessment does NOT
  // authorize mandatory correction — the safe fallback is investigation.
  assert.equal(byTitle.get('SQL concat')?.mode, 'investigate', 'strategy text alone never authorizes a fix');
  assert.equal(byTitle.get('Opaque thing')?.mode, 'investigate', 'no strategy → investigate, never invent');
  assert.equal(byTitle.get('Conventional config secret')?.mode, 'review');
});

test('B-03/REG-009: unsupported-abstraction members render as review, not fix', () => {
  const groups = groupRemediationFindings([
    finding({
      kind: 'teardown',
      teardownId: 'TD-008',
      severity: 'critical',
      title: 'Missing tenant isolation',
      fixSummary: 'Add a tenant scope filter.',
      assessment: {
        disposition: 'unsupported',
        mode: 'review',
        confidence: 'medium',
        artifactRole: 'production',
        rationale: 'Unsupported transaction abstraction.',
      },
    }),
  ]);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].mode, 'review');
  assert.equal(groups[0].unsupported, true);
  const md = renderFixPrompts({
    ...BASE_REPORT,
    findings: [...BASE_REPORT.findings, finding({
      kind: 'teardown',
      teardownId: 'TD-008',
      severity: 'critical',
      title: 'Missing tenant isolation',
      fixSummary: 'Add a tenant scope filter.',
      assessment: {
        disposition: 'unsupported',
        mode: 'review',
        confidence: 'medium',
        artifactRole: 'production',
        rationale: 'Unsupported transaction abstraction.',
      },
    })],
  }).markdown;
  assert.match(md, /\*\*Review:\*\*/);
  assert.doesNotMatch(md, /\*\*Fix:\*\*/);
});

test('B-03/REG-018: confirmed and unsupported members never share a group', () => {
  const confirmed = finding({
    kind: 'teardown', teardownId: 'TD-008', severity: 'critical', title: 'T', fixSummary: 'Fix it.',
    // Stage 1B: membership in a fix-mode group requires an explicit DEFECT
    // confirmation — without it the member derives investigate.
    assessment: {
      disposition: 'confirmed',
      mode: 'fix',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Direct application evidence.',
      confirmation: 'defect',
      evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'inferred', limitations: [] },
    },
  });
  const unsupported = finding({
    kind: 'teardown',
    teardownId: 'TD-008',
    severity: 'critical',
    title: 'T',
    fixSummary: 'Fix it.',
    assessment: { disposition: 'unsupported', mode: 'review', confidence: 'medium', artifactRole: 'production', rationale: 'x' },
  });
  const groups = groupRemediationFindings([confirmed, unsupported]);
  assert.equal(groups.length, 2);
  assert.deepEqual(groups.map((g) => g.mode).sort(), ['fix', 'review']);
});

test('A1: permutation invariance — any finding order renders identical prompts', () => {
  const findings = [
    finding({ kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'src/a.ts', line: 10, fixSummary: 'Use placeholders.', message: 'SQL built by concatenation.' }),
    finding({ kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'src/b.ts', line: 20, fixSummary: 'Use placeholders.', message: 'SQL built by concatenation.' }),
    finding({ kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret', file: 'src/c.ts', line: 3, fixSummary: 'Rotate and move to env.' }),
    finding({ kind: 'hygiene', title: 'XSS dom write', file: 'src/d.ts', line: 4, advisory: true, source: { provider: 'semgrep', ruleId: 'xss-dom-write' } }),
  ];
  const reference = renderFixPrompts({ ...BASE_REPORT, findings }).markdown;
  for (let i = 0; i < 5; i += 1) {
    const shuffled = [...findings].sort(() => Math.random() - 0.5);
    const rendered = renderFixPrompts({ ...BASE_REPORT, findings: shuffled }).markdown;
    assert.equal(rendered, reference, `permutation ${i} differs`);
  }
});

test('A1: rendered prompt shows mode; investigate mode never prints a Fix block', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({ kind: 'hygiene', title: 'Opaque thing', file: 'src/b.ts', line: 7, message: 'Provider observation.', fixSummary: null }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.ok(markdown.includes('Mode:** Investigate'), 'mode line present');
  assert.ok(markdown.includes('**Investigate:**'), 'investigation instructions instead of a fix');
  assert.ok(!markdown.includes('**Fix:**'), 'no invented fix block');
});

test('A1: fix-mode prompts carry the control-preservation guardrail (REG-024)', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'teardown', teardownId: 'TD-033', title: 'SQL concat', file: 'src/db.ts', line: 45,
        message: 'SQL assembled by string concatenation.', fixSummary: 'Pass values as placeholders.',
      }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.ok(markdown.includes('sanitizers, signature verification, checksums'), 'guardrail text');
});

test('C1: suspected credential with catalog Stripe fix — investigate, no Stripe text, no mandatory rotation', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'teardown',
        teardownId: 'TD-016',
        title: 'Hardcoded secret',
        file: 'e2e/frame-floor.spec.ts',
        line: 31,
        severity: 'critical',
        inTests: true,
        fixSummary: 'Create a Stripe PaymentIntent in a server-side route handler and rotate the key.',
        assessment: {
          disposition: 'suspected',
          mode: 'investigate',
          confidence: 'medium',
          artifactRole: 'test',
          rationale: 'Credential-like value in a test fixture — validity unverified.',
        },
      }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.match(markdown, /Mode:\*\* Investigate/);
  assert.match(markdown, /\*\*Investigate:\*\*/);
  assert.ok(!markdown.includes('PaymentIntent'), 'no Stripe strategy for investigate mode');
  assert.ok(!markdown.includes('**Fix:**'), 'no fix block');
  assert.ok(!markdown.includes('Fix every location'), 'no mandatory fix scope');
  assert.ok(!markdown.includes('Confirm none of the locations above is reported again'), 'no disappearance requirement');
});

test('C1: hardening RLS in a single-tenant app — harden mode, no-change outcome permitted', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'teardown',
        teardownId: 'TD-008',
        title: 'Missing row-level security',
        file: 'migrations/001.sql',
        line: 3,
        severity: 'medium',
        fixSummary: 'Enable RLS and add a policy on the actual ownership column.',
        assessment: {
          disposition: 'hardening',
          mode: 'harden',
          confidence: 'high',
          artifactRole: 'production',
          rationale: 'No demonstrated client-direct access path.',
        },
      }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.match(markdown, /Mode:\*\* Harden/);
  assert.match(markdown, /\*\*Evaluate:\*\*/);
  assert.ok(markdown.includes('legitimate outcome is NO change'), 'no-change outcome permitted');
  assert.ok(!markdown.includes('Fix every location'), 'no mandatory fix scope');
  assert.ok(markdown.includes('sanitizers, signature verification, checksums'), 'guardrail on every code-modifying mode');
});

test('C2: review mode — document decision, disappearance NOT required, guardrail present', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'teardown',
        teardownId: 'TD-008',
        title: 'Query without tenant scope',
        file: 'internal/service.go',
        line: 447,
        severity: 'critical',
        fixSummary: 'Scope the query to the tenant.',
        assessment: {
          disposition: 'unsupported',
          mode: 'review',
          confidence: 'medium',
          artifactRole: 'production',
          rationale: 'Unsupported transaction abstraction.',
        },
      }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.match(markdown, /Mode:\*\* Review/);
  assert.ok(markdown.includes('may legitimately REMAIN'), 'finding may remain');
  assert.ok(markdown.includes('re-scan disappearance is NOT required'), 'no disappearance requirement');
  assert.ok(!markdown.includes('Fix every location'), 'no mandatory fix scope');
  assert.ok(markdown.includes('sanitizers, signature verification, checksums'), 'guardrail present');
});

test('C2: informational advisories — awareness section, no task number, no action, no scope, no verify', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'hygiene',
        title: 'Container image has no HEALTHCHECK',
        file: 'Dockerfile',
        line: 1,
        severity: 'medium',
        advisory: true,
        assessment: {
          disposition: 'informational',
          mode: 'none',
          confidence: 'high',
          artifactRole: 'build',
          rationale: 'Provider observation, advisory.',
        },
      }),
    ],
  };
  const { markdown, count } = renderFixPrompts(report);
  // I5-03 semantic worklist correction: awareness-only observations are NOT
  // numbered remediation tasks and carry no unchecked work obligations.
  assert.equal(count, 0, 'awareness-only observations never count as remediation items');
  assert.ok(markdown.includes('## Awareness-only observations'), 'awareness section rendered');
  assert.ok(markdown.includes('**No action:**'), 'no-action directive');
  assert.ok(!markdown.includes('- [ ] 1.'), 'no numbered task checkbox');
  assert.ok(!markdown.includes('## Fix 1'), 'no numbered task section');
  assert.ok(!markdown.includes('## Checklist'), 'no checklist with zero actionable items');
  assert.ok(!markdown.includes('**Scope:**'), 'no scope section');
  assert.ok(!markdown.includes('**Verify:**'), 'no verify section');
  assert.ok(!markdown.includes('**Mode:**'), 'no mode directive — awareness entries are not tasks');
});

test('C1: the assessed mode wins over the catalog strategy (group-level authority)', () => {
  const groups = groupRemediationFindings([
    finding({
      kind: 'teardown',
      teardownId: 'TD-016',
      title: 'Hardcoded secret',
      file: 'scripts/x.sh',
      line: 252,
      severity: 'high',
      inTests: true,
      fixSummary: 'Rotate and move to the secret store.',
      assessment: {
        disposition: 'suspected',
        mode: 'investigate',
        confidence: 'medium',
        artifactRole: 'test',
        rationale: 'Validity unverified.',
      },
    }),
  ]);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].mode, 'investigate');
});

test('C4: checksum parser-compatibility review preserves digest verification, never rewrites to COPY', () => {
  const report = {
    ...BASE_REPORT,
    findings: [
      finding({
        kind: 'hygiene',
        title: 'Ensure that COPY is used instead of ADD in Dockerfiles',
        file: 'checksum.Dockerfile',
        line: 2,
        severity: 'medium',
        advisory: true,
        source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
        assessment: {
          disposition: 'informational',
          mode: 'review',
          confidence: 'high',
          artifactRole: 'build',
          rationale: 'Parser-compatibility limitation: this instruction uses `ADD --checksum` (Docker-verified digest). The provider cannot see that control — do not rewrite to COPY, which drops the checksum; preserve the digest verification if you modify this line.',
        },
      }),
    ],
  };
  const { markdown } = renderFixPrompts(report);
  assert.match(markdown, /Mode:\*\* Review/);
  assert.match(markdown, /\*\*Why this assessment:\*\* Parser-compatibility/);
  assert.ok(markdown.includes('--checksum'), 'the digest control is named');
  assert.ok(markdown.includes('preserve the digest verification'), 'preservation is explicit');
  assert.ok(markdown.includes('checksums and auth checks stay'), 'guardrail present');
  assert.ok(!markdown.includes('**Fix:**'), 'never a mandatory fix');
  assert.ok(!markdown.includes('Fix every location'), 'no mandatory scope');
  assert.ok(markdown.includes('re-scan disappearance is NOT required'), 'finding may remain');
});

test('C1 punch list: identical rule/title/strategy with DIFFERENT modes never share a group, in any order', () => {
  const confirmedFix = finding({
    kind: 'teardown', teardownId: 'TD-008', title: 'Query without tenant scope',
    file: 'a.go', line: 1, severity: 'critical', fixSummary: 'Scope the query.',
    // Stage 1B: mode 'fix' is authoritative only WITH defect confirmation
    // AND qualifying application evidence (S1B-F03).
    assessment: { disposition: 'confirmed', mode: 'fix', confidence: 'high', artifactRole: 'production', rationale: 'x', confirmation: 'defect', evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'inferred', limitations: [] } },
  });
  const confirmedReview = finding({
    kind: 'teardown', teardownId: 'TD-008', title: 'Query without tenant scope',
    file: 'b.go', line: 2, severity: 'critical', fixSummary: 'Scope the query.',
    assessment: { disposition: 'confirmed', mode: 'review', confidence: 'medium', artifactRole: 'production', rationale: 'y' },
  });
  const forward = groupRemediationFindings([confirmedFix, confirmedReview]);
  const reverse = groupRemediationFindings([confirmedReview, confirmedFix]);
  assert.equal(forward.length, 2, 'mode splits the group');
  assert.equal(reverse.length, 2);
  assert.deepEqual(
    new Set(forward.map((g) => g.mode)),
    new Set(['fix', 'review']),
  );
  // Permutation invariance with identical members: rendering is order-stable.
  assert.equal(
    renderFixPrompts({ ...BASE_REPORT, findings: [confirmedFix, confirmedReview] }).markdown,
    renderFixPrompts({ ...BASE_REPORT, findings: [confirmedReview, confirmedFix] }).markdown,
  );
});

test('C1 punch list: persisted-JSON round-trip renders identical prompts', () => {
  const findings = [
    finding({
      kind: 'teardown', teardownId: 'TD-016', title: 'Hardcoded secret',
      file: 'e2e/a.spec.ts', line: 1, severity: 'critical', inTests: true,
      fixSummary: 'Rotate and move to the secret store.',
      assessment: { disposition: 'suspected', mode: 'investigate', confidence: 'medium', artifactRole: 'test', rationale: 'Validity unverified.' },
    }),
  ];
  const direct = renderFixPrompts({ ...BASE_REPORT, findings }).markdown;
  const persisted = JSON.parse(JSON.stringify({ ...BASE_REPORT, findings }));
  const reloaded = renderFixPrompts(persisted).markdown;
  assert.equal(reloaded, direct, 'fix-prompts --report must not bypass the assessment contract');
});

test('C1 punch list: identical severity/title/strategy/mode with different dispositions keep stable order', () => {
  /** @param {import('../src/assessment.mjs').Disposition} disposition @param {string} rationale @param {string} file */
  const mk = (disposition, rationale, file) => finding({
    kind: 'hygiene',
    title: 'Same title',
    file,
    line: 1,
    severity: 'high',
    advisory: true,
    source: { provider: 'x', ruleId: 'rule-x' },
    assessment: { disposition, mode: 'review', confidence: 'high', artifactRole: 'build', rationale },
  });
  const informational = mk('informational', 'a', 'a.txt');
  const unsupported = mk('unsupported', 'b', 'b.txt');
  const forward = renderFixPrompts({ ...BASE_REPORT, findings: [informational, unsupported] }).markdown;
  const reverse = renderFixPrompts({ ...BASE_REPORT, findings: [unsupported, informational] }).markdown;
  assert.equal(forward, reverse, 'same-mode different-disposition order is deterministic');
});
