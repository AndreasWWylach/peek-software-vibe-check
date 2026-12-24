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
  applyDockerContext,
  assessFinding,
  assessFindings,
  applySourceContext,
  DEFAULT_MODE_FOR_DISPOSITION,
  executionRecord,
} from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';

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

test('teardown pattern matches assess as confirmed-transitional with investigate mode (Stage 1B)', () => {
  // Stage 1B §4.2: a pattern match is an unresolved risk observation —
  // disposition stays 'confirmed' for contract compatibility, confirmation
  // is 'transitional', and the authorized action is investigation, never
  // mandatory correction.
  const assessment = assessFinding(finding({ kind: 'teardown', teardownId: 'TD-033' }));
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.confirmation, 'transitional');
  assert.equal(assessment.confidence, 'high');
  assert.match(assessment.rationale, /teardown rule/i);
});

test('hygiene findings are confirmed-transitional but at medium confidence', () => {
  const assessment = assessFinding(finding({}));
  assert.equal(assessment.disposition, 'confirmed');
  assert.equal(assessment.mode, 'investigate');
  assert.equal(assessment.confirmation, 'transitional');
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

test('C4: ADD --checksum observations are parser-compatibility reviews, never fixes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-docker-'));
  try {
    writeFileSync(
      join(dir, 'checksum.Dockerfile'),
      'FROM alpine:3.20\nADD --checksum=sha256:68f86e1f807f35847b9453a7049b3d59375c4eef441a4afffc215a24c843a409 https://example.com/x.tar.gz /tmp/x.tar.gz\nCOPY ./app /app\n',
      'utf8',
    );

    // checkov CKV_DOCKER_4 on the --checksum ADD line.
    const ckv = finding({
      kind: 'hygiene',
      file: 'checksum.Dockerfile',
      line: 2,
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(ckv, dir);
    assert.equal(ckv.assessment?.disposition, 'informational');
    assert.equal(ckv.assessment?.mode, 'review');
    assert.equal(ckv.assessment?.artifactRole, 'build');
    assert.match(ckv.assessment?.rationale ?? '', /--checksum/);
    assert.match(ckv.assessment?.rationale ?? '', /preserve the digest/i);

    // hadolint DL1000 parser gap on the same line.
    const dl = finding({
      kind: 'hygiene',
      file: 'checksum.Dockerfile',
      line: 2,
      message: 'invalid flag: --checksum',
      source: { provider: 'hadolint', ruleId: 'DL1000' },
    });
    applyDockerContext(dl, dir);
    assert.equal(dl.assessment?.disposition, 'informational');
    assert.equal(dl.assessment?.mode, 'review');
    assert.match(dl.assessment?.rationale ?? '', /Preservation directive/);
    assert.match(dl.assessment?.rationale ?? '', /preserve the digest verification/i);
    assert.doesNotMatch(dl.assessment?.rationale ?? '', /compatibility limitation/i);

    // A plain COPY line (no --checksum) keeps the default — no refinement.
    const plainCopy = finding({
      kind: 'hygiene',
      file: 'checksum.Dockerfile',
      line: 4,
      advisory: true,
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(plainCopy, dir);
    assert.equal(plainCopy.assessment, undefined, 'plain COPY is not refined');

    // An ADD without --checksum is a real best-practice observation, not a
    // parser gap — no refinement either.
    writeFileSync(
      join(dir, 'plain.Dockerfile'),
      'FROM alpine:3.20\nADD https://example.com/x.tar.gz /tmp/x.tar.gz\n',
      'utf8',
    );
    const plainAdd = finding({
      kind: 'hygiene',
      file: 'plain.Dockerfile',
      line: 2,
      advisory: true,
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(plainAdd, dir);
    assert.equal(plainAdd.assessment, undefined, 'unverified ADD is not a parser gap');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// D01 — four-grade evidence model for the preservation-relevant set
// (hadolint DL1000, checkov CKV_DOCKER_4). Bound to the accepted E/F/G
// decisions: bounded lexical evidence, no compatibility/instruction/
// effectiveness claims, no unsafe fall-through, Option-1 non-advisory
// grade-D authority restriction.
// ---------------------------------------------------------------------------

/** Build a D01 fixture dir with a Dockerfile.
 * @param {Record<string, string>} lines — fileName → content. */
function dockerFixture(lines) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-d01-'));
  for (const [name, content] of Object.entries(lines)) {
    writeFileSync(join(dir, name), content, 'utf8');
  }
  return dir;
}

/** @param {string} rationale */
const noUnsupportedClaims = (rationale) => {
  assert.doesNotMatch(rationale, /compatibility limitation/i, 'no compatibility conclusion');
  assert.match(rationale, /frontend supports this construct is not established/i, 'frontend applicability left unresolved');
  assert.doesNotMatch(rationale, /is integrity-verified|verified by Docker/i, 'no effectiveness conclusion');
};

/** Render the real remediation prompt for one finding (minimal report).
 * @param {import('../src/types.mjs').Finding} f
 * @returns {string} */
function renderFinding(f) {
  const { markdown } = renderFixPrompts(/** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-17T00:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: [f],
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [],
  })));
  return markdown;
}

test('D01 grade A: genuine single-line checksum option → informational/review/medium, bounded lexical wording', () => {
  const dir = dockerFixture({
    'Dockerfile': 'FROM alpine:3.20\nADD --checksum=sha256:abcd https://example.com/x.tar.gz /tmp/x.tar.gz\n',
  });
  try {
    const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'review');
    assert.equal(f.assessment?.confidence, 'medium');
    assert.match(f.assessment?.rationale ?? '', /lexically resembles/);
    assert.match(f.assessment?.rationale ?? '', /preserve the digest verification/);
    noUnsupportedClaims(f.assessment?.rationale ?? '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 R-F01b-1: comment line is grade C, never grade A', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\n# ADD --checksum=example\n' });
  try {
    const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'review');
    assert.equal(f.assessment?.confidence, 'low', 'grade C carries low confidence');
    assert.match(f.assessment?.rationale ?? '', /under ambiguity/);
    assert.doesNotMatch(f.assessment?.rationale ?? '', /lexically resembles/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 R-F01b-2: heredoc-content line is grade A with only the bounded lexical proposition', () => {
  const dir = dockerFixture({
    'Dockerfile': 'FROM alpine:3.20\nRUN <<EOF\nADD --checksum=example\nEOF\n',
  });
  try {
    const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 3, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.mode, 'review');
    assert.equal(f.assessment?.confidence, 'medium', 'grade A is a lexical grade');
    assert.match(f.assessment?.rationale ?? '', /lexically resembles/);
    assert.doesNotMatch(f.assessment?.rationale ?? '', /established instruction semantics|actual instruction/i);
    noUnsupportedClaims(f.assessment?.rationale ?? '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 grade B: exact reported flag rejection, independent of source coordinates', () => {
  const f = finding({
    kind: 'hygiene',
    file: 'Dockerfile',
    line: null,
    message: 'invalid flag: --checksum',
    source: { provider: 'hadolint', ruleId: 'DL1000' },
  });
  applyDockerContext(f, '/nonexistent');
  assert.equal(f.assessment?.disposition, 'informational');
  assert.equal(f.assessment?.mode, 'review');
  assert.equal(f.assessment?.confidence, 'low');
  assert.match(f.assessment?.rationale ?? '', /reported rejecting a `--checksum` flag/);
  assert.match(f.assessment?.rationale ?? '', /source instruction is not established/);
});

test('D01 R-F01a: look-alike flag name is grade D — no exact rejection, no refinement', () => {
  const f = finding({
    kind: 'hygiene',
    file: 'Dockerfile',
    line: null,
    advisory: true,
    message: 'invalid flag: --checksum-extra',
    source: { provider: 'hadolint', ruleId: 'DL1000' },
  });
  applyDockerContext(f, '/nonexistent');
  assert.equal(f.assessment, undefined, 'flag-name boundary enforced');
});

test('D01 R-F03: incidental checksum text in the message is grade D (discriminating fixture)', () => {
  const f = finding({
    kind: 'hygiene',
    file: 'Dockerfile',
    line: null,
    advisory: true,
    message: "unexpected '--checksum' in instruction",
    source: { provider: 'hadolint', ruleId: 'DL1000' },
  });
  applyDockerContext(f, '/nonexistent');
  assert.equal(f.assessment, undefined, 'no spurious refinement without exact rejection evidence');
});

test('D01 grade C: checksum-like operand text with a preservation-relevant diagnostic → review/low', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\nADD ["--checksum example.txt", "/x"]\n' });
  try {
    const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, source: { provider: 'hadolint', ruleId: 'DL1000' } });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'review');
    assert.equal(f.assessment?.confidence, 'low');
    assert.match(f.assessment?.rationale ?? '', /under ambiguity/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 grade D advisory severities keep the default path (absent/null and medium)', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\nADD https://example.com/x.tar.gz /tmp/x.tar.gz\n' });
  try {
    const medium = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, severity: 'medium', advisory: true, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(medium, dir);
    assert.equal(medium.assessment, undefined, 'advisory grade D is untouched');

    const highAdvisory = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, severity: 'high', advisory: true, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(highAdvisory, dir);
    assert.equal(highAdvisory.assessment, undefined, 'advisory flag governs the default path');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 grade D non-advisory (high/critical): Option-1 authority restriction preserves the observation', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\nADD https://example.com/x.tar.gz /tmp/x.tar.gz\n' });
  try {
    for (const severity of ['high', 'critical']) {
      const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, severity: /** @type {'high' | 'critical'} */ (severity), advisory: false, message: 'Ensure COPY is used instead of ADD', source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
      applyDockerContext(f, dir);
      assert.equal(f.assessment?.disposition, 'informational', `${severity}: restricted`);
      assert.equal(f.assessment?.mode, 'review', `${severity}: review-only`);
      assert.equal(f.assessment?.confidence, 'low');
      assert.match(f.assessment?.rationale ?? '', /absence of recognized evidence is not proof of absence/);
      assert.match(f.assessment?.rationale ?? '', /preserve any existing integrity control/);
      assert.equal(f.severity, severity, 'original severity preserved');
      assert.equal(f.advisory, false, 'advisory flag preserved');
      assert.equal(f.message, 'Ensure COPY is used instead of ADD', 'message preserved');
      assert.equal(f.source.ruleId, 'CKV_DOCKER_4', 'attribution preserved');
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 continued ADD attributed to the initial line — checksum only on a later continuation line → grade-D restriction (R-F02, H02)', () => {
  // H02/I01: the continuation carries a real `--checksum` option in the
  // intended option position — immediately after ADD, before the source
  // operand — on a later physical line, with a syntactically complete
  // 64-character hexadecimal digest. The finding is attributed to the
  // initial ADD line and the diagnostic message carries no checksum
  // evidence. Grade D is legitimate: the bounded recognizer reads only the
  // attributed physical line and does not reconstruct continuations (no
  // additional Dockerfile parsing). The fixture represents a documented
  // instruction shape; it does not establish actual frontend execution or
  // control effectiveness.
  const dir = dockerFixture({
    'Dockerfile': 'FROM alpine:3.20\nADD \\\n  --checksum=sha256:1ca5ca4ed44656cf6a169e24eaa3d1aa551f6ee408ac5d2b88cf799bfd25d832 \\\n  https://example.com/x.tar.gz /tmp/x.tar.gz\n',
  });
  try {
    const f = finding({
      kind: 'hygiene',
      file: 'Dockerfile',
      line: 2,
      severity: 'high',
      advisory: false,
      message: 'Ensure COPY is used instead of ADD in Dockerfiles',
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.disposition, 'informational', 'grade D non-advisory: restricted');
    assert.equal(f.assessment?.mode, 'review', 'grade D is legitimate; review-only authority retained');
    assert.equal(f.assessment?.confidence, 'low');
    assert.match(f.assessment?.rationale ?? '', /absence of recognized evidence is not proof of absence/);
    assert.equal(f.severity, 'high', 'original severity preserved');
    assert.equal(f.advisory, false, 'advisory flag preserved');
    assert.equal(f.message, 'Ensure COPY is used instead of ADD in Dockerfiles', 'message preserved');
    assert.equal(f.source.ruleId, 'CKV_DOCKER_4', 'attribution preserved');
    // Real shared assessment path: the restriction survives assessment and
    // never yields code-modifying remediation authority.
    assessFindings([f]);
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'review');
    const markdown = renderFinding(f);
    assert.match(markdown, /Mode:\*\* Review/);
    assert.ok(!markdown.includes('**Fix:**'), 'never a mandatory fix');
    assert.ok(!markdown.includes('Fix every location'), 'no unconditional destructive rewrite instruction');

    // H02 verify: the advisory variant keeps the shared default
    // informational/none path.
    const adv = finding({
      kind: 'hygiene',
      file: 'Dockerfile',
      line: 2,
      severity: 'medium',
      advisory: true,
      message: 'Ensure COPY is used instead of ADD in Dockerfiles',
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(adv, dir);
    const unrefinedBefore = adv.assessment === undefined;
    assert.ok(unrefinedBefore, 'advisory grade D untouched before shared assessment');
    assessFindings([adv]);
    assert.equal(adv.assessment?.disposition, 'informational');
    assert.equal(adv.assessment?.mode, 'none', 'advisory observation retains the default informational/none path');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 grade D non-advisory with missing source coordinates → authority restriction (H03-1)', () => {
  const f = finding({
    kind: 'hygiene',
    file: 'Dockerfile',
    line: null,
    severity: 'high',
    advisory: false,
    message: 'Ensure COPY is used instead of ADD in Dockerfiles',
    source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
  });
  applyDockerContext(f, '/nonexistent');
  assert.equal(f.assessment?.disposition, 'informational', 'missing coordinates still restricted');
  assert.equal(f.assessment?.mode, 'review');
  assert.equal(f.assessment?.confidence, 'low');
  assert.match(f.assessment?.rationale ?? '', /absence of recognized evidence is not proof of absence/);
  assert.equal(f.severity, 'high', 'original severity preserved');
  assert.equal(f.advisory, false, 'advisory flag preserved');
});

test('D01 grade D non-advisory with unavailable source text despite supplied coordinates → authority restriction (H03-2)', () => {
  const dir = dockerFixture({}); // empty fixture dir — Dockerfile does not exist
  try {
    const f = finding({
      kind: 'hygiene',
      file: 'Dockerfile',
      line: 2,
      severity: 'critical',
      advisory: false,
      message: 'Ensure COPY is used instead of ADD in Dockerfiles',
      source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' },
    });
    applyDockerContext(f, dir);
    assert.equal(f.assessment?.disposition, 'informational', 'unavailable source still restricted');
    assert.equal(f.assessment?.mode, 'review');
    assert.equal(f.assessment?.confidence, 'low');
    assert.match(f.assessment?.rationale ?? '', /absence of recognized evidence is not proof of absence/);
    assert.equal(f.severity, 'critical', 'original severity preserved');
    assert.equal(f.advisory, false, 'advisory flag preserved');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 R-F03 downstream: no refinement before shared assessment, informational/none after (H03-3)', () => {
  const f = finding({
    kind: 'hygiene',
    file: 'Dockerfile',
    line: null,
    advisory: true,
    message: "unexpected '--checksum' in instruction",
    source: { provider: 'hadolint', ruleId: 'DL1000' },
  });
  applyDockerContext(f, '/nonexistent');
  const unrefinedBefore = f.assessment === undefined;
  assert.ok(unrefinedBefore, 'no refinement before shared assessment');
  assessFindings([f]);
  assert.equal(f.assessment?.disposition, 'informational');
  assert.equal(f.assessment?.mode, 'none', 'informational/none after shared assessment');
});

test('D01 unrelated high/critical findings: unchanged downstream assessment and remediation (H03-4, I02)', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\n' });
  try {
    for (const severity of ['high', 'critical']) {
      const f = finding({
        kind: 'hygiene',
        file: 'Dockerfile',
        line: 1,
        severity: /** @type {'high' | 'critical'} */ (severity),
        advisory: false,
        source: { provider: 'checkov', ruleId: 'CKV_AWS_62' },
      });
      applyDockerContext(f, dir);
      const unrefinedBefore = f.assessment === undefined;
      assert.ok(unrefinedBefore, `${severity}: unrelated rule untouched`);
      // Downstream behavior is unchanged — not merely the absence of refinement.
      assessFindings([f]);
      // Stage 1B §4.2: unrelated non-advisory findings keep disposition
      // 'confirmed' but are transitional risk observations — the authorized
      // downstream action is investigation, never mandatory correction.
      assert.equal(f.assessment?.disposition, 'confirmed', `${severity}: unrelated non-advisory stays confirmed`);
      assert.equal(f.assessment?.mode, 'investigate', `${severity}: unresolved observation investigates, never mandatorily fixes`);
      assert.equal(f.assessment?.confirmation, 'transitional', `${severity}: pattern evidence is transitional`);
      assert.equal(f.severity, severity, `${severity}: original severity preserved`);
      const markdown = renderFinding(f);
      assert.match(markdown, /Mode:\*\* Investigate/);
      assert.ok(!markdown.includes('**Fix:**'), `${severity}: no mandatory fix directive for an unresolved observation`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01 unrelated high/critical observations and provider/rule mismatches keep existing behavior', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\n' });
  try {
    const unrelated = finding({ kind: 'hygiene', file: 'Dockerfile', line: 1, severity: 'high', advisory: false, source: { provider: 'checkov', ruleId: 'CKV_AWS_62' } });
    applyDockerContext(unrelated, dir);
    assert.equal(unrelated.assessment, undefined, 'unrelated rule untouched');

    const mismatchRule = finding({ kind: 'hygiene', file: 'Dockerfile', line: 1, severity: 'high', advisory: false, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_5' } });
    applyDockerContext(mismatchRule, dir);
    assert.equal(mismatchRule.assessment, undefined, 'rule identifier alone is insufficient');

    const mismatchProvider = finding({ kind: 'hygiene', file: 'Dockerfile', line: 1, severity: 'high', advisory: false, source: { provider: 'trivy', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(mismatchProvider, dir);
    assert.equal(mismatchProvider.assessment, undefined, 'provider must match exactly');

    const dlMismatch = finding({ kind: 'hygiene', file: 'Dockerfile', line: 1, severity: 'high', advisory: false, source: { provider: 'hadolint', ruleId: 'DL1000x' } });
    applyDockerContext(dlMismatch, dir);
    assert.equal(dlMismatch.assessment, undefined, 'hadolint rule must be exactly DL1000');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('D01: real assessment path — restricted observations never enter a code-modifying mode', () => {
  const dir = dockerFixture({ 'Dockerfile': 'FROM alpine:3.20\nADD https://example.com/x.tar.gz /tmp/x.tar.gz\n' });
  try {
    const f = finding({ kind: 'hygiene', file: 'Dockerfile', line: 2, severity: 'high', advisory: false, source: { provider: 'checkov', ruleId: 'CKV_DOCKER_4' } });
    applyDockerContext(f, dir);
    // The real shared assessment path consumes the refinement (already
    // assessed findings keep their assessment).
    assessFindings([f]);
    assert.equal(f.assessment?.disposition, 'informational');
    assert.equal(f.assessment?.mode, 'review');
    // D01-SCORE — ACCEPTED by principal review: the specification's
    // assumption that informational disposition removes non-advisory
    // observations from scoring was incorrect. Actual production scoring
    // behavior is retained unchanged (no scoring implementation changes);
    // the safety property is restricted remediation authority (review,
    // never fix), asserted below. NOTE: the predicate below reproduces the
    // production inclusion predicate AS WRITTEN — a source-consistency
    // check, NOT an independent execution of the production inclusion path
    // (which lives inline in src/run.mjs — ARCH-01).
    const codeFindings = [f].filter(
      (finding) =>
        finding.kind !== 'dependency' &&
        !finding.inTests &&
        !finding.advisory &&
        finding.assessment?.disposition !== 'unsupported' &&
        finding.assessment?.disposition !== 'suppressed',
    );
    assert.equal(codeFindings.length, 1, 'still present for the principal\u2019s decision');
    assert.ok(computeScores(codeFindings).total > 0, 'severity-based scoring unchanged (disclosed)');
    // Remediation authority IS fully restricted: review mode renders no
    // mandatory fix and no code-modifying instruction.
    const { markdown } = renderFixPrompts(/** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      schemaVersion: 2,
      engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
      generatedAt: '2026-12-17T00:00:00Z',
      riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
      pillars: [],
      findings: [f],
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      providerExecution: [],
    })));
    assert.match(markdown, /Mode:\*\* Review/);
    assert.ok(!markdown.includes('**Fix:**'), 'never a mandatory fix');
    assert.ok(!markdown.includes('Fix every location'), 'no unconditional destructive rewrite instruction');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
