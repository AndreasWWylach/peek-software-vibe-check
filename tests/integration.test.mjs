// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview End-to-end integration tests — run the full engine against a
 * small sample app and assert the report.
 *
 * Requires the `semgrep` and `madge` binaries (each test skips when its binary
 * is missing). The OSV provider is left unasserted: it depends on osv-scanner +
 * the network, so these tests focus on the deterministic Semgrep + Madge paths
 * while still exercising the whole pipeline (config load → providers → dedup →
 * score → render → schema self-check).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from '../src/run.mjs';
import { commandAvailable } from '../src/proc.mjs';

/** @typedef {import('../src/types.mjs').Report} Report */

/** Absolute path to the checked-in sample app fixture. */
const SAMPLE_APP = fileURLToPath(new URL('../examples/sample-app', import.meta.url));

const semgrepAvailable = await commandAvailable('semgrep');
const madgeAvailable = await commandAvailable('madge');
const sccAvailable = await commandAvailable('scc');
const gitleaksAvailable = await commandAvailable('gitleaks');
const eslintAvailable = await commandAvailable('eslint');
const gosecAvailable = await commandAvailable('gosec');

/** Absolute path to the checked-in monolithic-file fixture. */
const MONOLITH_FIXTURE = fileURLToPath(new URL('../examples/monolith-fixture', import.meta.url));

/** Absolute path to the checked-in gitleaks (secret) fixture. */
const GITLEAKS_FIXTURE = fileURLToPath(new URL('../examples/gitleaks-fixture', import.meta.url));

/** Absolute path to the checked-in eslint (lint) fixture. */
const ESLINT_FIXTURE = fileURLToPath(new URL('../examples/eslint-fixture', import.meta.url));

/** Absolute path to the checked-in Go (gosec + semgrep) fixture. */
const GO_FIXTURE = fileURLToPath(new URL('../examples/gosec-fixture', import.meta.url));

/**
 * Run the engine once against the sample app.
 * @returns {Promise<{ report: Report; outDir: string }>}
 */
async function runOnce() {
  const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-'));
  const report = /** @type {Report} */ (
    await run(join(SAMPLE_APP, 'peek-config.json'), {
      repoRoot: SAMPLE_APP,
      outDir,
      quiet: true,
    })
  );
  return { report, outDir };
}

test(
  'semgrep provider: reports TD-016 + TD-045 and writes artifacts',
  { skip: semgrepAvailable ? false : 'semgrep not installed — integration test skipped' },
  async () => {
    const { report, outDir } = await runOnce();

    const teardowns = report.findings.filter((finding) => finding.kind === 'teardown').map((finding) => finding.teardownId);
    assert.ok(report.riskScore.total > 0, 'expected a non-zero risk score');
    assert.ok(teardowns.includes('TD-016'), 'expected TD-016 to fire');
    assert.ok(teardowns.includes('TD-045'), 'expected TD-045 to fire');

    // Calibration overlay: the config carries quiz data, and Q1.1 maps to
    // TD-016, which the scan found; Q1.3 (TD-008) and Q2.2 (TD-002) are not
    // enabled, so they render as not-found.
    const calibration = report.calibration;
    assert.ok(calibration, 'expected calibration when quiz data is present');
    if (!calibration) throw new Error('missing calibration');
    assert.equal(calibration.selfReport, 142);
    const moment = calibration.moments.find((m) => m.questionId === 'Q1.1');
    assert.deepEqual(moment?.teardownIds, ['TD-016']);
    assert.deepEqual(moment?.found, ['TD-016']);
    const q13 = calibration.moments.find((m) => m.questionId === 'Q1.3');
    assert.deepEqual(q13?.teardownIds, ['TD-008']);
    assert.deepEqual(q13?.found, []);

    // Both artifacts were written, and the JSON self-check already passed.
    const json = JSON.parse(await readFile(join(outDir, 'peek-report.json'), 'utf8'));
    assert.equal(json.riskScore.total, report.riskScore.total);
    const markdown = await readFile(join(outDir, 'AUDIT-REPORT.md'), 'utf8');
    assert.ok(markdown.includes('TD-016'), 'expected the Markdown report to mention TD-016');

    // AI remediation companion: FIX-PROMPTS.md is written next to the report,
    // the report's `remediation` block describes it, and the Markdown renders
    // a Fix Prompts section.
    assert.ok(report.remediation, 'expected the remediation block');
    assert.equal(report.remediation?.promptsFile, 'FIX-PROMPTS.md');
    assert.ok((report.remediation?.promptCount ?? 0) > 0, 'expected at least one prompt');
    const fixPrompts = await readFile(join(outDir, 'FIX-PROMPTS.md'), 'utf8');
    assert.ok(fixPrompts.includes('TD-016'), 'expected FIX-PROMPTS.md to mention TD-016');
    assert.ok(fixPrompts.includes('## Checklist'), 'expected the prompt checklist');
    // Stage 1B §4.2: the fixture's findings are pattern matches — the
    // authoritative directive is investigation. The re-run verification
    // instruction is fix-only; investigate groups carry the evidence-first
    // verification criterion instead (contract change, GO §11).
    assert.ok(fixPrompts.includes('**Investigate:**'), 'expected investigation directives');
    assert.ok(!fixPrompts.includes('vibe-check run --config'), 'no mandatory re-scan directive for unresolved observations');
    assert.ok(markdown.includes('## Fix Prompts'), 'expected the Fix Prompts report section');
    // The calibration overlay renders: the self-report vs. scan table + the
    // per-hotspot moments (⚠️ = self-report contradicted, ✅ = not found).
    assert.ok(markdown.includes('## Self-Report vs. Scan'), 'expected the self-report vs. scan section');
    assert.ok(markdown.includes('## Calibration'), 'expected the calibration moments section');
    assert.ok(markdown.includes('| Security & Secret Hygiene |'), 'expected the pillar table row');
    assert.ok(markdown.includes('⚠️ Q1.1'), 'expected the found hotspot to be flagged');
    assert.ok(markdown.includes('✅ Q1.3'), 'expected the not-found hotspot to pass');

    // Opt-in checks left disabled must surface: the sample config sets no
    // `ruleParams.maxFileLines`, so monolithic-file detection (TD-019) is off —
    // the report must say so rather than imply "every check ran".
    assert.ok(
      report.disabledChecks.some((check) => check.id === 'scc:TD-019'),
      'expected scc TD-019 to be reported as disabled',
    );
  },
);

test(
  'madge provider: reports TD-021 circular dependency',
  { skip: madgeAvailable ? false : 'madge not installed — integration test skipped' },
  async () => {
    const { report } = await runOnce();
    const circular = report.findings.filter((finding) => finding.teardownId === 'TD-021');
    assert.ok(circular.length > 0, 'expected a TD-021 circular-dependency finding');
  },
);

test(
  'scc provider: reports TD-019 monolithic file (over ruleParams threshold)',
  { skip: sccAvailable ? false : 'scc not installed — integration test skipped' },
  async () => {
    const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-'));
    const report = /** @type {Report} */ (
      await run(join(MONOLITH_FIXTURE, 'peek-config.json'), {
        repoRoot: MONOLITH_FIXTURE,
        outDir,
        quiet: true,
      })
    );
    const monolithic = report.findings.filter((finding) => finding.teardownId === 'TD-019');
    assert.equal(monolithic.length, 1, 'expected exactly one TD-019 finding');
    assert.equal(monolithic[0]?.file, 'src/big.ts');
    assert.equal(monolithic[0]?.pillar, 'architecture');
    assert.equal(monolithic[0]?.severity, 'high');
  },
);

test(
  'gitleaks provider: reports TD-016 secret without leaking its value',
  { skip: gitleaksAvailable ? false : 'gitleaks not installed — integration test skipped' },
  async () => {
    const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-'));
    const report = /** @type {Report} */ (
      await run(join(GITLEAKS_FIXTURE, 'peek-config.json'), {
        repoRoot: GITLEAKS_FIXTURE,
        outDir,
        quiet: true,
      })
    );
    const secrets = report.findings.filter((finding) => finding.teardownId === 'TD-016');
    assert.equal(secrets.length, 1, 'expected exactly one TD-016 finding');
    assert.equal(secrets[0]?.file, 'src/keys.ts');
    assert.equal(secrets[0]?.pillar, 'security');
    assert.equal(secrets[0]?.severity, 'critical');
    // Public-by-design values must be SKIPPED, not reported: the Firebase web
    // config (apiKey + App Check site key), the Firebase Auth REST key in a
    // pilot script, and a character-set alphabet constant. Only the genuine
    // src/keys.ts secret remains.
    const reportedFiles = new Set(secrets.map((finding) => finding.file));
    assert.ok(!reportedFiles.has('src/firebase-web-config.ts'), 'Firebase web config keys must be skipped');
    assert.ok(!reportedFiles.has('scripts/pilot-exercise.mjs'), 'Firebase Auth REST key must be skipped');
    assert.ok(!reportedFiles.has('src/ticketing.ts'), 'alphabet constant must be skipped');

    // The CI placeholder secret is skipped entirely — not even an advisory.
    assert.ok(
      !report.findings.some((finding) => finding.file === 'scripts/ci.yml'),
      'placeholder secret must be skipped entirely',
    );
    // Trust principle: the report is written to disk and shared — the secret
    // value must never appear in it.
    const serialized = JSON.stringify(report);
    assert.ok(
      !serialized.includes('a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a1b2c3d4e5f6a7b8c9d0e1f2a3b4'),
      'report must not contain the secret value',
    );
  },
);

test(
  'eslint provider: reports QA hygiene findings (no-unreachable + no-unused-vars)',
  { skip: eslintAvailable ? false : 'eslint not installed — integration test skipped' },
  async () => {
    const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-'));
    const report = /** @type {Report} */ (
      await run(join(ESLINT_FIXTURE, 'peek-config.json'), {
        repoRoot: ESLINT_FIXTURE,
        outDir,
        quiet: true,
      })
    );
    const hygiene = report.findings.filter((finding) => finding.kind === 'hygiene');
    assert.ok(hygiene.length >= 2, 'expected at least two hygiene findings');
    const ruleIds = hygiene.map((finding) => finding.source.ruleId);
    assert.ok(ruleIds.includes('no-unreachable'), 'expected no-unreachable to fire');
    assert.ok(ruleIds.includes('no-unused-vars'), 'expected no-unused-vars to fire');
    for (const finding of hygiene) {
      assert.equal(finding.pillar, 'qa');
      assert.equal(finding.teardownId, null);
    }
  },
);

test(
  'semgrep provider: TD-008 without a known tenant column is guidance, not a false-positive flood',
  { skip: semgrepAvailable ? false : 'semgrep not installed — integration test skipped' },
  async () => {
    const repoRoot = await mkdtemp(join(tmpdir(), 'vibe-check-tenant-'));
    await mkdir(join(repoRoot, 'src'), { recursive: true });
    // A tenant column the auto-detector deliberately ignores (`client` is
    // OAuth scope, not tenant scope) — so detection finds nothing.
    await writeFile(
      join(repoRoot, 'src', 'schema.prisma'),
      'model Client { id String @id }\nmodel Widget { id String @id clientId String client Client @relation(fields: [clientId], references: [id]) }\n',
    );
    // A query that IS scoped to the tenant (clientId). The old generic rule
    // would flag it as unscoped because clientId is not in its hardcoded list.
    await writeFile(
      join(repoRoot, 'src', 'queries.ts'),
      "export async function getWidget(prisma: any, id: string, clientId: string) {\n  return prisma.widget.findUnique({ where: { id, clientId } });\n}\n",
    );
    await writeFile(
      join(repoRoot, 'peek-config.json'),
      JSON.stringify({
        version: 1,
        engine: '>=0.1.0',
        targets: ['src'],
        languages: ['typescript'],
        enabledRules: ['TD-008'],
      }),
    );
    const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-'));
    const report = /** @type {Report} */ (
      await run(join(repoRoot, 'peek-config.json'), { repoRoot, outDir, quiet: true })
    );
    const td008 = report.findings.filter((finding) => finding.teardownId === 'TD-008');
    assert.equal(td008.length, 0, 'TD-008 must not flood findings when the tenant column is unknown');
    assert.ok(
      report.notStaticallyVerifiable.some((item) => item.teardownId === 'TD-008'),
      'expected TD-008 to be reported as not statically verifiable',
    );
  },
);

test(
  'go fixture: gosec + Go teardown rules flow through the full pipeline',
  { skip: gosecAvailable && semgrepAvailable ? false : 'gosec/semgrep not installed — integration test skipped' },
  async () => {
    const outDir = await mkdtemp(join(tmpdir(), 'vibe-check-go-'));
    const report = /** @type {Report} */ (
      await run(join(GO_FIXTURE, 'peek-config.json'), {
        repoRoot: GO_FIXTURE,
        outDir,
        quiet: true,
      })
    );

    assert.equal(report.stack?.go, true, 'expected the go stack marker');
    const tds = new Set(
      report.findings.filter((finding) => finding.kind === 'teardown').map((finding) => finding.teardownId),
    );
    assert.ok(tds.has('TD-042'), 'gosec G702 must map to TD-042');
    assert.ok(tds.has('TD-033'), 'gosec SQL concatenation must map to TD-033');
    assert.ok(tds.has('TD-002'), 'the Go TD-002 rule must fire on the uncapped LLM call');

    // G204 (subprocess with variable) stays advisory — never scored.
    const g204 = report.findings.find(
      (finding) => finding.source?.provider === 'gosec' && finding.source?.ruleId === 'G204',
    );
    assert.ok(g204, 'expected a G204 finding from the exec.Command shape');
    assert.equal(g204?.advisory, true, 'G204 must be advisory');

    // The Markdown report must render the Go backend label.
    const markdown = await readFile(join(outDir, 'AUDIT-REPORT.md'), 'utf8');
    assert.ok(markdown.includes('Go backend'), 'expected the Go backend stack label');
  },
);
