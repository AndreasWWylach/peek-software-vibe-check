// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview go-saas end-to-end validation (Track B step 5): the full
 * engine pipeline must detect every deliberately introduced defect from
 * `expected-findings.json` at the expected location. This is the positive
 * detection evidence the isolated rule fixtures cannot provide — provider
 * applicability, discovery, normalization, scoring and remediation all run.
 *
 * Skipped when semgrep or gosec is not installed (same policy as the other
 * golden/integration tests).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from '../src/run.mjs';
import { commandAvailable } from '../src/proc.mjs';

/** @typedef {import('../src/types.mjs').Report} Report */

const FIXTURE = fileURLToPath(new URL('../examples/go-saas', import.meta.url));
/** Absolute path to the secured reference (negative control). */
const SECURED_FIXTURE = fileURLToPath(new URL('../examples/go-saas-secured', import.meta.url));
const semgrepAvailable = await commandAvailable('semgrep');
const gosecAvailable = await commandAvailable('gosec');

const skip = semgrepAvailable && gosecAvailable ? false : 'semgrep/gosec not installed — go-saas end-to-end test skipped';

test('go-saas: every expected defect is detected end-to-end', { skip }, async () => {
  /** @type {Array<{ teardownId: string; file: string; defect: string }>} */
  const expected = JSON.parse(
    await readFile(join(FIXTURE, 'expected-findings.json'), 'utf8'),
  ).expected;
  // Stage 3V-C: the TD-008 entry is a structural SQL candidate — the
  // aggregate-root topology alone no longer authorizes the materialized Go
  // tenant rule, so TD-008 is WITHDRAWN as not statically verifiable
  // instead of detected via the unsupported premise. The remaining entries
  // retain the positive end-to-end detection contract.
  const td008Expectation = expected.find((entry) => entry.teardownId === 'TD-008');
  const expectedDetected = expected.filter((entry) => entry !== td008Expectation);
  const outDir = await mkdtemp(join(tmpdir(), 'vibe-go-saas-'));
  const report = /** @type {Report} */ (
    await run(join(FIXTURE, 'peek-config.json'), { repoRoot: FIXTURE, outDir, quiet: true })
  );

  assert.equal(report.stack?.go, true, 'expected the go stack marker');
  const teardowns = report.findings.filter((finding) => finding.kind === 'teardown');

  for (const entry of expectedDetected) {
    const matches = teardowns.filter(
      (finding) => finding.teardownId === entry.teardownId && finding.file === entry.file,
    );
    assert.ok(
      matches.length > 0,
      `${entry.teardownId} must be detected in ${entry.file} (${entry.defect})`,
    );
  }

  // Stage 3V-C contract: TD-008 is withheld visibly, never silently clean.
  assert.ok(
    report.notStaticallyVerifiable.some((item) => item.teardownId === 'TD-008'),
    'TD-008 must be reported as not statically verifiable (tenant premise withheld)',
  );
  assert.ok(
    report.notStaticallyVerifiable.some(
      (item) => item.teardownId === 'TD-008' && /withheld/.test(item.guidance ?? '') && /organizations/.test(item.guidance ?? ''),
    ),
    'the withholding names the structural candidate and states the premise is withheld',
  );
  assert.deepEqual(
    report.findings.filter((finding) => finding.teardownId === 'TD-008'),
    [],
    'no TD-008 findings may be manufactured from the unestablished premise',
  );

  // The scored pipeline must not be silent on the fixture: findings exist and
  // the remediation companion was written.
  const fixPrompts = await readFile(join(outDir, 'FIX-PROMPTS.md'), 'utf8');
  assert.ok(fixPrompts.includes('Checklist'), 'FIX-PROMPTS.md written');
  const audit = await readFile(join(outDir, 'AUDIT-REPORT.md'), 'utf8');
  assert.ok(audit.includes('Provider Execution'), 'execution telemetry section present');

  // A7 L1 — instruction correctness: one prompt group per defect class (plus
  // optional advisory groups), each grounded in the actual evidence (file)
  // with a fix strategy, never generic or cross-stack wording (REG-019).
  assert.ok(
    (report.remediation?.promptCount ?? 0) >= expectedDetected.length,
    'at least one prompt group per detected defect',
  );
  for (const entry of expectedDetected) {
    assert.ok(
      fixPrompts.includes(`${entry.teardownId}:`),
      `${entry.teardownId} must have a prompt group`,
    );
    assert.ok(
      fixPrompts.includes(entry.file),
      `${entry.teardownId} prompt must cite ${entry.file}`,
    );
  }
  // Stage 1B §4.2: introduced semgrep defects are PATTERN MATCHES — the
  // authoritative downstream action is investigation, never mandatory
  // correction. Each introduced defect must have an Investigate block and
  // NONE may render a Fix block (no defect confirmation exists).
  assert.ok(
    (fixPrompts.match(/^\*\*Investigate:\*\*/gm) ?? []).length >= expectedDetected.length,
    'every detected defect has an investigate block',
  );
  assert.ok(
    !fixPrompts.includes('**Fix:**'),
    'no pattern-matched finding may render a mandatory fix block',
  );
  // No cross-stack remediation leakage.
  for (const forbidden of ['execFile', 'prepare()', 'wp_ajax', 'multer']) {
    assert.ok(!fixPrompts.includes(forbidden), `no cross-stack wording ("${forbidden}")`);
  }
});

test('go-saas: verified Go test file with assertions is not a TD-017 finding', { skip }, async () => {
  const outDir = await mkdtemp(join(tmpdir(), 'vibe-go-saas-'));
  const report = /** @type {Report} */ (
    await run(join(FIXTURE, 'peek-config.json'), { repoRoot: FIXTURE, outDir, quiet: true })
  );
  const td017 = report.findings.filter((finding) => finding.teardownId === 'TD-017');
  assert.deepEqual(td017, [], 'no TD-017 false positives on the fixture');
});

test('go-saas-secured: negative control — zero teardown findings', { skip }, async () => {
  const outDir = await mkdtemp(join(tmpdir(), 'vibe-go-saas-secured-'));
  const report = /** @type {Report} */ (
    await run(join(SECURED_FIXTURE, 'peek-config.json'), { repoRoot: SECURED_FIXTURE, outDir, quiet: true })
  );

  // A silent scan is the expected behavior — not a provider failure. The
  // Provider Execution records prove the detectors actually ran.
  const teardowns = report.findings.filter(
    (finding) => finding.kind === 'teardown' && finding.advisory !== true,
  );
  assert.deepEqual(
    teardowns.map((finding) => `${finding.teardownId} @ ${finding.file}`),
    [],
    'correctly secured code must produce zero teardown findings',
  );

  // The Go detection actually ran (not skipped) and completed clean.
  const semgrepRun = report.providerExecution?.find((run) => run.provider === 'semgrep');
  assert.equal(semgrepRun?.status, 'completed-without-findings', 'semgrep ran and found nothing');
  const gosecRun = report.providerExecution?.find((run) => run.provider === 'gosec');
  assert.ok(
    gosecRun && gosecRun.status !== 'missing-prerequisite' && gosecRun.status !== 'failed',
    'gosec ran on the secured fixture',
  );
});
