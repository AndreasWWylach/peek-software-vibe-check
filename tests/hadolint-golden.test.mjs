// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Hadolint golden test — runs the real `hadolint` binary over a
 * deliberately-bad Dockerfile fixture and asserts the provider maps it. Mirrors
 * the checkov + Semgrep golden harnesses (§7.3). Skipped when `hadolint` is not
 * on PATH.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { commandAvailable, runCommandCapture } from '../src/proc.mjs';
import { createHadolintProvider, parseHadolintJson } from '../src/providers/hadolint.mjs';
import { runProviders } from '../src/providers/registry.mjs';

const FIXTURE = fileURLToPath(new URL('./fixtures/hadolint/Dockerfile', import.meta.url));
const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url)); // tests/ → repo root

const hadolintAvailable = await commandAvailable('hadolint');
const skipReason = hadolintAvailable ? false : 'hadolint is not installed — e2e skipped';

test('hadolint golden: bad Dockerfile fires DL rules as advisory runtime findings', { skip: skipReason }, async () => {
  const { stdout } = await runCommandCapture('hadolint', ['--format', 'json', FIXTURE]);
  const findings = parseHadolintJson(stdout, REPO_ROOT);
  const codes = findings.map((f) => f.source.ruleId);
  assert.ok(codes.includes('DL3006'), `expected DL3006, got ${codes.join(', ')}`);
  assert.ok(codes.includes('DL3008'), `expected DL3008, got ${codes.join(', ')}`);
  for (const f of findings) {
    assert.equal(f.kind, 'hygiene');
    assert.equal(f.pillar, 'runtime');
    assert.equal(f.advisory, true);
  }
});

test('hadolint golden: REAL production path — provider discovery, invocation and registry status', { skip: skipReason }, async () => {
  // Real binary through the REAL provider implementation: discovery plan →
  // invocation (cwd pinned) → admission → registry-derived status. The
  // fixture emits ordinary quality diagnostics (exit 1, no parser classes)
  // → completed-with-findings with unknown completeness under D02.
  const root = mkdtempSync(join(tmpdir(), 'vibe-hd-golden-'));
  try {
    writeFileSync(join(root, 'Dockerfile'), readFileSync(FIXTURE, 'utf8'), 'utf8');
    const provider = createHadolintProvider();
    const ctx = /** @type {import('../src/types.mjs').RunContext} */ ({
      repoRoot: root,
      targets: [root],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const { findings, executions } = await runProviders([provider], makeConfig(), ctx);
    const codes = findings.map((f) => f.source.ruleId);
    assert.ok(codes.includes('DL3006'), `expected DL3006, got ${codes.join(', ')}`);
    assert.ok(codes.includes('DL3008'), `expected DL3008, got ${codes.join(', ')}`);
    for (const f of findings) {
      assert.equal(f.advisory, true, 'all hadolint findings stay advisory');
      assert.equal(f.kind, 'hygiene');
      assert.equal(f.pillar, 'runtime');
    }
    const execution = executions[0];
    assert.ok(execution);
    assert.equal(execution.status, 'completed-with-findings', 'exit 1 with ordinary diagnostics completes with findings');
    assert.equal(execution.completeness, 'unknown', 'complete is unreachable under the flat-array contract');
    assert.equal(execution.semanticContext, 'unknown');
    assert.equal(execution.eligibleFiles, null);
    assert.equal(execution.analyzedFiles, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

/** Minimal config for the registry harness. */
function makeConfig() {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['.'],
    languages: [],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}
