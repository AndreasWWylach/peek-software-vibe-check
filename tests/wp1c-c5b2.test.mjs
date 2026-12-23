// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B2 contract fixtures — SCC, Gitleaks-C and Checkov
 * execution-integrity adoption. Deterministic injected runners for defensive
 * conditions; real-analyzer production-chain coverage lives in
 * `tests/wp1c-c5b2-production.test.mjs`.
 *
 * Binding decisions exercised here: B2 (zero-exit-only scc contract,
 * below-threshold measurements are usable evidence, exit-1 ambiguity in
 * gitleaks, classification-at-admission, B2-F01 summary/parsed distinction +
 * summary-only shapes, B2-F02 no fabricated identifiers, B2-F03 containment +
 * boundary membership, B2-F04 network-policy wording) + MC01 usable-evidence
 * status decisions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { createSccProvider, analyzeSccOutput } from '../src/providers/scc.mjs';
import { createGitleaksProvider, analyzeGitleaksOutput } from '../src/providers/gitleaks.mjs';
import { createCheckovProvider, analyzeCheckovOutput } from '../src/providers/checkov.mjs';

void analyzeSccOutput;
void analyzeGitleaksOutput;
void analyzeCheckovOutput;

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */

/** @param {string[]} languages @param {Record<string, number | string | boolean>} [ruleParams] */
function makeConfig(languages, ruleParams = {}) {
  return /** @type {ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages,
    enabledRules: [],
    ruleParams,
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}

/**
 * Scripted-runner harness shared by all three B2 providers.
 * @param {{ provider: 'scc' | 'gitleaks' | 'checkov'; responses: Array<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probe?: { status?: number | null; stdout?: string; signal?: string | null } | null; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages?: string[]; ruleParams?: Record<string, number | string | boolean>; apply: (deps: { attemptRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }) => import('../src/types.mjs').Provider }} params
 */
async function runProviderHarness({ provider, responses, probe = { status: 0, stdout: '', signal: null }, targets = ['src'], create = [], createContent = {}, languages = ['typescript'], ruleParams = {}, apply }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b2-'));
  try {
    for (const rel of create) {
      const abs = join(root, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, createContent[rel] ?? 'placeholder\n', 'utf8');
    }
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (async (_command, args, opts) => {
      calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
      if (args[0] === '--version' || args[0] === 'version') {
        if (probe === null) return {};
        return { status: probe.status, stdout: probe.stdout, signal: probe.signal };
      }
      const next = responses.shift();
      if (!next) throw new Error('no scripted response left');
      return { status: next.status, stdout: next.stdout?.replaceAll('__ROOT__', root), stderr: next.stderr, signal: next.signal };
    });
    const probeRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (attemptRunner);
    const created = apply({ attemptRunner, probeRunner });
    const ctx = /** @type {RunContext} */ ({
      repoRoot: root,
      targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    });
    const result = /** @type {ProviderResult} */ (await created.run(makeConfig(languages, ruleParams), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; ruleParams?: Record<string, number | string | boolean>; languages?: string[] }} p */
function runScc(p) {
  return runProviderHarness({ provider: 'scc', apply: (deps) => createSccProvider(deps), ...p });
}
/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages?: string[] }} p */
function runGitleaks(p) {
  return runProviderHarness({ provider: 'gitleaks', apply: (deps) => createGitleaksProvider(deps), ...p });
}
/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string>; languages?: string[] }} p */
function runCheckov(p) {
  return runProviderHarness({ provider: 'checkov', apply: (deps) => createCheckovProvider(deps), ...p });
}

/** scc JSON payload builder. @param {Array<{ Location: string; Lines: number; Code: number }>} files */
function sccDoc(files) {
  return JSON.stringify([{ Name: 'JavaScript', Bytes: 0, CodeBytes: 0, Lines: 0, Code: 0, Comment: 0, Blank: 0, Complexity: 0, Count: files.length, WeightedComplexity: 0, Files: files.map((f) => ({ Language: 'JavaScript', PossibleLanguages: ['JavaScript'], Filename: 'f.js', Extension: 'js', Location: f.Location, Symlocation: '', Bytes: 0, Lines: f.Lines, Code: f.Code, Comment: 0, Blank: 0, Complexity: 0, WeightedComplexity: 0, Hash: null, Binary: false, Minified: false, Generated: false })) }]);
}

/** gitleaks JSON payload builder (no secret values, ever). @param {Array<Record<string, unknown>>} leaks */
function glDoc(leaks) {
  return JSON.stringify(leaks.map((leak) => ({
    RuleID: leak.RuleID ?? 'generic-api-key',
    Description: leak.Description ?? 'Detected a Generic API Key',
    StartLine: leak.StartLine,
    File: leak.File,
    Entropy: 4.0,
    Match: 'REDACTED',
    Secret: 'REDACTED',
    Fingerprint: 'file:rule:1',
  })));
}

// ---------------------------------------------------------------------------
// SCC
// ---------------------------------------------------------------------------

test('B2 scc: findings-bearing measurements are a NORMAL outcome (TD-019)', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/big.js'],
    responses: [{ status: 0, signal: null, stdout: sccDoc([{ Location: '__ROOT__/src/big.js', Lines: 150, Code: 150 }]) }],
  });
  assert.equal(result.status, undefined, 'measurement outcome is normal');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.teardownId, 'TD-019');
  assert.equal(result.effectiveIdentity?.version, '3.5.0');
});

test('B2 scc: below-threshold measurements are USABLE evidence, never findings', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/small.js'],
    responses: [{ status: 0, signal: null, stdout: sccDoc([{ Location: '__ROOT__/src/small.js', Lines: 50, Code: 50 }]) }],
  });
  assert.equal(result.findings?.length, 0);
  assert.equal(result.status, undefined, 'a successful measurement target is a clean completed outcome');
  assert.ok((result.limitations ?? []).some((l) => /1 measurement\(s\) below the 100-code-line threshold/.test(l)));
});

test('B2 scc: a successful below-threshold target + a failed target = PARTIAL completion (binding)', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    targets: ['src', 'other'],
    create: ['src/small.js', 'other/x.js'],
    responses: [
      { status: 0, signal: null, stdout: sccDoc([{ Location: '__ROOT__/src/small.js', Lines: 50, Code: 50 }]) },
      { status: 1, signal: null, stdout: 'file or directory could not be read: __ROOT__/other' },
    ],
  });
  assert.equal(result.status, 'partially-completed', 'usable metric evidence + failed sibling');
  assert.equal(result.findings?.length, 0, 'zero findings alone never implies failure');
  assert.ok((result.limitations ?? []).some((l) => /1 target invocation\(s\) failed/.test(l)));
});

test('B2 scc MT64: ONLY the zero-exit measurement contract is accepted — exit 1 never admits a payload', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/big.js'],
    responses: [{ status: 1, signal: null, stdout: sccDoc([{ Location: '__ROOT__/src/big.js', Lines: 150, Code: 150 }]) }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0, 'otherwise-valid payload is NOT admitted (B1-R01)');
});

test('B2 scc: non-JSON stdout (missing target) is a DECLARED target failure', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/a.js'],
    responses: [{ status: 1, signal: null, stdout: 'file or directory could not be read: /gone' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /target invocation\(s\) failed/.test(l)));
});

test('B2 scc: all configured targets missing → typed non-execution FAILED', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    responses: [],
    targets: ['does-not-exist-dir'],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
});

test('B2 scc MT67: malformed Code/Lines never reach finding construction through coercion', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/a.js'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify([{ Name: 'JavaScript', Files: [
        { Location: '__ROOT__/src/ok.js', Lines: 150, Code: 150 },
        { Location: '__ROOT__/src/bad.js', Lines: 'many', Code: 150 },
      ] }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'only the valid sibling admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /1 malformed file entrie/.test(l)));
});

test('B2 scc: containment + submission membership — out-of-repo and out-of-target files are excluded', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/a.js'],
    responses: [{
      status: 0,
      signal: null,
      stdout: sccDoc([
        { Location: '__ROOT__/src/a.js', Lines: 150, Code: 150 },
        { Location: '/elsewhere/b.js', Lines: 150, Code: 150 },
        { Location: '__ROOT__/other/c.js', Lines: 150, Code: 150 },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'only the submitted-target measurement admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /outside the submitted targets/.test(l)));
  assert.ok(!(result.limitations ?? []).some((l) => /do not reconcile/.test(l)), 'populations reconcile (MT69 negative control)');
});

test('B2 scc: deliberate policy exclusions (Code 0 / data files) are disclosed, never findings', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    create: ['src/a.js'],
    responses: [{
      status: 0,
      signal: null,
      stdout: sccDoc([
        { Location: '__ROOT__/src/data.json', Lines: 150, Code: 0 },
        { Location: '__ROOT__/src/notes.md', Lines: 150, Code: 150 },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 0);
  assert.equal(result.status, undefined, 'policy exclusions are not failures');
});

// ---------------------------------------------------------------------------
// Gitleaks
// ---------------------------------------------------------------------------

test('B2 gitleaks: findings-bearing exit 1 with a JSON array is a NORMAL outcome', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/keys.js'],
    createContent: { 'src/keys.js': 'apiKey = "c3a1f0e2b6d7489a5c4e2f1b0d9a8c7e6f5d4b3a29180706050403020100"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([{ RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/keys.js' }]),
    }],
  });
  assert.equal(result.status, undefined, 'normal findings exit');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.teardownId, 'TD-016');
  assert.equal(result.effectiveIdentity?.version, '8.30.1');
});

test('B2 gitleaks MT70: exit 1 with EMPTY stdout (missing source) is a declared failure — never clean, never findings', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/a.js'],
    responses: [{ status: 1, signal: null, stdout: '', stderr: 'FTL stat /gone: no such file or directory' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /target invocation\(s\) failed/.test(l)));
});

test('B2 gitleaks: clean exit 0 with [] is a normal clean outcome; clean + failed sibling = PARTIAL', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    targets: ['src', 'other'],
    create: ['src/a.js', 'other/b.js'],
    responses: [
      { status: 0, signal: null, stdout: '[]' },
      { status: 1, signal: null, stdout: '' },
    ],
  });
  assert.equal(result.status, 'partially-completed', 'clean target is usable evidence');
  assert.equal(result.findings?.length, 0);
});

test('B2 gitleaks: incompatible outcome admits NO payload', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/keys.js'],
    responses: [{
      status: 2,
      signal: null,
      stdout: glDoc([{ RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/keys.js' }]),
    }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
});

test('B2 gitleaks: synthetic observations retain the COMPLETE DEF-CHECKOV-01 assessment contract', async () => {
  const { root, result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/keys.js'],
    createContent: { 'src/keys.js': 'apiKey = "test-secret"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([{ RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/keys.js' }]),
    }],
  });
  void root;
  assert.equal(result.findings?.length, 1, 'synthetic observations are retained, never dropped');
  const synthetic = result.findings?.[0];
  assert.equal(synthetic?.advisory, true);
  assert.equal(synthetic?.teardownId, null);
  assert.ok(synthetic?.assessment?.evidence && synthetic?.assessment?.confirmation === 'observation', 'complete DEF-CHECKOV-01 assessment');
});

test('B2 gitleaks: public-by-design / inert classification boundaries are preserved at admission', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/firebase.js'],
    createContent: {
      'src/firebase.js': 'const firebaseConfig = { apiKey: "AIza", authDomain: "x.firebaseapp.com", projectId: "p" };\n',
    },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([{ RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/firebase.js' }]),
    }],
  });
  assert.equal(result.findings?.length, 0, 'Firebase web config excluded by policy');
  assert.ok((result.limitations ?? []).some((l) => /excluded by policy/.test(l)));
});

test('B2 gitleaks: malformed leaks are excluded; F01 coordinate-less observations are retained', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/a.js'],
    createContent: { 'src/a.js': 'apiKey = "c3a1f0e2b6d7489a5c4e2f1b0d9a8c7e6f5d4b3a29180706050403020100"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([
        { RuleID: 42, StartLine: 1, File: '__ROOT__/src/a.js' },
        { RuleID: 'generic-api-key', StartLine: 'NaN', File: '__ROOT__/src/a.js' },
        { RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/a.js' },
      ]),
    }],
  });
  // F01 (WP1-D final closure): an invalid line no longer discards the
  // observation — it is retained with null coordinates. Only the structural
  // RuleID failure remains malformed.
  assert.equal(result.findings?.length, 2);
  const nullLine = /** @type {any[]} */ (result.findings).find((f) => f.line === null);
  assert.ok(nullLine, 'coordinate-less observation retained');
  assert.equal(nullLine.column, null, 'column null without a valid line');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /1 malformed leak entrie/.test(l)));
});

test('B2 gitleaks: containment + membership — out-of-repo and out-of-target leaks excluded', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/a.js'],
    createContent: { 'src/a.js': 'apiKey = "c3a1f0e2b6d7489a5c4e2f1b0d9a8c7e6f5d4b3a29180706050403020100"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([
        { RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/a.js' },
        { RuleID: 'generic-api-key', StartLine: 1, File: '/elsewhere/b.js' },
        { RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/other/c.js' },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 1);
  assert.equal(result.status, 'partially-completed');
  assert.ok(!(result.limitations ?? []).some((l) => /do not reconcile/.test(l)), 'populations reconcile (MT74 negative control)');
});

test('B2 gitleaks (R06): message-bound disclosure corresponds to ACTUAL truncation', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/a.js'],
    createContent: { 'src/a.js': 'apiKey = "c3a1f0e2b6d7489a5c4e2f1b0d9a8c7e6f5d4b3a29180706050403020100"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([{ RuleID: 'generic-api-key', StartLine: 1, File: '__ROOT__/src/a.js', Description: 'x'.repeat(1500) }]),
    }],
  });
  assert.equal(result.findings?.[0]?.message?.length, 1000, 'advisory message actually bounded');
  assert.ok((result.limitations ?? []).some((l) => /message\(s\) bounded to 1000/.test(l)));
});

// ---------------------------------------------------------------------------
// Checkov
// ---------------------------------------------------------------------------

/** Minimal failed-check JSON for one dockerfile check. @param {Record<string, unknown>} [overrides] */
function ckFail(overrides = {}) {
  return {
    check_id: 'CKV_DOCKER_2',
    bc_check_id: 'BC_DKR_2',
    check_name: 'Ensure that HEALTHCHECK instructions have been added to container images',
    check_result: { result: 'FAILED' },
    code_block: [],
    file_abs_path: '__ROOT__/Dockerfile',
    file_path: '/Dockerfile',
    file_line_range: [1, 3],
    resource: '/Dockerfile.',
    severity: null,
    guideline: 'https://docs.prismacloud.io/...',
    ...overrides,
  };
}

/** Array-shape multi-framework checkov payload.
 * @param {Array<{ check_type: string; failed?: Array<Record<string, unknown>>; parsingErrors?: number }>} frameworks
 */
function ckDoc(frameworks) {
  return JSON.stringify(frameworks.map((f) => ({ check_type: f.check_type, results: { failed_checks: f.failed ?? [], passed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: { passed: 0, failed: (f.failed ?? []).length, skipped: 0, parsing_errors: f.parsingErrors ?? 0, resource_count: (f.failed ?? []).length, checkov_version: '3.4.15' } })));
}

test('B2 checkov: findings-bearing exit 1 is a NORMAL outcome; severity/pillar/advisory preserved', async () => {
  const { result, calls } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    targets: ['infra'],
    create: ['Dockerfile', 'infra/iam.tf'],
    responses: [
      // File invocation (Dockerfile) first, directory invocation second
      // (capture ck-09: never mixed in ONE invocation).
      { status: 1, signal: null, stdout: ckDoc([{ check_type: 'dockerfile', failed: [ckFail()] }]) },
      { status: 1, signal: null, stdout: ckDoc([{ check_type: 'terraform', failed: [ckFail({ check_id: 'CKV_AWS_111', bc_check_id: 'BC_AWS_111', check_name: 'Ensure IAM policies does not allow full Resource wildcard', file_abs_path: '__ROOT__/infra/iam.tf', file_path: '/infra/iam.tf', resource: 'aws_iam_policy.wild' })] }]) },
    ],
  });
  assert.equal(calls.filter((c) => c.args[0] === '--output').length, 2, 'two separate invocations (never mixed flags)');
  assert.equal(result.status, undefined, 'normal findings exit');
  assert.equal(result.findings?.length, 2);
  const docker = result.findings?.find((f) => f.source.ruleId === 'CKV_DOCKER_2');
  assert.equal(docker?.severity, 'medium');
  assert.equal(docker?.pillar, 'runtime');
  assert.equal(docker?.advisory, true);
  const iam = result.findings?.find((f) => f.source.ruleId === 'CKV_AWS_111');
  assert.equal(iam?.severity, 'high');
  assert.equal(iam?.advisory, false);
  assert.equal(result.effectiveIdentity?.version, '3.4.15');
});

test('B2 checkov MT76 (B2-F01): declared parsing errors are a VISIBLE execution failure — failed when nothing is retained', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    targets: ['main.tf'],
    create: ['main.tf'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ check_type: 'terraform', results: { failed_checks: [], passed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: { passed: 0, failed: 0, skipped: 0, parsing_errors: 1, resource_count: 0, checkov_version: '3.4.15' } }),
    }],
  });
  assert.equal(result.status, 'failed', 'parse errors with nothing usable are a visible failure');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /declared 1 parsing error/.test(l)));
});

test('B2 checkov: parsing errors + retained findings = PARTIAL completion (findings retained)', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([
        { check_type: 'dockerfile', failed: [ckFail()], parsingErrors: 0 },
        { check_type: 'terraform', failed: [], parsingErrors: 1 },
      ]),
    }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 1, 'legitimately retainable evidence preserved');
});

test('B2 checkov (B2-F01): a summary-only shape with a valid zero-count summary is RECOGNIZED — never malformed', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    targets: ['main.tf'],
    create: ['main.tf'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ passed: 0, failed: 0, skipped: 0, parsing_errors: 0, resource_count: 0, checkov_version: '3.4.15' }),
    }],
  });
  assert.equal(result.status, undefined, 'summary-only zero-count output is a clean completed outcome');
  assert.equal(result.findings?.length, 0);
  assert.ok(!(result.limitations ?? []).some((l) => /malformed report container/.test(l)));
});

test('B2 checkov MT77 (B2-F02): a missing rule identifier is malformed — NEVER a fabricated fallback; an unfamiliar valid id is admitted', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{
        check_type: 'dockerfile',
        failed: [
          ckFail(),
          ckFail({ check_id: null, bc_check_id: null, check_name: 'No id at all' }),
          ckFail({ check_id: 'CKV_NEWFANGLED_9000', check_name: 'An unfamiliar but valid check' }),
        ],
      }]),
    }],
  });
  assert.equal(result.findings?.length, 2, 'valid + unfamiliar ids admitted; fabricated fallback never used');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /1 malformed failed-check entrie/.test(l)));
  assert.ok(!(result.findings ?? []).some((f) => f.source.ruleId === 'checkov'));
});

test('B2 checkov MT78 (B2-F03): containment + boundary membership — no strip-leading-slash repair, no invented paths', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{
        check_type: 'dockerfile',
        failed: [
          ckFail(),
          ckFail({ check_id: 'CKV_DOCKER_3', file_abs_path: '/elsewhere/Dockerfile', file_path: '/elsewhere/Dockerfile' }),
          ckFail({ check_id: 'CKV_DOCKER_4', file_abs_path: '__ROOT__/other/Dockerfile', file_path: '/other/Dockerfile' }),
        ],
      }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'only the submitted-boundary check admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /outside the submitted boundaries/.test(l)));
});

test('B2 checkov (B2-F01): absent or malformed parsing-error counts are UNCERTAINTY — never measured zero', async () => {
  const absent = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([{ check_type: 'dockerfile', results: { failed_checks: [ckFail()] } }]) }],
  });
  assert.ok((absent.result.limitations ?? []).some((l) => /parsing-error count absent/.test(l)));
  assert.equal(absent.result.findings?.length, 1, 'findings retained under uncertainty');

  const malformed = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 1, signal: null, stdout: JSON.stringify([{ check_type: 'dockerfile', results: { failed_checks: [ckFail()] }, summary: { passed: 0, failed: 1, skipped: 0, parsing_errors: 'oops', resource_count: 1, checkov_version: '3.4.15' } }]) }],
  });
  assert.ok((malformed.result.limitations ?? []).some((l) => /parsing-error count malformed/.test(l)));
  assert.ok(!(malformed.result.limitations ?? []).some((l) => /declared 0 parsing error/.test(l)), 'malformed counts never become measured zero');
});

test('B2 checkov (B2-F04): the execution-safety wording is disclosed on every run', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 1, signal: null, stdout: ckDoc([{ check_type: 'dockerfile', failed: [ckFail()] }]) }],
  });
  assert.ok((result.limitations ?? []).some((l) => /B2-F04/.test(l)));
});

test('B2 checkov (R06): RC-5 disclosures correspond to ACTUAL truncation', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{ check_type: 'dockerfile', failed: [ckFail({ check_name: 'N'.repeat(400), resource: 'r'.repeat(700), guideline: 'G'.repeat(1500) })] }]),
    }],
  });
  assert.equal(result.findings?.[0]?.title?.length, 300, 'title bounded');
  assert.equal(result.findings?.[0]?.fixSummary?.length, 1000, 'fix summary bounded');
  assert.ok((result.limitations ?? []).some((l) => /title\(s\) bounded to 300/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /fix summarie\(s\) bounded to 1000/.test(l)));
});

test('B2 checkov: non-JSON stdout is a DECLARED failure — never a silent empty result', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 0, signal: null, stdout: 'not json' }],
  });
  assert.equal(result.status, 'failed');
  assert.ok((result.limitations ?? []).some((l) => /invocation\(s\) failed/.test(l)));
});

// ---------------------------------------------------------------------------
// WP1-C5-B2 correctness closure — B2-R01..R05 + SCC/Gitleaks consistency
// ---------------------------------------------------------------------------

test('B2-R01 checkov: an arbitrary empty object never establishes clean analysis (exit 0 alone never suffices)', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 0, signal: null, stdout: '{}' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /no recognized report container/.test(l)));
});

test('B2-R01 checkov: exit 1 alone never establishes usable evidence', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 1, signal: null, stdout: '{}' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
});

test('MT89 (B2-R01): an empty top-level array is an unusable payload', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{ status: 0, signal: null, stdout: '[]' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /no recognized report container/.test(l)));
});

test('MT86 (B2-R01): a declared failed population without enumeration never becomes clean', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ check_type: 'dockerfile', summary: { passed: 0, failed: 3, skipped: 0, parsing_errors: 0, resource_count: 3, checkov_version: '3.4.15' } }),
    }],
  });
  assert.equal(result.status, 'failed', 'declared failed checks without enumeration are never a clean outcome');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /declared failed check\(s\) without an enumerated population/.test(l)));
});

test('MT87 (B2-R01): unrecognized report containers are disclosed and never clean evidence', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: JSON.stringify([
        { check_type: 'dockerfile', results: { failed_checks: [ckFail()], passed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: { passed: 0, failed: 1, skipped: 0, parsing_errors: 0, resource_count: 1, checkov_version: '3.4.15' } },
        { foo: 1 },
      ]),
    }],
  });
  assert.equal(result.status, 'partially-completed', 'legitimately admitted findings preserved');
  assert.equal(result.findings?.length, 1);
  assert.ok((result.limitations ?? []).some((l) => /1 unrecognized report container/.test(l)));
});

test('MT80 (B2-R01): a clean invocation requires an established parsing declaration', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    targets: ['infra'],
    create: ['Dockerfile', 'infra/main.tf'],
    responses: [
      { status: 2, signal: null, stdout: '' }, // file invocation: incompatible
      { status: 0, signal: null, stdout: JSON.stringify({ check_type: 'terraform', results: { failed_checks: [], passed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: { passed: 0, failed: 0, skipped: 0, parsing_errors: 'oops', resource_count: 0, checkov_version: '3.4.15' } }) },
    ],
  });
  assert.equal(result.status, 'failed', 'a malformed parsing-error observation is never established-zero clean evidence');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /parsing-error count malformed/.test(l)));
});

test('MT88 (B2-R02): unobserved parsing-error observations stay disclosed when another invocation declares', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    targets: ['infra'],
    create: ['Dockerfile', 'infra/main.tf'],
    responses: [
      { status: 0, signal: null, stdout: ckDoc([{ check_type: 'dockerfile', failed: [], parsingErrors: 2 }]) },
      { status: 1, signal: null, stdout: JSON.stringify([{ check_type: 'terraform', results: { failed_checks: [ckFail({ check_id: 'CKV_AWS_111', bc_check_id: 'BC_AWS_111', check_name: 'Ensure IAM policies does not allow full Resource wildcard', file_abs_path: '__ROOT__/infra/main.tf', file_path: '/infra/main.tf', resource: 'aws_iam_policy.wild' })] } }]) },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.findings?.length, 1);
  assert.ok((result.limitations ?? []).some((l) => /declared 2 parsing error/.test(l)), 'known positive parsing errors stay visible');
  assert.ok((result.limitations ?? []).some((l) => /subtotal/.test(l)), 'the reported count is described as a subtotal');
  assert.ok((result.limitations ?? []).some((l) => /parsing-error count absent for 1 report container/.test(l)), 'uncertainty in the other invocation is not erased');
});

test('MT81 (B2-R03): explicit analyzer severity takes precedence over the heuristic', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{
        check_type: 'dockerfile',
        failed: [
          ckFail({ check_id: 'CKV_DOCKER_2', severity: 'HIGH' }),
          ckFail({ check_id: 'CKV_DOCKER_3', severity: 'WEIRD' }),
          ckFail({ check_id: 'CKV_AWS_111', bc_check_id: 'BC_AWS_111', check_name: 'Ensure IAM policies does not allow full Resource wildcard', severity: 'LOW' }),
        ],
      }]),
    }],
  });
  assert.equal(result.status, undefined, 'normal findings outcome');
  const dockerHigh = result.findings?.find((f) => f.source.ruleId === 'CKV_DOCKER_2');
  assert.equal(dockerHigh?.severity, 'high', 'explicit HIGH overrides the medium heuristic');
  assert.equal(dockerHigh?.advisory, false);
  const dockerUnsupported = result.findings?.find((f) => f.source.ruleId === 'CKV_DOCKER_3');
  assert.equal(dockerUnsupported?.severity, 'medium', 'unsupported explicit severity follows the heuristic');
  assert.equal(dockerUnsupported?.advisory, true);
  const iamLow = result.findings?.find((f) => f.source.ruleId === 'CKV_AWS_111');
  assert.equal(iamLow?.severity, 'low', 'explicit LOW overrides the IAM high heuristic');
  assert.equal(iamLow?.advisory, true);
  assert.equal(iamLow?.pillar, 'security');
});

test('MT83 (B2-R04): message-bound disclosure corresponds to ACTUAL truncation', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{ check_type: 'dockerfile', failed: [ckFail({ check_name: 'N'.repeat(400), resource: 'r'.repeat(600) })] }]),
    }],
  });
  assert.equal(result.findings?.[0]?.message?.length, 1000, 'the persisted message is actually bounded');
  assert.ok((result.limitations ?? []).some((l) => /message\(s\) bounded to 1000/.test(l)), 'actual truncation disclosed (original title + suffix length)');
});

test('B2-R05 checkov: ABSENT file_abs_path (key not present) falls back to the CONFIRMED rooted-relative file_path', async () => {
  const { file_abs_path: _droppedAbs, ...absentAbs } = ckFail({ check_id: 'CKV_DOCKER_2' });
  void _droppedAbs;
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{ check_type: 'dockerfile', failed: [absentAbs] }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'rooted-relative file_path resolves against the scan root');
  assert.equal(result.findings?.[0]?.file, 'Dockerfile');
});

test('MT90 (B2-MC02): present-but-malformed authoritative paths (empty/null/non-string/non-absolute) are excluded without repair', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{ check_type: 'dockerfile', failed: [
        ckFail({ check_id: 'CKV_DOCKER_2', file_abs_path: '', file_path: '/Dockerfile' }),
        ckFail({ check_id: 'CKV_DOCKER_3', file_abs_path: null, file_path: '/Dockerfile' }),
        ckFail({ check_id: 'CKV_DOCKER_4', file_abs_path: 42, file_path: '/Dockerfile' }),
        ckFail({ check_id: 'CKV_DOCKER_5', file_abs_path: 'Dockerfile', file_path: '/Dockerfile' }),
      ] }]),
    }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0, 'present-but-malformed authoritative paths are never repaired through file_path');
  assert.ok((result.limitations ?? []).some((l) => /4 failed-check entrie\(s\) with a malformed authoritative path/.test(l)));
});

test('MT92 (B2-MC01): a declared failed population with an EMPTY results object never becomes clean', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ results: {}, summary: { passed: 0, failed: 2, skipped: 0, parsing_errors: 0, resource_count: 0, checkov_version: '3.4.15' } }),
    }],
  });
  assert.equal(result.status, 'failed', 'a results container alone never establishes enumeration');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /without an enumerated population/.test(l)));
});

test('MT91 (B2-MC01): an explicitly empty failed-check array contradicting a positive declared count is a visible discrepancy', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ check_type: 'dockerfile', results: { failed_checks: [], passed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: { passed: 0, failed: 2, skipped: 0, parsing_errors: 0, resource_count: 0, checkov_version: '3.4.15' } }),
    }],
  });
  assert.equal(result.status, 'failed', 'an empty enumeration contradicting a positive declaration never becomes clean');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /enumerated population is empty/.test(l)));
});

test('MT82 (B2-R05): a malformed authoritative path is never repaired through the secondary field', async () => {
  const { result } = await runCheckov({
    probe: { status: 0, stdout: '3.4.15\n', signal: null },
    create: ['Dockerfile'],
    responses: [{
      status: 1,
      signal: null,
      stdout: ckDoc([{ check_type: 'dockerfile', failed: [ckFail({ check_id: 'CKV_DOCKER_2', file_abs_path: 'Dockerfile', file_path: '/Dockerfile' })] }]),
    }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0, 'a present-but-non-absolute authoritative path is excluded without repair');
  assert.ok((result.limitations ?? []).some((l) => /malformed authoritative path/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
});

test('MT84: a genuinely clean scc measurement response is usable evidence (partial with a failed sibling)', async () => {
  const { result } = await runScc({
    ruleParams: { maxFileLines: 100 },
    probe: { status: 0, stdout: 'scc version 3.5.0\n', signal: null },
    targets: ['src', 'other'],
    create: ['src/a.js', 'other/b.js'],
    responses: [
      { status: 0, signal: null, stdout: '[]' },
      { status: 1, signal: null, stdout: 'file or directory could not be read: __ROOT__/other' },
    ],
  });
  assert.equal(result.status, 'partially-completed', 'a clean recognized measurement response is usable evidence');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /measured with zero code files/.test(l)));
});

test('MT85: gitleaks synthetic titles never over-disclose truncation (actual persisted representation)', async () => {
  const { result } = await runGitleaks({
    probe: { status: 0, stdout: '8.30.1\n', signal: null },
    create: ['src/keys.js'],
    createContent: { 'src/keys.js': 'apiKey = "test-secret"\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: glDoc([{ RuleID: 'x'.repeat(300), StartLine: 1, File: '__ROOT__/src/keys.js' }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'synthetic observation retained');
  assert.equal(result.findings?.[0]?.title, 'Synthetic / placeholder secret shape');
  assert.ok(!(result.limitations ?? []).some((l) => /title\(s\) bounded/.test(l)), 'the fixed synthetic title is never over-disclosed as truncated');
});
