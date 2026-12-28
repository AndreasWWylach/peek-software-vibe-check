// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C4-B Semgrep provider regression fixtures (REV 4 accepted
 * contract). Implements R-C4-01…R-C4-32 with subcases, negative controls and
 * the simultaneous-limitation fixture.
 *
 * Contract tier (pure analysis + plan + accounting) + production tier (real
 * provider, real registry, real shared assessment, production scoring
 * selection verified against source, real remediation renderer,
 * schema-validation + serialization + reader round-trip). Deterministic
 * injected runners and injected discovery steps only — no subprocesses, no
 * real signal delivery, no live process-signal experiments.
 *
 * Empirical anchors: semgrep 1.189.0 captures C0-1…7 and A–F
 * (docs/chatgpt-reviews/wp1c-evidence/captures/). Expected outcomes follow
 * the accepted C4-A REV 4 specification.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeSemgrepOutput,
  createSemgrepProvider,
  planSemgrepInvocation,
  reconcileSemgrepPartitions,
} from '../src/providers/semgrep.mjs';
import { runProviders } from '../src/providers/registry.mjs';
import { assessFindings, normalizeExecution } from '../src/assessment.mjs';
import { computeScores } from '../src/scoring.mjs';
import { assignFindingIdentities, assignObservationIdentities } from '../src/identity.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH, normalizeForConsumers } from '../src/report-reader.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';
import { isIgnoredDir } from '../src/ignore.mjs';

/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * The provider result record shape the registry consumes (declared state).
 * @typedef {Object} SemgrepResultRecord
 * @property {import('../src/assessment.mjs').ExecutionStatus | undefined} status
 * @property {'complete' | 'partial' | 'truncated' | 'unknown'} completeness
 * @property {'adequate' | 'incomplete' | 'unknown'} semanticContext
 * @property {Finding[]} findings
 * @property {string[] | undefined} limitations
 * @property {string | undefined} reason
 * @property {{ eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null } | undefined} counts
 * @property {{ binary: string | null; version: string | null; provenance: 'path' | 'project-local' | 'declared' | 'unknown' } | undefined} effectiveIdentity
 */

const MARKER = 'SECRET-SENTINEL-9f3a';

const EMPTY_DISCOVERY = () => ({ files: [], failures: [], languageFallbacks: 0 });

function makeConfig(overrides = {}) {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages: [],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
    ...overrides,
  });
}

/**
 * @param {string} root
 * @param {{ targets?: string[]; stack?: Record<string, boolean>; noteNotVerifiable?: (teardownId: string, title: string, guidance: string) => void }} [options]
 * @returns {RunContext}
 */
function makeCtx(root, options = {}) {
  const targets = options.targets ?? ['src'];
  return /** @type {RunContext} */ ({
    repoRoot: root,
    targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
    stack: options.stack ?? {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: options.noteNotVerifiable ?? (() => {}),
  });
}

/** A valid teardown result entry (TD-042 exists in the real catalog). */
const teardownRes = (overrides = {}) => ({
  check_id: 'rules.peek.TD-042.peek-td-042-command-injection-typescript',
  path: '__ROOT__/src/cmd.ts',
  start: { line: 3, col: 1 },
  extra: {
    severity: 'ERROR',
    message: 'Command built from user input',
    metadata: {
      peek: {
        teardownId: 'TD-042',
        pillar: 'security',
        severity: 'critical',
        title: 'Command injection',
        fixSummary: 'Validate against an allowlist',
      },
    },
  },
  ...overrides,
});

/** A valid hygiene result entry. */
const hygieneRes = (overrides = {}) => ({
  check_id: 'rules.hygiene.peek-hygiene-xss-dom-write',
  path: '__ROOT__/src/app.ts',
  start: { line: 7, col: 3 },
  extra: {
    severity: 'WARNING',
    message: 'document.write injects raw HTML',
    metadata: {
      peek: {
        hygiene: true,
        ruleId: 'xss-dom-write',
        pillar: 'security',
        severity: 'medium',
        advisory: true,
        title: 'XSS — raw HTML injected into the DOM',
      },
    },
  },
  ...overrides,
});

/** @param {unknown} results @param {unknown} [errors] @param {Record<string, unknown>} [extra] */
const doc = (results, errors = [], extra = {}) =>
  JSON.stringify({ version: '1.189.0', results, errors, paths: { scanned: [] }, ...extra });

/** @param {string} type @param {Record<string, unknown>} [overrides] */
const errEntry = (type, overrides = {}) => ({ type, code: 2, level: 'error', ...overrides });

/**
 * Deterministic production-path harness over the REAL provider with injected
 * runner + discovery seams.
 * @param {{
 *   responses?: Array<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>;
 *   targets?: string[];
 *   enabledRules?: string[];
 *   languages?: string[];
 *   create?: string[];
 *   planDeps?: Parameters<typeof planSemgrepInvocation>[2];
 * }} [input]
 */
async function runSemgrep(input = {}) {
  const {
    responses = [],
    targets = ['src'],
    enabledRules = [],
    languages = [],
    create = ['src/cmd.ts'],
    planDeps,
  } = input;
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-semgrep-'));
  try {
    for (const rel of create) {
      const abs = join(root, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, 'export const x = 1;\n', 'utf8');
    }
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const attemptRunner = /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (
      async (_command, args, opts) => {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        const next = responses.shift();
        if (!next) throw new Error('no scripted response left');
        return {
          status: next.status,
          stdout: typeof next.stdout === 'string' ? next.stdout.replaceAll('__ROOT__', root) : next.stdout,
          stderr: next.stderr,
          signal: next.signal,
        };
      }
    );
    const provider = createSemgrepProvider({ attemptRunner, available: () => true, planDeps });
    const ctx = makeCtx(root, { targets });
    const config = makeConfig({ enabledRules, languages });
    const result = /** @type {SemgrepResultRecord} */ (/** @type {unknown} */ (await provider.run(config, ctx)));
    return { root, calls, result, config, ctx, provider };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Scripted discovery with one fake teardown config (deterministic).
 * @param {string} configAbs */
const fakePeekDiscovery = (configAbs) => () => ({
  files: [configAbs],
  failures: [],
  languageFallbacks: 0,
});

/**
 * One-shot production-chain harness — the tmp root stays ALIVE through
 * `runProviders` (the scripted runner answers exactly once).
 * @param {string} stdout
 */
async function runChain(stdout) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-chain0-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async () => ({ status: 0, signal: null, stdout: stdout.replaceAll('__ROOT__', root) }),
      planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    });
    const ctx = makeCtx(root);
    const config = makeConfig({ enabledRules: ['TD-042'] });
    const { findings, executions } = await runProviders([provider], config, ctx);
    return { findings, executions };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * One-shot production-chain harness with a REPEATING scripted runner (every
 * invocation answers identically — the provider runs exactly once via
 * `runProviders`, so the execution record reflects the REAL invocation).
 * @param {{ stdout: string; stderr?: string; status?: number | null; planDeps?: Parameters<typeof planSemgrepInvocation>[2] }} input
 */
async function runChainCustom({ stdout, stderr, status = 0, planDeps }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-chainx-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async () => ({ status, signal: null, stdout: stdout.replaceAll('__ROOT__', root), stderr }),
      planDeps:
        planDeps ??
        { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    });
    const ctx = makeCtx(root);
    const config = makeConfig({ enabledRules: ['TD-042'] });
    const { findings, executions } = await runProviders([provider], config, ctx);
    return { findings, executions };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Full production chain: assess → identity → production scoring selection
 * (source-text consistency, hadolint precedent) → schema validation →
 * serialization → reader round-trip → remediation rendering.
 * @param {Finding[]} findings
 * @param {import('../src/types.mjs').ProviderExecution[]} executions
 */
async function productionChain(findings, executions) {
  assessFindings(findings);
  for (const finding of findings) assignObservationIdentities(finding);
  for (const finding of findings) assignFindingIdentities(finding);

  const runSource = readFileSync(fileURLToPath(new URL('../src/run.mjs', import.meta.url)), 'utf8');
  assert.ok(
    runSource.includes("finding.kind !== 'dependency'") &&
      runSource.includes('!finding.inTests') &&
      runSource.includes('!finding.advisory') &&
      runSource.includes("finding.assessment?.disposition !== 'unsupported'") &&
      runSource.includes("finding.assessment?.disposition !== 'suppressed'"),
    'source-text consistency: the reproduced selection predicate matches the production source',
  );
  const codeFindings = findings.filter(
    (finding) =>
      finding.kind !== 'dependency' &&
      !finding.inTests &&
      !finding.advisory &&
      finding.assessment?.disposition !== 'unsupported' &&
      finding.assessment?.disposition !== 'suppressed',
  );
  const scores = computeScores(codeFindings);

  const normalized = executions.map((execution) => normalizeExecution(execution));
  const report = /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 'test' },
    generatedAt: '2026-12-17T12:00:00Z',
    riskScore: { total: scores.total, max: 350, tier: scores.tier, riskPercentage: scores.riskPercentage },
    pillars: scores.pillars,
    findings,
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: normalized,
  }));
  const schemaErrors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), report);
  assert.equal(schemaErrors.length, 0, `report validates: ${schemaErrors.map((e) => JSON.stringify(e)).join('; ')}`);

  const serialized = JSON.stringify(report);
  const read = normalizeForConsumers(JSON.parse(serialized), 2);
  const { markdown } = renderFixPrompts(read);
  return { codeFindings, scores, report, serialized, read, markdown };
}

// ---------------------------------------------------------------------------
// R-C4-01 — exit 2: retention but never completed (G01)
// ---------------------------------------------------------------------------

test('R-C4-01a: exit 2 with valid results + NONEMPTY errors → partially-completed, findings retained', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [
      {
        status: 2,
        signal: null,
        stdout: doc([teardownRes()], [errEntry('Rule parse error', { rule_id: 'bad', message: `Rule parse error: ${MARKER} … pattern excerpt` })]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1, 'valid finding retained under exit 2');
  assert.equal(result.findings[0].teardownId, 'TD-042');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /exited 2/.test(l)), 'exit-2 disclosure');
  assert.ok(limitations.some((l) => /valid finding\(s\) were retained/.test(l)), 'conditional retention clause present');
  assert.ok(!limitations.some((l) => l.includes(MARKER)), 'diagnostic content never persisted');
  assert.ok(!limitations.some((l) => /pattern excerpt|Rule parse error:/.test(l)), 'no message prefixes');
});

test('R-C4-01b: exit 2 with valid results + EMPTY errors → partially-completed, findings retained (exit class alone)', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 2, signal: null, stdout: doc([teardownRes()], []) }],
  });
  assert.equal(result.status, 'partially-completed', 'exit 2 never completes regardless of errors content');
  assert.equal(result.findings.length, 1);
  assert.ok((result.limitations ?? []).some((l) => /exited 2/.test(l)));
  // S01: exit 2 alone establishes EXECUTION incompleteness (status), not
  // POPULATION incompleteness (completeness) — consistent with §5.6/§5.8.
  assert.equal(result.completeness, 'unknown');
});

test('R-C4-01 negative control: exit 0 + valid results + empty errors + no blockers → completed-with-findings, unknown completeness', async () => {
  const { findings, executions } = await runChain(doc([teardownRes()], []));
  assert.equal(findings.length, 1);
  assert.equal(executions[0]?.status, 'completed-with-findings', 'successful negative control');
  assert.equal(executions[0]?.completeness, 'unknown');
  assert.equal(findings[0].teardownId, 'TD-042');
});

// ---------------------------------------------------------------------------
// R-C4-02 / R-C4-03 — exit 7 and process-outcome classes
// ---------------------------------------------------------------------------

test('R-C4-02: exit 7 → partially-completed, no findings, neutral disclosure', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [
      {
        status: 7,
        signal: null,
        stdout: doc([], [errEntry('SemgrepError', { message: `WARNING: unable to find a config; ${MARKER} does not exist` })]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /exited 7/.test(l)));
  assert.ok(!limitations.some((l) => l.includes(MARKER)), 'SemgrepError message never persisted');
});

test('R-C4-03: signal-terminated / malformed / missing status with valid results → partially-completed, findings retained', async () => {
  const base = { enabledRules: ['TD-042'], planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY } };

  const signalCase = await runSemgrep({
    ...base,
    responses: [{ status: null, signal: 'SIGTERM', stdout: doc([teardownRes()], []) }],
  });
  assert.equal(signalCase.result.status, 'partially-completed');
  assert.equal(signalCase.result.findings.length, 1);
  assert.ok((signalCase.result.limitations ?? []).some((l) => /invocation outcome/.test(l)));

  const malformedStatus = await runSemgrep({
    ...base,
    responses: [{ status: -1, signal: null, stdout: doc([teardownRes()], []) }],
  });
  assert.equal(malformedStatus.result.status, 'partially-completed');
  assert.equal(malformedStatus.result.findings.length, 1);

  const missingStatus = await runSemgrep({
    ...base,
    responses: [{ status: undefined, signal: null, stdout: doc([teardownRes()], []) }],
  });
  assert.equal(missingStatus.result.status, 'partially-completed');
  assert.equal(missingStatus.result.findings.length, 1);
});

// ---------------------------------------------------------------------------
// R-C4-04…06 — errors stream
// ---------------------------------------------------------------------------

test('R-C4-04: Rule parse error → fixed tooling wording, no message text', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [
      {
        status: 2,
        signal: null,
        stdout: doc([], [errEntry('Rule parse error', { rule_id: 'bad', message: 'Rule parse error in rule bad:\n Invalid pattern for JavaScript: no pattern found' })]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /tooling diagnostic entrie\(s\)/.test(l)), 'neutral fixed wording');
  assert.ok(limitations.some((l) => /'Rule parse error'/.test(l)), 'bounded whitelisted type token');
  assert.ok(!limitations.some((l) => /Invalid pattern|no pattern found|rule bad/.test(l)), 'message content never persisted');
});

test('R-C4-05: unsupported diagnostic type → unsupportedTooling population, neutral disclosure', async () => {
  const stdout = doc([], [errEntry('WeirdSemgrepThing', { message: `${MARKER} unsupported` })]);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null);
  assert.equal(analysis.unsupportedTooling, 1);
  assert.equal(analysis.tooling, 0);
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok(!(result.limitations ?? []).some((l) => l.includes(MARKER)), 'unsupported tooling content never persisted');
});

test('R-C4-06: structurally malformed errors entry → malformedErrors, disclosed', async () => {
  const stdout = doc([], ['not-an-object']);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null);
  assert.equal(analysis.malformedErrors, 1);
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /malformed tooling entrie/.test(l)));
});

// ---------------------------------------------------------------------------
// R-C4-07…09 — output + container states
// ---------------------------------------------------------------------------

test('R-C4-07: absent / not-json / non-object stdout → partially-completed, unknown', async () => {
  const base = { enabledRules: ['TD-042'], planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY } };

  const absent = await runSemgrep({ ...base, responses: [{ status: 0, signal: null, stdout: '' }] });
  assert.equal(absent.result.status, 'partially-completed');
  assert.equal(absent.result.completeness, 'unknown');
  assert.ok((absent.result.limitations ?? []).some((l) => /no usable JSON payload/.test(l)));

  const notJson = await runSemgrep({ ...base, responses: [{ status: 0, signal: null, stdout: 'garbage{' }] });
  assert.equal(notJson.result.status, 'partially-completed');
  assert.equal(notJson.result.completeness, 'unknown');
  assert.ok(!(notJson.result.limitations ?? []).some((l) => /scanned path/.test(l)), 'no spurious telemetry on not-json');

  const nonObject = await runSemgrep({ ...base, responses: [{ status: 0, signal: null, stdout: '[]' }] });
  assert.equal(nonObject.result.status, 'partially-completed');
  assert.equal(nonObject.result.completeness, 'unknown');
});

test('R-C4-08: results container MISSING → partially-completed, no findings, container disclosure', async () => {
  const stdout = JSON.stringify({ version: '1.189.0', errors: [], paths: { scanned: [] } });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  assert.ok((result.limitations ?? []).some((l) => /results container missing/.test(l)));
});

test('R-C4-09: results container NON-ARRAY → partially-completed, no findings', async () => {
  const stdout = JSON.stringify({ version: '1.189.0', results: { not: 'an array' }, errors: [] });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  assert.ok((result.limitations ?? []).some((l) => /results container non-array/.test(l)));
});

// ---------------------------------------------------------------------------
// R-C4-10 / 10a / 11 — invocation plan (SG04, G05)
// ---------------------------------------------------------------------------

test('R-C4-10: configs present, zero submitted targets → non-execution, runner NEVER invoked', async () => {
  const { result, calls, root } = await runSemgrep({
    enabledRules: ['TD-016'],
    languages: ['typescript'],
    targets: [],
    responses: [],
  });
  assert.equal(calls.length, 0, 'configs-only invocation is forbidden (SG04)');
  assert.equal(result.status, 'excluded-by-scope');
  assert.deepEqual(result.findings, []);
  assert.equal(result.completeness, 'unknown');
  assert.ok((result.limitations ?? []).some((l) => /no requested scan targets/.test(l)) || result.reason?.includes('no requested scan targets'));
  assert.ok(root.length > 0);
});

test('R-C4-10a: positive invocation fixture — actual invocation with EXACT planned target arguments (MT39)', async () => {
  const { result, calls, root } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts', 'src/other.ts'],
    planDeps: {
      discoverPeek: fakePeekDiscovery('/tmp/fake/a.yaml'),
      discoverHygiene: () => ({ files: ['/tmp/fake/b.yaml'], failures: [], languageFallbacks: 0 }),
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [{ status: 0, signal: null, stdout: doc([], []) }],
  });
  assert.equal(calls.length, 1, 'exactly one invocation');
  const invocation = calls[0];
  assert.ok(invocation);
  // Exact planned argument list, in order (MT39 detection: omitting targets
  // from the builder fails this deepEqual).
  assert.deepEqual(
    invocation.args.slice(0, 5),
    ['--config', '/tmp/fake/a.yaml', '--config', '/tmp/fake/b.yaml', '--json'],
  );
  assert.deepEqual(invocation.args.slice(5, 6), ['--no-git-ignore']);
  assert.equal(invocation.args.length, 7, 'configs + flags + exactly one directory target');
  assert.equal(invocation.args[6], join(root, 'src'), 'the planned target argument is asserted verbatim');
  assert.equal(result.status, undefined, 'clean invocation — registry derives completion');
});

test('R-C4-11: configs + missing target only → partially-completed, target-failure disclosure, no invocation', async () => {
  const { result, calls } = await runSemgrep({
    enabledRules: ['TD-042'],
    targets: ['does-not-exist'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [],
  });
  assert.equal(calls.length, 0, 'no invocation for uninspectable targets');
  assert.equal(result.status, 'partially-completed');
  assert.deepEqual(result.findings, []);
  assert.ok((result.limitations ?? []).some((l) => /target-inspection failure/.test(l)));
  assert.ok(!(result.limitations ?? []).some((l) => /established absence/i.test(l)), 'never asserted as filesystem absence');
});

// ---------------------------------------------------------------------------
// R-C4-12 / 13 — null coverage counts
// ---------------------------------------------------------------------------

test('R-C4-12: successful run → executedRules null; per-family config-file counts disclosed', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: {
      discoverPeek: fakePeekDiscovery('/tmp/fake/a.yaml'),
      discoverHygiene: () => ({ files: ['/tmp/fake/b.yaml'], failures: [], languageFallbacks: 0 }),
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [{ status: 0, signal: null, stdout: doc([], []) }],
  });
  assert.deepEqual(result.counts, { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null });
  assert.ok((result.limitations ?? []).some((l) => /rule configuration file\(s\) \(1 teardown, 1 hygiene, 0 vendored, 0 tenant\)/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /do not establish executed-rule counts/.test(l)));
});

test('R-C4-13: successful run with paths.scanned → analyzedFiles null; scanned-count limitation', async () => {
  const stdout = doc([], [], { paths: { scanned: ['__ROOT__/src/cmd.ts'] } });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.equal(result.counts?.analyzedFiles, null, 'scanned ≠ analyzed');
  assert.ok((result.limitations ?? []).some((l) => /reported 1 scanned path/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /does not establish successful per-file analysis/.test(l)));
});

// ---------------------------------------------------------------------------
// R-C4-14…17 — structural + relational admission
// ---------------------------------------------------------------------------

test('R-C4-14: entry missing start.line → malformed, never a finding', async () => {
  const malformed = teardownRes({ start: { col: 1 } });
  const stdout = doc([malformed], []);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null);
  assert.equal(analysis.malformed, 1);
  assert.equal(analysis.admitted.length, 0);
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout }],
  });
  assert.deepEqual(result.findings, []);
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /malformed result entrie/.test(l)));
});

test('R-C4-15: non-positive / partial coordinates → malformed, never a finding', async () => {
  const zero = teardownRes({ start: { line: 0, col: 1 } });
  const partial = teardownRes({ start: { line: 3 } });
  const stdout = doc([zero, partial], []);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null);
  assert.equal(analysis.malformed, 2);
  assert.equal(analysis.admitted.length, 0);
});

test('R-C4-16: wrong field types (check_id number, path empty) → malformed', async () => {
  const badId = teardownRes({ check_id: 42 });
  const badPath = teardownRes({ path: '' });
  const stdout = doc([badId, badPath], []);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null);
  assert.equal(analysis.malformed, 2);
  assert.equal(analysis.admitted.length, 0);
});

test('R-C4-17: peek contradictions → restricted-unsupported, never teardown authority', async () => {
  const cases = [
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { hygiene: true, teardownId: 'TD-042', ruleId: 'x', pillar: 'security', severity: 'critical' } } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-999', pillar: 'security', severity: 'critical' } } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-042', pillar: 'security', severity: 'banana' } } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-042', pillar: 'not-a-pillar', severity: 'critical' } } } }),
    // F01/F02: present-but-non-object peek / metadata is a wrong field type —
    // never the external/vendored family (the promotion path).
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: 'garbage' } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: 42 } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: 'garbage' } }),
    // Micro-closure: EXPLICIT null metadata / null peek / array metadata are
    // present-but-invalid — only ABSENT metadata gets the vendored family.
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: null } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: null } } }),
    teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: [] } }),
  ];
  const stdout = doc(cases, []);
  const analysis = analyzeSemgrepOutput(stdout, '/repo', null, { knownTeardowns: new Set(['TD-042']) });
  assert.equal(analysis.admitted.length, 10);
  assert.ok(analysis.admitted.every((item) => item.classification === 'restricted'));
  assert.ok(analysis.admitted.every((item) => item.teardownId === null));
});

test('R-C4-17 provider: restricted entry is retained as advisory with informational/none, no teardown authority', async () => {
  const restricted = teardownRes({
    extra: { severity: 'ERROR', message: 'm', metadata: { peek: { hygiene: true, teardownId: 'TD-042', ruleId: 'x', pillar: 'security', severity: 'critical' } } },
  });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout: doc([restricted], []) }],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.teardownId, null);
  assert.equal(finding.kind, 'hygiene');
  assert.equal(finding.advisory, true);
  assert.equal(finding.message, null, 'no tool/rule prose');
  assert.equal(finding.assessment?.disposition, 'informational');
  assert.equal(finding.assessment?.mode, 'none');
  assert.ok((result.limitations ?? []).some((l) => /unsupported rule metadata/.test(l)));
});

// ---------------------------------------------------------------------------
// R-C4-18 — attribution matrix
// ---------------------------------------------------------------------------

test('R-C4-18: sibling-prefix / dot-escape / out-of-scope / relative paths → unattributable', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-attrib-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const sibling = teardownRes({ path: `${root}-app2/src/cmd.ts` });
    const escape = teardownRes({ path: join(root, 'src', '..', '..', 'outside.ts') });
    const outOfScope = teardownRes({ path: join(root, 'other', 'cmd.ts') });
    const relativePath = teardownRes({ path: 'src/cmd.ts' });
    const stdout = doc([sibling, escape, outOfScope, relativePath], []);
    const plan = planSemgrepInvocation(makeConfig(), makeCtx(root));
    const analysis = analyzeSemgrepOutput(stdout, root, plan);
    assert.equal(analysis.unattributable, 4);
    assert.equal(analysis.admitted.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R-C4-18 positive: in-scope absolute directory submission attributes correctly', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-attrib2-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const stdout = doc([teardownRes({ path: join(root, 'src', 'cmd.ts') })], []);
    const plan = planSemgrepInvocation(makeConfig(), makeCtx(root));
    const analysis = analyzeSemgrepOutput(stdout, root, plan);
    assert.equal(analysis.admitted.length, 1);
    assert.equal(analysis.admitted[0].file, 'src/cmd.ts');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R-C4-19 / 20 — deterministic injected discovery failure + language fallback
// ---------------------------------------------------------------------------

test('R-C4-19: deterministic injected discovery failure is recorded, disclosed and never excluded-by-scope', async () => {
  const { result, calls } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: {
      discoverPeek: () => ({
        files: ['/tmp/fake/ok.yaml'],
        failures: [{ target: 'rules/peek/TD-X', reason: 'rule directory not readable (directory read unsuccessful)' }],
        languageFallbacks: 0,
      }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [{ status: 0, signal: null, stdout: doc([], []) }],
  });
  assert.equal(calls.length, 1, 'usable inputs are still invoked (mixed preparation)');
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /rule-discovery\/preparation failure/.test(l)));
  assert.ok(!(result.limitations ?? []).some((l) => /established absence/i.test(l)));
});

test('R-C4-19 plan-level: failed discovery with NO usable configs → partially-completed, never excluded-by-scope', async () => {
  const { result, calls } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: {
      discoverPeek: () => ({ files: [], failures: [{ target: 'rules/peek', reason: 'rule directory not readable (directory read unsuccessful)' }], languageFallbacks: 0 }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [],
  });
  assert.equal(calls.length, 0, 'no invocation');
  assert.equal(result.status, 'partially-completed', 'discovery failure is never excluded-by-scope');
  assert.deepEqual(result.findings, []);
});

test('R-C4-19 clean: clean empty discovery → excluded-by-scope, never invoked', async () => {
  const { result, calls } = await runSemgrep({
    enabledRules: ['TD-999'],
    create: ['src/cmd.ts'],
    planDeps: { discoverPeek: EMPTY_DISCOVERY, discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [],
  });
  assert.equal(calls.length, 0);
  assert.equal(result.status, 'excluded-by-scope');
});

test('R-C4-20: language fallback used → bounded limitation disclosed', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: {
      discoverPeek: () => ({ files: ['/tmp/fake/rules.yaml'], failures: [], languageFallbacks: 1 }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [{ status: 0, signal: null, stdout: doc([], []) }],
  });
  assert.ok((result.limitations ?? []).some((l) => /language fallback/.test(l)));
});

// ---------------------------------------------------------------------------
// R-C4-21 / 23 — single parse + source-text consistency
// ---------------------------------------------------------------------------

test('R-C4-21: non-JSON stdout → one not-json state, no divergent telemetry (MT37)', async () => {
  const analysis = analyzeSemgrepOutput('not json at all', '/repo', null);
  assert.equal(analysis.output, 'not-json');
  assert.equal(analysis.scannedPaths, null, 'no second-parse telemetry can invent a scanned count');
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout: 'not json at all' }],
  });
  assert.ok(!(result.limitations ?? []).some((l) => /scanned path/.test(l)), 'no spurious "0 scanned paths" disclosure');
});

test('R-C4-23: --no-git-ignore comment carries the corrected claim, never "no hidden omissions"', () => {
  const source = readFileSync(fileURLToPath(new URL('../src/providers/semgrep.mjs', import.meta.url)), 'utf8');
  assert.ok(source.includes('--no-git-ignore'), 'flag present');
  assert.ok(!source.includes('no hidden omissions'), 'overstated claim removed');
  assert.ok(source.includes('establishes successful per-file analysis'), 'captured contract documented');
});

// ---------------------------------------------------------------------------
// R-C4-24 / 25 — synthetic counterexamples (§5.8)
// ---------------------------------------------------------------------------

test('R-C4-24: exit 2 + empty / missing / malformed errors with valid results → always partially-completed, findings retained', async () => {
  const base = { enabledRules: ['TD-042'], planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY } };

  const empty = await runSemgrep({ ...base, responses: [{ status: 2, signal: null, stdout: doc([teardownRes()], []) }] });
  assert.equal(empty.result.status, 'partially-completed');
  assert.equal(empty.result.findings.length, 1);

  const missing = await runSemgrep({ ...base, responses: [{ status: 2, signal: null, stdout: JSON.stringify({ version: '1.189.0', results: [teardownRes()] }) }] });
  assert.equal(missing.result.status, 'partially-completed');
  assert.equal(missing.result.findings.length, 1);
  assert.ok((missing.result.limitations ?? []).some((l) => /errors container missing/.test(l)));

  const malformed = await runSemgrep({ ...base, responses: [{ status: 2, signal: null, stdout: JSON.stringify({ version: '1.189.0', results: [teardownRes()], errors: { bad: true } }) }] });
  assert.equal(malformed.result.status, 'partially-completed');
  assert.equal(malformed.result.findings.length, 1);
  assert.ok((malformed.result.limitations ?? []).some((l) => /errors container non-array/.test(l)));
});

test('R-C4-25: exit 0 + missing errors / malformed results → partially-completed with container disclosures', async () => {
  const base = { enabledRules: ['TD-042'], planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY } };

  const missingErrors = await runSemgrep({ ...base, responses: [{ status: 0, signal: null, stdout: JSON.stringify({ version: '1.189.0', results: [teardownRes()] }) }] });
  assert.equal(missingErrors.result.status, 'partially-completed');
  assert.equal(missingErrors.result.findings.length, 1, 'valid findings retained despite the errors-container blocker');

  const malformedResults = await runSemgrep({ ...base, responses: [{ status: 0, signal: null, stdout: JSON.stringify({ version: '1.189.0', results: { bad: true }, errors: [] }) }] });
  assert.equal(malformedResults.result.status, 'partially-completed');
  assert.deepEqual(malformedResults.result.findings, []);
});

// ---------------------------------------------------------------------------
// R-C4-26a…e — five sensitive-marker channels (G04)
// ---------------------------------------------------------------------------

test('R-C4-26a: marker in analyzer error MESSAGE absent from execution record + serialized report', async () => {
  const stdout = doc([], [errEntry('Rule parse error', { message: `Rule parse error: ${MARKER}` })]);
  const { findings, executions } = await runChainCustom({ stdout, status: 2 });
  const record = JSON.stringify(executions[0]);
  assert.ok(!record.includes(MARKER), 'marker absent from the persisted execution record');
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes(MARKER), 'marker absent from the serialized report');
});

test('R-C4-26b: marker in STDERR absent from execution record + serialized report (MT38)', async () => {
  const { findings, executions } = await runChainCustom({ stdout: doc([], []), stderr: `noise ${MARKER} noise` });
  assert.ok(!JSON.stringify(executions[0]).includes(MARKER), 'stderr marker never leaks into the execution record');
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes(MARKER));
});

test('R-C4-26c: marker in source excerpt (extra.lines) absent from serialized report', async () => {
  const entry = teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-042', pillar: 'security', severity: 'critical' } }, lines: `excerpt ${MARKER}` } });
  const { findings, executions } = await runChainCustom({ stdout: doc([entry], []) });
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes(MARKER), 'source excerpts never persisted');
});

test('R-C4-26d: marker in metavariable values absent from serialized report', async () => {
  const entry = teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-042', pillar: 'security', severity: 'critical' } }, metavars: { $X: `value ${MARKER}` } } });
  const { findings, executions } = await runChainCustom({ stdout: doc([entry], []) });
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes(MARKER), 'metavariable values never persisted');
});

test('R-C4-26e: marker in unrecognized tooling metadata values absent from serialized report', async () => {
  const entry = teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-042', pillar: 'security', severity: 'critical' }, weirdKey: `value ${MARKER}` } } });
  const { findings, executions } = await runChainCustom({ stdout: doc([entry], []) });
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes(MARKER), 'unvalidated metadata values never persisted');
});

// ---------------------------------------------------------------------------
// R-C4-27 / 28 — discovery failures after invocation + non-execution precedence (G02)
// ---------------------------------------------------------------------------

test('R-C4-27: mixed preparation failure + valid targets + exit 0 + valid results → retained, partially-completed, limitation preserved', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    create: ['src/cmd.ts'],
    planDeps: {
      discoverPeek: () => ({
        files: ['/tmp/fake/ok.yaml'],
        failures: [{ target: 'rules/peek/TD-X', reason: 'rule directory not readable (directory read unsuccessful)' }],
        languageFallbacks: 0,
      }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [{ status: 0, signal: null, stdout: doc([teardownRes()], []) }],
  });
  assert.equal(result.status, 'partially-completed', 'recorded failures remain blockers after invocation');
  assert.equal(result.findings.length, 1, 'valid findings retained');
  assert.equal(result.findings[0].teardownId, 'TD-042');
  assert.equal(result.completeness, 'partial');
  assert.ok((result.limitations ?? []).some((l) => /rule-discovery\/preparation failure/.test(l)), 'the preparation limitation is preserved');
});

test('R-C4-28: discovery failure + EMPTY requested targets → excluded-by-scope, failure disclosure SURVIVES', async () => {
  const { result, calls } = await runSemgrep({
    enabledRules: ['TD-042'],
    targets: [],
    planDeps: {
      discoverPeek: () => ({ files: ['/tmp/fake/ok.yaml'], failures: [{ target: 'rules/peek/TD-X', reason: 'rule directory not readable (directory read unsuccessful)' }], languageFallbacks: 0 }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [],
  });
  assert.equal(calls.length, 0);
  assert.equal(result.status, 'excluded-by-scope', 'the non-execution branch decides the status');
  assert.ok((result.limitations ?? []).some((l) => /rule-discovery\/preparation failure/.test(l)), 'independent failure disclosure survives on the execution record');
});

// ---------------------------------------------------------------------------
// R-C4-29 / 30 — production-chain authority (G03)
// ---------------------------------------------------------------------------

test('R-C4-29: restricted entry whose fields could satisfy promotion/enrichment NEVER acquires authority through the full production chain', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-chain1-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const vendoredFile = '/tmp/fake/rules/vendored/php/lang/security/injection/tainted-exec.yaml';
    const restricted = {
      check_id: 'tmp.fake.rules.vendored.php.lang.security.injection.tainted-exec',
      path: '__ROOT__/src/cmd.ts',
      start: { line: 3, col: 1 },
      extra: {
        severity: 'ERROR',
        message: 'm',
        metadata: {
          peek: {
            hygiene: true,
            teardownId: 'TD-042', // contradiction — would otherwise be a valid teardown id
            ruleId: 'tainted-exec',
            pillar: 'security',
            severity: 'critical',
          },
        },
      },
    };
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async (_c, args, opts) => {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        return { status: 0, signal: null, stdout: doc([restricted], []).replaceAll('__ROOT__', root) };
      },
      planDeps: {
        discoverPeek: EMPTY_DISCOVERY,
        discoverHygiene: EMPTY_DISCOVERY,
        discoverVendored: () => ({ files: [vendoredFile], failures: [], languageFallbacks: 0 }),
      },
    });
    const ctx = makeCtx(root);
    const config = makeConfig({ enabledRules: ['TD-042'], languages: ['php'] });
    const { findings, executions } = await runProviders([provider], config, ctx);
    assert.equal(findings.length, 1, 'restricted observation retained');
    assert.equal(findings[0].teardownId, null, 'never promoted');
    assert.equal(findings[0].kind, 'hygiene');
    assert.equal(findings[0].advisory, true);

    const { codeFindings, scores, serialized, markdown } = await productionChain(findings, executions);
    assert.equal(codeFindings.length, 0, 'never scoring-eligible');
    assert.equal(scores.total, 0, 'no scoring authority');
    assert.ok(!serialized.includes('TD-042'), 'teardown authority never appears in the persisted report');
    assert.ok(!markdown.includes('**Fix:**'), 'never fix authority');
    assert.ok(markdown.includes('No action'), 'advisory remediation mode');
    const readFinding = findings[0].assessment;
    assert.equal(readFinding?.disposition, 'informational');
    assert.equal(readFinding?.mode, 'none');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R-C4-30: properly admitted legitimate findings retain authorized downstream behavior through the full production chain', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-chain2-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const vendoredFile = '/tmp/fake/rules/vendored/php/lang/security/injection/tainted-exec.yaml';
    const promoted = {
      check_id: 'tmp.fake.rules.vendored.php.lang.security.injection.tainted-exec',
      path: '__ROOT__/src/cmd.ts',
      start: { line: 3, col: 1 },
      extra: { severity: 'ERROR', message: 'tainted exec' },
    };
    /** @type {Array<{ args: string[]; cwd: string }>} */
    const calls = [];
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async (_c, args, opts) => {
        calls.push({ args: [...args], cwd: opts?.cwd ?? '' });
        return {
          status: 0,
          signal: null,
          stdout: doc([teardownRes({ path: '__ROOT__/src/cmd.ts' }), promoted], []).replaceAll('__ROOT__', root),
        };
      },
      planDeps: {
        discoverPeek: EMPTY_DISCOVERY,
        discoverHygiene: EMPTY_DISCOVERY,
        discoverVendored: () => ({ files: [vendoredFile], failures: [], languageFallbacks: 0 }),
      },
    });
    const ctx = makeCtx(root);
    const config = makeConfig({ enabledRules: ['TD-042'], languages: ['php'] });
    const { findings, executions } = await runProviders([provider], config, ctx);
    assert.equal(findings.length, 2);
    const peekTd = findings.find((f) => (f.source.ruleId ?? '').includes('TD-042'));
    const promotedF = findings.find((f) => (f.source.ruleId ?? '').includes('tainted-exec'));
    assert.ok(peekTd && peekTd.kind === 'teardown' && peekTd.teardownId === 'TD-042' && peekTd.advisory === false);
    assert.ok(promotedF, 'vendored taint promotion applied');
    assert.equal(promotedF.kind, 'teardown');
    assert.equal(promotedF.teardownId, 'TD-042');
    assert.equal(promotedF.advisory, false);

    const { codeFindings, scores, markdown } = await productionChain(findings, executions);
    assert.equal(codeFindings.length, 2, 'both legitimately scored');
    assert.ok(scores.total > 0, 'scoring authority intact');
    // Stage 1B §4.2: pattern-matched findings keep their admission and score
    // but their authoritative downstream action is investigation — a fix
    // directive without defect confirmation would be an authority failure.
    assert.ok(markdown.includes('**Investigate:**'), 'investigation authority intact for legitimate pattern matches');
    assert.ok(!markdown.includes('**Fix:**'), 'no mandatory fix authority without defect confirmation');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R-C4-31 — partition reconciliation (G05/H01)
// ---------------------------------------------------------------------------

test('R-C4-31: concrete mixed population reconciles all four corrected C1 predicate calls via actual per-index assignment', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-part-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');

    const authorized = teardownRes({ path: join(root, 'src', 'cmd.ts') });
    const restricted = teardownRes({
      path: join(root, 'src', 'cmd.ts'),
      extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-999', pillar: 'security', severity: 'critical' } } },
    });
    const policyExcludedEntry = teardownRes({ path: join(root, 'src', 'node_modules', 'a.js') });
    const unattributable = teardownRes({ path: `${root}-app2/src/outside.ts` });
    const malformed = teardownRes({ start: { col: 1 } });

    const stdout = doc(
      [authorized, restricted, policyExcludedEntry, unattributable, malformed],
      [errEntry('Rule parse error'), errEntry('WeirdThing'), 'not-an-object'],
    );
    const plan = planSemgrepInvocation(makeConfig(), makeCtx(root));
    const analysis = analyzeSemgrepOutput(stdout, root, plan, { knownTeardowns: new Set(['TD-042']) });

    // Actual population assignment (per-index, stage by stage).
    assert.equal(analysis.resultsEntries, 5);
    assert.equal(analysis.malformed, 1, 'stage A: structural malformed');
    assert.equal(analysis.unattributable, 1, 'stage B: attribution failure');
    assert.equal(analysis.admitted.length, 3, 'attributed population');
    assert.equal(analysis.admitted.filter((item) => item.classification === 'teardown').length, 2, 'two authorized teardowns (incl. the later policy-excluded entry — exclusion is stage C)');
    assert.equal(analysis.admitted.filter((item) => item.classification === 'restricted').length, 1, 'one restricted');
    assert.equal(analysis.errorsEntries, 3);
    assert.equal(analysis.tooling, 1, 'errors admission: recognized tooling');
    assert.equal(analysis.unsupportedTooling, 1, 'errors admission: unsupported tooling in the tooling component');
    assert.equal(analysis.malformedErrors, 1);

    // Stage C: deliberate policy exclusion on the REAL production predicate.
    let policyExcluded = 0;
    let retainedRestricted = 0;
    for (const item of analysis.admitted) {
      if (isIgnoredDir(item.file)) {
        policyExcluded += 1;
        continue;
      }
      if (item.classification === 'restricted') retainedRestricted += 1;
    }
    assert.equal(policyExcluded, 1, 'the node_modules entry is a deliberate policy exclusion');
    const attributed = analysis.admitted.length; // 3
    const retained = attributed - policyExcluded; // 2
    assert.equal(retained, 2, 'retained = authorized + restrictedUnsupported = 1 + 1');
    assert.equal(retainedRestricted, 1);

    const partitions = reconcileSemgrepPartitions({
      resultsEntries: analysis.resultsEntries, // 5
      attributed, // 3
      unattributable: analysis.unattributable, // 1
      malformed: analysis.malformed, // 1
      retained, // 2
      policyExcluded, // 1
      errorsEntries: analysis.errorsEntries, // 3
      tooling: analysis.tooling, // 1
      unsupportedTooling: analysis.unsupportedTooling, // 1
      malformedErrors: analysis.malformedErrors, // 1
    });
    // Equations: 5 = 3 + 1 + 1; 3 = 2 + 1; 2 = 1 + 1; 3 = 1 + 1 + 1.
    assert.equal(partitions.resultsAdmission, true, '{raw: 5, validApplication: 4, tooling: 0, malformed: 1}');
    assert.equal(partitions.resultsRetention, true, '{validApplication: 4, retained: 2, excluded: 2}');
    assert.equal(partitions.errorsAdmission, true, '{raw: 3, validApplication: 0, tooling: 2, malformed: 1}');
    assert.equal(partitions.errorsRetention, true, '{validApplication: 0, retained: 0, excluded: 0}');
    assert.equal(partitions.reconciled, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R-C4-32 — isolated restricted-unsupported completeness (H02)
// ---------------------------------------------------------------------------

test('R-C4-32: isolated restricted result → partially-completed, partial, retained, no scoring/fix authority', async () => {
  const restricted = teardownRes({
    extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-999', pillar: 'security', severity: 'critical' } } },
  });
  const { result, provider, config, ctx } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout: doc([restricted], []) }],
  });
  assert.equal(result.status, 'partially-completed', 'exit 0 with a restricted result never completes');
  assert.equal(result.completeness, 'partial', 'restrictedUnsupported > 0 establishes partial');
  assert.equal(result.findings.length, 1, 'restricted observation retained');
  assert.equal(result.findings[0].advisory, true);
  assert.equal(result.findings[0].teardownId, null);

  const { executions } = await runProviders([provider], config, ctx);
  const { codeFindings, scores, markdown } = await productionChain(result.findings, executions);
  assert.equal(codeFindings.length, 0, 'no scoring eligibility');
  assert.equal(scores.total, 0);
  assert.ok(!markdown.includes('**Fix:**'), 'no fix authority');
});

test('R-C4-32 negative control: properly admitted finding under identical conditions → completed-with-findings, unknown', async () => {
  const { findings, executions } = await runChain(doc([teardownRes()], []));
  assert.equal(findings.length, 1);
  assert.equal(executions[0]?.status, 'completed-with-findings');
  assert.equal(executions[0]?.completeness, 'unknown');
});

// ---------------------------------------------------------------------------
// Simultaneous-limitation fixture (F07)
// ---------------------------------------------------------------------------

test('simultaneous limitations: tooling + unattributable + target failure + restricted in ONE population → partial, all disclosed', async () => {
  const restricted = teardownRes({
    path: '__ROOT__/src/cmd.ts',
    extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-999', pillar: 'security', severity: 'critical' } } },
  });
  const relativeUnattributable = teardownRes({ path: 'relative/path.ts' });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    targets: ['src', 'missing-target'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [
      {
        status: 2,
        signal: null,
        stdout: doc([restricted, relativeUnattributable], [errEntry('Rule parse error', { rule_id: 'bad', message: 'Rule parse error: p' })]),
      },
    ],
  });
  assert.equal(result.status, 'partially-completed');
  assert.equal(result.completeness, 'partial');
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /tooling diagnostic entrie/.test(l)), 'tooling limitation present');
  assert.ok(limitations.some((l) => /could not be attributed/.test(l)), 'attribution limitation present');
  assert.ok(limitations.some((l) => /target-inspection failure/.test(l)), 'target-failure limitation present');
  assert.ok(limitations.some((l) => /exited 2/.test(l)), 'exit-class limitation present');
  assert.ok(limitations.some((l) => /unsupported rule metadata/.test(l)), 'restricted limitation present');
  assert.equal(result.findings.length, 1, 'the restricted advisory is retained; the unattributable entry is not');
  assert.equal(result.findings[0].advisory, true);
});

// ---------------------------------------------------------------------------
// Plan-level contract fixtures
// ---------------------------------------------------------------------------

test('plan: requestedTargets empty with recorded failures keeps excluded-by-scope AND the failure disclosure', async () => {
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    targets: [],
    planDeps: {
      discoverPeek: () => ({ files: ['/tmp/fake/rules.yaml'], failures: [{ target: 'x', reason: 'rule directory not readable (directory read unsuccessful)' }], languageFallbacks: 0 }),
      discoverHygiene: EMPTY_DISCOVERY,
      discoverVendored: EMPTY_DISCOVERY,
    },
    responses: [],
  });
  assert.equal(result.status, 'excluded-by-scope');
  assert.ok((result.limitations ?? []).some((l) => /rule-discovery\/preparation failure/.test(l)));
});

test('plan: overlapping targets deduplicate before submission', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-dup-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    const plan = planSemgrepInvocation(makeConfig(), makeCtx(root, { targets: ['src', 'src'] }));
    assert.equal(plan.submittedTargets.length, 1);
    assert.equal(plan.deduplicated, 1);
    assert.equal(plan.targetFailures.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('identity: declared version bounded; unknown otherwise', () => {
  const good = analyzeSemgrepOutput(JSON.stringify({ version: '1.189.0', results: [], errors: [] }), '/repo', null);
  assert.equal(good.declaredVersion, '1.189.0');
  const bad = analyzeSemgrepOutput(JSON.stringify({ version: '1.189.0 && rm -rf /', results: [], errors: [] }), '/repo', null);
  assert.equal(bad.declaredVersion, null);
});

// ---------------------------------------------------------------------------
// Closure-package regressions: F01/F02, F04, F05, F06, S01, F07
// ---------------------------------------------------------------------------

test('F01/F02: present-but-non-object peek metadata never reaches the vendored promotion path', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-f01-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'cmd.ts'), 'x\n', 'utf8');
    const vendoredFile = '/tmp/fake/rules/vendored/php/lang/security/injection/tainted-exec.yaml';
    const entry = {
      check_id: 'tmp.fake.rules.vendored.php.lang.security.injection.tainted-exec',
      path: '__ROOT__/src/cmd.ts',
      start: { line: 3, col: 1 },
      extra: { severity: 'ERROR', message: 'm', metadata: { peek: 'garbage' } },
    };
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async () => ({ status: 0, signal: null, stdout: doc([entry], []).replaceAll('__ROOT__', root) }),
      planDeps: {
        discoverPeek: EMPTY_DISCOVERY,
        discoverHygiene: EMPTY_DISCOVERY,
        discoverVendored: () => ({ files: [vendoredFile], failures: [], languageFallbacks: 0 }),
      },
    });
    const ctx = makeCtx(root);
    const config = makeConfig({ enabledRules: ['TD-042'], languages: ['php'] });
    const { findings, executions } = await runProviders([provider], config, ctx);
    assert.equal(findings.length, 1, 'retained as restricted');
    assert.equal(findings[0].teardownId, null, 'never promoted');
    assert.equal(findings[0].advisory, true);
    const { codeFindings, scores, serialized, markdown } = await productionChain(findings, executions);
    assert.equal(codeFindings.length, 0);
    assert.equal(scores.total, 0);
    assert.ok(!serialized.includes('TD-042'), 'no teardown authority in the persisted report');
    assert.ok(!markdown.includes('**Fix:**'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('F04: status/completeness consistency — partial completeness never coexists with a completed declaration', async () => {
  const scenarios = [
    { name: 'exit2+errors', stdout: doc([teardownRes()], [errEntry('Rule parse error')]), status: 2 },
    { name: 'exit2+empty-errors', stdout: doc([teardownRes()], []), status: 2 },
    { name: 'clean', stdout: doc([teardownRes()], []), status: 0 },
    {
      name: 'restricted',
      stdout: doc([teardownRes({ extra: { severity: 'ERROR', message: 'm', metadata: { peek: { teardownId: 'TD-999', pillar: 'security', severity: 'critical' } } } })], []),
      status: 0,
    },
    { name: 'not-json', stdout: 'garbage{', status: 0 },
    { name: 'results-missing', stdout: JSON.stringify({ version: '1.189.0', errors: [] }), status: 0 },
  ];
  for (const scenario of scenarios) {
    const { result } = await runSemgrep({
      enabledRules: ['TD-042'],
      planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
      responses: [{ status: scenario.status, signal: null, stdout: scenario.stdout }],
    });
    assert.ok(
      result.status === 'partially-completed' || result.completeness !== 'partial',
      `${scenario.name}: partial completeness never coexists with a completed declaration`,
    );
  }
});

test('F05: optional end/offset are never read, never persisted and never gate admission', async () => {
  const weirdEnd = teardownRes({ end: 'not-an-object', start: { line: 3, col: 1, offset: 7 } });
  const validEnd = teardownRes({ end: { line: 4, col: 9, offset: 999 }, start: { line: 3, col: 1, offset: 7 } });
  const { findings, executions } = await runChainCustom({ stdout: doc([weirdEnd, validEnd], []) });
  assert.equal(findings.length, 2, 'end/offset shapes never gate admission — start coordinates alone admit');
  assert.ok(findings.every((f) => f.line === 3 && f.column === 1));
  assert.ok(!JSON.stringify(findings).includes('"end"'), 'end never persisted');
  assert.ok(!JSON.stringify(findings).includes('"offset"'), 'offset never persisted');
  const { serialized } = await productionChain(findings, executions);
  assert.ok(!serialized.includes('"end"'), 'end absent from the serialized report');
  assert.ok(!serialized.includes('"offset"'), 'offset absent from the serialized report');
});

test('F06: title and fixSummary representation bounds are enforced and disclosed', async () => {
  const longTitle = 'T'.repeat(500);
  const longFix = 'F'.repeat(1500);
  const tailMarker = `${MARKER}-TAIL`;
  const entry = teardownRes({
    extra: {
      severity: 'ERROR',
      message: 'm',
      metadata: {
        peek: {
          teardownId: 'TD-042',
          pillar: 'security',
          severity: 'critical',
          title: `${longTitle}${tailMarker}`,
          fixSummary: `${longFix}${tailMarker}`,
        },
      },
    },
  });
  const { result } = await runSemgrep({
    enabledRules: ['TD-042'],
    planDeps: { discoverPeek: fakePeekDiscovery('/tmp/fake/rules.yaml'), discoverHygiene: EMPTY_DISCOVERY, discoverVendored: EMPTY_DISCOVERY },
    responses: [{ status: 0, signal: null, stdout: doc([entry], []) }],
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].title.length, 300, 'title bounded to 300');
  assert.equal(result.findings[0].fixSummary?.length, 1000, 'fixSummary bounded to 1000');
  assert.ok(!result.findings[0].title.includes(tailMarker), 'content beyond the bound is never persisted');
  assert.ok(!result.findings[0].fixSummary?.includes(tailMarker));
  const limitations = result.limitations ?? [];
  assert.ok(limitations.some((l) => /finding title\(s\) bounded to 300/.test(l)), 'title bound disclosed');
  assert.ok(limitations.some((l) => /fix summary\(ies\) bounded to 1000/.test(l)), 'fix-summary bound disclosed');
});

test('F07 (MC01-corrected): TD-008 materialization failure withholds — the generic TS variant is never retained', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-f07-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.ts'), 'x\n', 'utf8');
    const config = makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'], ruleParams: { tenantColumn: 'organizationId' } });
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const plan = planSemgrepInvocation(
      config,
      makeCtx(root, { noteNotVerifiable: (teardownId, _title, guidance) => notes.push({ teardownId, guidance }) }),
      {
        materializeTenant: () => {
          throw new Error('materialization failure (injected)');
        },
      },
    );
    assert.ok(
      plan.failed.some((f) => /materialization failed — TD-008 tenant analysis withheld/.test(f.reason)),
      'failure recorded with the withholding diagnostic (failure accounting preserved)',
    );
    assert.ok(
      !plan.discovered.peek.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
      'the generic TS variant is removed — a failed materialization must not authorize a generic premise (MC01)',
    );
    assert.equal(plan.discovered.tenant.length, 0, 'no materialized tenant rule');
    assert.ok(
      !plan.configFiles.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
      'the generic variant is not submitted',
    );
    assert.ok(
      plan.configFiles.some((file) => file.abs.endsWith(join('TD-016', 'typescript.yaml'))),
      'unrelated rule configurations preserved',
    );
    assert.equal(notes.length, 1, 'visible withholding recorded through the not-verifiable mechanism');
    assert.equal(notes[0].teardownId, 'TD-008');
    assert.ok(/withheld/.test(notes[0].guidance), 'withholding stated — never clean');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('F07 provider (MC01-corrected): materialization failure → partially-completed, generic variant withheld', async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s-f07p-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.ts'), 'x\n', 'utf8');
    /** @type {string[][]} */
    const submitted = [];
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async (_c, args) => {
        submitted.push([...args]);
        return { status: 0, signal: null, stdout: doc([], []) };
      },
      planDeps: {
        materializeTenant: () => {
          throw new Error('materialization failure (injected)');
        },
      },
    });
    const ctx = makeCtx(root, { noteNotVerifiable: (teardownId, _title, guidance) => notes.push({ teardownId, guidance }) });
    const config = makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'], ruleParams: { tenantColumn: 'organizationId' } });
    const result = /** @type {SemgrepResultRecord} */ (/** @type {unknown} */ (await provider.run(config, ctx)));
    assert.equal(submitted.length, 1, 'invocation proceeds with the remaining rule set');
    assert.ok(
      !submitted[0].some((arg) => arg.endsWith(join('TD-008', 'typescript.yaml'))),
      'the generic TS variant is NOT submitted (MC01)',
    );
    assert.equal(result.status, 'partially-completed', 'recorded materialization failure remains a blocker');
    assert.ok((result.limitations ?? []).some((l) => /rule-discovery\/preparation failure/.test(l)));
    assert.equal(notes.length, 1, 'withholding surfaced through the note channel');
    assert.ok(/withheld/.test(notes[0].guidance), 'withheld — not presented as clean');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
