// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B3 contract fixtures — OSV-Scanner and Trivy-C
 * execution-integrity adoption. Deterministic injected runners for defensive
 * conditions; real-analyzer production-chain coverage lives in
 * `tests/wp1c-c5b3-production.test.mjs`.
 *
 * Binding decisions exercised here: osv exit-1 findings compatibility,
 * declared-failure exits 127/128 (empty stdout), B3-F01 strict severity
 * validation, B3-F03 typed non-execution + no-manufactured-coverage, B3-F05
 * nested-population disclosure, trivy zero-exit-only contract, B3-F04
 * metadata recognition, B3-F02 numeric coordinates, B3-F06 no fabricated
 * severity/identity authority + MC01 usable-evidence statuses.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { createOsvProvider, analyzeOsvOutput } from '../src/providers/osv.mjs';
import { createTrivyProvider, analyzeTrivyOutput } from '../src/providers/trivy.mjs';

void analyzeTrivyOutput;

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
 * Scripted-runner harness shared by both B3 providers.
 * @param {{ provider: 'osv' | 'trivy'; responses: Array<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probe?: { status?: number | null; stdout?: string; signal?: string | null } | null; targets?: string[]; create?: string[]; createContent?: Record<string, string>; apply: (deps: { attemptRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }) => import('../src/types.mjs').Provider }} params
 */
async function runProviderHarness({ responses, probe = { status: 0, stdout: '', signal: null }, targets = ['src'], create = [], createContent = {}, apply }) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b3-'));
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
      if (args[0] === '--version') {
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
    const result = /** @type {ProviderResult} */ (await created.run(makeConfig(['typescript']), ctx));
    return { root, calls, result };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string> }} p */
function runOsv(p) {
  return runProviderHarness({ provider: 'osv', apply: (deps) => createOsvProvider(deps), ...p });
}
/** @param {{ responses: any[]; probe?: any; targets?: string[]; create?: string[]; createContent?: Record<string, string> }} p */
function runTrivy(p) {
  return runProviderHarness({ provider: 'trivy', apply: (deps) => createTrivyProvider(deps), ...p });
}

/** osv payload builder. @param {Array<Record<string, unknown>>} results */
function osvDoc(results) {
  return JSON.stringify({ results: results.map((r) => ({ source: { path: r.path, type: 'lockfile' }, packages: r.packages ?? [] })) });
}

/** One osv package with a valid advisory group. @param {Record<string, unknown>} [overrides] */
function osvPkg(overrides = {}) {
  return {
    package: { name: 'django', version: '3.0.0', ecosystem: 'PyPI', purl: 'pkg:pypi/django@3.0.0' },
    groups: [{ ids: ['PYSEC-2020-31', 'GHSA-wpjr-j57x-wxfw'], aliases: ['CVE-2020-13254'], max_severity: '8.2' }],
    vulnerabilities: [],
    ...overrides,
  };
}

/** trivy report builder. @param {{ artifactName?: string; results?: any[] | null }} p */
function trivyDoc({ artifactName = '__ROOT__', results = null }) {
  const doc = {
    SchemaVersion: 2,
    Trivy: { Version: '0.76.2' },
    ReportID: 'report-1',
    CreatedAt: '',
    ArtifactName: artifactName,
    ArtifactType: 'filesystem',
  };
  if (results !== null) Object.assign(doc, { Results: results });
  return JSON.stringify(doc);
}

/** One trivy vulnerability. @param {Record<string, unknown>} [overrides] */
function trivyVuln(overrides = {}) {
  return {
    VulnerabilityID: 'CVE-2019-19844',
    PkgName: 'django',
    InstalledVersion: '3.0.0',
    FixedVersion: '1.11.27, 2.2.9, 3.0.1',
    Severity: 'CRITICAL',
    Title: 'Django account takeover',
    Description: 'Crafted email address allows account takeover.',
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// OSV-Scanner
// ---------------------------------------------------------------------------

test('MT93 (B3): osv findings-bearing exit 1 with a JSON payload is a NORMAL outcome', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\nosv-scalibr version: 0.5.3\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 1, signal: null, stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg()] }]) }],
  });
  assert.equal(result.status, undefined, 'normal findings outcome');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.kind, 'dependency');
  assert.equal(result.findings?.[0]?.dependency?.package, 'django');
  assert.equal(result.findings?.[0]?.severity, 'high', '8.2 CVSS numeric-string bucketed high (B3-F01)');
  assert.equal(result.effectiveIdentity?.version, '2.7.1');
});

test('I4-02: a submitted uv.lock result is admitted with its PyPI ecosystem (Zulip demonstration)', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.py', 'uv.lock'],
    createContent: { 'uv.lock': 'version = 1\n' },
    responses: [{ status: 1, signal: null, stdout: osvDoc([{ path: '__ROOT__/uv.lock', packages: [osvPkg()] }]) }],
  });
  assert.equal(result.status, undefined, 'normal findings outcome');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.dependency?.package, 'django');
  assert.equal(result.findings?.[0]?.dependency?.ecosystem, 'PyPI', 'uv.lock ecosystem attribution preserved');
  assert.equal(result.findings?.[0]?.file, 'uv.lock', 'attributed to the submitted uv.lock');
  // The pre-correction defect shape: the analyzer's uv.lock result is
  // EXCLUDED when the lockfile is not part of the submitted scan set —
  // never manufactured into findings (gate unchanged, participation fixed).
  const outOfScope = analyzeOsvOutput(
    osvDoc([{ path: '/repo/uv.lock', packages: [osvPkg()] }]),
    '/repo',
    ['/repo/src'],
  );
  assert.equal(outOfScope.retainedResults, 0, 'unsubmitted uv.lock result is excluded by the attribution gate');
  assert.equal(outOfScope.outOfScope, 1, 'exclusion disclosed, never fabricated');
});

test('B3 osv: clean exit 0 with an empty results array is a clean recognized outcome', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 0, signal: null, stdout: osvDoc([]) }],
  });
  assert.equal(result.status, undefined);
  assert.equal(result.findings?.length, 0);
});

test('MT94 (B3): osv exit 0 with EMPTY stdout is a DECLARED failure — never clean, never findings', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 0, signal: null, stdout: '' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
});

test('B3 osv: exit 127 (resolve failure) with empty stdout is a DECLARED failure', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 127, signal: null, stdout: '', stderr: 'failed to resolve path: stat …' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /invocation failed/.test(l)));
});

test('B3-F03 osv: no targets and no lockfiles is a TYPED non-execution — never manufactured coverage', async () => {
  const { result } = await runOsv({
    targets: [],
    responses: [],
    probe: null,
  });
  assert.equal(result.status, 'excluded-by-scope');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.reason ?? '').includes('no dependency lockfiles'));
});

test('MT107 (B3-R04/B3-MC02): unestablished applicable-input coverage is never an ordinary clean completion', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js'],
    responses: [{ status: 0, signal: null, stdout: osvDoc([]) }],
  });
  assert.equal(result.status, 'partially-completed', 'unestablished coverage is disclosed, never silently clean and never claimed as analyzer-reported absence');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /coverage unestablished/.test(l)));
  assert.ok(!(result.limitations ?? []).some((l) => /no package sources found/.test(l)), 'analyzer observation never fabricated');
});

test('B3-MC02 osv: OBSERVED absence (analyzer-reported) establishes not-applicable', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js'],
    responses: [{ status: 0, signal: null, stdout: osvDoc([]), stderr: 'Scanning dir …\nNo package sources found' }],
  });
  assert.equal(result.status, 'not-applicable');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.reason ?? '').includes('reported no package sources'));
  assert.ok((result.limitations ?? []).some((l) => /observed no package sources/.test(l)));
});

test('B3-R04 osv: exit 1 with no admitted findings never establishes clean evidence', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 1, signal: null, stdout: osvDoc([]) }],
  });
  assert.equal(result.status, 'failed');
  assert.ok((result.limitations ?? []).some((l) => /exited 1 .* no admitted findings/.test(l)));
});

test('MT95 (B3): osv packages never fabricate an unknown identity', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg({ package: { version: '3.0.0', ecosystem: 'PyPI' } })] }]),
    }],
  });
  assert.equal(result.findings?.length, 0, 'a package without a validated name is never an unknown finding');
  assert.ok((result.limitations ?? []).some((l) => /without a validated identity/.test(l)));
});

test('MT96 (B3): osv attribution requires containment + submission membership', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([
        { path: '/elsewhere/requirements.txt', packages: [osvPkg()] },
        { path: '__ROOT__/other/requirements.txt', packages: [osvPkg()] },
      ]),
    }],
  });
  assert.equal(result.findings?.length, 0, 'neither out-of-repo nor out-of-submission results are admitted');
  assert.equal(result.status, 'failed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
  assert.ok((result.limitations ?? []).some((l) => /outside the submitted scan set/.test(l)));
});

test('MT97 (B3-F01): osv max_severity requires strict numeric-string/[0,10] validation', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg({ groups: [{ ids: ['PYSEC-X'], max_severity: '99' }] })] }]),
    }],
  });
  assert.equal(result.findings?.[0]?.severity, 'medium', 'invalid severity observation ignored — default retained');
  assert.ok((result.limitations ?? []).some((l) => /max_severity observation/.test(l)));
});

test('B3-F05 osv: nested malformed advisory populations are disclosed, never concealed', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{
        path: '__ROOT__/requirements.txt',
        packages: [osvPkg({ groups: [{ ids: ['PYSEC-X'], max_severity: '8.2' }, 42] })],
      }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'the valid advisory still admitted');
  assert.ok((result.limitations ?? []).some((l) => /malformed advisory\/vulnerability entrie/.test(l)));
});

test('MT104 (B3-R01): osv non-array nested populations are malformed presence, never silent absence', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg({ groups: 42, vulnerabilities: [{ id: 'PYSEC-X', aliases: ['CVE-X'] }] })] }]),
    }],
  });
  assert.equal(result.findings?.length, 1, 'the valid vulnerability population still admitted');
  assert.equal(result.status, 'partially-completed');
  assert.ok((result.limitations ?? []).some((l) => /malformed advisory\/vulnerability entrie/.test(l)));
});

test('MT108 (B3-R03): osv structured identity components are never String()-coerced', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg({ package: { name: 'django', version: { nested: true }, ecosystem: 'PyPI' } })] }]),
    }],
  });
  assert.equal(result.findings?.[0]?.dependency?.version, null, 'structured version stays unresolved, never coerced');
  assert.ok((result.limitations ?? []).some((l) => /dependency identity component/.test(l)));
});

test('MT110 (B3-R05): a primary-identifier count is never presented as an advisory-group count', async () => {
  const { result } = await runOsv({
    probe: { status: 0, stdout: 'osv-scanner version: 2.7.1\n', signal: null },
    create: ['src/a.js', 'requirements.txt'],
    createContent: { 'requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: osvDoc([{ path: '__ROOT__/requirements.txt', packages: [osvPkg()] }]),
    }],
  });
  assert.match(result.findings?.[0]?.message ?? '', /primary identifier\(s\)/);
  assert.ok(!/advisory group/.test(result.findings?.[0]?.message ?? ''), 'misleading advisory-group wording closed');
});

// ---------------------------------------------------------------------------
// Trivy
// ---------------------------------------------------------------------------

test('B3 trivy: findings-bearing exit 0 with a JSON report is a NORMAL outcome', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\nVulnerability DB:\n  Version: 2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Class: 'lang-pkgs', Type: 'pip', Vulnerabilities: [trivyVuln()] }] }),
    }],
  });
  assert.equal(result.status, undefined, 'normal findings outcome');
  assert.equal(result.findings?.length, 1);
  assert.equal(result.findings?.[0]?.kind, 'dependency');
  assert.equal(result.findings?.[0]?.severity, 'critical');
  assert.equal(result.effectiveIdentity?.version, '0.76.2');
});

test('MT98 (B3): trivy ONLY the zero-exit contract is accepted — exit 1 admits NO payload', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 1,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [trivyVuln()] }] }),
    }],
  });
  assert.equal(result.status, 'failed', 'exit 1 = FATAL — otherwise-valid payload is not admitted');
  assert.equal(result.findings?.length, 0);
});

test('B3 trivy: FATAL exit 1 with EMPTY stdout is a DECLARED failure', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 1, signal: null, stdout: '', stderr: 'FATAL Fatal error …' }],
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.findings?.length, 0);
});

test('B3-F04 trivy: a clean report WITHOUT Results is recognized via report metadata', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 0, signal: null, stdout: trivyDoc({ results: null }) }],
  });
  assert.equal(result.status, undefined, 'recognized clean report');
  assert.equal(result.findings?.length, 0);
});

test('MT99 (B3-F04): trivy ArtifactName must be the ACTUAL submitted scan root — a descendant never establishes recognition', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 0, signal: null, stdout: trivyDoc({ artifactName: '__ROOT__/src', results: null }) }],
  });
  assert.equal(result.status, 'failed', 'mismatched metadata never establishes clean evidence');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /mismatched payload/.test(l)));
});

test('MT106 (B3-R02/B3-MC01): only the supported trivy SchemaVersion establishes recognition', async () => {
  const base = {
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
  };
  const doc = (/** @type {unknown} */ schemaVersion) => JSON.stringify({ SchemaVersion: schemaVersion, Trivy: { Version: '0.76.2' }, ReportID: 'r', CreatedAt: '', ArtifactName: '__ROOT__', ArtifactType: 'filesystem' });
  const nonNumeric = await runTrivy({ ...base, responses: [{ status: 0, signal: null, stdout: doc('2') }] });
  assert.equal(nonNumeric.result.status, 'failed', 'a non-numeric SchemaVersion never establishes recognition');
  const unsupported = await runTrivy({ ...base, responses: [{ status: 0, signal: null, stdout: doc(3) }] });
  assert.equal(unsupported.result.status, 'failed', 'an unsupported integer version never establishes clean evidence');
  assert.equal(unsupported.result.findings?.length, 0);
});

test('B3-R02 trivy: an explicit null Results container is NOT a supported clean representation', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: JSON.stringify({ SchemaVersion: 2, Trivy: { Version: '0.76.2' }, ReportID: 'r', CreatedAt: '', ArtifactName: '__ROOT__', ArtifactType: 'filesystem', Results: null }),
    }],
  });
  assert.equal(result.status, 'failed', 'null Results is a malformed container — only omission is the clean contract');
  assert.equal(result.findings?.length, 0);
});

test('MT100 (B3): trivy absolute Targets require containment', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: '/elsewhere/requirements.txt', Vulnerabilities: [trivyVuln()] }] }),
    }],
  });
  assert.equal(result.findings?.length, 0, 'out-of-repo absolute Target never attributed');
  assert.ok((result.limitations ?? []).some((l) => /could not be attributed/.test(l)));
});

test('MT101 (B3): trivy never fabricates CVE-unknown identities', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [trivyVuln({ VulnerabilityID: undefined })] }] }),
    }],
  });
  assert.equal(result.findings?.length, 0, 'a vulnerability without an id is never a CVE-unknown finding');
  assert.ok((result.limitations ?? []).some((l) => /malformed vulnerability\/secret entrie/.test(l)));
});

test('MT102 (B3-F06): trivy unknown severity never fabricates authority', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [trivyVuln({ Severity: 'WEIRD' })] }] }),
    }],
  });
  assert.equal(result.findings?.length, 1, 'evidence preserved, never suppressed');
  assert.equal(result.findings?.[0]?.severity, 'low', 'no fabricated severity authority');
  assert.equal(result.findings?.[0]?.advisory, true);
  assert.ok((result.limitations ?? []).some((l) => /unrecognized severity/.test(l)));
});

test('B3-F02 trivy: secret NUMERIC coordinates are admitted without speculative string handling', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/keys.txt', Class: 'secret', Secrets: [{ RuleID: 'github-pat', Category: 'GitHub', Severity: 'CRITICAL', Title: 'GitHub Personal Access Token', StartLine: 2, EndLine: 2 }] }] }),
    }],
  });
  const secret = result.findings?.find((f) => f.kind === 'hygiene');
  assert.ok(secret, 'secret admitted');
  assert.equal(secret?.line, 2, 'numeric StartLine attributed');
  assert.equal(secret?.advisory, true);
  assert.ok(!JSON.stringify(secret).includes('KLMNOP'), 'secret value never echoed');
});

test('MT103 (B3-F05): trivy nested malformed populations are never concealed', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [42] }] }),
    }],
  });
  assert.equal(result.status, 'failed', 'wholly unusable execution is never reported as clean');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /malformed vulnerability\/secret entrie/.test(l)));
});

test('MT105 (B3-R01): trivy non-array nested containers are malformed presence, never silent absence', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: 42 }] }),
    }],
  });
  assert.equal(result.status, 'failed', 'a non-array Vulnerabilities container is disclosed, never measured zero');
  assert.equal(result.findings?.length, 0);
  assert.ok((result.limitations ?? []).some((l) => /malformed vulnerability\/secret entrie/.test(l)));
});

test('MT109 (B3-R03): trivy structured identity components are never String()-coerced', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [trivyVuln({ InstalledVersion: { nested: true }, FixedVersion: '3.0.1' })] }] }),
    }],
  });
  assert.equal(result.findings?.[0]?.dependency?.version, null, 'structured InstalledVersion stays unresolved, never coerced');
  assert.ok((result.limitations ?? []).some((l) => /dependency identity component/.test(l)));
});

test('B3-F06 authority: unknown-severity evidence stays visible and merged authority comes from recognized sources', async () => {
  // 1. Mixed recognized/unknown in one trivy result: both stay visible.
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{
      status: 0,
      signal: null,
      stdout: trivyDoc({ results: [{ Target: 'src/requirements.txt', Vulnerabilities: [trivyVuln(), trivyVuln({ VulnerabilityID: 'CVE-2099-1', Severity: 'WEIRD' })] }] }),
    }],
  });
  assert.equal(result.findings?.length, 2);
  const known = result.findings?.find((f) => f.severity === 'critical');
  const unknown = result.findings?.find((f) => f.advisory === true);
  assert.equal(known?.advisory, false);
  assert.equal(unknown?.severity, 'low');
  assert.equal(unknown?.dependency?.package, 'django', 'evidence preserved with canonical identity');

  // 2. Cross-provider merge: unknown-severity trivy + recognized-severity osv
  // for the same package+ecosystem — the merged record keeps the recognized
  // severity (authority from real evidence, never fabricated).
  const { dedupeFindings } = await import('../src/findings.mjs');
  /** @type {import('../src/types.mjs').Finding} */
  const trivyFinding = {
    id: 'trivy:CVE-2099-1:django', kind: 'dependency', file: 'requirements.txt', line: null, column: null,
    severity: 'low', pillar: 'security', teardownId: null, advisory: true,
    title: 'django: CVE-2099-1', message: null, fixSummary: null,
    source: { provider: 'trivy', ruleId: 'CVE-2099-1' }, dependency: { package: 'django', version: '3.0.0', ecosystem: 'PyPI', cveIds: ['CVE-2099-1'] },
  };
  /** @type {import('../src/types.mjs').Finding} */
  const osvFinding = {
    id: 'osv:django:PyPI', kind: 'dependency', file: 'requirements.txt', line: null, column: null,
    severity: 'critical', pillar: 'security', teardownId: null,
    title: 'django: CVE-2019-19844', message: '1 primary identifier(s), 2 identifier(s)', fixSummary: 'The advisory record reports the affected version: 3.0.0. Reported evidence, not an independently verified compatible upgrade target — consult the advisory or ecosystem database, establish a non-vulnerable release suitable for this project, then upgrade and re-scan.',
    source: { provider: 'osv', ruleId: 'CVE-2019-19844' }, dependency: { package: 'django', version: '3.0.0', ecosystem: 'PyPI', cveIds: ['CVE-2019-19844', 'CVE-2099-1'], primaryIds: ['CVE-2019-19844'], groups: [{ primary: 'CVE-2019-19844', identifiers: ['CVE-2019-19844'] }] },
  };
  const merged = dedupeFindings([trivyFinding, osvFinding]);
  assert.equal(merged.length, 1, 'same package+ecosystem merges');
  assert.equal(merged[0]?.severity, 'critical', 'merged severity comes from the recognized source');
  assert.deepEqual(merged[0]?.dependency?.cveIds, ['CVE-2019-19844', 'CVE-2099-1'], 'advisory evidence unioned, never dropped');

  // 3. COMPLETE downstream authority path (B3-MC03): normalization →
  // assessment → canonical dependency summary → generated remediation output.
  const { assignObservationIdentities } = await import('../src/identity.mjs');
  for (const finding of merged) assignObservationIdentities(finding);
  const { assessFindings } = await import('../src/assessment.mjs');
  assessFindings(merged);
  const { summarizeDependencies } = await import('../src/scoring.mjs');
  const { groupRemediationFindings, renderFixPrompts } = await import('../src/fix-prompts.mjs');

  // A. Unknown-severity-only observation: visible, never promoted.
  // (Fresh object — the merged fixture above was mutated in place by the
  // canonical merge.)
  /** @type {import('../src/types.mjs').Finding} */
  const unknownOnlyFinding = {
    id: 'trivy:CVE-2099-1:django', kind: 'dependency', file: 'requirements.txt', line: null, column: null,
    severity: 'low', pillar: 'security', teardownId: null, advisory: true,
    title: 'django: CVE-2099-1', message: null, fixSummary: null,
    source: { provider: 'trivy', ruleId: 'CVE-2099-1' }, dependency: { package: 'django', version: '3.0.0', ecosystem: 'PyPI', cveIds: ['CVE-2099-1'] },
  };
  const unknownOnly = dedupeFindings([unknownOnlyFinding]);
  assignObservationIdentities(unknownOnly[0]);
  assessFindings(unknownOnly);
  const unknownSummary = summarizeDependencies(unknownOnly);
  assert.equal(unknownSummary.low, 1, 'unknown-severity evidence stays visible as low');
  assert.equal(unknownOnly[0]?.severity, 'low', 'unsupported severity never promoted');
  assert.equal(unknownOnly[0]?.advisory, true);
  const unknownGroup = groupRemediationFindings(unknownOnly).find((g) => g.kind === 'dependency');
  assert.equal(unknownGroup?.mode, 'fix', 'remediation follows the dependency contract (universal upgrade), never prohibited by unknown severity');

  // B. Merged recognized/unknown evidence: recognized severity authoritative.
  const mergedSummary = summarizeDependencies(merged);
  assert.equal(mergedSummary.critical, 1, 'recognized severity remains authoritative');
  assert.equal(mergedSummary.low, 0);
  assert.ok(merged[0]?.assessment, 'assessment attached');
  const mergedGroup = groupRemediationFindings(merged).find((g) => g.kind === 'dependency');
  assert.equal(mergedGroup?.mode, 'fix');
  assert.equal(mergedGroup?.packages?.[0]?.cveIds?.length, 2, 'canonical identifiers intact');

  // Generated remediation output renders both observations' evidence.
  // Generated remediation output renders both observations' evidence.
  /** @type {import('../src/types.mjs').Report} */
  const stubReport = {
    schemaVersion: 1,
    engine: { name: 'vibe-check', version: '0.0.0', commit: null },
    generatedAt: new Date().toISOString(),
    riskScore: { total: 0, max: 100, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings: merged,
    dependencies: summarizeDependencies(merged),
    skippedProviders: [],
    disabledChecks: [],
    notStaticallyVerifiable: [],
    calibration: undefined,
  };
  const rendered = renderFixPrompts(stubReport);
  assert.match(rendered.markdown, /django/i, 'remediation output generated for the merged dependency');
});

test('B3 trivy: non-JSON stdout is a DECLARED failure — never a silent empty result', async () => {
  const { result } = await runTrivy({
    probe: { status: 0, stdout: 'Version: 0.76.2\n', signal: null },
    create: ['src/requirements.txt'],
    createContent: { 'src/requirements.txt': 'django==3.0.0\n' },
    responses: [{ status: 0, signal: null, stdout: 'not json' }],
  });
  assert.equal(result.status, 'failed');
  assert.ok((result.limitations ?? []).some((l) => /not JSON/.test(l)));
});
