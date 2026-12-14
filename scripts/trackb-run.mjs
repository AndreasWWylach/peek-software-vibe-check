// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Track B fixture driver — runs the 8×6 Go fixture matrix
 * (tests/fixtures/trackb/) against the CURRENT engine and records the result.
 *
 * Per the Phase B backlog (B-11), the FIRST run against the frozen engine
 * (commit 9e669bc) is the pre-correction baseline: expected-behavior
 * definitions come from tests/fixtures/trackb/manifest.json, NOT from the
 * current rule implementations. Failures recorded here define the
 * detector-correction worklist for Track B step 4.
 *
 * Usage:
 *   node scripts/trackb-run.mjs [--out results-<commit>.json]
 *
 * Exit code is 0 even when expectations fail — this script records, it does
 * not gate. (The CI gate is the node:test harness once cases pass.)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { commandAvailable, runCommand, runCommandCapture } from '../src/proc.mjs';
import { buildTenantRuleYaml } from '../src/providers/tenant-rule.mjs';
import { parseGosecJson } from '../src/providers/gosec.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FIXTURES_ROOT = join(ROOT, 'tests', 'fixtures', 'trackb');
const RULES_ROOT = join(ROOT, 'rules', 'peek');

/** @typedef {'vulnerable' | 'secured' | 'idiomatic-vulnerable' | 'idiomatic-secured' | 'abstraction' | 'unsupported'} CaseId */

/** @type {CaseId[]} */
const CASE_IDS = ['vulnerable', 'secured', 'idiomatic-vulnerable', 'idiomatic-secured', 'abstraction', 'unsupported'];

/** @type {import('node:fs').PathOrFileDescriptor} */
const manifest = JSON.parse(readFileSync(join(FIXTURES_ROOT, 'manifest.json'), 'utf8'));

const semgrepAvailable = await commandAvailable('semgrep');
const gosecAvailable = await commandAvailable('gosec');

/**
 * The fixture file(s) for one case.
 * @param {string} tdId
 * @param {CaseId} caseId
 * @returns {string[]} absolute file paths.
 */
function caseFiles(tdId, caseId) {
  const dir = join(FIXTURES_ROOT, tdId.toLowerCase());
  // TD-016 fixtures live in per-case subdirectories (gosec needs a module).
  if (tdId === 'TD-016') return [join(dir, caseId, 'main.go')];
  return [join(dir, `${caseId}.go`)];
}

/**
 * Run semgrep with the given config over the files; return total match count.
 * @param {string} configArg — rule dir or materialized rule file.
 * @param {string[]} files
 * @returns {number}
 */
async function semgrepMatchCount(configArg, files) {
  const args = ['--config', configArg, '--json', ...files];
  const stdout = await runCommand('semgrep', args);
  const parsed = JSON.parse(stdout);
  const results = /** @type {Array<Record<string, any>>} */ (Array.isArray(parsed.results) ? parsed.results : []);
  return results.length;
}

/**
 * Materialize the TD-008 rule for the manifest's columns/entities and return
 * its file path.
 * @param {{ columns: string[]; scopedEntities: string[] }} materialize
 * @returns {string}
 */
function materializedRulePath(materialize) {
  const dir = join(tmpdir(), 'vibe-check-trackb');
  mkdirSync(dir, { recursive: true });
  const file = join(dir, `td-008-trackb-${materialize.columns.join('-')}.yaml`);
  writeFileSync(file, buildTenantRuleYaml(materialize.columns, materialize.scopedEntities), 'utf8');
  return file;
}

/**
 * Run one case; returns { count, skipped }.
 * @param {string} tdId
 * @param {string} mechanism
 * @param {string | null} ruleDir
 * @param {CaseId} caseId
 * @param {string | null} materializedRule — pre-built TD-008 rule path.
 * @returns {{ count: number | null; skipped: string | null }}
 */
async function runCase(tdId, mechanism, ruleDir, caseId, materializedRule) {
  const files = caseFiles(tdId, caseId);
  if (mechanism === 'semgrep' || mechanism === 'semgrep-materialized') {
    if (!semgrepAvailable) return { count: null, skipped: 'semgrep not installed' };
    const configArg = mechanism === 'semgrep-materialized' ? materializedRule : join(RULES_ROOT, tdId);
    return { count: await semgrepMatchCount(/** @type {string} */ (configArg), files), skipped: null };
  }
  if (mechanism === 'gosec') {
    if (!gosecAvailable) return { count: null, skipped: 'gosec not installed' };
    const moduleDir = join(FIXTURES_ROOT, 'td-016');
    const { stdout } = await runCommandCapture('gosec', ['-fmt', 'json', '-quiet', './...'], { cwd: moduleDir });
    const findings = parseGosecJson(stdout, moduleDir).filter((f) => f.teardownId === 'TD-016');
    // Findings carry module-relative paths (`<case>/main.go`) — count per case.
    return { count: findings.filter((f) => f.file.startsWith(`${caseId}/`)).length, skipped: null };
  }
  return { count: null, skipped: `unknown mechanism ${mechanism}` };
}

/** @type {Array<Record<string, any>>} */
const results = [];

for (const [tdId, spec] of Object.entries(manifest.cases)) {
  const { mechanism, expect } = /** @type {any} */ (spec);
  const ruleDir = /** @type {string | null} */ (spec.ruleDir ?? null);
  const materializedRule =
    mechanism === 'semgrep-materialized'
      ? materializedRulePath(/** @type {any} */ (spec).materialize)
      : null;
  for (const caseId of CASE_IDS) {
    const { count, skipped } = await runCase(tdId, mechanism, ruleDir, caseId, materializedRule);
    const expected = /** @type {'detect' | 'silent'} */ (expect[caseId]);
    const pass = skipped !== null ? null : expected === 'detect' ? (count ?? 0) > 0 : (count ?? 0) === 0;
    results.push({ td: tdId, case: caseId, mechanism, expected, count, skipped, pass });
  }
}

// Human-readable summary.
console.log('Track B fixture matrix — expected vs actual');
console.log('─'.repeat(78));
for (const row of results) {
  const status = row.skipped ? ' SKIP' : row.pass ? ' PASS' : ' FAIL';
  const actual = row.skipped ? row.skipped : `${row.count} finding(s)`;
  console.log(`${status} ${row.td} ${row.case.padEnd(21)} expected=${row.expected.padEnd(6)} actual=${actual}`);
}
const passed = results.filter((r) => r.pass === true).length;
const failed = results.filter((r) => r.pass === false).length;
const skipped = results.filter((r) => r.skipped !== null).length;
console.log('─'.repeat(78));
console.log(`${passed} pass · ${failed} fail · ${skipped} skipped (of ${results.length})`);

const outArg = process.argv.indexOf('--out');
const outPath = outArg !== -1 && process.argv[outArg + 1]
  ? resolve(ROOT, process.argv[outArg + 1])
  : join(FIXTURES_ROOT, 'results.json');
const payload = {
  engine: manifest.engineBaseline,
  generatedAt: new Date().toISOString(),
  totals: { passed, failed, skipped },
  results,
};
writeFileSync(outPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
console.log(`results written: ${outPath}`);
