// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3F discriminating controls — test configuration
 * transparency and contextual QA guidance (S3F-F01..F05):
 *
 * - Evidence boundary: configuration recognition is declaration presence
 *   only — test selection, participation, execution and verification are
 *   NEVER established; unrecognized configuration is never described as
 *   proof of dead or unrunnable tests.
 * - Bounded recognition semantics: NodeJS/TS, Go, Python and PHP documented
 *   shapes; declared-but-unassessed commands distinct from recognized
 *   runner invocations and language/framework conventions.
 * - Attribution: evidence carries its configuration file path (component
 *   scope); mixed stacks and unrelated siblings never transfer authority.
 * - Completeness before absence: unlistable directories and unreadable/
 *   unparseable configuration artifacts withhold absence conclusions.
 * - Authority: disclosures only — no new finding, no score contribution,
 *   no readiness consequence, investigation-first guidance only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { testsProvider } from '../src/providers/tests.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * Build a temp repo and run the tests provider against it.
 * @param {Record<string, string>} files — repo-relative path → content.
 * @param {Array<{ rel: string; mode: number }>} [dirs]
 * @returns {Promise<{ findings: Finding[]; limitations: string[]; counts: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null } | undefined }>}
 */
async function run(files, dirs = []) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-3f-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(dir, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, content, 'utf8');
    }
    for (const { rel, mode } of dirs) {
      const abs = join(dir, rel);
      mkdirSync(abs, { recursive: true });
      chmodSync(abs, mode);
    }
    const result = await testsProvider.run(
      /** @type {any} */ ({}),
      /** @type {any} */ ({ repoRoot: dir, targets: [dir], log: () => {} }),
    );
    const record = Array.isArray(result) ? { findings: result } : /** @type {{ findings?: Finding[]; limitations?: string[]; counts?: { eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null } }} */ (/** @type {unknown} */ (result));
    return {
      findings: record.findings ?? [],
      limitations: record.limitations ?? [],
      counts: record.counts,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const NODE_TEST = 'test("adds", () => { expect(add(1, 2)).toBe(3); });\n';
const GO_TEST = 'package backend\n\nimport "testing"\n\nfunc TestAdd(t *testing.T) {\n\tif add(1, 2) != 3 {\n\t\tt.Fatal("add broken")\n\t}\n}\n';
const PY_TEST = 'def test_add():\n    assert add(1, 2) == 3\n';
const PHP_TEST = '<?php\nclass CalcTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testAdd() { $this->assertSame(3, add(1, 2)); }\n}\n';

// ---------------------------------------------------------------------------
// Controls A–C — NodeJS/TS recognition semantics (S3F-F02)
// ---------------------------------------------------------------------------

test('S3F-A: recognized Node runner invocation with test source — declaration presence only', async () => {
  const { findings, limitations } = await run({
    'package.json': JSON.stringify({ scripts: { test: 'vitest run' } }),
    'src/calc.test.js': NODE_TEST,
  });
  assert.equal(findings.length, 0);
  const text = limitations.join('\n');
  assert.match(text, /recognized test-runner invocation declared in package\.json \(script `test`, runner vitest\)/);
  assert.match(text, /declaration presence only \(test selection, participation and execution are not established\)/);
  assert.doesNotMatch(text, /not a recognized runner invocation/);
  assert.doesNotMatch(text, /no recognized test-run configuration/, 'recognized runner suppresses the absence line');
});

test('S3F-B: Node test-named placeholder script (echo OK) is NOT a recognized runner', async () => {
  const { findings, limitations } = await run({
    'package.json': JSON.stringify({ scripts: { test: 'echo OK' } }),
    'src/calc.test.js': NODE_TEST,
  });
  assert.equal(findings.length, 0, 'no new finding from configuration uncertainty');
  const text = limitations.join('\n');
  assert.match(text, /declared test command in package\.json \(script `test`\) — command not a recognized runner invocation/);
  assert.doesNotMatch(text, /recognized test-runner invocation/, 'echo OK never receives runner attribution');
  assert.match(text, /investigation-first/, 'contextual guidance included');
});

test('S3F-C: Node declared but unrecognized custom command is unassessed', async () => {
  const { limitations } = await run({
    'package.json': JSON.stringify({ scripts: { test: 'node custom-runner.js' } }),
    'src/calc.test.js': NODE_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /not a recognized runner invocation; not assessed/);
  assert.doesNotMatch(text, /recognized test-runner invocation/);
  assert.doesNotMatch(text, /dead or unrunnable/, 'no dead/unrunnable claim — the text explicitly disclaims it');
});

// ---------------------------------------------------------------------------
// Controls D–G — Go / Python / PHP
// ---------------------------------------------------------------------------

test('S3F-D: Go module + conventional test source — language convention, no declared command', async () => {
  const { findings, limitations } = await run({
    'backend/go.mod': 'module example.com/backend\n\ngo 1.23\n',
    'backend/calc_test.go': GO_TEST,
  });
  assert.equal(findings.length, 0);
  const text = limitations.join('\n');
  assert.match(text, /Go module file present at backend\/go\.mod/);
  assert.match(text, /file presence only \(module semantics not assessed\)/);
  assert.match(text, /`go test` is the language-convention invocation/);
  assert.doesNotMatch(text, /no recognized test-run configuration/, 'convention evidence suppresses the absence line');
});

test('S3F-E: Python test source with recognized pytest configuration', async () => {
  const { limitations } = await run({
    'pyproject.toml': '[tool.pytest.ini_options]\nminversion = "8.0"\n',
    'tests/test_math.py': PY_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /recognized pytest configuration section in pyproject\.toml/);
  assert.match(text, /configuration presence only \(test participation and execution are not established\)/);
});

test('S3F-F: Python test source WITHOUT explicit runner configuration — bounded absence + guidance', async () => {
  const { findings, limitations } = await run({
    'tests/test_math.py': PY_TEST,
  });
  assert.equal(findings.length, 0, 'no new finding from configuration absence');
  const text = limitations.join('\n');
  assert.match(text, /no recognized test-run configuration or invocation convention found/);
  assert.match(text, /does not establish that tests are dead or unrunnable/);
  assert.match(text, /verify how the existing tests are selected and executed/);
  assert.match(text, /investigation-first/);
});

test('S3F-G: PHP recognized test configuration or invocation', async () => {
  const phpunit = await run({
    'phpunit.xml': '<?xml version="1.0"?><phpunit></phpunit>\n',
    'tests/CalcTest.php': PHP_TEST,
  });
  assert.match(phpunit.limitations.join('\n'), /PHPUnit configuration file present at phpunit\.xml/);
  assert.match(phpunit.limitations.join('\n'), /configuration validity not assessed/);
  const composer = await run({
    'composer.json': JSON.stringify({ scripts: { test: 'phpunit' } }),
    'tests/CalcTest.php': PHP_TEST,
  });
  assert.match(composer.limitations.join('\n'), /recognized test-runner invocation declared in composer\.json \(script `test`, runner phpunit\)/);
});

// ---------------------------------------------------------------------------
// Control H / M — configuration-only evidence without test source
// ---------------------------------------------------------------------------

test('S3F-H: configuration present but test participation unestablished — no participation claim', async () => {
  const { findings, limitations } = await run({
    'package.json': JSON.stringify({ scripts: { test: 'vitest run' } }),
    'src/app.js': 'export const add = (a, b) => a + b;\n',
  });
  assert.equal(findings.length, 1, 'existing no-tests finding preserved');
  assert.equal(findings[0].source.ruleId, 'no-tests');
  const text = limitations.join('\n');
  assert.match(text, /recognized test-runner invocation declared in package\.json/);
  assert.doesNotMatch(text, /selects the intended tests|participation is established|execution is established|verification is established/);
});

// ---------------------------------------------------------------------------
// Controls I / J — component attribution (S3F-F03)
// ---------------------------------------------------------------------------

test('S3F-I: mixed Go backend / Node frontend — distinct component-scoped evidence', async () => {
  const { limitations } = await run({
    'backend/go.mod': 'module example.com/backend\n\ngo 1.23\n',
    'backend/calc_test.go': GO_TEST,
    'frontend/package.json': JSON.stringify({ scripts: { test: 'vitest run' } }),
    'frontend/app.test.js': NODE_TEST,
  });
  const text = limitations.join('\n');
  const goLine = text.split('\n').find((l) => l.includes('Go module file present'));
  const nodeLine = text.split('\n').find((l) => l.includes('recognized test-runner invocation'));
  assert.ok(goLine, 'Go evidence present');
  assert.ok(nodeLine, 'Node evidence present');
  assert.match(goLine, /backend\/go\.mod/);
  assert.doesNotMatch(goLine, /frontend/, 'Go evidence never transfers to the frontend');
  assert.match(nodeLine, /frontend\/package\.json/);
  assert.doesNotMatch(nodeLine, /backend/, 'Node evidence never transfers to the backend');
});

test('S3F-J: unrelated sibling configuration must not transfer authority', async () => {
  const { limitations } = await run({
    'backend/go.mod': 'module example.com/backend\n\ngo 1.23\n',
    'backend/calc_test.go': GO_TEST,
    'frontend/package.json': JSON.stringify({ name: 'frontend' }),
    'frontend/app.test.js': NODE_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /Go module file present at backend\/go\.mod/);
  assert.doesNotMatch(text, /no recognized test-run configuration/, 'repo-wide absence must not fire while the backend convention exists');
  assert.doesNotMatch(text, /recognized test-runner invocation/, 'no runner invented for the frontend');
  assert.doesNotMatch(text, /frontend.*invocation|invocation.*frontend/, 'no cross-component invocation claim');
});

// ---------------------------------------------------------------------------
// Control K — incomplete inspection withholds absence (S3F-F04)
// ---------------------------------------------------------------------------

test('S3F-K: unreadable/unparseable configuration withholds absence conclusions', async () => {
  const unlisted = await run(
    {
      'src/calc.test.js': NODE_TEST,
    },
    [{ rel: 'configs', mode: 0 }],
  );
  // The unlistable directory could hold any configuration — absence withheld.
  const textU = unlisted.limitations.join('\n');
  assert.match(textU, /test-run configuration inspection incomplete/);
  assert.match(textU, /absence conclusions withheld/);
  assert.doesNotMatch(textU, /no recognized test-run configuration/);

  const malformed = await run({
    'package.json': '{not valid json',
    'backend/go.mod': 'module example.com/backend\n',
    'backend/calc_test.go': GO_TEST,
  });
  const textM = malformed.limitations.join('\n');
  assert.match(textM, /inspection incomplete/);
  assert.match(textM, /package\.json \(unparseable\)/);
  assert.match(textM, /Go module file present at backend\/go\.mod/, 'positive evidence from readable artifacts still reported');
  assert.doesNotMatch(textM, /no recognized test-run configuration/);
});

// ---------------------------------------------------------------------------
// Control L — existing admission and finding behavior preserved
// ---------------------------------------------------------------------------

test('S3F-L: no test files, helper-only files and non-code artifacts keep existing behavior', async () => {
  const none = await run({
    'src/app.js': 'export const add = (a, b) => a + b;\n',
    'docs/diagram.jpg': 'JPEG-BYTES',
  });
  assert.equal(none.findings.length, 1);
  assert.equal(none.findings[0].source.ruleId, 'no-tests');
  assert.doesNotMatch(none.limitations.join('\n'), /jpeg|diagram/, 'non-code artifacts never admitted or disclosed');

  const helpers = await run({
    'src/__tests__/helpers.js': 'export const fake = () => ({ get: () => 1 });\n',
  });
  assert.equal(helpers.findings.length, 0, 'helper-only files are never flagged');
  assert.equal(helpers.counts?.eligibleFiles, 1);
  assert.equal(helpers.counts?.analyzedFiles, 0);
  assert.equal(helpers.counts?.skippedFiles, 1, 'existing population semantics preserved');
  assert.match(helpers.limitations.join('\n'), /no recognized test-run configuration/, 'complete absence is disclosed');
});

// ---------------------------------------------------------------------------
// S3F-R01 — complete-token, command-position recognition
// ---------------------------------------------------------------------------

test('S3F-R01-A: vitest-custom-wrapper never receives runner attribution', async () => {
  const { limitations } = await run({
    'package.json': JSON.stringify({ scripts: { test: 'vitest-custom-wrapper' } }),
    'src/calc.test.js': NODE_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /declared test command in package\.json/);
  assert.match(text, /not a recognized runner invocation/);
  assert.doesNotMatch(text, /recognized test-runner invocation/, 'complete-token boundary holds');
});

test('S3F-R01-B: echo phpunit never receives PHPUnit attribution', async () => {
  const { limitations } = await run({
    'composer.json': JSON.stringify({ scripts: { test: 'echo phpunit' } }),
    'tests/CalcTest.php': PHP_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /declared test command in composer\.json/);
  assert.doesNotMatch(text, /recognized test-runner invocation/, 'command-position boundary holds');
});

test('S3F-R01-C: genuinely supported runner declarations remain recognized', async () => {
  const node = await run({
    'package.json': JSON.stringify({ scripts: { test: 'vitest run', 'test:unit': 'node --test' } }),
    'src/calc.test.js': NODE_TEST,
  });
  const n = node.limitations.join('\n');
  assert.match(n, /runner vitest/);
  assert.match(n, /runner node --test/);
  assert.doesNotMatch(n, /not a recognized runner invocation/);
  const php = await run({
    'composer.json': JSON.stringify({ scripts: { test: '@php phpunit' } }),
    'tests/CalcTest.php': PHP_TEST,
  });
  assert.match(php.limitations.join('\n'), /runner phpunit/);
});

// ---------------------------------------------------------------------------
// S3F-R02 — artifact evidence boundaries
// ---------------------------------------------------------------------------

test('S3F-R02-A: unrelated tox configuration is never pytest evidence', async () => {
  const { limitations } = await run({
    'tox.ini': '[testenv]\ncommands = python -m unittest\n',
    'tests/test_math.py': PY_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /tox configuration present at tox\.ini without a \[pytest\] section/);
  assert.match(text, /not treated as pytest configuration/);
  assert.doesNotMatch(text, /recognized pytest/, 'no pytest attribution for unittest tox environments');
});

test('S3F-R02-B: tox.ini with a [pytest] section remains recognized; empty named configuration stays presence-only', async () => {
  const withPytest = await run({
    'tox.ini': '[pytest]\nminversion = 8.0\n',
    'tests/test_math.py': PY_TEST,
  });
  assert.match(withPytest.limitations.join('\n'), /recognized pytest configuration section in tox\.ini/);
  const empty = await run({
    'phpunit.xml': '',
    'tests/CalcTest.php': PHP_TEST,
  });
  const e = empty.limitations.join('\n');
  assert.match(e, /PHPUnit configuration file present at phpunit\.xml/);
  assert.match(e, /configuration validity not assessed/, 'empty file gets presence-only disclosure');
});

// ---------------------------------------------------------------------------
// S3F-R03 — essential uncertainty survives saturation
// ---------------------------------------------------------------------------

test('S3F-R03-A: incomplete-inspection disclosure survives optional-line saturation', async () => {
  /** @type {Record<string, string>} */
  const files = { 'src/calc.test.js': NODE_TEST };
  for (let i = 1; i <= 12; i += 1) {
    files[`pkg${String(i).padStart(2, '0')}/package.json`] = JSON.stringify({ scripts: { test: 'vitest run' } });
  }
  files['pkg99/package.json'] = '{not valid json';
  const { limitations } = await run(files);
  const text = limitations.join('\n');
  assert.match(text, /omitted \(bounded disclosure\)/, 'saturation disclosed');
  assert.match(text, /test-run configuration inspection incomplete/, 'ESSENTIAL incompleteness line survives');
  assert.match(text, /absence conclusions withheld/);
  assert.doesNotMatch(text, /no recognized test-run configuration/);
});

// ---------------------------------------------------------------------------
// S3F-R04 — unrelated recognition must not suppress contextual guidance
// ---------------------------------------------------------------------------

test('S3F-R04-A: unassessed frontend command keeps scoped guidance despite recognized backend convention', async () => {
  const { limitations } = await run({
    'backend/go.mod': 'module example.com/backend\n\ngo 1.23\n',
    'backend/calc_test.go': GO_TEST,
    'frontend/package.json': JSON.stringify({ scripts: { test: 'echo OK' } }),
    'frontend/app.test.js': NODE_TEST,
  });
  const text = limitations.join('\n');
  assert.match(text, /Go module file present at backend\/go.mod/, 'backend convention still disclosed');
  assert.match(text, /declared test command\(s\) in frontend\/package\.json are not recognized runner invocations/, 'scoped guidance for the observed unassessed command');
  assert.match(text, /investigation-first/);
  assert.match(text, /verify how the tests associated with those commands are selected and executed/);
});
