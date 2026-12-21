// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Tests provider — the QA-pillar test signal (docs §8.1).
 *
 * Two cheap, deterministic, offline facts a scanner can honestly state about a
 * codebase's tests, without ever running them:
 *
 *   1. **Presence** — does the repo have any test files at all? No tests is a
 *      QA finding on its own ("no test signal to score").
 *   2. **Assertions** — does each test file actually assert anything? A test
 *      file with no assertion call is the "hallucinated test" smell (TD-017):
 *      it ran, it did not throw, and it verified nothing.
 *
 * Both are heuristics (path conventions + a small assertion-call whitelist),
 * so they are scored low/medium, never critical, and are worded as signals.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { hasNonCodeExt, isIgnoredDir, isTestFile } from '../ignore.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */

/** The teardown for "hallucinated tests" (tests that verify nothing). */
const TEARDOWN_ID = 'TD-017';

/** Fallbacks when the vendored catalog does not yet carry TD-017. */
const DEFAULTS = {
  pillar: /** @type {Pillar} */ ('qa'),
  severity: /** @type {Severity} */ ('low'),
  fixSummary:
    'Assert real outcomes — expected vs actual, thrown errors, or return values — not just "the call did not throw".',
};

/**
 * Common assertion call shapes across Jest/Vitest/Mocha/Chai/Node/Python/PHP
 * AND Go (`t.Error/Fatal/Fail…`, testify `require./assert.`). A test file
 * containing none of these almost certainly verifies nothing.
 *
 * Deliberately excluded (go-starter post-triage refinement, REG-003):
 * `t.Run` (subtest container), `t.Log/Logf`, `t.Helper`, `t.Skip` are NOT
 * verification evidence. `require.` only matches the dotted testify form, so
 * CommonJS `require('./x')` never counts.
 */
const ASSERTION_RE =
  /(expect\s*\(|\.should\s*\(|\.should\b|assert[A-Z_]|\bassert\b|assert\s*\(|fail\s*\(|\bt\.(Errorf?|Fatalf?|FailNowf?|Fail)\b|require\.)/i;

/**
 * Additional Go verification evidence (recognized patterns, REG-020):
 *   - `// Output:` — Go example-test output comparison.
 *   - `helper(t, …)` — any call whose FIRST argument is the literal `t`:
 *     Go helpers that receive `*testing.T` can fail the test (custom
 *     assertion runners, shared harnesses like `authtest.RunGrants(t, …)`).
 * Excluded: `func TestXxx(t *testing.T)` DECLARATIONS (lookbehind for
 * `func `), the `func` keyword itself and control keywords, and `t.Run(...)`
 * (there `t` is the receiver, not the first argument). Generic helper
 * instantiations are supported: `refuseCommandArgument[T](t, …)`.
 */
const GO_VERIFICATION_RE =
  /(\/\/\s*Output:|(?<!\bfunc\s)(?:\b(?!func|if|for|switch|select|go|defer|return|case|range|var|type|map|chan)[A-Za-z_]\w*(?:\[[^\]]+\])?\()\s*t\b)/;

/**
 * A Go test file whose ONLY test function is `TestMain` is a package harness
 * (`os.Exit(dbtest.RunInOwnDatabase(m))`), not an assertion-bearing test case.
 */
const GO_TEST_FUNC_RE =
  /func\s+(?:\(\s*\w+\s+\*?[\w.]+\s*\)\s*)?(Test\w+)\s*\(/g;

/**
 * Test *declaration* shapes — a file that defines test cases. Fakes, mocks and
 * helpers that merely live under a `test/` dir are not test cases and are not
 * judged for assertions.
 *
 * `@Test` is matched case-SENSITIVELY with a `(?!\w.)` guard: the previous
 * case-insensitive `@Test` matched `@test.com` email addresses and
 * `@testing-library` imports (the LastSaaS campaign root cause — Go test files
 * and `setup.ts` were wrongly admitted past this gate).
 *
 * Go test functions are matched by a SEPARATE case-sensitive pattern
 * (`GO_TEST_DECL_RE`): Go requires the exported `Test` prefix, so lowercase
 * `testUsers()` helpers must not count as declarations.
 */
const TEST_DECL_RE =
  /(\b(test|it|describe|spec|suite)\s*\(|def\s+test_|function\s+test|@Test(?![\w.])|@pytest\.mark)/i;

/** Case-sensitive Go test-function declarations (`func TestXxx(t *testing.T)`,
 *  testify suites `func (s *Suite) TestXxx()`). */
const GO_TEST_DECL_RE =
  /func\s+(?:\(\s*\w+\s+\*?[\w.]+\s*\)\s*)?Test\w+\s*\(/;

/** @type {Provider} */
export const testsProvider = {
  id: 'tests',
  name: 'Tests (QA signal)',
  // Pure file reading — no binary to install, always available.
  available: () => Promise.resolve(true),
  applicable: () => true,
  async run(_config, ctx) {
    const targets = ctx.targets.filter((target) => existsSync(target));
    if (targets.length === 0) {
      ctx.log('  no existing targets — nothing to scan');
      // C6-F05: no existing targets is an ABSENCE of eligible inputs — never an
      // ordinary clean completion that would be indistinguishable from an
      // inspected target containing no tests. Typed non-applicability with
      // honest zero counts preserves that distinction.
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no existing scan targets — nothing to inspect (distinct from an inspected target containing no tests)',
        counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
      };
    }

    /** @type {string[]} */
    const seen = [];
    for (const target of targets) {
      collectFiles(target, ctx.repoRoot, seen);
    }
    const testFiles = [...new Set(seen)].filter(isTestFile);

    if (testFiles.length === 0) {
      ctx.log('  no test files found');
      return [noTestsFinding(ctx)];
    }

    /** @type {Finding[]} */
    const findings = [];
    let withoutAssertions = 0;
    let skippedHarness = 0;
    let skippedArtifact = 0;
    let judged = 0;
    for (const repoFile of testFiles) {
      let content = '';
      try {
        content = readFileSync(join(ctx.repoRoot, repoFile), 'utf8');
      } catch {
        skippedArtifact += 1;
        continue;
      }
      // Only judge files that actually declare tests — helpers/fakes/mocks
      // under a test/ dir are fixtures, not test cases.
      if (!TEST_DECL_RE.test(content) && !GO_TEST_DECL_RE.test(content)) {
        skippedArtifact += 1;
        continue;
      }
      // Shell test scripts use `test`/`[ ]` shell builtins, not code-style
      // assertion calls — judging them would be a false positive; skip and
      // disclose the limitation in the message wording.
      if (repoFile.endsWith('.sh')) {
        skippedArtifact += 1;
        continue;
      }
      // A package harness (TestMain-only) is not an assertion-bearing case.
      if (isTestMainOnly(content)) {
        skippedHarness += 1;
        continue;
      }
      judged += 1;
      if (!hasAssertions(content)) {
        withoutAssertions += 1;
        findings.push(noAssertionFinding(repoFile));
      }
    }
    ctx.log(
      `  ${testFiles.length} test file(s), ${withoutAssertions} without assertions` +
        (skippedHarness > 0 ? `, ${skippedHarness} harness-only` : ''),
    );
    // A5: execution telemetry — eligible = recognized test files, analyzed =
    // judged test cases, skipped = helpers/fixtures/harnesses/shell scripts.
    // The registry accepts the record shape; the Provider typedef stays
    // Finding[] so consumers keep narrow typing.
    return /** @type {any} */ ({
      findings,
      counts: {
        eligibleFiles: testFiles.length,
        analyzedFiles: judged,
        skippedFiles: skippedHarness + skippedArtifact,
      },
    });
  },
};

/**
 * Does a test file's content contain any recognizable assertion call?
 * @param {string} content — full file text.
 * @returns {boolean}
 */
export function hasAssertions(content) {
  return ASSERTION_RE.test(content) || GO_VERIFICATION_RE.test(content);
}

/**
 * Is this a Go test file whose ONLY test function is `TestMain`? Such files
 * are package harnesses (database isolation, global setup) — they run the real
 * tests elsewhere and are not judged for assertions.
 * @param {string} content
 * @returns {boolean}
 */
function isTestMainOnly(content) {
  if (!/func\s+(?:\(\s*\w+\s+\*?[\w.]+\s*\)\s*)?TestMain\s*\(/.test(content)) return false;
  const names = [];
  for (const match of content.matchAll(GO_TEST_FUNC_RE)) {
    if (match[1]) names.push(match[1]);
  }
  return names.length === 1 && names[0] === 'TestMain';
}

/**
 * Recursively collect repo-relative file paths under `dir`, skipping junk dirs
 * (node_modules, dist, …) and data/docs files.
 * @param {string} dir — absolute directory.
 * @param {string} repoRoot
 * @param {string[]} out — accumulates repo-relative paths.
 */
function collectFiles(dir, repoRoot, out) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      collectFiles(abs, repoRoot, out);
    } else if (entry.isFile()) {
      const repoFile = toRepoFile(abs, repoRoot);
      if (isIgnoredDir(repoFile) || hasNonCodeExt(repoFile)) continue;
      out.push(repoFile);
    }
  }
}

/**
 * The "no tests at all" QA finding, anchored to the first scanned target.
 * @param {RunContext} ctx
 * @returns {Finding}
 */
function noTestsFinding(ctx) {
  const first = ctx.targets[0];
  return {
    id: 'tests:no-tests',
    kind: 'hygiene',
    file: first ? toRepoFile(first, ctx.repoRoot) : '.',
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'qa',
    teardownId: null,
    title: 'No unit tests detected',
    message: 'No test files found under the scanned targets — the QA pillar has no test signal to score.',
    fixSummary: 'Add unit tests for the core business logic, the edge cases, and the paths the app monetizes.',
    source: { provider: 'tests', ruleId: 'no-tests' },
    dependency: null,
  };
}

/**
 * The TD-017 "hallucinated test" heuristic finding.
 *
 * Wording is deliberately hedged: absence of RECOGNIZED verification is not
 * proof the tests verify nothing — they may use a pattern the heuristic does
 * not know (custom harnesses, conformance runners). The finding asks for
 * review, never claims the tests are fake.
 * @param {string} repoFile
 * @returns {Finding}
 */
function noAssertionFinding(repoFile) {
  return {
    id: `tests:${repoFile}:no-assertions`,
    kind: 'teardown',
    file: repoFile,
    line: null,
    column: null,
    severity: DEFAULTS.severity,
    pillar: DEFAULTS.pillar,
    teardownId: TEARDOWN_ID,
    title: 'Test file with no recognizable assertions',
    message: 'No recognizable assertion calls (expect/assert/should…, Go failure methods, example output, or helpers taking the test handle) detected in this test file — it may not actually verify anything, or it may use a verification pattern this heuristic does not know. Review it.',
    fixSummary: DEFAULTS.fixSummary,
    source: { provider: 'tests', ruleId: 'no-assertions' },
    dependency: null,
  };
}

/**
 * Normalize an absolute path to a repo-relative one.
 * @param {string} location
 * @param {string} repoRoot
 * @returns {string}
 */
function toRepoFile(location, repoRoot) {
  if (isAbsolute(location)) {
    return relative(repoRoot, location).replace(/^[/\\]+/, '');
  }
  return location.replace(/^[/\\]+/, '');
}
