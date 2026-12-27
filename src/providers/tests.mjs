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

// ---------------------------------------------------------------------------
// S3F — bounded test-runner configuration recognition (S3F-F01/F02/F03/F04)
//
// Evidence boundary (S3F-F01): only TWO levels are within recognition scope:
//   (1) test SOURCE presence, (2) test-runner CONFIGURATION or conventional
//   invocation evidence. Test selection/participation, executability and
//   behavioral verification are NEVER established here — a configuration file,
//   module declaration or test-named script does not independently establish
//   test participation, execution or meaningful verification, and an
//   unrecognized configuration is NEVER described as proof of dead or
//   unrunnable tests (S3F-F02: bounded documented shapes only; no arbitrary
//   shell interpretation; no invented runner identity).
//
// S3F-F03 attribution: every evidence line carries its configuration file's
//   repo-relative path (component scope). Repository-wide stack recognition is
//   never used to transfer configuration evidence between components; mixed
//   stacks and unrelated siblings each disclose their own facts.
//
// S3F-F04 completeness before absence: the configuration walk accounts
//   unlistable directories and unreadable/unparseable configuration artifacts;
//   configuration-ABSENCE conclusions are withheld while inspection is
//   incomplete. (Recorded under C7-INV-01: the tests provider's existing
//   TEST-SOURCE discovery `collectFiles` above still swallows readdir errors —
//   a pre-existing shared-discovery limitation, NOT expanded into a new
//   absence conclusion by this increment.)
//
// S3F-F05: disclosures only — no new finding, no new score contribution, no
//   readiness consequence. Where configuration uncertainty warrants action,
//   investigation-first guidance is included in the disclosure text.
// ---------------------------------------------------------------------------

/** Pinned configuration artifact filenames within the bounded recognition
 * scope (S3F-F02 — documented shapes only). */
const CONFIG_FILENAMES = new Set([
  'package.json',
  'go.mod',
  'pyproject.toml',
  'pytest.ini',
  'tox.ini',
  'setup.cfg',
  'phpunit.xml',
  'phpunit.xml.dist',
  'composer.json',
]);

/**
 * Recognized NodeJS/TS test-runner invocation shapes (S3F-F02 — conservative
 * documented set; the script value must START with an optional package-manager
 * prefix followed by a known runner). `echo OK`, custom scripts and arbitrary
 * shell programs do NOT match — they are disclosed as declared-but-unassessed.
 */
const NODE_RUNNER_RE =
  /^\s*(?:npx\s+|pnpm\s+(?:exec\s+)?|yarn\s+|bunx?\s+)?(vitest|jest|mocha|ava|tap|playwright\s+test|cypress\s+(?:run|open)|node\s+--test|tsx\s+--test)\b/;

/** PHPUnit invocation evidence inside a composer script value — the documented
 * `phpunit` binary name (bounded token match, never interpreted as execution). */
const PHPUNIT_INVOCATION_RE = /(?:^|[\s@&;])phpunit\b/i;

/** pytest section evidence in pyproject.toml (`[tool.pytest...]`). */
const PYPROJECT_PYTEST_RE = /^\s*\[tool\.pytest[^\]]*\]/m;

/** pytest section evidence in setup.cfg (`[tool:pytest]`). */
const SETUPCFG_PYTEST_RE = /^\s*\[tool:pytest\]/m;

/**
 * Recursively collect the pinned configuration artifacts under `dir`,
 * accounting unlistable directories (S3F-F04).
 * @param {string} dir — absolute directory.
 * @param {string} repoRoot
 * @param {string[]} out — accumulates repo-relative paths.
 * @param {string[]} failures — accumulates absolute paths of unlistable dirs.
 */
function collectConfigArtifacts(dir, repoRoot, out, failures) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    failures.push(dir);
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      collectConfigArtifacts(abs, repoRoot, out, failures);
    } else if (entry.isFile() && CONFIG_FILENAMES.has(entry.name.toLowerCase())) {
      out.push(toRepoFile(abs, repoRoot));
    }
  }
}

/**
 * Bounded display-only test-run configuration disclosures (S3F Objective).
 * Positive configuration facts are reported from successfully inspected
 * artifacts; absence conclusions require complete inspection; guidance is
 * investigation-first and never establishes runnability or verification.
 * @param {RunContext} ctx
 * @param {boolean} testFilesPresent — whether the tests provider admitted any
 *   test source files (drives the investigation-first guidance line only).
 * @returns {string[]} bounded disclosure lines (display-only).
 */
export function testConfigDisclosures(ctx, testFilesPresent) {
  const MAX_LINES = 10;
  const MAX_LINE_CHARS = 600;
  const MAX_LISTED_PATHS = 8;
  /** @type {string[]} */
  const lines = [];
  /** @type {string[]} */
  const failures = [];
  /** @type {string[]} */
  const artifacts = [];
  for (const target of ctx.targets.filter((target) => existsSync(target))) {
    collectConfigArtifacts(target, ctx.repoRoot, artifacts, failures);
  }
  /** @type {string[]} */
  const malformed = [];
  let recognizedCount = 0;

  /** Cap one disclosure line; truncation is disclosed.
   * @param {string} text
   */
  const pushLine = (text) => {
    if (lines.length >= MAX_LINES) return;
    const truncated = text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text;
    lines.push(truncated);
  };
  /** Cap a path listing; truncated listings are disclosed.
   * @param {string[]} items
   * @returns {string}
   */
  const listItems = (items) =>
    items.length > MAX_LISTED_PATHS ? `${items.slice(0, MAX_LISTED_PATHS).join(', ')}, … +${items.length - MAX_LISTED_PATHS} more` : items.join(', ');

  for (const repoFile of [...new Set(artifacts)].sort()) {
    const abs = join(ctx.repoRoot, repoFile);
    let content = '';
    try {
      content = readFileSync(abs, 'utf8');
    } catch {
      malformed.push(`${repoFile} (unreadable)`);
      continue;
    }
    const base = repoFile.split(/[\\/]/).pop() ?? '';

    if (base === 'package.json') {
      /** @type {{ scripts?: unknown }} */
      let pkg;
      try {
        pkg = /** @type {{ scripts?: unknown }} */ (JSON.parse(content));
      } catch {
        malformed.push(`${repoFile} (unparseable)`);
        continue;
      }
      const scripts = pkg && typeof pkg === 'object' && pkg.scripts && typeof pkg.scripts === 'object' ? /** @type {Record<string, unknown>} */ (pkg.scripts) : null;
      if (scripts) {
        for (const key of Object.keys(scripts).sort()) {
          if (!/^test($|:)/.test(key)) continue;
          const value = scripts[key];
          if (typeof value !== 'string' || value.trim() === '') continue;
          const runner = NODE_RUNNER_RE.exec(value);
          if (runner) {
            recognizedCount += 1;
            pushLine(
              `recognized test-runner invocation declared in ${repoFile} (script \`${key}\`, runner ${runner[1].replace(/\s+/g, ' ').trim()}) — declaration presence only (test selection, participation and execution are not established)`,
            );
          } else {
            pushLine(
              `declared test command in ${repoFile} (script \`${key}\`) — command not a recognized runner invocation; not assessed (no runnability or verification conclusion)`,
            );
          }
        }
      }
      continue;
    }

    if (base === 'go.mod') {
      recognizedCount += 1;
      pushLine(
        `Go module context established at ${repoFile} — \`go test\` is the language-convention invocation; no declared test command is established by a go.mod (module context only)`,
      );
      continue;
    }

    if (base === 'pyproject.toml') {
      if (PYPROJECT_PYTEST_RE.test(content)) {
        recognizedCount += 1;
        pushLine(`recognized pytest configuration section in ${repoFile} — configuration presence only (test participation and execution are not established)`);
      }
      continue;
    }
    if (base === 'pytest.ini' || base === 'tox.ini') {
      recognizedCount += 1;
      pushLine(`recognized pytest configuration file at ${repoFile} — configuration presence only (test participation and execution are not established)`);
      continue;
    }
    if (base === 'setup.cfg') {
      if (SETUPCFG_PYTEST_RE.test(content)) {
        recognizedCount += 1;
        pushLine(`recognized pytest configuration section in ${repoFile} — configuration presence only (test participation and execution are not established)`);
      }
      continue;
    }
    if (base === 'phpunit.xml' || base === 'phpunit.xml.dist') {
      recognizedCount += 1;
      pushLine(`recognized PHPUnit configuration file at ${repoFile} — configuration presence only (test participation and execution are not established)`);
      continue;
    }
    if (base === 'composer.json') {
      /** @type {{ scripts?: unknown }} */
      let composer;
      try {
        composer = /** @type {{ scripts?: unknown }} */ (JSON.parse(content));
      } catch {
        malformed.push(`${repoFile} (unparseable)`);
        continue;
      }
      const scripts = composer && typeof composer === 'object' && composer.scripts && typeof composer.scripts === 'object' ? /** @type {Record<string, unknown>} */ (composer.scripts) : null;
      if (scripts) {
        for (const key of Object.keys(scripts).sort()) {
          if (!/^test($|:)/.test(key)) continue;
          const value = scripts[key];
          if (typeof value !== 'string' || value.trim() === '') continue;
          if (PHPUNIT_INVOCATION_RE.test(value)) {
            recognizedCount += 1;
            pushLine(`recognized PHPUnit invocation declared in ${repoFile} (script \`${key}\`) — declaration presence only (test participation and execution are not established)`);
          } else {
            pushLine(`declared test command in ${repoFile} (script \`${key}\`) — command not a recognized runner invocation; not assessed (no runnability or verification conclusion)`);
          }
        }
      }
      continue;
    }
  }

  if (lines.length >= MAX_LINES) {
    lines.push('additional test-run configuration observations omitted (bounded disclosure)');
  }

  const complete = failures.length === 0 && malformed.length === 0;
  if (!complete) {
    pushLine(
      `test-run configuration inspection incomplete — ${failures.length} director${failures.length === 1 ? 'y' : 'ies'} could not be listed${malformed.length > 0 ? `; ${malformed.length} configuration artifact(s) unreadable or unparseable (${listItems(malformed)})` : ''}; configuration-absence conclusions withheld`,
    );
    return lines;
  }
  if (recognizedCount === 0) {
    if (lines.length === 0) {
      pushLine(
        'no recognized test-run configuration or invocation convention found among the inspected configuration artifacts — this does not establish that tests are dead or unrunnable',
      );
    }
    if (testFilesPresent) {
      pushLine(
        "verify how the existing tests are selected and executed; if no reproducible invocation exists, establish one using the project's existing framework, and confirm that the invocation selects the intended tests and propagates failures (investigation-first — no runnability or verification conclusion is established)",
      );
    }
  }
  return lines;
}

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
    // S3F: display-only configuration disclosures — never a finding, never a
    // score or readiness contribution, never a completion-status input.
    const configDisclosures = testConfigDisclosures(ctx, testFiles.length > 0);

    if (testFiles.length === 0) {
      ctx.log('  no test files found');
      return /** @type {any} */ ({ findings: [noTestsFinding(ctx)], limitations: configDisclosures.length > 0 ? configDisclosures : undefined });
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
      limitations: configDisclosures.length > 0 ? configDisclosures : undefined,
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
