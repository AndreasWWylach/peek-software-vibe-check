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
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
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
// S3F — bounded test-runner configuration recognition (F01..F05, R01..R05).
// Evidence boundary (F01): recognition covers ONLY test-source presence and
// configuration/convention evidence — participation, executability and
// behavioral verification are NEVER established; unrecognized configuration
// is never called dead or unrunnable. R01: runners match as COMPLETE tokens
// in COMMAND position (`vitest-custom-wrapper`, `echo phpunit` never match).
// R02: filename presence never establishes configuration validity or module
// semantics; tox.ini is pytest evidence only with a `[pytest]` section.
// R03: optional lines are capped; omission + incomplete-inspection
// disclosures are ESSENTIAL and always survive. R04: guidance is keyed to
// OBSERVED unassessed command paths, never suppressed by unrelated recognized
// evidence. F03/F04/F05: path-scoped evidence; absence gated on complete
// inspection (failures recorded via the provider-local walk — C7-INV-01 not
// expanded); display-only, no finding/score/readiness/status consequence.
// ---------------------------------------------------------------------------

/** Pinned configuration artifact filenames (S3F-F02 — documented shapes only). */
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
 * Recognized NodeJS/TS test-runner shapes (S3F-R01 — complete token in
 * command position after an optional package-manager prefix).
 * `vitest-custom-wrapper`, `echo OK` and custom scripts do NOT match.
 */
const NODE_RUNNER_RE =
  /^\s*(?:npx\s+|pnpm\s+(?:exec\s+)?|yarn\s+|bunx?\s+)?(vitest|jest|mocha|ava|tap|playwright\s+test|cypress\s+(?:run|open)|node\s+--test|tsx\s+--test)(?=\s|$)/;

/** PHPUnit in a composer script value (S3F-R01 — complete token in command
 * position, optionally after `@php` / `vendor/bin/`; `echo phpunit` never
 * matches). */
const PHPUNIT_INVOCATION_RE = /^(?:@php\s+|vendor\/bin\/)?phpunit(?=\s|$)/i;

/** pytest section evidence in pyproject.toml (`[tool.pytest...]`). */
const PYPROJECT_PYTEST_RE = /^\s*\[tool\.pytest[^\]]*\]/m;

/** pytest section evidence in setup.cfg (`[tool:pytest]`). */
const SETUPCFG_PYTEST_RE = /^\s*\[tool:pytest\]/m;

/** pytest section evidence in tox.ini (`[pytest]` — S3F-R02: a tox.ini
 * WITHOUT this section is unrelated tox configuration, not pytest). */
const TOX_PYTEST_RE = /^\s*\[pytest\]/m;

/**
 * I3-02 — test-runner invocation evidence inside a referenced script
 * (STATIC text evidence only; the script is never executed). A project-local
 * wrapper whose content carries any of these establishes a CONFIGURED test
 * invocation — execution and behavior remain unestablished.
 */
const WRAPPER_RUNNER_RE =
  /\b(pytest|unittest|django\.test|get_runner|vitest|jest|mocha|ava|phpunit)\b|manage\.py\s+test|(?:npm|yarn|pnpm|bunx?)\s+test|\bgo\s+test\b|\bcargo\s+test\b/i;

/**
 * I3-02 — bounded project-local test-wrapper recognition.
 *
 * Scans command text (a CI config or a manifest script value) for
 * repo-relative command tokens whose basename contains `test`, RESOLVES each
 * candidate against existing repo files (bounded filesystem lookup), and
 * reads the referenced file to check for a test-runner invocation
 * (WRAPPER_RUNNER_RE). A match establishes a CONFIGURED INVOCATION only —
 * execution and behavior remain unestablished. A referenced script WITHOUT
 * runner evidence is NOT recognized (an unrelated script with a test-like
 * name). No execution, no shell interpretation, no recursive resolution.
 *
 * @param {string} repoRoot
 * @param {string} text — command text to scan.
 * @returns {{ wrapper: string } | null} the recognized repo-relative wrapper, or null.
 */
export function recognizeProjectTestWrapper(repoRoot, text) {
  const tokens = text.match(/\.{0,2}\/[A-Za-z0-9_.\/-]*test[A-Za-z0-9_.\/-]*/g) ?? [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const token of tokens) {
    const cleaned = token.replace(/^\.{0,2}\//, '').replace(/[^A-Za-z0-9_.\/-]+$/, '');
    if (!cleaned || cleaned.endsWith('/') || seen.has(cleaned)) continue;
    seen.add(cleaned);
    const abs = join(repoRoot, cleaned);
    if (!existsSync(abs)) continue;
    let stat;
    try {
      stat = statSync(abs);
    } catch {
      continue;
    }
    if (!stat.isFile()) continue;
    let content = '';
    try {
      content = readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    if (WRAPPER_RUNNER_RE.test(content)) return { wrapper: cleaned };
  }
  return null;
}

/**
 * Bounded extraction of test-script entries from a JSON manifest
 * (package.json / composer.json share this exact responsibility — S3F-R05).
 * @param {{ scripts?: unknown }} manifest — parsed JSON object.
 * @returns {Array<{ key: string; value: string }>} sorted `test`/`test:*`
 *   entries with non-empty string values.
 */
function testScriptEntries(manifest) {
  const scripts = manifest && typeof manifest === 'object' && manifest.scripts && typeof manifest.scripts === 'object' ? /** @type {Record<string, unknown>} */ (manifest.scripts) : null;
  if (!scripts) return [];
  /** @type {Array<{ key: string; value: string }>} */
  const out = [];
  for (const key of Object.keys(scripts).sort()) {
    if (!/^test($|:)/.test(key)) continue;
    const value = scripts[key];
    if (typeof value === 'string' && value.trim() !== '') out.push({ key, value });
  }
  return out;
}

/**
 * Parse a JSON configuration artifact; unparseable artifacts are recorded
 * (S3F-F04 — they withhold absence conclusions, never fabricate facts).
 * @param {string} content
 * @param {string} repoFile
 * @param {string[]} malformed
 * @returns {{ scripts?: unknown } | null} the parsed manifest, or null.
 */
function parseJsonManifest(content, repoFile, malformed) {
  try {
    return /** @type {{ scripts?: unknown }} */ (JSON.parse(content));
  } catch {
    malformed.push(`${repoFile} (unparseable)`);
    return null;
  }
}

/**
 * Bounded display-only test-run configuration disclosures (S3F Objective).
 * Positive facts are reported from successfully inspected artifacts; absence
 * requires complete inspection; guidance is keyed to observed unassessed
 * commands (S3F-R04) and never establishes runnability or verification.
 * @param {RunContext} ctx
 * @param {boolean} testFilesPresent — drives the guidance lines only.
 * @param {string[]} artifacts — configuration artifact paths from the shared
 *   discovery walk.
 * @param {string[]} failures — unlistable directories from the same walk.
 * @returns {string[]} bounded disclosure lines (display-only).
 */
export function testConfigDisclosures(ctx, testFilesPresent, artifacts, failures) {
  const MAX_LINES = 10;
  const MAX_LINE_CHARS = 600;
  const MAX_LISTED_PATHS = 8;
  /** @type {string[]} */
  const lines = [];
  /** @type {string[]} */
  const malformed = [];
  /** @type {string[]} */
  const unassessed = [];
  let recognizedCount = 0;
  let omitted = false;

  /** Cap a path listing; truncated listings are disclosed.
   * @param {string[]} items
   * @returns {string}
   */
  const listItems = (items) =>
    items.length > MAX_LISTED_PATHS ? `${items.slice(0, MAX_LISTED_PATHS).join(', ')}, … +${items.length - MAX_LISTED_PATHS} more` : items.join(', ');
  /** One OPTIONAL observation line: bounded, truncation disclosed.
   * @param {string} text
   */
  const pushLine = (text) => {
    if (lines.length >= MAX_LINES) {
      omitted = true;
      return;
    }
    lines.push(text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text);
  };
  /** One ESSENTIAL line: always survives the bounds (S3F-R03).
   * @param {string} text
   */
  const pushEssential = (text) => {
    lines.push(text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text);
  };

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

    if (base === 'package.json' || base === 'composer.json') {
      const manifest = parseJsonManifest(content, repoFile, malformed);
      if (!manifest) continue;
      const isComposer = base === 'composer.json';
      for (const { key, value } of testScriptEntries(manifest)) {
        const runner = isComposer ? (PHPUNIT_INVOCATION_RE.test(value) ? 'phpunit' : null) : NODE_RUNNER_RE.exec(value)?.[1]?.replace(/\s+/g, ' ').trim() ?? null;
        if (runner) {
          recognizedCount += 1;
          pushLine(
            `recognized test-runner invocation declared in ${repoFile} (script \`${key}\`, runner ${runner}) — declaration presence only (test selection, participation and execution are not established)`,
          );
        } else {
          // I3-02: a script value referencing an existing repo file whose
          // content carries a test-runner invocation is a RECOGNIZED
          // project-local test wrapper — a configured invocation, with
          // execution and behavior explicitly unestablished.
          const wrapper = recognizeProjectTestWrapper(ctx.repoRoot, value);
          if (wrapper) {
            recognizedCount += 1;
            pushLine(
              `project-local test wrapper recognized in ${repoFile} (script \`${key}\` references ${wrapper.wrapper}, which carries a test-runner invocation) — a CONFIGURED invocation is established; execution and behavior remain unestablished`,
            );
          } else {
            unassessed.push(repoFile);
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
        `Go module file present at ${repoFile} — file presence only (module semantics not assessed); \`go test\` is the language-convention invocation; no declared test command is established`,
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
    if (base === 'pytest.ini') {
      recognizedCount += 1;
      pushLine(`pytest configuration file present at ${repoFile} — documented filename convention only (configuration validity not assessed)`);
      continue;
    }
    if (base === 'tox.ini') {
      if (TOX_PYTEST_RE.test(content)) {
        recognizedCount += 1;
        pushLine(`recognized pytest configuration section in ${repoFile} — configuration presence only (test participation and execution are not established)`);
      } else {
        pushLine(`tox configuration present at ${repoFile} without a [pytest] section — not treated as pytest configuration`);
      }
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
      pushLine(`PHPUnit configuration file present at ${repoFile} — documented filename convention only (configuration validity not assessed)`);
      continue;
    }
  }

  if (omitted) {
    pushEssential('additional test-run configuration observations omitted (bounded disclosure)');
  }

  const complete = failures.length === 0 && malformed.length === 0;
  if (!complete) {
    // S3F-R03: the incomplete-inspection disclosure is ESSENTIAL — it must
    // survive saturation of the optional observation lines.
    pushEssential(
      `test-run configuration inspection incomplete — ${failures.length} director${failures.length === 1 ? 'y' : 'ies'} could not be listed${malformed.length > 0 ? `; ${malformed.length} configuration artifact(s) unreadable or unparseable (${listItems(malformed)})` : ''}; configuration-absence conclusions withheld`,
    );
    return lines;
  }
  if (testFilesPresent && unassessed.length > 0) {
    // S3F-R04: guidance is keyed to the OBSERVED unassessed commands — it is
    // never suppressed by unrelated recognized evidence elsewhere.
    pushEssential(
      `declared test command(s) in ${listItems([...new Set(unassessed)])} are not recognized runner invocations — verify how the tests associated with those commands are selected and executed; if no reproducible invocation exists, establish one using the project's existing framework, and confirm that the invocation selects the intended tests and propagates failures (investigation-first — no runnability or verification conclusion is established)`,
    );
  } else if (recognizedCount === 0) {
    if (lines.length === 0) {
      pushEssential(
        'no recognized test-run configuration or invocation convention found among the inspected configuration artifacts — this does not establish that tests are dead or unrunnable',
      );
    }
    if (testFilesPresent) {
      pushEssential(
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
    /** @type {string[]} */
    const seenConfig = [];
    /** @type {string[]} */
    const discoveryFailures = [];
    for (const target of targets) {
      collectFiles(target, ctx.repoRoot, seen, seenConfig, discoveryFailures);
    }
    const testFiles = [...new Set(seen)].filter(isTestFile);
    // S3F: display-only configuration disclosures — never a finding, never a
    // score or readiness contribution, never a completion-status input.
    const configDisclosures = testConfigDisclosures(ctx, testFiles.length > 0, seenConfig, discoveryFailures);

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
 * and data/docs files. S3F-R05 consolidation: the SAME walk collects the
 * pinned configuration artifacts (configOut) and accounts unlistable
 * directories (failures) — one provider-local traversal.
 * @param {string} dir — absolute directory.
 * @param {string} repoRoot
 * @param {string[]} out — accumulates repo-relative source paths.
 * @param {string[] | null} [configOut=null] - accumulates configuration
 *   artifact paths (pinned filenames, not subject to the non-code filter).
 * @param {string[] | null} [failures=null] - accumulates absolute paths of
 *   unlistable directories.
 */
function collectFiles(dir, repoRoot, out, configOut = null, failures = null) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    if (failures) failures.push(dir);
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      collectFiles(abs, repoRoot, out, configOut, failures);
    } else if (entry.isFile()) {
      const repoFile = toRepoFile(abs, repoRoot);
      if (configOut && CONFIG_FILENAMES.has(entry.name.toLowerCase())) configOut.push(repoFile);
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
