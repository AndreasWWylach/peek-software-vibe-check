// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for the PHPStan provider.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analysisPathsFor, buildNeonLines, classifyAttemptIntegrity, classifyFatalStderr, composerDependencyDirs, discoverComposerApps, parsePhpstanRun, planPhpstanRun, phpstanProvider, phpstanIdentifier, parsePhpstanJson, resolveExtensions, targetsInsideDependencyDirs } from '../src/providers/phpstan.mjs';

test('phpstanIdentifier passes through the identifier field, else derives it', () => {
  assert.equal(phpstanIdentifier({ identifier: 'method.notFound', message: 'x' }), 'method.notFound');
  assert.equal(phpstanIdentifier({ message: 'Call to an undefined method Foo::bar().' }), 'method.notFound');
  assert.equal(phpstanIdentifier({ message: 'Access to an undefined property Foo::$bar.' }), 'property.notFound');
  assert.equal(phpstanIdentifier({ message: 'Class Bar not found.' }), 'class.notFound');
});

test('I4-01: fatal stderr is classified into bounded kinds (resource exhaustion never reads as unrecognized output)', () => {
  assert.equal(classifyFatalStderr(''), null);
  assert.equal(classifyFatalStderr(null), null);
  assert.equal(
    classifyFatalStderr('Fatal error: Allowed memory size of 134217728 bytes exhausted (tried to allocate 2101248 bytes) in phar:///opt/analyzers/bin/phpstan/src/File/FileFinder.php on line 69'),
    'resource-exhaustion',
  );
  assert.equal(
    classifyFatalStderr('PHPStan process crashed because it reached configured PHP memory limit: 128M'),
    'resource-exhaustion',
  );
  assert.equal(classifyFatalStderr('Fatal error: Uncaught Error: Call to undefined function x()'), 'fatal-error');
  assert.equal(classifyFatalStderr('Invalid configuration: Service X not found.'), 'configuration-error');
  assert.equal(classifyFatalStderr('some unrelated warning text'), null);
});

test('I4-01: exit 255 with empty stdout and a memory-limit stderr is typed resource exhaustion, never unrecognized output family', () => {
  const exhausted = classifyAttemptIntegrity({
    captureOutcome: { outcome: 'captured' },
    exitStatus: 255,
    signal: null,
    parsed: null,
    fatalStderr: 'Fatal error: Allowed memory size of 134217728 bytes exhausted in phar:///opt/analyzers/bin/phpstan/src/File/FileFinder.php',
  });
  assert.equal(exhausted.executionStatus, 'analyzer-failure');
  assert.match(exhausted.reason ?? '', /resource exhaustion/);
  assert.match(exhausted.reason ?? '', /memory limit/);

  const fatal = classifyAttemptIntegrity({
    captureOutcome: { outcome: 'captured' },
    exitStatus: 255,
    signal: null,
    parsed: null,
    fatalStderr: 'Fatal error: Uncaught Error in phar:///opt/analyzers/bin/phpstan/src/X.php',
  });
  assert.match(fatal.reason ?? '', /phpstan fatal error/);

  const noStderr = classifyAttemptIntegrity({
    captureOutcome: { outcome: 'captured' },
    exitStatus: 255,
    signal: null,
    parsed: null,
    fatalStderr: '',
  });
  assert.match(noStderr.reason ?? '', /unrecognized output family/, 'no fabricated classification without stderr evidence');
});

test('I4-01: PHPStan-declared parse errors withhold completeness (result incomplete, never clean)', () => {
  const out = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 0, file_errors: 2 },
      files: {
        '/repo/lang/he/emails/x.php': {
          errors: 2,
          messages: [
            { message: "Syntax error, unexpected '>' on line 21", line: 21, ignorable: false, identifier: 'phpstan.parse' },
            { message: 'Syntax error, unexpected T_STRING on line 21', line: 21, ignorable: false, identifier: 'phpstan.parse' },
          ],
        },
      },
      errors: [],
    }),
    '/repo',
  );
  assert.equal(out.ok, true, 'population is valid — parse errors are not malformed entries');
  assert.equal(out.findings.length, 0);
  assert.equal(out.parseErrors, 2, 'parse-error declaration counted');
  assert.equal(out.completeness, 'partial', 'PHPStan declared the result incomplete — never a clean completion');
  assert.match(out.completenessReason ?? '', /declared the result incomplete/);

  // Zero parse errors: the established clean completion survives.
  const clean = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] }), '/repo');
  assert.equal(clean.parseErrors, 0);
  assert.equal(clean.completeness, 'complete');
});

test('parsePhpstanJson keeps the hallucination class and drops style/type noise', () => {
  const stdout = JSON.stringify({
    totals: { errors: 3, file_errors: 3 },
    files: {
      '/repo/app.php': {
        errors: 3,
        messages: [
          { message: 'Call to an undefined method Order::calculateTotl().', line: 8, identifier: 'method.notFound' },
          { message: 'Instantiated class NonExistentClass not found.', line: 11, identifier: 'class.notFound' },
          { message: 'Class Foo is neither abstract nor final.', line: 3, identifier: 'ergebnis.final' },
          { message: 'Parameter #1 $x expects string, int given.', line: 5, identifier: 'argument.type' },
        ],
      },
    },
  });

  const findings = parsePhpstanJson(stdout, '/repo');
  const ids = findings.map((f) => f.source.ruleId);
  assert.deepEqual(ids, ['method.notFound', 'class.notFound']);
  for (const f of findings) {
    assert.equal(f.kind, 'hygiene');
    assert.equal(f.pillar, 'qa');
    assert.equal(f.advisory, true);
    assert.equal(f.teardownId, null);
  }
  assert.equal(findings[0].file, 'app.php');
  assert.equal(findings[0].line, 8);
});

test('parsePhpstanJson accepts the phpstan 2.4 failed-run shape (error_details)', () => {
  // SolidInvoice pins phpstan 2.4.0; the phar launcher delegates to it and
  // 2.4 emits this agent-style JSON when errors exist. The parser must not
  // silently drop it (silent-zero class, REG-006/022).
  const stdout = JSON.stringify({
    tool: 'phpstan',
    result: 'failed',
    errors: 2,
    error_details: {
      '/repo/src/Listener/SessionRequestListener.php': [
        { line: 34, message: 'No error to ignore is reported on line 34.', identifier: 'ignore.unmatchedLine', ignorable: false },
        { line: 38, message: 'Instantiated class MissingDependency not found.', identifier: 'class.notFound', tip: 'x' },
      ],
      '/repo/src/InvoiceBundle/Entity/RecurringInvoice.php': [
        { line: 347, message: 'No error to ignore is reported on line 347.', identifier: 'ignore.unmatchedLine' },
      ],
    },
    instructions: '…',
  });

  const findings = parsePhpstanJson(stdout, '/repo');
  const ids = findings.map((f) => f.source.ruleId);
  assert.deepEqual(ids, ['class.notFound'], 'only the hallucination class survives, style noise drops');
  assert.equal(findings[0].file, 'src/Listener/SessionRequestListener.php');
  assert.equal(findings[0].line, 38);
  assert.equal(findings[0].advisory, true);
});

test('phpstan applicable gates on the php language', () => {
  /** @type {import('../src/types.mjs').ScanConfig} */
  const phpConfig = { version: 1, engine: '>=0.1.0', targets: ['src/'], exclude: [], languages: ['php'], enabledRules: [], ruleParams: {}, scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } }, quiz: undefined };
  /** @type {import('../src/types.mjs').ScanConfig} */
  const jsConfig = { version: 1, engine: '>=0.1.0', targets: ['src/'], exclude: [], languages: ['javascript'], enabledRules: [], ruleParams: {}, scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } }, quiz: undefined };
  assert.equal(phpstanProvider.applicable(phpConfig), true);
  assert.equal(phpstanProvider.applicable(jsConfig), false);
});

test('resolveExtensions: app copy wins, vendored fallback, larastan stays missing', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-phpstan-ext-'));
  try {
    mkdirSync(join(root, 'vendor'), { recursive: true });

    // Symfony app WITHOUT the extension in its vendor → vendored copy.
    const symfony = resolveExtensions({ symfony: true }, root);
    assert.equal(symfony.missing.length, 0);
    assert.equal(symfony.vendored.length, 1);
    assert.match(symfony.vendored[0] ?? '', /phpstan-symfony/);
    assert.equal(symfony.includes.length, 2, 'extension.neon + rules.neon');
    assert.ok(symfony.autoloadFile, 'vendored autoload path set');

    // App ships the extension → nothing vendored, nothing missing.
    mkdirSync(join(root, 'vendor', 'phpstan', 'phpstan-symfony'), { recursive: true });
    const appOwned = resolveExtensions({ symfony: true }, root);
    assert.equal(appOwned.vendored.length, 0);
    assert.equal(appOwned.includes.length, 0);
    assert.equal(appOwned.missing.length, 0);
    assert.equal(appOwned.autoloadFile, null);

    // Pimcore + symfony share one extension — no double-include.
    rmSync(join(root, 'vendor', 'phpstan', 'phpstan-symfony'), { recursive: true, force: true });
    const both = resolveExtensions({ pimcore: true, symfony: true }, root);
    assert.equal(both.vendored.length, 1);
    assert.equal(both.includes.length, 2);

    // Laravel without larastan (not vendored) → missing → skip.
    const laravel = resolveExtensions({ laravel: true }, root);
    assert.equal(laravel.missing.length, 1);
    assert.match(laravel.missing[0] ?? '', /larastan/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

/** Build a temp repo layout from a spec: { 'composer.json': '', 'vendor/autoload.php': '' } etc.
 * @param {Record<string, string>} files
 * @returns {string} root path
 */
function makeRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-phpstan-app-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }
  return root;
}

test('discoverComposerApps: root app, nested apps, vendor junk and test fixtures never count', () => {
  const root = makeRepo({
    'composer.json': '{}',
    'api/composer.json': '{}',
    'client/composer.json': '{}',
    'api/vendor/some/pkg/composer.json': '{}', // inside vendor → ignored
    'api/vendor/autoload.php': '<?php',
    'tests/fixtures/php-app/composer.json': '{}', // fixture dir → ignored
  });
  try {
    const apps = discoverComposerApps(root);
    assert.deepEqual(apps, [root, join(root, 'api'), join(root, 'client')], 'root first (shallowest), then targets, vendor and fixtures excluded');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: root-level Composer app resolves to the repository root', () => {
  const root = makeRepo({
    'composer.json': '{}',
    'vendor/autoload.php': '<?php',
    'src/a.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'src')]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') {
      assert.equal(plan.appRoot, root);
      assert.deepEqual(plan.limitations, []);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: nested Composer app (mixed-stack monorepo) resolves inside the target', () => {
  const root = makeRepo({
    'client/package.json': '{}',
    'api/composer.json': '{}',
    'api/vendor/autoload.php': '<?php',
    'api/app/a.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'api'), join(root, 'client')]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') assert.equal(plan.appRoot, join(root, 'api'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: nested app without installed dependencies → missing-prerequisite', () => {
  const root = makeRepo({
    'api/composer.json': '{}',
    'api/app/a.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'api')]);
    assert.deepEqual(plan, {
      action: 'skip',
      status: 'missing-prerequisite',
      reason: `Composer application(s) without installed dependencies: ${join(root, 'api')} — vendor/autoload.php missing. Run composer install to enable PHPStan.`,
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: no Composer application → not-applicable', () => {
  const root = makeRepo({ 'client/package.json': '{}', 'src/a.php': '<?php' });
  try {
    const plan = planPhpstanRun(root, [join(root, 'src'), join(root, 'client')]);
    assert.equal(plan.action, 'skip');
    if (plan.action === 'skip') assert.equal(plan.status, 'not-applicable');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: multiple installable Composer apps → unsupported, never silent first-pick', () => {
  const root = makeRepo({
    'a/composer.json': '{}',
    'a/vendor/autoload.php': '<?php',
    'b/composer.json': '{}',
    'b/vendor/autoload.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'a'), join(root, 'b')]);
    assert.equal(plan.action, 'skip');
    if (plan.action === 'skip') {
      assert.equal(plan.status, 'unsupported');
      assert.match(plan.reason, /Multiple Composer applications/);
      assert.match(plan.reason, /separately/);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: one installable app + uninstalled siblings → run with partial-analysis limitation', () => {
  const root = makeRepo({
    'a/composer.json': '{}',
    'a/vendor/autoload.php': '<?php',
    'b/composer.json': '{}',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'a'), join(root, 'b')]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') {
      assert.equal(plan.appRoot, join(root, 'a'));
      assert.equal(plan.limitations.length, 1);
      assert.match(plan.limitations[0] ?? '', new RegExp(join(root, 'b').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('parsePhpstanJson: nested-application absolute paths normalize to repository-relative paths', () => {
  const stdout = JSON.stringify({
    totals: { errors: 1, file_errors: 1 },
    files: {
      '/repo/api/app/Http/Controllers/DashboardController.php': {
        errors: 1,
        messages: [
          { message: 'Call to an undefined method Order::totl().', line: 42, identifier: 'method.notFound' },
        ],
      },
    },
  });
  const findings = parsePhpstanJson(stdout, '/repo');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, 'api/app/Http/Controllers/DashboardController.php');
  assert.equal(findings[0].line, 42);
});

// --- I-01: effective analysis scope ---

test('analysisPathsFor: app-scoped intersection, never broadens ownership', () => {
  const app = '/repo/api';
  // Inside-app target kept; app-containing target narrowed to the app; disjoint target dropped.
  assert.deepEqual(
    analysisPathsFor(['/repo/api/app', '/repo', '/repo/client'], app),
    ['/repo/api', '/repo/api/app'],
  );
  assert.deepEqual(analysisPathsFor(['/repo', '/repo/client'], app), ['/repo/api'], 'containing target narrows to the app root');
  assert.deepEqual(analysisPathsFor(['/repo/client'], app), []);
});

test('planPhpstanRun: target scope disjoint from the app → excluded-by-scope skip', () => {
  const root = makeRepo({
    'api/composer.json': '{}',
    'api/vendor/autoload.php': '<?php',
    'client/package.json': '{}',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'client')]);
    assert.equal(plan.action, 'skip');
    if (plan.action === 'skip') {
      assert.equal(plan.status, 'excluded-by-scope');
      assert.match(plan.reason, /outside the configured scan targets/);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('planPhpstanRun: mixed apps exclude the uninstalled application from analysis paths', () => {
  const root = makeRepo({
    'a/composer.json': '{}',
    'a/vendor/autoload.php': '<?php',
    'a/src/x.php': '<?php',
    'b/composer.json': '{}',
    'b/src/y.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'a/src'), join(root, 'b/src')]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') {
      assert.equal(plan.appRoot, join(root, 'a'));
      assert.deepEqual(plan.analysisPaths, [join(root, 'a/src')], 'uninstalled app b is NOT in the analysis paths');
      assert.equal(plan.limitations.length, 1);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('buildNeonLines: analysis paths, established dependency dirs and configured exclusions reach the neon', () => {
  const lines = buildNeonLines({
    targets: ['/repo/api/src'],
    includes: [],
    appRoot: '/repo/api',
    excludes: ['vendor', 'fixtures'],
    stack: {},
    tmpDir: '/tmp/cache',
    dependencyDirs: ['/repo/api/vendor'],
  });
  assert.ok(lines.includes('        - /repo/api/src'), 'analysis path present');
  assert.ok(lines.includes('    excludePaths:'), 'excludePaths emitted');
  assert.ok(lines.includes('        analyseAndScan:'), 'structured analyseAndScan section');
  assert.ok(lines.includes('        - */vendor/*'), 'segment wildcard covers nested vendor (config exclude)');
  assert.ok(lines.includes('        - /repo/api/vendor/*'), 'absolute app-vendor pattern emitted');
  assert.ok(lines.includes('        - */fixtures/*'), 'config exclusion reaches PHPStan');
  assert.equal(lines.filter((l) => l === '        - /repo/api/vendor/*').length, 1, 'dependency-dir pattern deduplicated against the config exclude');
  assert.ok(lines.includes('    tmpDir: /tmp/cache'), 'tmpDir inside the parameters section');
  assert.ok(!lines.includes('includes:'), 'no includes section when nothing to include');
  assert.ok(!lines.some((l) => l.includes('/repo/client')), 'disjoint target never appears');
  const withIncludes = buildNeonLines({ targets: ['/repo/api/src'], includes: ['/vendored/extension.neon'], appRoot: '/repo/api', excludes: [], stack: {}, tmpDir: '/tmp/cache' });
  assert.ok(withIncludes.indexOf('    tmpDir: /tmp/cache') < withIncludes.indexOf('includes:'), 'tmpDir precedes includes');
  // I4-F01: NO unconditional vendor exclusion — only the ESTABLISHED
  // dependency directories passed by the caller are excluded.
  const onlyDepDirs = buildNeonLines({ targets: ['/repo/api'], includes: [], appRoot: '/repo/api', excludes: [], stack: {}, tmpDir: '/tmp/cache', dependencyDirs: ['/repo/api/vendor'] });
  assert.ok(onlyDepDirs.includes('        - /repo/api/vendor/*'), 'established dependency dir emitted');
  assert.ok(!onlyDepDirs.includes('        - */vendor/*'), 'no unconditional wildcard without a config entry');
  const noExcludes = buildNeonLines({ targets: ['/repo/api'], includes: [], appRoot: '/repo/api', excludes: [], stack: {}, tmpDir: '/tmp/cache' });
  assert.ok(!noExcludes.includes('    excludePaths:'), 'no excludePaths when nothing is excluded (no fabricated exclusion scope)');
});

test('I4-F01: composerDependencyDirs is the actual boundary — composer.json parent, existing dir, inside the analysis scope', () => {
  const root = makeRepo({
    'composer.json': '{}',
    'vendor/autoload.php': '<?php',
    'vendor/lib/x.php': '<?php',
    // Application-owned source under a nested directory merely NAMED
    // vendor with NO composer.json parent: never a dependency directory.
    'src/vendor/OwnCode.php': '<?php',
    // A nested composer app under the scope: its vendor IS managed.
    'apps/backend/composer.json': '{}',
    'apps/backend/vendor/autoload.php': '<?php',
    // A composer app OUTSIDE the analysis scope: not part of the boundary.
    'other/composer.json': '{}',
    'other/vendor/autoload.php': '<?php',
  });
  try {
    const whole = composerDependencyDirs(root, [root]);
    assert.deepEqual(
      whole.sort(),
      [join(root, 'apps', 'backend', 'vendor'), join(root, 'other', 'vendor'), join(root, 'vendor')].sort(),
      'every Composer-managed vendor dir under the whole-repo scope',
    );
    assert.ok(!whole.includes(join(root, 'src', 'vendor')), 'application-owned src/vendor is NOT excluded');
    // Narrower scope: nothing under src has a composer.json parent — no
    // boundary at all, nothing excluded, nothing fabricated.
    const narrow = composerDependencyDirs(root, [join(root, 'src')]);
    assert.deepEqual(narrow, [], 'vendor is not under the narrower analysis scope');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I4-F01: a configured target inside an established dependency dir is disclosed, never silently swallowed', () => {
  const root = makeRepo({
    'composer.json': '{}',
    'vendor/autoload.php': '<?php',
    'vendor/lib/x.php': '<?php',
    'src/a.php': '<?php',
  });
  try {
    const target = join(root, 'vendor', 'lib');
    const plan = planPhpstanRun(root, [target]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') {
      assert.deepEqual(plan.dependencyDirs, [join(root, 'vendor')]);
      assert.equal(plan.limitations.length, 1, 'the conflict is disclosed');
      assert.match(plan.limitations[0] ?? '', /lies inside the Composer-managed dependency directory/);
    }
    const conflicts = targetsInsideDependencyDirs([target, join(root, 'src')], [join(root, 'vendor')]);
    assert.equal(conflicts.length, 1, 'only the target inside the dependency dir conflicts');
    assert.equal(conflicts[0]?.target, target);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I4-F01: narrower targets than the app root carry no dependency-dir boundary (nothing traversed, nothing excluded)', () => {
  const root = makeRepo({
    'composer.json': '{}',
    'vendor/autoload.php': '<?php',
    'src/a.php': '<?php',
  });
  try {
    const plan = planPhpstanRun(root, [join(root, 'src')]);
    assert.equal(plan.action, 'run');
    if (plan.action === 'run') {
      assert.deepEqual(plan.dependencyDirs, [], 'vendor is not under the analysis scope');
      assert.equal(plan.limitations.length, 0);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- I-02: output integrity ---

test('parsePhpstanRun: valid zero-finding classic output is a recognized completed analysis', () => {
  const out = parsePhpstanRun(JSON.stringify({ totals: { errors: 0, file_errors: 0 }, files: {}, errors: [] }), '/repo');
  assert.equal(out.ok, true);
  assert.equal(out.findings.length, 0);
});

test('parsePhpstanRun: filtered style-only diagnostics remain a successful zero-retained analysis', () => {
  const out = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: {
        '/repo/a.php': {
          errors: 1,
          messages: [{ message: 'Class Foo is neither abstract nor final.', line: 1, identifier: 'ergebnis.final' }],
        },
      },
    }),
    '/repo',
  );
  assert.equal(out.ok, true);
  assert.equal(out.findings.length, 0, 'selection policy unchanged: style noise still dropped');
});

test('parsePhpstanRun: valid nonzero diagnostic output keeps its findings', () => {
  const out = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 1 },
      files: {
        '/repo/a.php': {
          errors: 1,
          messages: [{ message: 'Call to an undefined method A::b().', line: 3, identifier: 'method.notFound' }],
        },
      },
    }),
    '/repo',
  );
  assert.equal(out.ok, true);
  assert.equal(out.findings.length, 1);
});

test('parsePhpstanRun: phpstan 2.4 success shape (result: passed) is a recognized completed analysis', () => {
  // Empirically captured from the pinned 2.4.0 phar (SolidInvoice vendor):
  // {"tool":"phpstan","result":"passed","errors":0} on a clean run, exit 0.
  const out = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'passed', errors: 0 }), '/repo');
  assert.equal(out.ok, true);
  assert.equal(out.findings.length, 0);
});

test('parsePhpstanRun: phpstan 2.4 failed WITHOUT error_details is a tool-level failure, not a completion', () => {
  const out = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'failed', errors: 0 }), '/repo');
  assert.equal(out.ok, false);
  assert.equal(out.toolError, true);
  assert.match(out.reason, /failed run without per-file diagnostics/);
});

test('parsePhpstanRun: unknown phpstan 2.4 result values are not recognized as success', () => {
  const out = parsePhpstanRun(JSON.stringify({ tool: 'phpstan', result: 'ok' }), '/repo');
  assert.equal(out.ok, false);
  assert.match(out.reason, /unrecognized phpstan result value/);
});

test('parsePhpstanRun: classic non-empty top-level errors array is a tool error, not a completion', () => {
  // Principal-review counterexample: recognized `files` object but internal
  // analysis errors at the top level.
  const out = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 1, file_errors: 0 },
      files: {},
      errors: ['Internal analysis error'],
    }),
    '/repo',
  );
  assert.equal(out.ok, false);
  assert.equal(out.toolError, true);
  assert.match(out.reason, /tool-level errors/);
});

test('parsePhpstanRun: tool errors preserve per-file diagnostic evidence', () => {
  const out = parsePhpstanRun(
    JSON.stringify({
      totals: { errors: 2, file_errors: 1 },
      files: {
        '/repo/a.php': {
          errors: 1,
          messages: [{ message: 'Call to an undefined method A::b().', line: 3, identifier: 'method.notFound' }],
        },
      },
      errors: ['Internal analysis error', 'Second internal error'],
    }),
    '/repo',
  );
  assert.equal(out.ok, false);
  assert.equal(out.toolError, true);
  assert.equal(out.findings.length, 1, 'valid per-file evidence preserved for a partial status');
});

test('parsePhpstanRun: malformed JSON is NOT a completed analysis', () => {
  const out = parsePhpstanRun('<html>fatal error</html>', '/repo');
  assert.equal(out.ok, false);
  assert.match(out.reason, /not valid JSON/);
});

test('parsePhpstanRun: valid JSON with an unrecognized structure is NOT a completed analysis', () => {
  const out = parsePhpstanRun(JSON.stringify({ foo: 'bar' }), '/repo');
  assert.equal(out.ok, false);
  assert.match(out.reason, /unrecognized phpstan output structure/);
});

test('parsePhpstanRun: empty output is NOT a completed analysis', () => {
  const out = parsePhpstanRun('', '/repo');
  assert.equal(out.ok, false);
  assert.match(out.reason, /empty phpstan output/);
});
