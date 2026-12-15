// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview PHPStan golden test — runs the real `phpstan` binary over a
 * fixture with undefined method/class/function (the AI-hallucination class)
 * and asserts the provider maps only those. Skipped when `phpstan` is missing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { commandAvailable, runCommandCapture } from '../src/proc.mjs';
import { parsePhpstanJson, parsePhpstanRun, phpstanProvider } from '../src/providers/phpstan.mjs';

const FIXTURE = fileURLToPath(new URL('./fixtures/phpstan/bad.php', import.meta.url));

const phpstanAvailable = await commandAvailable('phpstan');
const skipReason = phpstanAvailable ? false : 'phpstan is not installed — e2e skipped';

test('phpstan golden: undefined method/class/function fire as QA advisories', { skip: skipReason }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-phpstan-golden-'));
  try {
    const neon = join(dir, 'phpstan.neon');
    writeFileSync(
      neon,
      [
        'parameters:',
        '    level: 5',
        '    paths:',
        `        - ${FIXTURE}`,
        `    tmpDir: ${join(dir, 'cache')}`,
        '',
      ].join('\n'),
      'utf8',
    );

    const { stdout } = await runCommandCapture('phpstan', ['analyse', '-c', neon, '--no-progress', '--no-ansi', '--error-format=json']);
    const findings = parsePhpstanJson(stdout, fileURLToPath(new URL('./fixtures/phpstan', import.meta.url)));
    const ids = findings.map((f) => f.source.ruleId);

    assert.ok(ids.includes('method.notFound'), `expected method.notFound, got ${ids.join(', ')}`);
    assert.ok(ids.includes('class.notFound'), `expected class.notFound, got ${ids.join(', ')}`);
    assert.ok(ids.includes('function.notFound'), `expected function.notFound, got ${ids.join(', ')}`);
    for (const f of findings) {
      assert.equal(f.advisory, true);
      assert.equal(f.pillar, 'qa');
      assert.equal(f.kind, 'hygiene');
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('phpstan golden: vendored extension loads for a framework app without its own extension', { skip: skipReason }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-phpstan-vendored-'));
  try {
    // A minimal composer app: real `composer.json` + `vendor/autoload.php`
    // gate (the application-resolution contract), no framework extension
    // installed — the engine must load the vendored copy.
    writeFileSync(join(root, 'composer.json'), '{}\n', 'utf8');
    mkdirSync(join(root, 'vendor'), { recursive: true });
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'vendor', 'autoload.php'), '<?php // minimal app autoload\n', 'utf8');
    writeFileSync(join(root, 'src', 'bad.php'), '<?php\nfunction demo(): void { new UndefinedVendoredClass(); }\n', 'utf8');

    /** @type {import('../src/types.mjs').RunContext} */
    const ctx = {
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: { symfony: true },
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    };
    const result = await phpstanProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctx));
    // WP1-B: clean completions return a record carrying execution evidence
    // (Option B); the registry accepts both record and legacy array shapes.
    const record = Array.isArray(result) ? null : result;
    const findings = /** @type {import('../src/types.mjs').Finding[]} */ (
      Array.isArray(result) ? result : (record?.findings ?? [])
    );
    const ids = findings.map((f) => f.source.ruleId);
    assert.ok(ids.includes('class.notFound'), `expected class.notFound via vendored extension, got ${ids.join(', ')}`);
    for (const f of findings) {
      assert.equal(f.advisory, true);
      assert.equal(f.pillar, 'qa');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('phpstan golden (WP1-B): execution evidence, identity and positive completeness on a real run', { skip: skipReason }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-phpstan-wp1b-'));
  try {
    writeFileSync(join(root, 'composer.json'), '{}\n', 'utf8');
    mkdirSync(join(root, 'vendor'), { recursive: true });
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'vendor', 'autoload.php'), '<?php // minimal app autoload\n', 'utf8');
    writeFileSync(join(root, 'src', 'bad.php'), '<?php\nfunction demo(): void { new UndefinedWp1bClass(); }\n', 'utf8');

    /** @type {import('../src/types.mjs').RunContext} */
    const ctx = {
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    };
    const result = await phpstanProvider.run(/** @type {any} */ ({}), /** @type {any} */ (ctx));
    const record = Array.isArray(result) ? null : result;
    assert.ok(record, 'WP1-B clean completions return a record');
    const evidence = /** @type {import('../src/assessment.mjs').ExecutionEvidence | null | undefined} */ (record?.executionEvidence);
    assert.ok(evidence, 'execution evidence must be populated');
    assert.equal(evidence.attempts.length, 1);
    assert.equal(evidence.attempts[0].captureIntegrity, 'ok');
    assert.equal(evidence.attempts[0].completeness, 'complete', 'a real non-truncated run is positively complete');
    assert.notEqual(evidence.attempts[0].shapeFamily, 'unknown', 'output shape family must be recognized');
    assert.equal(evidence.launcherVersionProbe?.status, 'ok', 'the bounded launcher version probe must succeed');
    assert.ok(evidence.launcherVersionProbe?.version, 'the probe version must be bounded and present');
    // F01/C01: executed identity is established ONLY by positive
    // execution-specific evidence, which the provider does not have — so the
    // identity stays UNRESOLVED with the evidence components preserved
    // (launcher attributes never stand in).
    assert.deepEqual(evidence.executedIdentity, {
      version: null,
      provenance: 'unknown',
      unresolved: { version: true, provenance: true },
    });
    assert.equal(evidence.launcher?.provenance, 'path', 'launcher evidence components are preserved');
    assert.equal(evidence.outputShape?.family, evidence.attempts[0].shapeFamily, 'output-shape evidence components are preserved');
    assert.notEqual(evidence.outputShape?.family, 'unknown');
    assert.deepEqual(record?.effectiveIdentity, { binary: null, version: null, provenance: 'unknown' }, 'no identity is derived without positive execution evidence');
    assert.equal(record?.completeness, 'complete');
    assert.deepEqual(evidence.populationSelection, { attempt: 1, reason: 'initial-retained' });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('phpstan golden (WP1-B/D-B03): honest unknown when no positive activation evidence is achievable in the bounded fixture', { skip: skipReason }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-phpstan-diff-'));
  try {
    // A minimal composer app whose source references a SYMFONY framework type.
    // The vendored phpstan-symfony extension ships Symfony-specific RULES,
    // not the framework class library — so within this bounded trusted
    // fixture no diagnostic DELTA that only activation explains is
    // achievable. Per D-B03 the golden asserts the HONEST outcome: the
    // provider classification stays unknown with a persisted limitation; an
    // unjustified adequate is never produced.
    writeFileSync(join(root, 'composer.json'), '{}\n', 'utf8');
    mkdirSync(join(root, 'vendor'), { recursive: true });
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'vendor', 'autoload.php'), '<?php // minimal app autoload\n', 'utf8');
    const source = '<?php\nnamespace App;\n\nuse Symfony\\Component\\DependencyInjection\\ContainerInterface;\n\nclass Demo {\n    public function run(ContainerInterface $c): void {\n        $c->get(\'unknown_service\');\n    }\n}\n';
    writeFileSync(join(root, 'src', 'demo.php'), source, 'utf8');

    /** @type {import('../src/types.mjs').RunContext} */
    const ctx = {
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    };

    // Baseline WITHOUT the extension: the framework type is an unknown class.
    const plainNeon = join(root, 'plain.neon');
    writeFileSync(
      plainNeon,
      ['parameters:', '    level: 5', '    paths:', `        - ${join(root, 'src')}`, `    tmpDir: ${join(root, 'plain-cache')}`, ''].join('\n'),
      'utf8',
    );
    const without = await runCommandCapture('phpstan', ['analyse', '-c', plainNeon, '--no-progress', '--no-ansi', '--error-format=json']);
    const withoutParsed = parsePhpstanRun(without.stdout, root);
    assert.ok(
      withoutParsed.findings.some((f) => f.source.ruleId === 'class.notFound' && /ContainerInterface/.test(f.title)),
      'baseline documents the framework-magic unknown',
    );

    // Run WITH the vendored extension through the provider (existing approved
    // mechanism, no trust expansion).
    const withCtx = /** @type {import('../src/types.mjs').RunContext} */ ({ ...ctx, stack: { symfony: true } });
    const withResult = await phpstanProvider.run(/** @type {any} */ ({}), /** @type {any} */ (withCtx));
    const withRecord = Array.isArray(withResult) ? null : withResult;
    assert.ok(withRecord, 'with-run returns a record');
    const withEvidence = /** @type {import('../src/assessment.mjs').ExecutionEvidence | null | undefined} */ (withRecord?.executionEvidence);
    assert.ok(withEvidence, 'with-run carries execution evidence');
    assert.equal(withEvidence.attempts[0].completeness, 'complete', 'the extension-loaded run is positively complete');

    // D-B03 boundary: no positive activation evidence is achievable here →
    // honest unknown + persisted limitation; adequate is NEVER produced.
    assert.equal(withRecord?.semanticContext, 'unknown', 'single-run classification must stay honest unknown');
    assert.ok(
      (withRecord?.limitations ?? []).some((l) => /semantic context unknown: extension selected and included, but activation is not positively evidenced/.test(l)),
      'the unknown semantic context must be disclosed as a limitation',
    );
    // The adequate classification is bounded to the contract-tier classifier
    // when POSITIVE evidence exists (tests/wp1b-phpstan.test.mjs) — never
    // manufactured from a single run.
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
