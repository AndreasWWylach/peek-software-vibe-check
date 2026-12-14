// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-A bounded-execution contract fixtures (D-WP1-2, WP1-R02,
 * WP1-R04): wall-clock budgets with SIGTERM→SIGKILL escalation (no hang even
 * when the child ignores SIGTERM), hard capture limits that never silently
 * truncate, the documented environment allow-list (credentials never reach a
 * repository-trusted analyzer), launcher resolution with provenance, and
 * typed failure classes.
 *
 * Mutation-check targets (recorded in the WP1-A delivery): the environment
 * allow-list and the SIGKILL escalation are critical invariants — removing
 * either breaks fixtures below.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_TIMEOUT_MS,
  PHPSTAN_TIMEOUT_MS,
  ProviderCaptureLimitError,
  ProviderSpawnError,
  ProviderTimeoutError,
  buildProviderEnv,
  commandAvailable,
  resolveBinary,
  runCommand,
  runCommandCapture,
} from '../src/proc.mjs';

const FAKE_SECRET = 'VIBE_CHECK_FAKE_AWS_SECRET_ACCESS_KEY';
const FAKE_TOKEN = 'VIBE_CHECK_FAKE_GITHUB_TOKEN';

test('runCommandCapture returns stdout + exit status without throwing on non-zero exit', async () => {
  const { status, stdout, stderr, signal } = await runCommandCapture(process.execPath, [
    '-e',
    'console.log("ok"); process.stderr.write("warn"); process.exit(3)',
  ]);
  assert.equal(status, 3);
  assert.equal(stdout, 'ok\n');
  assert.equal(stderr, 'warn');
  assert.equal(signal, null);
});

test('runCommand throws on non-zero exit with stderr in the message', async () => {
  await assert.rejects(
    runCommand(process.execPath, ['-e', 'process.stderr.write("boom detail"); process.exit(4)']),
    /boom detail/,
  );
});

test('a signal-terminated process is distinguishable from an ordinary exit (F04): status null + signal', async () => {
  const { status, signal } = await runCommandCapture(process.execPath, ['-e', 'process.kill(process.pid, "SIGKILL")']);
  assert.equal(status, null);
  assert.equal(signal, 'SIGKILL');
});

test('a child that ignores SIGTERM is still terminated (SIGKILL escalation — no hang)', async () => {
  const started = Date.now();
  // `while :; do :; done` keeps bash alive WITHOUT subprocesses: the group
  // SIGTERM is ignored (trap), so only the SIGKILL escalation can end it.
  await assert.rejects(
    runCommandCapture('bash', ['-c', 'trap "" TERM; while :; do :; done'], { timeoutMs: 300 }),
    (err) => err instanceof ProviderTimeoutError && /exceeded its 300 ms execution budget/i.test(err.message),
  );
  const elapsed = Date.now() - started;
  // 300 ms budget + 5 s grace + margin. The assertion that matters: we came
  // back AT ALL — the pre-WP1 spawnSync wrapper hung forever here.
  assert.ok(elapsed < 15_000, `termination took ${elapsed} ms — expected budget + grace`);
});

test('a cooperative child is terminated promptly on timeout', async () => {
  const started = Date.now();
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 300 }),
    (err) => err instanceof ProviderTimeoutError,
  );
  assert.ok(Date.now() - started < 5_000, 'cooperative children must die within the budget, not the grace period');
});

test('capture overflow terminates the child and raises ProviderCaptureLimitError — never silent truncation', async () => {
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'process.stdout.write("x".repeat(1 << 20))'], { maxStdoutBytes: 4096 }),
    (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
  );
});

test('an unspawnable binary raises ProviderSpawnError', async () => {
  await assert.rejects(runCommandCapture('vibe-check-definitely-not-a-binary-xyz', []), (err) => err instanceof ProviderSpawnError);
});

test('analyzer subprocesses inherit ONLY the allow-listed environment — credentials never pass through', async () => {
  const secretBefore = process.env[FAKE_SECRET];
  const tokenBefore = process.env[FAKE_TOKEN];
  process.env[FAKE_SECRET] = 'AKIA-FAKE';
  process.env[FAKE_TOKEN] = 'ghp_fake';
  try {
    const { stdout } = await runCommandCapture(
      process.execPath,
      [
        '-e',
        `console.log(JSON.stringify({ secret: process.env.${FAKE_SECRET}, token: process.env.${FAKE_TOKEN}, path: typeof process.env.PATH, home: typeof process.env.HOME }))`,
      ],
    );
    const seen = JSON.parse(stdout);
    assert.equal(seen.secret, undefined, 'credential-shaped variable must NOT reach the analyzer');
    assert.equal(seen.token, undefined, 'credential-shaped variable must NOT reach the analyzer');
    assert.equal(seen.path, 'string', 'allow-listed PATH must pass through');
    assert.equal(seen.home, 'string', 'allow-listed HOME must pass through');
  } finally {
    if (secretBefore === undefined) delete process.env[FAKE_SECRET];
    else process.env[FAKE_SECRET] = secretBefore;
    if (tokenBefore === undefined) delete process.env[FAKE_TOKEN];
    else process.env[FAKE_TOKEN] = tokenBefore;
  }
});

test('buildProviderEnv applies call-site overrides as documented, justified exceptions', () => {
  const env = buildProviderEnv({ VIBE_CHECK_OVERRIDE: 'yes' });
  assert.equal(env.VIBE_CHECK_OVERRIDE, 'yes');
  assert.equal(env.PATH, process.env.PATH);
  assert.equal(env[FAKE_SECRET], undefined);
});

test('resolveBinary resolves the launcher via PATH with path provenance', () => {
  const resolved = resolveBinary('node');
  assert.equal(resolved.provenance, 'path');
  assert.ok(resolved.path, 'node must resolve via PATH');
});

test('resolveBinary records a declared path with declared provenance', () => {
  const resolved = resolveBinary('anything', { path: '/usr/local/bin/anything' });
  assert.deepEqual(resolved, { path: '/usr/local/bin/anything', provenance: 'declared' });
});

test('resolveBinary reports unknown provenance when the launcher cannot be resolved', () => {
  const resolved = resolveBinary('vibe-check-definitely-not-a-binary-xyz');
  assert.deepEqual(resolved, { path: null, provenance: 'unknown' });
});

test('launcher resolution is NOT execution evidence (WP1-R03): a project-local launcher that delegates is still just a launcher', () => {
  // The resolver answers only "what would we spawn". Even when a project-local
  // path resolves, provenance 'path'/'declared' says nothing about which
  // analyzer ACTUALLY executes after delegation — that evidence is gathered in
  // WP1-B. This fixture pins the contract that resolution output contains no
  // execution claim beyond launcher location.
  const resolved = resolveBinary('phpstan', { path: '/repo/vendor/bin/phpstan' });
  assert.equal(resolved.provenance, 'declared');
  assert.ok(!('executedVersion' in resolved), 'resolution must not fabricate execution identity');
  assert.ok(!('delegatesTo' in resolved), 'resolution must not fabricate delegation evidence');
});

test('commandAvailable probes keep working under the filtered environment', async () => {
  assert.equal(await commandAvailable('node'), true);
  assert.equal(await commandAvailable('vibe-check-definitely-not-a-binary-xyz'), false);
});

test('timeout budgets match the adjudicated D-WP1-2 decision (300 s phpstan / 120 s others)', () => {
  assert.equal(DEFAULT_TIMEOUT_MS, 120_000);
  assert.equal(PHPSTAN_TIMEOUT_MS, 300_000);
});
