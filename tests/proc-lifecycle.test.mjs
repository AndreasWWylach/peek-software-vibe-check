// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-A correction lifecycle fixtures (WP1A-F01–F05):
 *
 * - F01: availability probes run through bounded execution — a `--version`
 *   probe that ignores SIGTERM must terminate via escalation and yield `false`
 *   (production-path fixture through `commandAvailable` with a PATH shim).
 * - F02: unified termination lifecycle — cooperative and SIGTERM-ignoring
 *   capture-overflow subprocesses actually DIE (verified by PID probing, not
 *   just by exception receipt); settlement never waits for `close` when a
 *   descendant retains inherited output pipes; spawn errors leave no lingering
 *   budget timer.
 * - F03: byte budgets are enforced on incoming BYTES (multibyte characters
 *   overflow by bytes, not code points); exact-boundary passes; UTF-8 text
 *   split across chunk boundaries decodes intact; stdout/stderr budgets are
 *   independent.
 * - F04/F05: outcome evidence (stderr + signal) and truthful error wording.
 *
 * All fixture subprocesses are disposable and are explicitly reaped.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  ProviderCaptureLimitError,
  ProviderSpawnError,
  ProviderTimeoutError,
  commandAvailable,
  runCommand,
  runCommandCapture,
} from '../src/proc.mjs';

// ---------------------------------------------------------------------------
// SAFETY INTERCEPTOR (learned the hard way — killed this WSL2 session):
// On Linux, kill(-1, sig) BROADCASTS the signal to every process the caller
// can signal, kill(0, sig) targets the caller's own process group, and pid 1
// is init. Node does NOT validate these. This file runs subprocess fixtures,
// so ANY request for a broadcast-capable target now fails loudly instead of
// taking the machine down. Group kills (-pid with pid ≥ 2) stay permitted.
// ---------------------------------------------------------------------------
const realProcessKill = process.kill;
process.kill = /** @type {typeof process.kill} */ (
  (pid, signal) => {
    if (typeof pid !== 'number' || !Number.isInteger(pid) || pid === 0 || pid === 1 || pid === -1) {
      throw new Error(
        `SAFETY: refusing process.kill target ${String(pid)} (broadcast/init-capable) — fixture or engine bug`,
      );
    }
    return realProcessKill(pid, signal);
  }
);

/**
 * Record + delegate wrapper for the safety tests — every signal target issued
 * while the wrapper is installed lands in `targets` for later inspection.
 * @param {number[]} targets
 * @returns {typeof process.kill}
 */
function recordingKill(targets) {
  return (pid, signal) => {
    if (typeof pid === 'number') targets.push(pid);
    return realProcessKill(pid, signal);
  };
}

/**
 * @param {string} name — shim filename (no extension).
 * @param {string} script — POSIX shell body (may reference $$).
 * @returns {{ dir: string; bin: string; pidFile: string }}
 */
function makeShim(name, script) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-shim-'));
  const pidFile = join(dir, 'pid');
  const bin = join(dir, name);
  writeFileSync(bin, `#!/bin/sh\necho $$ > '${pidFile}'\n${script}\n`, 'utf8');
  chmodSync(bin, 0o755);
  return { dir, bin, pidFile };
}

/**
 * Poll until the process is gone (ESRCH) or the deadline passes.
 * Null/unsafe pids are treated as already gone — a missing pid file must
 * never turn into a signal to pid -1 (broadcast) or any other bogus target.
 * @param {number | null} pid
 * @param {number} timeoutMs
 * @returns {Promise<boolean>} true when the process is confirmed gone.
 */
async function waitGone(pid, timeoutMs) {
  if (pid === null || !Number.isInteger(pid) || pid <= 0) return true;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    if (Date.now() > deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

/**
 * @param {number | null} pid — guarded: null/unsafe targets are ignored.
 */
function killSilently(pid) {
  if (pid === null || !Number.isInteger(pid) || pid <= 0) return;
  try {
    process.kill(pid, 'SIGKILL');
  } catch {
    // already gone
  }
}

/**
 * Read a recorded pid file. Returns null when unreadable/invalid — NEVER -1,
 * because -1 fed into a kill helper is a broadcast SIGKILL on Linux.
 * @param {string} file
 * @returns {number | null}
 */
function readPid(file) {
  try {
    const pid = Number(readFileSync(file, 'utf8').trim());
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// F01 — bounded availability probes
// ---------------------------------------------------------------------------

test('F01: a --version probe that ignores SIGTERM terminates via escalation and yields false (production path)', async () => {
  const shim = makeShim('vibecheckprobe', 'trap "" TERM\nwhile :; do :; done');
  const started = Date.now();
  try {
    const available = await commandAvailable('vibecheckprobe', {
      timeoutMs: 300,
      env: { PATH: `${shim.dir}:${process.env.PATH ?? ''}` },
    });
    assert.equal(available, false);
    assert.ok(Date.now() - started < 15_000, 'probe must be bounded by budget + grace');
    // Verify ACTUAL lifecycle, not just the exception: the shim must be dead.
    const pid = readPid(shim.pidFile);
    assert.notEqual(pid, null, 'probe shim must have written its pid file');
    assert.ok(await waitGone(pid, 8_000), `probe subprocess ${pid} survived termination`);
  } finally {
    rmSync(shim.dir, { recursive: true, force: true });
  }
});

test('F01: a cooperative --version probe resolves true; a non-zero probe resolves false', async () => {
  const okShim = makeShim('vibecheckok', 'echo "vibecheckok 1.2.3"\nexit 0');
  const badShim = makeShim('vibecheckbad', 'echo "broken"\nexit 3');
  try {
    const env = { PATH: `${okShim.dir}:${badShim.dir}:${process.env.PATH ?? ''}` };
    assert.equal(await commandAvailable('vibecheckok', { env, timeoutMs: 5_000 }), true);
    assert.equal(await commandAvailable('vibecheckbad', { env, timeoutMs: 5_000 }), false);
    assert.equal(await commandAvailable('vibecheckmissing', { env, timeoutMs: 5_000 }), false);
  } finally {
    rmSync(okShim.dir, { recursive: true, force: true });
    rmSync(badShim.dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// F02 — unified termination lifecycle
// ---------------------------------------------------------------------------

test('F02: cooperative capture-overflow subprocess is terminated and actually dies', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-overflow-'));
  const pidFile = join(dir, 'pid');
  const started = Date.now();
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          `require('node:fs').writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); ` +
            `setInterval(() => process.stdout.write('x'.repeat(64)), 1); setInterval(() => {}, 1000);`,
        ],
        { maxStdoutBytes: 1024 },
      ),
      (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
    );
    assert.ok(Date.now() - started < 8_000, 'overflow must settle immediately');
    const pid = readPid(pidFile);
    assert.notEqual(pid, null, 'overflow subprocess must have written its pid file');
    assert.ok(await waitGone(pid, 8_000), `overflow subprocess ${pid} survived termination`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('F02: SIGTERM-ignoring overflow subprocess is killed by the SIGKILL escalation', async () => {
  const shim = makeShim('vibecheckoverflow', 'trap "" TERM PIPE\nwhile :; do printf "x%.0s" {1..10000}; sleep 0.001; done');
  const started = Date.now();
  try {
    await assert.rejects(
      runCommandCapture(shim.bin, [], { maxStdoutBytes: 1024 }),
      (err) => err instanceof ProviderCaptureLimitError,
    );
    // Budget: immediate settlement + 5 s grace + margin.
    assert.ok(Date.now() - started < 15_000, 'overflow lifecycle must be bounded');
    const pid = readPid(shim.pidFile);
    assert.notEqual(pid, null, 'overflow shim must have written its pid file');
    assert.ok(await waitGone(pid, 8_000), `SIGTERM-ignoring overflow subprocess ${pid} survived escalation`);
  } finally {
    killSilently(readPid(shim.pidFile));
    rmSync(shim.dir, { recursive: true, force: true });
  }
});

test('F02: settlement never waits for close — a descendant retaining output pipes cannot delay the outcome', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-pipes-'));
  const pidFile = join(dir, 'pid');
  const started = Date.now();
  let descendantPid = null;
  try {
    // The child exits 0 immediately but leaves a detached `sleep` holding the
    // inherited output pipes — `close` can never fire. The outcome must still
    // arrive promptly from the `exit` event.
    const { status } = await runCommandCapture(
      process.execPath,
      [
        '-e',
        `const { spawn } = require('node:child_process'); const fs = require('node:fs'); ` +
          `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true }); ` +
          `fs.writeFileSync(${JSON.stringify(pidFile)}, String(s.pid)); s.unref(); process.exit(0);`,
      ],
      { timeoutMs: 5_000 },
    );
    assert.equal(status, 0, 'the child exited cleanly — the outcome must reflect that');
    assert.ok(Date.now() - started < 10_000, 'the exit event, not close, must settle the capture');
  } finally {
    descendantPid = readPid(pidFile);
    killSilently(descendantPid);
    rmSync(dir, { recursive: true, force: true });
  }
  assert.notEqual(descendantPid, null, 'fixture descendant must have written its pid file');
  assert.ok(await waitGone(descendantPid, 5_000), 'fixture descendant must be reaped');
});

test('F02: no signal is ever sent after the leader exits — escalation cancels at exit (recycled-pid hazard)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-no-post-exit-kill-'));
  const marker = join(dir, 'survived');
  const descendantPidFile = join(dir, 'descendant-pid');
  let descendantPid = null;
  try {
    // Leader: ignores SIGTERM, self-exits DURING the termination grace window
    // (before the would-be SIGKILL). Descendant: same process group, ignores
    // SIGTERM, holds the inherited stdout pipe, and writes a survival marker
    // after the would-be escalation moment.
    //
    // Fixed behavior: the leader's exit cancels the escalation, the descendant
    // survives and writes the marker. Buggy behavior (kill-after-exit, e.g.
    // timers cleared only by close): the SIGKILL hits the group after the
    // leader died — potentially a RECYCLED pid — and the marker never appears.
    //
    // Timing: the 800 ms budget gives the descendant's node process ample time
    // to install its SIGTERM handler under loaded `node --test` conditions
    // (a 300 ms budget raced the descendant's startup and made this fixture
    // flaky). The leader exits at 1100 ms; the would-be SIGKILL moment is
    // 800 + 5000 = 5800 ms; the descendant writes the marker at ~7050 ms.
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `process.on('SIGTERM', () => {});`,
            // The descendant receives the marker path via argv[1] — embedding
            // it into the nested script string leaks the quotes (the path
            // would parse as a bogus regex literal and kill the descendant
            // with a syntax error, which is exactly what an earlier version
            // of this fixture did).
            `const childScript = "process.on('SIGTERM', () => {}); setTimeout(() => require('node:fs').writeFileSync(process.argv[1], 'alive'), 7000); setInterval(() => {}, 1000);";`,
            `const d = spawn(process.execPath, ['-e', childScript, ${JSON.stringify(marker)}], { stdio: ['ignore', 'inherit', 'inherit'] });`,
            `fs.writeFileSync(${JSON.stringify(descendantPidFile)}, String(d.pid));`,
            `setTimeout(() => process.exit(0), 1100);`,
          ].join('\n'),
        ],
        { timeoutMs: 800 },
      ),
      (err) => err instanceof ProviderTimeoutError,
    );
    // Wait past the would-be SIGKILL moment (budget 0.8 s + grace 5 s).
    await new Promise((resolve) => setTimeout(resolve, 7_000));
    assert.equal(readFileSync(marker, 'utf8'), 'alive', 'descendant must survive — no signal after exit');
  } finally {
    descendantPid = readPid(descendantPidFile);
    killSilently(descendantPid);
    rmSync(dir, { recursive: true, force: true });
  }
  assert.notEqual(descendantPid, null, 'fixture descendant must have written its pid file');
  assert.ok(await waitGone(descendantPid, 5_000), 'fixture descendant must be reaped');
});

test('F02: a spawn failure settles immediately and leaves no lingering budget timer', async () => {
  const before = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
  await assert.rejects(
    runCommandCapture('vibe-check-definitely-not-a-binary-xyz', [], { timeoutMs: 120_000 }),
    (err) => err instanceof ProviderSpawnError,
  );
  await new Promise((resolve) => setTimeout(resolve, 50));
  const after = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
  assert.ok(after <= before, `budget timer leaked after spawn failure: ${before} → ${after}`);
});

test('F02: the final settlement boundary lets the engine exit even when a descendant retains output pipes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-final-'));
  const pidFile = join(dir, 'sleep-pid');
  const runnerPath = join(dir, 'runner.mjs');
  const procUrl = pathToFileURL(join(fileURLToPath(new URL('..', import.meta.url)), 'src', 'proc.mjs')).href;
  // The runner performs a capture whose child exits 0 but leaves a DETACHED
  // descendant holding the inherited output pipes — `close` can never fire.
  // With exit-based settlement + the final settlement boundary, the runner
  // still exits on its own; without it, the runner hangs forever and this
  // capture times out (mutation target M3).
  writeFileSync(
    runnerPath,
    [
      `const { runCommandCapture } = await import(process.argv[2]);`,
      `try {`,
      `  const { status } = await runCommandCapture(process.execPath, ['-e', `,
      `    ${JSON.stringify(
        "const { spawn } = require('node:child_process'); const fs = require('node:fs'); " +
          `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true }); ` +
          `fs.writeFileSync(${JSON.stringify(pidFile)}, String(s.pid)); s.unref(); process.exit(0);`,
      )}`,
      `  ], { timeoutMs: 5_000 });`,
      `  console.log('SETTLED:OK:' + status);`,
      `} catch (err) {`,
      `  console.log('SETTLED:ERR:' + err.name);`,
      `}`,
    ].join('\n'),
    'utf8',
  );
  const started = Date.now();
  try {
    const { status, stdout } = await runCommandCapture(process.execPath, [runnerPath, procUrl], { timeoutMs: 25_000 });
    assert.equal(status, 0, `runner must exit by itself; stdout: ${stdout}`);
    assert.match(stdout, /SETTLED:OK:0/);
    assert.ok(Date.now() - started < 25_000, 'final settlement must be bounded');
  } finally {
    killSilently(readPid(pidFile));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// F03 — byte-budget accounting with UTF-8-safe decoding
// ---------------------------------------------------------------------------

test('F03: multibyte output overflows by BYTES, not by code points', async () => {
  // 3 × U+20AC (€) = 9 bytes, 3 code points. A 6-BYTE budget must overflow;
  // a code-point budget of 6 would wrongly accept it.
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', `process.stdout.write(${JSON.stringify('€€€')})`], { maxStdoutBytes: 6 }),
    (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
  );
});

test('F03: exact byte-boundary output is accepted intact', async () => {
  // 2 × U+20AC = exactly 6 bytes — must pass and decode correctly.
  const { status, stdout } = await runCommandCapture(process.execPath, ['-e', `process.stdout.write(${JSON.stringify('€€')})`], {
    maxStdoutBytes: 6,
  });
  assert.equal(status, 0);
  assert.equal(stdout, '€€');
});

test('F03: a UTF-8 character split across chunk boundaries decodes intact', async () => {
  // U+20AC = E2 82 AC. Write the first byte, then the rest, as separate chunks.
  const { stdout } = await runCommandCapture(process.execPath, [
    '-e',
    'process.stdout.write(Buffer.from([0xe2])); setTimeout(() => { process.stdout.write(Buffer.from([0x82, 0xac])); }, 20);',
  ]);
  assert.equal(stdout, '€');
});

test('F03: stdout and stderr budgets are independent', async () => {
  // stdout is fine; stderr overflows → the typed failure names the right stream.
  await assert.rejects(
    runCommandCapture(
      process.execPath,
      ['-e', 'process.stdout.write("ok"); process.stderr.write("e".repeat(4096));'],
      { maxStdoutBytes: 1024, maxStderrBytes: 1024 },
    ),
    (err) => err instanceof ProviderCaptureLimitError && /stderr capture budget/i.test(err.message),
  );
  await assert.rejects(
    runCommandCapture(
      process.execPath,
      ['-e', 'process.stdout.write("o".repeat(4096)); process.stderr.write("tiny");'],
      { maxStdoutBytes: 1024, maxStderrBytes: 1024 },
    ),
    (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
  );
});

// ---------------------------------------------------------------------------
// F04/F05 — outcome evidence and truthful wording
// ---------------------------------------------------------------------------

test('F04: runCommand reports signal termination distinctly from an ordinary exit', async () => {
  await assert.rejects(
    runCommand(process.execPath, ['-e', 'process.kill(process.pid, "SIGKILL")']),
    /terminated by signal SIGKILL/,
  );
  await assert.rejects(
    runCommand(process.execPath, ['-e', 'process.exit(2)']),
    /failed \(exit 2\)/,
  );
});

test('F05: error messages distinguish budget, grace and claim only termination ATTEMPTS', async () => {
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 200 }),
    (err) => err instanceof ProviderTimeoutError && /execution budget/.test(err.message) && /ATTEMPTED/.test(err.message) && /not independently verified/.test(err.message),
  );
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'process.stdout.write("y".repeat(4096))'], { maxStdoutBytes: 512 }),
    (err) => err instanceof ProviderCaptureLimitError && /capture budget/.test(err.message) && /ATTEMPTED/.test(err.message),
  );
});

test('safety: no capture lifecycle ever requests a broadcast-capable signal target', async () => {
  /** @type {number[]} */
  const targets = [];
  const prior = process.kill;
  process.kill = recordingKill(targets);
  try {
    await assert.rejects(
      runCommandCapture(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 150 }),
      (err) => err instanceof ProviderTimeoutError,
    );
    await assert.rejects(
      runCommandCapture(process.execPath, ['-e', 'process.stdout.write("z".repeat(4096))'], { maxStdoutBytes: 256 }),
      (err) => err instanceof ProviderCaptureLimitError,
    );
  } finally {
    process.kill = prior;
  }
  assert.ok(targets.length > 0, 'the lifecycle must have exercised termination attempts');
  for (const target of targets) {
    assert.ok(
      Number.isInteger(target) && (target < -1 || target > 1),
      `unsafe signal target recorded: ${target} (0=own group, -1=broadcast, 1=init)`,
    );
  }
});

test('safety: fixture kill helpers ignore missing/invalid pids instead of signaling them', async () => {
  // A missing pid file must resolve to null and produce NO signal at all —
  // the pre-fix behavior fed -1 into killSilently, which on Linux broadcasts
  // SIGKILL to every signalable process (it took this WSL2 session down).
  /** @type {number[]} */
  const targets = [];
  const prior = process.kill;
  process.kill = recordingKill(targets);
  try {
    killSilently(readPid('/nonexistent-vibe-check-pid-file'));
    assert.equal(await waitGone(readPid('/nonexistent-vibe-check-pid-file'), 50), true);
  } finally {
    process.kill = prior;
  }
  assert.deepEqual(targets, []);
});
