// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-A correction lifecycle fixtures (R01–R05, amendments
 * A01–A05):
 *
 * - R01/A01: ONE shared signal-validation contract (`isSafeSignalTarget`) is
 *   the first protection for every delivery path in this file — the module
 *   chokepoint on `process.kill`, the `ChildProcess.prototype.kill` wrapper,
 *   recorders (delivering AND non-delivering), and identity-verified cleanup.
 *   Instrumentation never disables validation; assertions are never the first
 *   protection. JS interception protects THIS process only (documented, not
 *   OS-level isolation) — nested fixture processes are covered by the engine's
 *   production guards plus the identity contract.
 * - R02/A02: fixture cleanup uses a pid:start-time:nonce identity contract.
 *   Missing/malformed/stale/mismatched/unverifiable identity NEVER authorizes
 *   a destructive signal; absence is distinguished from permission failure.
 *   The residual verification-to-delivery race is documented, not claimed
 *   atomic. No wildcard pid-file cleanup exists in test code.
 * - R03/A03: bounded post-exit drain; normal completion (`end`) vs premature
 *   close / stream error; `ProviderCaptureIncompleteError` for anything else.
 * - R04/A04: frozen delivery-time termination records; scheduled ≠ attempted.
 * - R05/A05: `createTerminationLifecycle` gate exercised deterministically
 *   with mock timers (both orderings) AND retained subprocess fixtures.
 * - S01: ONE authoritative settlement for success and failure; terminal
 *   capture outcomes retire every obsolete timer (drain callback included).
 * - S02: INDIVIDUAL process identity (`isValidIndividualPid`, positive
 *   integer > 1) is distinct from the signal-target contract
 *   (`isSafeSignalTarget`, which admits intentionally constructed
 *   process-group targets). Negative group ids are never identities.
 * - S03: the non-delivering child-process double validates the child pid
 *   before recording an attempt.
 * - S04: termination evidence derives from the guarded operation's ACTUAL
 *   outcome — guard refusals are never represented as attempted.
 * - T01: individual-pid validation in BOTH child-process wrappers is
 *   UNCONDITIONAL — an absent pid is invalid and never records or delegates.
 * - T02: an invalid identity is UNCERTAINTY in `waitGone`, never confirmed
 *   disappearance (R02/A02); no verification, no signal delivery.
 *
 * Fixture subprocesses are disposable and reaped via identity-verified
 * cleanup; no fixture may survive a test.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ChildProcess } from 'node:child_process';
import {
  FINAL_SETTLEMENT_MS,
  ProviderCaptureLimitError,
  ProviderCaptureIncompleteError,
  ProviderSpawnError,
  ProviderTimeoutError,
  TERMINATION_GRACE_MS,
  commandAvailable,
  createTerminationLifecycle,
  isSafeSignalTarget,
  isValidIndividualPid,
  runCommand,
  runCommandCapture,
} from '../src/proc.mjs';

// ---------------------------------------------------------------------------
// A01 — the shared validation chokepoint (module-level, installed FIRST)
// ---------------------------------------------------------------------------

const realProcessKill = process.kill;
const realChildKill = ChildProcess.prototype.kill;

/** Counts every REAL delivery through the chokepoints (proof for R01 tests). */
const realDeliveryCounter = { count: 0 };

/** @param {unknown} pid */
function refuseUnsafe(pid) {
  if (!isSafeSignalTarget(pid)) {
    throw new Error(
      `SAFETY: refusing signal target ${String(pid)} (broadcast/init-capable or malformed) — fixture or engine bug`,
    );
  }
}

/**
 * S02: the INDIVIDUAL process-identity contract — a child pid must be a
 * valid positive integer > 1. Negative group targets are signal targets,
 * never individual identities.
 * @param {unknown} pid
 */
function refuseInvalidIndividual(pid) {
  if (!isValidIndividualPid(pid)) {
    throw new Error(
      `SAFETY: refusing individual process target ${String(pid)} (not a valid individual pid > 1) — fixture or engine bug`,
    );
  }
}

process.kill = /** @type {typeof process.kill} */ ((pid, signal) => {
  refuseUnsafe(pid);
  realDeliveryCounter.count += 1;
  return realProcessKill(pid, signal);
});

// The engine's POSIX fallback path (child.kill) gets the individual-identity
// validation (S02): a ChildProcess targets its own child, an INDIVIDUAL
// process, never a group. Validation is UNCONDITIONAL (T01): an absent pid is
// invalid too and must never record or delegate a delivery.
ChildProcess.prototype.kill = /** @type {typeof ChildProcess.prototype.kill} */ (
  function (signal) {
    const pid = /** @type {number | undefined} */ (this.pid);
    refuseInvalidIndividual(pid);
    realDeliveryCounter.count += 1;
    return realChildKill.call(this, signal);
  }
);

/**
 * Shared recorder (A01): VALIDATES FIRST, then records, then delegates to the
 * chokepoint or a no-op double. Validation is never skipped by recording.
 * @param {(pid: number) => void} record
 * @param {typeof process.kill} delegate
 * @returns {typeof process.kill}
 */
function makeRecorder(record, delegate) {
  return /** @type {typeof process.kill} */ ((pid, signal) => {
    refuseUnsafe(pid);
    record(pid);
    return delegate(pid, signal);
  });
}

/**
 * Install non-delivering, validating doubles over both delivery paths.
 * @returns {{ targets: number[]; attempts: number; restore: () => void }}
 */
function installNonDeliveringDoubles() {
  const priorKill = process.kill;
  const priorChildKill = ChildProcess.prototype.kill;
  /** @type {number[]} */
  const targets = [];
  let attempts = 0;
  process.kill = makeRecorder(
    (pid) => targets.push(pid),
    () => {
      attempts += 1;
      return true;
    },
  );
  // S03: the non-delivering CHILD double validates the child's own pid with
  // the individual-identity contract BEFORE recording an attempt — an invalid
  // pid is never counted as a valid termination attempt. Validation is
  // UNCONDITIONAL (T01): an absent pid is invalid too.
  ChildProcess.prototype.kill = /** @type {typeof ChildProcess.prototype.kill} */ (
    function () {
      const pid = /** @type {number | undefined} */ (this.pid);
      refuseInvalidIndividual(pid);
      attempts += 1;
      return true;
    }
  );
  return {
    targets,
    get attempts() {
      return attempts;
    },
    restore: () => {
      process.kill = priorKill;
      ChildProcess.prototype.kill = priorChildKill;
    },
  };
}

// ---------------------------------------------------------------------------
// A02 — fixture process identity (pid + start-time + nonce)
// ---------------------------------------------------------------------------

/** @typedef {{ pid: number; starttime: string; nonce: string }} FixtureIdentity */

/**
 * @param {string} seed
 * @returns {string} a per-test nonce.
 */
const makeNonce = (seed) => `vcb-${seed}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

/**
 * Field 22 (starttime) of `/proc/<pid>/stat`, parsing around the
 * parenthesized comm (which may itself contain spaces).
 * @param {string} stat
 * @returns {string}
 */
function starttimeFromStat(stat) {
  const after = stat.slice(stat.lastIndexOf(')') + 2);
  return after.split(' ')[19] ?? '';
}

/**
 * Read and validate a fixture identity record `pid:starttime:nonce`.
 * Missing, malformed, unsafe or nonce-mismatched records yield null — a
 * null identity NEVER authorizes destructive cleanup.
 * @param {string} file
 * @param {string} expectedNonce
 * @returns {FixtureIdentity | null}
 */
function readFixtureIdentity(file, expectedNonce) {
  try {
    const parts = readFileSync(file, 'utf8').trim().split(':');
    if (parts.length !== 3) return null;
    const pid = Number(parts[0]);
    const starttime = parts[1];
    const nonce = parts[2];
    // S02: fixture identities are INDIVIDUAL processes — a valid positive
    // integer pid > 1. Negative process-group ids, 0 and 1 are rejected
    // here, before any filesystem verification.
    if (!isValidIndividualPid(pid)) return null;
    if (!/^\d+$/.test(starttime) || starttime === '') return null;
    if (nonce !== expectedNonce) return null;
    return { pid, starttime, nonce };
  } catch {
    return null;
  }
}

/**
 * Verify a fixture identity against the live process table.
 * @param {FixtureIdentity} identity
 * @param {{ readStat?: (pid: number) => string }} [deps]
 * @returns {{ verdict: 'owned' | 'gone' | 'stale' | 'unverifiable'; detail: string }}
 */
function verifyIdentity(identity, deps = {}) {
  // S02: malformed or out-of-domain identities are rejected BEFORE any
  // filesystem verification — no /proc access for non-individual pids.
  if (!isValidIndividualPid(identity.pid)) {
    return { verdict: 'unverifiable', detail: 'invalid identity pid (not an individual process)' };
  }
  const readStat = deps.readStat ?? ((pid) => readFileSync(`/proc/${pid}/stat`, 'utf8'));
  let stat;
  try {
    stat = readStat(identity.pid);
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? String(/** @type {{ code?: unknown }} */ (err).code) : '';
    if (code === 'ENOENT') return { verdict: 'gone', detail: 'no /proc entry' };
    // Permission failures and every other error are UNCERTAINTY (A02) — never
    // treated as confirmed disappearance.
    return { verdict: 'unverifiable', detail: `stat read failed (${code || 'unknown error'})` };
  }
  const live = starttimeFromStat(stat);
  if (live === '' || live !== identity.starttime) {
    return { verdict: 'stale', detail: 'start-time mismatch — pid reused or record stale' };
  }
  return { verdict: 'owned', detail: 'identity verified' };
}

/**
 * Destructive cleanup ONLY on verified ownership (A02). The residual race
 * between verification and delivery (TOCTOU pid reuse) is documented — this
 * narrows it via start-time + nonce, it does not eliminate it atomically.
 * @param {FixtureIdentity | null} identity
 * @param {{ readStat?: (pid: number) => string }} [deps]
 * @returns {string} outcome label.
 */
function killOwned(identity, deps = {}) {
  if (identity === null) return 'refused: no identity';
  // S02: reject out-of-domain identities BEFORE identity verification — a
  // negative group id (or any non-individual pid) is never signalable here.
  if (!isValidIndividualPid(identity.pid)) return 'refused: invalid identity';
  const verdict = verifyIdentity(identity, deps);
  if (verdict.verdict === 'gone') return 'already-gone';
  if (verdict.verdict !== 'owned') return `refused: ${verdict.verdict} (${verdict.detail})`;
  try {
    process.kill(identity.pid, 'SIGKILL');
    return 'killed';
  } catch {
    return 'kill-failed';
  }
}

/**
 * Poll until the identity is gone. Confirmed absence (ENOENT) and stale
 * records (pid reused) count as gone; permission/uncertainty NEVER does (A02).
 * @param {FixtureIdentity | null} identity
 * @param {number} timeoutMs
 * @param {{ readStat?: (pid: number) => string }} [deps]
 * @returns {Promise<boolean>}
 */
/**
 * Poll until the identity is gone. Confirmed absence (ENOENT) and stale
 * records (pid reused) count as gone; permission/uncertainty NEVER does (A02),
 * and an INVALID identity (T02) is not confirmed disappearance either — it
 * yields false without any filesystem verification or signal delivery.
 * @param {FixtureIdentity | null} identity
 * @param {number} timeoutMs
 * @param {{ readStat?: (pid: number) => string }} [deps]
 * @returns {Promise<boolean>}
 */
async function waitGone(identity, timeoutMs, deps = {}) {
  if (identity === null) return false;
  // T02: an invalid individual identity is NOT confirmed disappearance. It is
  // not signalable and cannot be verified live, so the caller must treat it
  // as uncertainty — never as "gone" (the R02/A02 contract). No filesystem
  // verification and no signal delivery happens here.
  if (!isValidIndividualPid(identity.pid)) return false;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const verdict = verifyIdentity(identity, deps);
    if (verdict.verdict === 'gone' || verdict.verdict === 'stale') return true;
    if (verdict.verdict === 'unverifiable') return false;
    if (Date.now() > deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

/**
 * Create a disposable POSIX shim that writes its OWN identity record
 * (`pid:starttime:nonce`) as its first action.
 * @param {string} name
 * @param {string} script
 * @param {string} nonce
 * @returns {{ dir: string; bin: string; pidFile: string }}
 */
function makeShim(name, script, nonce) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-shim-'));
  const pidFile = join(dir, 'pid');
  const bin = join(dir, name);
  // `cut -d' ' -f22 /proc/$$/stat` is the starttime (comm has no spaces for sh).
  writeFileSync(
    bin,
    `#!/bin/sh\necho "$$:$(cut -d' ' -f22 /proc/$$/stat):${nonce}" > '${pidFile}'\n${script}\n`,
    'utf8',
  );
  chmodSync(bin, 0o755);
  return { dir, bin, pidFile };
}

/**
 * JS snippet for a node fixture child to write ITS OWN identity record.
 * @param {string} pidFile
 * @param {string} nonce
 * @returns {string}
 */
function selfIdentitySnippet(pidFile, nonce) {
  return (
    `const __st=require('node:fs').readFileSync('/proc/self/stat','utf8');` +
    `const __f=__st.slice(__st.lastIndexOf(')')+2).split(' ');` +
    `require('node:fs').writeFileSync(${JSON.stringify(pidFile)},process.pid+':'+__f[19]+':'+${JSON.stringify(nonce)});`
  );
}

/**
 * JS snippet for a spawner to record a CHILD's identity (read right after
 * spawn — start-time is fixed at process start).
 * @param {string} pidFile
 * @param {string} nonce
 * @param {string} childVar
 * @returns {string}
 */
function spawnerIdentitySnippet(pidFile, nonce, childVar) {
  return (
    `const __st=require('node:fs').readFileSync('/proc/'+String(${childVar}.pid)+'/stat','utf8');` +
    `const __f=__st.slice(__st.lastIndexOf(')')+2).split(' ');` +
    `require('node:fs').writeFileSync(${JSON.stringify(pidFile)},${childVar}.pid+':'+__f[19]+':'+${JSON.stringify(nonce)});`
  );
}

// ---------------------------------------------------------------------------
// R01/A01 — no bypass: validation is the first protection everywhere
// ---------------------------------------------------------------------------

test('R01: non-delivering doubles preserve validation — invalid targets throw, nothing real is delivered', async () => {
  const instrumentation = installNonDeliveringDoubles();
  const realBefore = realDeliveryCounter.count;
  try {
    // Validation still active under instrumentation: invalid targets throw.
    assert.throws(() => process.kill(-1, 'SIGKILL'), /refusing signal target -1/);
    assert.throws(() => process.kill(0, 'SIGKILL'), /refusing signal target 0/);
    assert.throws(() => process.kill(1, 'SIGKILL'), /refusing signal target 1/);

    // A full capture lifecycle through the non-delivering doubles: the
    // timeout and overflow paths record only VALID targets, and the real
    // delivery functions are never reached.
    await assert.rejects(
      runCommandCapture(process.execPath, ['-e', 'setTimeout(() => process.exit(0), 400)'], { timeoutMs: 150 }),
      (err) => err instanceof ProviderTimeoutError,
    );
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        ['-e', 'const iv=setInterval(()=>process.stdout.write("x".repeat(1024)),1);setTimeout(()=>{clearInterval(iv);process.exit(0);},300);'],
        { maxStdoutBytes: 512 },
      ),
      (err) => err instanceof ProviderCaptureLimitError,
    );
    for (const target of instrumentation.targets) {
      assert.ok(isSafeSignalTarget(target), `unsafe recorded target: ${target}`);
    }
    assert.ok(instrumentation.attempts >= 2, 'the engine must route its termination attempts through the chokepoint');
    assert.equal(realDeliveryCounter.count, realBefore, 'no REAL delivery may occur under the doubles');
  } finally {
    instrumentation.restore();
  }
});

test('R01: the module chokepoints themselves refuse broadcast-capable targets', () => {
  assert.throws(() => process.kill(-1, 'SIGTERM'), /refusing signal target/);
  assert.throws(() => process.kill(0, 'SIGTERM'), /refusing signal target/);
  assert.throws(() => process.kill(1, 'SIGTERM'), /refusing signal target/);
  assert.equal(isSafeSignalTarget(-1234), true, 'real negative process-group ids stay permitted');
  assert.equal(isSafeSignalTarget('12'), false);
  assert.equal(isSafeSignalTarget(NaN), false);
  assert.equal(isSafeSignalTarget(undefined), false);
  // S02: the INDIVIDUAL identity contract is separate and stricter.
  assert.equal(isValidIndividualPid(-1234), false, 'negative group ids are signal targets, never identities');
  assert.equal(isValidIndividualPid(1234), true);
  assert.equal(isValidIndividualPid(2), true);
  assert.equal(isValidIndividualPid(1), false);
  assert.equal(isValidIndividualPid(0), false);
  assert.equal(isValidIndividualPid(NaN), false);
  assert.equal(isValidIndividualPid('12'), false);
  assert.equal(isValidIndividualPid(undefined), false);
});

test('R01: the recorder validates BEFORE delegating — assertions are not the first protection', () => {
  /** @type {number[]} */
  const recorded = [];
  const delegate = makeRecorder((pid) => recorded.push(pid), () => true);
  // Even with a permissive delegate, unsafe targets never reach it.
  assert.throws(() => delegate(-1, 'SIGKILL'), /refusing signal target/);
  assert.equal(recorded.length, 0, 'unsafe targets must not be recorded either');
});

// ---------------------------------------------------------------------------
// R02/A02 — identity contract: no destructive cleanup without ownership
// ---------------------------------------------------------------------------

test('R02: identity parsing — missing, malformed, unsafe and nonce-mismatched records yield null', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-id-'));
  try {
    const file = join(dir, 'id');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'missing file');
    writeFileSync(file, 'garbage');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'malformed');
    writeFileSync(file, '0:123:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'unsafe pid 0');
    writeFileSync(file, '-1:123:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'unsafe pid -1');
    writeFileSync(file, '-1234:123:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'negative group id is never an identity');
    writeFileSync(file, '1:123:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'pid 1 is init, never an identity');
    writeFileSync(file, '1.5:123:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'non-integer pid');
    writeFileSync(file, '1234:start:n1');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'non-numeric starttime');
    writeFileSync(file, '1234:99:wrong');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'nonce mismatch');
    writeFileSync(file, '1234:99:n1:extra');
    assert.equal(readFixtureIdentity(file, 'n1'), null, 'extra fields');
    writeFileSync(file, '1234:99:n1');
    assert.deepEqual(readFixtureIdentity(file, 'n1'), { pid: 1234, starttime: '99', nonce: 'n1' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('R02: verifyIdentity verdicts — owned / gone / stale / unverifiable (injected stat reader)', () => {
  const identity = { pid: 42, starttime: '99', nonce: 'n1' };
  // /proc/pid/stat: after ') ' the remainder starts at field 3 (state);
  // starttime is field 22 => remainder index 19.
  const owned = verifyIdentity(identity, { readStat: () => '42 (sh) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 1 99' });
  assert.equal(owned.verdict, 'owned');
  const stale = verifyIdentity(identity, { readStat: () => '42 (sh) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 1 77' });
  assert.equal(stale.verdict, 'stale');
  const gone = verifyIdentity(identity, {
    readStat: () => {
      throw Object.assign(new Error('no such process'), { code: 'ENOENT' });
    },
  });
  assert.equal(gone.verdict, 'gone');
  const unverifiable = verifyIdentity(identity, {
    readStat: () => {
      throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
    },
  });
  assert.equal(unverifiable.verdict, 'unverifiable', 'permission failure is uncertainty, not absence');
});

test('R02: killOwned never signals unless identity is verified — zero deliveries otherwise', () => {
  const instrumentation = installNonDeliveringDoubles();
  const realBefore = realDeliveryCounter.count;
  try {
    const identity = { pid: 42, starttime: '99', nonce: 'n1' };
    assert.equal(killOwned(null), 'refused: no identity');
    assert.equal(
      killOwned(identity, { readStat: () => '42 (sh) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 0 0 77' }),
      'refused: stale (start-time mismatch — pid reused or record stale)',
    );
    assert.equal(
      killOwned(identity, {
        readStat: () => {
          throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
        },
      }),
      'refused: unverifiable (stat read failed (EACCES))',
    );
    assert.equal(instrumentation.attempts, 0, 'no signal attempt for refused cleanup');
    assert.equal(realDeliveryCounter.count, realBefore, 'no real delivery for refused cleanup');
    // Verified ownership is the only path that reaches a delivery attempt.
    assert.equal(
      killOwned(identity, { readStat: () => '42 (sh) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 1 99' }),
      'killed',
    );
    assert.equal(instrumentation.attempts, 1);
  } finally {
    instrumentation.restore();
  }
});

test('R02: waitGone distinguishes confirmed absence from uncertainty', async () => {
  const identity = { pid: 42, starttime: '99', nonce: 'n1' };
  assert.equal(
    await waitGone(identity, 100, {
      readStat: () => {
        throw Object.assign(new Error('no such process'), { code: 'ENOENT' });
      },
    }),
    true,
  );
  assert.equal(
    await waitGone(identity, 100, {
      readStat: () => {
        throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
      },
    }),
    false,
    'uncertainty is never treated as disappearance',
  );
});

// ---------------------------------------------------------------------------
// R03/A03 — capture completeness: post-exit drain, incomplete = typed failure
// ---------------------------------------------------------------------------

test('R03: ordinary successful capture with complete output', async () => {
  const { status, stdout, stderr, signal } = await runCommandCapture(process.execPath, [
    '-e',
    'process.stdout.write("hello"); process.stderr.write("note"); process.exit(0)',
  ]);
  assert.equal(status, 0);
  assert.equal(signal, null);
  assert.equal(stdout, 'hello');
  assert.equal(stderr, 'note');
});

test('R03: substantial output within budgets is fully captured', async () => {
  const size = 1 << 20; // 1 MiB
  const { stdout } = await runCommandCapture(process.execPath, [
    '-e',
    `require('node:fs').writeSync(1, Buffer.alloc(${size}, 0x78)); process.exit(0)`, // writeSync blocks until fully written
  ]);
  assert.equal(stdout.length, size, 'every byte must be captured');
});

test('R03: output written immediately before exit is drained, not lost', async () => {
  const size = 1 << 18; // 256 KiB — in flight (kernel pipe buffer) when exit fires
  const { stdout } = await runCommandCapture(process.execPath, [
    '-e',
    `require('node:fs').writeSync(1, Buffer.alloc(${size}, 0x79)); process.exit(0)`,
  ]);
  assert.equal(stdout.length, size, 'the pre-exit write must survive the drain');
});

test('R03: a descendant retaining inherited pipes yields ProviderCaptureIncompleteError, never a fake success', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-pipes-'));
  const pidFile = join(dir, 'sleep-id');
  const nonce = makeNonce('pipes');
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true });`,
            spawnerIdentitySnippet(pidFile, nonce, 's'),
            `s.unref(); process.exit(0);`,
          ].join('\n'),
        ],
        { timeoutMs: 5_000 },
      ),
      (err) => {
        if (!(err instanceof ProviderCaptureIncompleteError)) return false;
        assert.equal(err.status, 0, 'the child itself exited cleanly');
        assert.ok(err.stdoutBytes >= 0 && err.stderrBytes >= 0);
        return true;
      },
    );
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('R03: the drain boundary is bounded and typed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-drain-'));
  const pidFile = join(dir, 'sleep-id');
  const nonce = makeNonce('drain');
  const started = Date.now();
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true });`,
            spawnerIdentitySnippet(pidFile, nonce, 's'),
            `s.unref(); process.exit(0);`,
          ].join('\n'),
        ],
        { postExitDrainMs: 100 },
      ),
      (err) => err instanceof ProviderCaptureIncompleteError && err.drainMs === 100,
    );
    assert.ok(Date.now() - started < 5_000, 'drain boundary must be bounded');
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('R03: overflow after leader exit reports NO termination attempt and never signals', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-afterexit-'));
  const pidFile = join(dir, 'flooder-id');
  const nonce = makeNonce('afterexit');
  const instrumentation = installNonDeliveringDoubles();
  const realBefore = realDeliveryCounter.count;
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `const flood = "setTimeout(() => { const s = 'x'.repeat(65536); setInterval(() => process.stdout.write(s), 1); }, 150); setInterval(() => {}, 1000);";`,
            `const d = spawn(process.execPath, ['-e', flood], { stdio: ['ignore', 'inherit', 'inherit'] });`,
            spawnerIdentitySnippet(pidFile, nonce, 'd'),
            `process.exit(0);`,
          ].join('\n'),
        ],
        { postExitDrainMs: 2000 },
      ),
      (err) => {
        if (!(err instanceof ProviderCaptureLimitError)) return false;
        assert.deepEqual(err.termination, { sigterm: 'not-attempted', escalation: 'none', verified: false });
        assert.match(err.message, /NO termination attempt was made/);
        return true;
      },
    );
    assert.deepEqual(instrumentation.targets, [], 'no signal target may be requested after leader exit');
    assert.equal(realDeliveryCounter.count, realBefore, 'no real delivery after leader exit');
    t.mock.timers.tick(TERMINATION_GRACE_MS + FINAL_SETTLEMENT_MS + 100);
  } finally {
    instrumentation.restore();
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R04/A04 — immutable delivery-time termination evidence
// ---------------------------------------------------------------------------

test('R04: termination records are frozen snapshots; scheduled is never attempted', () => {
  const timeoutErr = new ProviderTimeoutError('x', [], 100);
  assert.ok(Object.isFrozen(timeoutErr.termination));
  assert.deepEqual(timeoutErr.termination, { sigterm: 'attempted', escalation: 'scheduled', verified: false });
  assert.match(timeoutErr.message, /attempt initiated/);
  assert.match(timeoutErr.message, /escalation scheduled/);
  assert.match(timeoutErr.message, /not independently verified/);

  const limitErr = new ProviderCaptureLimitError('x', 'stdout', 1, { terminationAttempted: false });
  assert.deepEqual(limitErr.termination, { sigterm: 'not-attempted', escalation: 'none', verified: false });
  assert.match(limitErr.message, /NO termination attempt was made/);

  const limitErr2 = new ProviderCaptureLimitError('x', 'stdout', 1);
  assert.deepEqual(limitErr2.termination, { sigterm: 'attempted', escalation: 'scheduled', verified: false });
});

test('R04/F02: no signal is ever sent after the leader exits — escalation cancels at exit (behavioral)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-no-post-exit-kill-'));
  const marker = join(dir, 'survived');
  const descendantPidFile = join(dir, 'descendant-id');
  const nonce = makeNonce('noexit');
  try {
    // Leader ignores SIGTERM and exits during the grace window. Descendant
    // (same group) ignores SIGTERM, holds the pipe, writes the marker after
    // the would-be escalation moment. Fixed behavior: exit cancels escalation.
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `process.on('SIGTERM', () => {});`,
            `const childScript = "process.on('SIGTERM', () => {}); setTimeout(() => require('node:fs').writeFileSync(process.argv[1], 'alive'), 7000); setInterval(() => {}, 1000);";`,
            `const d = spawn(process.execPath, ['-e', childScript, ${JSON.stringify(marker)}], { stdio: ['ignore', 'inherit', 'inherit'] });`,
            spawnerIdentitySnippet(descendantPidFile, nonce, 'd'),
            `setTimeout(() => process.exit(0), 1100);`,
          ].join('\n'),
        ],
        { timeoutMs: 800 },
      ),
      (err) => err instanceof ProviderTimeoutError,
    );
    await new Promise((resolve) => setTimeout(resolve, 7_500));
    assert.equal(readFileSync(marker, 'utf8'), 'alive', 'descendant must survive — no signal after exit');
  } finally {
    killOwned(readFixtureIdentity(descendantPidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R05/A05 — single failure lifecycle (deterministic doubles + subprocesses)
// ---------------------------------------------------------------------------

/**
 * Deterministic gate harness with mock timers.
 * @param {import('node:test').MockTracker} tracker
 * @returns {{ gate: ReturnType<typeof createTerminationLifecycle>; events: string[]; setExited: (v: boolean) => void }}
 */
function gateHarness(tracker) {
  tracker.timers.enable({ apis: ['setTimeout'] });
  /** @type {string[]} */
  const events = [];
  let exitedFlag = false;
  /** @type {NodeJS.Timeout[]} */
  const ids = [];
  const gate = createTerminationLifecycle({
    terminate: (signal) => {
      events.push(`terminate:${signal}`);
      return 'attempted';
    },
    schedule: (fn, ms) => {
      ids.push(setTimeout(fn, ms));
    },
    clearAll: () => {
      events.push('clearAll');
      for (const id of ids) clearTimeout(id);
      ids.length = 0;
    },
    settle: (makeError, outcome) => events.push(`settle:${makeError(outcome).name}:${outcome}`),
    finalize: () => events.push('finalize'),
    exited: () => exitedFlag,
  });
  return { gate, events, setExited: (v) => { exitedFlag = v; } };
}

test('R05: timeout-first ordering (deterministic) — one failure, one SIGTERM, escalation cancelled at exit', (t) => {
  const { gate, events, setExited } = gateHarness(t.mock);
  const first = gate.initiate('timeout', (outcome) => new ProviderTimeoutError('x', [], 100, outcome === 'attempted'));
  assert.equal(first, true);
  // The overflow loses outright — no second lifecycle.
  assert.equal(
    gate.initiate('overflow', (outcome) => new ProviderCaptureLimitError('x', 'stdout', 1, { terminationAttempted: outcome === 'attempted' })),
    false,
  );
  assert.deepEqual([...gate.sentSignals], ['SIGTERM'], 'exactly one SIGTERM');
  // Leader exits before the grace period elapses.
  setExited(true);
  t.mock.timers.tick(TERMINATION_GRACE_MS);
  t.mock.timers.tick(FINAL_SETTLEMENT_MS);
  assert.deepEqual([...gate.sentSignals], ['SIGTERM'], 'no SIGKILL after observed exit');
  assert.equal(events.filter((e) => e.startsWith('settle:')).length, 1, 'one initiating failure');
  assert.equal(events.filter((e) => e.startsWith('terminate:')).length, 1);
  assert.equal(events.filter((e) => e === 'finalize').length, 1, 'idempotent final settlement');
  assert.ok(events.includes('clearAll'), 'every other timer is retired by the initiating failure');
});

test('R05: overflow-first ordering (deterministic) — the budget event no-ops entirely', (t) => {
  const { gate, events, setExited } = gateHarness(t.mock);
  assert.equal(
    gate.initiate('overflow', (outcome) => new ProviderCaptureLimitError('x', 'stdout', 1, { terminationAttempted: outcome === 'attempted' })),
    true,
  );
  // A stale budget callback firing later must not start a competing lifecycle.
  assert.equal(
    gate.initiate('timeout', (outcome) => new ProviderTimeoutError('x', [], 100, outcome === 'attempted')),
    false,
  );
  assert.deepEqual([...gate.sentSignals], ['SIGTERM']);
  // The leader exits during the grace period — escalation is cancelled.
  setExited(true);
  t.mock.timers.tick(TERMINATION_GRACE_MS + FINAL_SETTLEMENT_MS);
  assert.deepEqual([...gate.sentSignals], ['SIGTERM'], 'no SIGKILL after observed exit');
  assert.equal(events.filter((e) => e.startsWith('settle:')).length, 1);
  assert.equal(events.filter((e) => e.startsWith('terminate:')).length, 1);
  assert.equal(events.filter((e) => e === 'finalize').length, 1);
});

test('R05: overflow-after-exit (deterministic) — no termination attempts at all', (t) => {
  const { gate, events, setExited } = gateHarness(t.mock);
  setExited(true);
  assert.equal(
    gate.initiate('overflow-after-exit', (outcome) =>
      new ProviderCaptureLimitError('x', 'stdout', 1, {
        terminationAttempted: outcome === 'attempted',
        refusalReason: outcome === 'attempted' ? undefined : outcome,
      }),
    ),
    true,
  );
  assert.deepEqual([...gate.sentSignals], [], 'no signal after leader exit, ever');
  t.mock.timers.tick(TERMINATION_GRACE_MS + FINAL_SETTLEMENT_MS);
  assert.equal(events.filter((e) => e.startsWith('settle:')).length, 1);
  assert.equal(events.filter((e) => e.startsWith('terminate:')).length, 0);
  assert.equal(events.filter((e) => e === 'finalize').length, 1);
});

test('R05: subprocess timeout-first — one typed failure, the child actually terminates', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-timeoutfirst-'));
  const pidFile = join(dir, 'id');
  const nonce = makeNonce('tf');
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        ['-e', `${selfIdentitySnippet(pidFile, nonce)} setInterval(() => {}, 1000);`],
        { timeoutMs: 300 },
      ),
      (err) => err instanceof ProviderTimeoutError,
    );
    const identity = readFixtureIdentity(pidFile, nonce);
    assert.ok(identity, 'child must have written its identity');
    assert.ok(await waitGone(identity, 8_000), 'the timed-out child must actually die');
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('R05: subprocess overflow-first — one typed failure, the child actually terminates', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-overflowfirst-'));
  const pidFile = join(dir, 'id');
  const nonce = makeNonce('of');
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            selfIdentitySnippet(pidFile, nonce),
            `const iv = setInterval(() => process.stdout.write('x'.repeat(1024)), 1); setInterval(() => {}, 1000); void iv;`,
          ].join('\n'),
        ],
        { maxStdoutBytes: 512, timeoutMs: 120_000 },
      ),
      (err) => err instanceof ProviderCaptureLimitError,
    );
    const identity = readFixtureIdentity(pidFile, nonce);
    assert.ok(identity, 'child must have written its identity');
    assert.ok(await waitGone(identity, 8_000), 'the overflowed child must actually die');
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// F01 — bounded availability probes (retained, identity-verified cleanup)
// ---------------------------------------------------------------------------

test('F01: a --version probe that ignores SIGTERM terminates via escalation and yields false', async () => {
  const nonce = makeNonce('probe');
  const shim = makeShim('vibecheckprobe', 'trap "" TERM\nwhile :; do :; done', nonce);
  const started = Date.now();
  try {
    const available = await commandAvailable('vibecheckprobe', {
      timeoutMs: 300,
      env: { PATH: `${shim.dir}:${process.env.PATH ?? ''}` },
    });
    assert.equal(available, false);
    assert.ok(Date.now() - started < 15_000, 'probe must be bounded by budget + grace');
    const identity = readFixtureIdentity(shim.pidFile, nonce);
    assert.ok(identity, 'shim must have written its identity');
    assert.ok(await waitGone(identity, 8_000), 'probe subprocess must actually die');
  } finally {
    killOwned(readFixtureIdentity(shim.pidFile, nonce));
    rmSync(shim.dir, { recursive: true, force: true });
  }
});

test('F01: cooperative and non-zero probes resolve true/false', async () => {
  const nonce = makeNonce('probe2');
  const okShim = makeShim('vibecheckok', 'echo "vibecheckok 1.2.3"\nexit 0', nonce);
  const badShim = makeShim('vibecheckbad', 'echo "broken"\nexit 3', nonce);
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
// F02 — termination lifecycle (retained, identity-verified cleanup)
// ---------------------------------------------------------------------------

test('F02: cooperative capture-overflow subprocess is terminated and actually dies', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-overflow-'));
  const pidFile = join(dir, 'id');
  const nonce = makeNonce('covf');
  const started = Date.now();
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            selfIdentitySnippet(pidFile, nonce),
            `setInterval(() => process.stdout.write('x'.repeat(64)), 1); setInterval(() => {}, 1000);`,
          ].join('\n'),
        ],
        { maxStdoutBytes: 1024 },
      ),
      (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
    );
    assert.ok(Date.now() - started < 8_000, 'overflow must settle immediately');
    const identity = readFixtureIdentity(pidFile, nonce);
    assert.ok(identity, 'overflow subprocess must have written its identity');
    assert.ok(await waitGone(identity, 8_000), 'overflow subprocess must actually die');
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('F02: SIGTERM-ignoring overflow subprocess is killed by the SIGKILL escalation', async () => {
  const nonce = makeNonce('sio');
  const shim = makeShim('vibecheckoverflow', 'trap "" TERM PIPE\nwhile :; do printf "x%.0s" {1..10000}; sleep 0.001; done', nonce);
  const started = Date.now();
  try {
    await assert.rejects(
      runCommandCapture(shim.bin, [], { maxStdoutBytes: 1024 }),
      (err) => err instanceof ProviderCaptureLimitError,
    );
    assert.ok(Date.now() - started < 15_000, 'overflow lifecycle must be bounded');
    const identity = readFixtureIdentity(shim.pidFile, nonce);
    assert.ok(identity, 'shim must have written its identity');
    assert.ok(await waitGone(identity, 8_000), 'SIGTERM-ignoring overflow subprocess must die by escalation');
  } finally {
    killOwned(readFixtureIdentity(shim.pidFile, nonce));
    rmSync(shim.dir, { recursive: true, force: true });
  }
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
  const pidFile = join(dir, 'sleep-id');
  const nonce = makeNonce('final');
  const runnerPath = join(dir, 'runner.mjs');
  const procUrl = pathToFileURL(join(fileURLToPath(new URL('..', import.meta.url)), 'src', 'proc.mjs')).href;
  writeFileSync(
    runnerPath,
    [
      `const { runCommandCapture } = await import(process.argv[2]);`,
      `try {`,
      `  const { status } = await runCommandCapture(process.execPath, ['-e', `,
      `    ${JSON.stringify(
        "const { spawn } = require('node:child_process'); const fs = require('node:fs'); " +
          `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true }); ` +
          spawnerIdentitySnippet(pidFile, nonce, 's') +
          ` s.unref(); process.exit(0);`,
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
    // The runner's inner capture is now an incomplete capture (R03) — but the
    // RUNNER still exits on its own (final settlement), which is what this
    // fixture proves.
    assert.match(stdout, /SETTLED:ERR:ProviderCaptureIncompleteError/);
    assert.ok(Date.now() - started < 25_000, 'final settlement must be bounded');
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// F03 — byte-budget accounting with UTF-8-safe decoding (retained)
// ---------------------------------------------------------------------------

test('F03: multibyte output overflows by BYTES, not by code points', async () => {
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', `process.stdout.write(${JSON.stringify('€€€')})`], { maxStdoutBytes: 6 }),
    (err) => err instanceof ProviderCaptureLimitError && /stdout capture budget/i.test(err.message),
  );
});

test('F03: exact byte-boundary output is accepted intact', async () => {
  const { status, stdout } = await runCommandCapture(process.execPath, ['-e', `process.stdout.write(${JSON.stringify('€€')})`], {
    maxStdoutBytes: 6,
  });
  assert.equal(status, 0);
  assert.equal(stdout, '€€');
});

test('F03: a UTF-8 character split across chunk boundaries decodes intact', async () => {
  const { stdout } = await runCommandCapture(process.execPath, [
    '-e',
    'process.stdout.write(Buffer.from([0xe2])); setTimeout(() => { process.stdout.write(Buffer.from([0x82, 0xac])); }, 20);',
  ]);
  assert.equal(stdout, '€');
});

test('F03: stdout and stderr budgets are independent', async () => {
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
// F04/F05 — outcome evidence and truthful wording (retained)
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

test('F05: messages describe delivery-time facts — scheduled escalation is never claimed as attempted', async () => {
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 200 }),
    (err) => err instanceof ProviderTimeoutError && /execution budget/.test(err.message) && /attempt initiated/.test(err.message) && /escalation scheduled/.test(err.message) && /not independently verified/.test(err.message),
  );
  await assert.rejects(
    runCommandCapture(process.execPath, ['-e', 'process.stdout.write("y".repeat(4096))'], { maxStdoutBytes: 512 }),
    (err) => err instanceof ProviderCaptureLimitError && /capture budget/.test(err.message) && /attempt initiated/.test(err.message),
  );
});

// ---------------------------------------------------------------------------
// S01 — one authoritative settlement: terminal outcomes retire obsolete timers
// ---------------------------------------------------------------------------

test('S01: successful post-exit drain settles authoritatively and retires the drain timer', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-s01ok-'));
  const pidFile = join(dir, 'holder-id');
  const nonce = makeNonce('s01ok');
  const baseline = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
  // Deterministic exit-BEFORE-stream-end: the leader writes its payload and
  // exits, while a short-lived descendant holds the inherited pipe write end
  // for ~100 ms — so `exit` fires first, the drain timer IS scheduled, and
  // the streams complete normally inside the drain. `postExitDrainMs` far
  // longer than the holder's lifetime: a leaked drain timer would remain
  // registered immediately after the terminal SUCCESS.
  try {
    const { status, stdout } = await runCommandCapture(
      process.execPath,
      [
        '-e',
        [
          `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
          `const payload = Buffer.alloc(2048, 0x73); fs.writeSync(1, payload);`,
          `const h = spawn('sleep', ['0.1'], { stdio: ['ignore', 'inherit', 'inherit'] });`,
          spawnerIdentitySnippet(pidFile, nonce, 'h'),
          `process.exit(0);`,
        ].join('\n'),
      ],
      { postExitDrainMs: 5_000 },
    );
    assert.equal(status, 0);
    assert.equal(stdout.length, 2048, 'the drained output must be complete');
    const after = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
    assert.ok(after <= baseline, `terminal success must retire the drain timer (Timeout resources ${baseline} → ${after})`);
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('S01: terminal failure also retires obsolete timers', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-s01fail-'));
  const pidFile = join(dir, 'sleep-id');
  const nonce = makeNonce('s01fail');
  const baseline = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
  try {
    await assert.rejects(
      runCommandCapture(
        process.execPath,
        [
          '-e',
          [
            `const { spawn } = require('node:child_process'); const fs = require('node:fs');`,
            `const s = spawn('sleep', ['60'], { stdio: 'inherit', detached: true });`,
            spawnerIdentitySnippet(pidFile, nonce, 's'),
            `s.unref(); process.exit(0);`,
          ].join('\n'),
        ],
        { postExitDrainMs: 100 },
      ),
      (err) => err instanceof ProviderCaptureIncompleteError,
    );
    const after = process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
    assert.ok(after <= baseline, `terminal failure must retire obsolete timers (Timeout resources ${baseline} → ${after})`);
  } finally {
    killOwned(readFixtureIdentity(pidFile, nonce));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S02 — individual process identity ≠ signal-target validation
// ---------------------------------------------------------------------------

test('S02: identity parsing rejects negative group ids, 0 and 1 before any verification', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-s02parse-'));
  try {
    const file = join(dir, 'id');
    for (const pid of ['-1234', '-1', '0', '1', '1.5', 'abc']) {
      writeFileSync(file, `${pid}:99:n1`);
      assert.equal(readFixtureIdentity(file, 'n1'), null, `pid ${pid} must never parse as an identity`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('S02: invalid identities are refused without any filesystem verification', () => {
  let readStatCalls = 0;
  const deps = {
    readStat: () => {
      readStatCalls += 1;
      return '';
    },
  };
  assert.equal(killOwned({ pid: -1234, starttime: '99', nonce: 'n1' }, deps), 'refused: invalid identity');
  assert.equal(readStatCalls, 0, 'no /proc verification for an out-of-domain identity');
  assert.equal(verifyIdentity({ pid: -1234, starttime: '99', nonce: 'n1' }, deps).verdict, 'unverifiable');
  assert.equal(readStatCalls, 0);
  assert.equal(killOwned({ pid: 1, starttime: '99', nonce: 'n1' }, deps), 'refused: invalid identity');
  assert.equal(readStatCalls, 0, 'pid 1 must be rejected before verification too');
});

test('S02: waitGone treats an invalid identity as uncertainty — never as confirmed absence', async () => {
  let readStatCalls = 0;
  assert.equal(
    await waitGone(
      { pid: -1234, starttime: '99', nonce: 'n1' },
      100,
      {
        readStat: () => {
          readStatCalls += 1;
          return '';
        },
      },
    ),
    false,
    'an invalid identity is uncertainty, not disappearance (T02)',
  );
  assert.equal(readStatCalls, 0, 'no filesystem verification for an invalid identity');
});

test('S02: the ChildProcess.prototype.kill wrapper enforces the individual contract', () => {
  const realBefore = realDeliveryCounter.count;
  const fakeZero = Object.create(ChildProcess.prototype, { pid: { value: 0 } });
  assert.throws(() => fakeZero.kill('SIGTERM'), /refusing individual process target 0/);
  const fakeGroup = Object.create(ChildProcess.prototype, { pid: { value: -1234 } });
  assert.throws(() => fakeGroup.kill('SIGTERM'), /refusing individual process target -1234/);
  // T01: an ABSENT pid is invalid too — validation is unconditional, and an
  // absent pid must never record or delegate a delivery.
  const fakeNoPid = Object.create(ChildProcess.prototype);
  assert.throws(() => fakeNoPid.kill('SIGTERM'), /refusing individual process target undefined/);
  assert.equal(realDeliveryCounter.count, realBefore, 'no REAL delivery for invalid child targets');
});

// ---------------------------------------------------------------------------
// S03 — non-delivering child-process doubles validate before recording
// ---------------------------------------------------------------------------

test('S03: the non-delivering child double refuses invalid targets and never counts them as attempts', () => {
  const instrumentation = installNonDeliveringDoubles();
  try {
    const attemptsBefore = instrumentation.attempts;
    const fakeZero = Object.create(ChildProcess.prototype, { pid: { value: 0 } });
    assert.throws(() => fakeZero.kill('SIGTERM'), /refusing individual process target 0/);
    const fakeGroup = Object.create(ChildProcess.prototype, { pid: { value: -1234 } });
    assert.throws(() => fakeGroup.kill('SIGTERM'), /refusing individual process target -1234/);
    // T01: an ABSENT pid is invalid too — never counted as an attempt.
    const fakeNoPid = Object.create(ChildProcess.prototype);
    assert.throws(() => fakeNoPid.kill('SIGTERM'), /refusing individual process target undefined/);
    assert.equal(instrumentation.attempts, attemptsBefore, 'invalid targets are never counted as valid attempts');
    // A VALID individual target is recorded as an attempt but never delivered.
    const fakeValid = Object.create(ChildProcess.prototype, { pid: { value: 99999 } });
    assert.equal(fakeValid.kill('SIGTERM'), true);
    assert.equal(instrumentation.attempts, attemptsBefore + 1, 'a valid target records exactly one attempt');
  } finally {
    instrumentation.restore();
  }
});

// ---------------------------------------------------------------------------
// S04 — evidence describes the ACTUAL attempt outcome
// ---------------------------------------------------------------------------

test('S04: guard refusal vs actual delivery attempt produce different evidence (deterministic doubles)', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  /** @type {{ record: { sigterm: 'attempted' | 'not-attempted'; escalation: 'scheduled' | 'none'; verified: boolean } | null; message: string; signals: string[]; settles: number }} */
  const observed = { record: null, message: '', signals: [], settles: 0 };
  /** @type {NodeJS.Timeout[]} */
  const ids = [];
  let exitedFlag = false;
  const makeGate = (/** @type {string} */ terminateOutcome) =>
    createTerminationLifecycle({
      terminate: (signal) => {
        observed.signals.push(signal);
        return terminateOutcome;
      },
      schedule: (fn, ms) => {
        ids.push(setTimeout(fn, ms));
      },
      clearAll: () => {
        for (const id of ids) clearTimeout(id);
        ids.length = 0;
      },
      settle: (makeError, outcome) => {
        observed.settles += 1;
        const err = makeError(outcome);
        const te = /** @type {{ termination: { sigterm: 'attempted' | 'not-attempted'; escalation: 'scheduled' | 'none'; verified: boolean } }} */ (
          /** @type {unknown} */ (err)
        );
        observed.record = te.termination;
        observed.message = err.message;
      },
      finalize: () => {},
      exited: () => exitedFlag,
    });

  // Guard refusal: the termination operation refused before any delivery.
  const refused = makeGate('refused: invalid target');
  assert.equal(
    refused.initiate('timeout', (outcome) => new ProviderTimeoutError('x', [], 100, outcome === 'attempted')),
    true,
  );
  assert.deepEqual([...refused.sentSignals], [], 'a guard refusal is never recorded as an attempt');
  assert.deepEqual(observed.record, { sigterm: 'not-attempted', escalation: 'none', verified: false });
  assert.match(observed.message, /NO termination attempt was made/);
  assert.match(observed.message, /refused a signal delivery/);
  t.mock.timers.tick(TERMINATION_GRACE_MS + FINAL_SETTLEMENT_MS + 100);
  assert.deepEqual(observed.signals, ['SIGTERM'], 'a refused SIGTERM schedules no escalation delivery');

  // Actual delivery attempt: the termination operation was invoked.
  observed.signals.length = 0;
  observed.settles = 0;
  const attempted = makeGate('attempted');
  assert.equal(
    attempted.initiate('timeout', (outcome) => new ProviderTimeoutError('x', [], 100, outcome === 'attempted')),
    true,
  );
  assert.deepEqual([...attempted.sentSignals], ['SIGTERM']);
  assert.deepEqual(observed.record, { sigterm: 'attempted', escalation: 'scheduled', verified: false });
  assert.match(observed.message, /attempt initiated/);
  assert.match(observed.message, /escalation scheduled/);
  assert.match(observed.message, /not independently verified/);
  t.mock.timers.tick(TERMINATION_GRACE_MS);
  assert.deepEqual(
    [...attempted.sentSignals],
    ['SIGTERM', 'SIGKILL'],
    'escalation is attempted only after an attempted SIGTERM',
  );
  t.mock.timers.tick(FINAL_SETTLEMENT_MS + 100);
  assert.equal(observed.settles, 1, 'exactly one failure settlement per gate');
});

test('S04: the delivered error records cover both evidence shapes and stay frozen', () => {
  const refused = new ProviderTimeoutError('x', [], 100, false);
  assert.ok(Object.isFrozen(refused.termination));
  assert.deepEqual(refused.termination, { sigterm: 'not-attempted', escalation: 'none', verified: false });
  assert.match(refused.message, /NO termination attempt was made/);

  const attempted = new ProviderTimeoutError('x', [], 100, true);
  assert.ok(Object.isFrozen(attempted.termination));
  assert.deepEqual(attempted.termination, { sigterm: 'attempted', escalation: 'scheduled', verified: false });

  const limitRefused = new ProviderCaptureLimitError('x', 'stdout', 1, {
    terminationAttempted: false,
    refusalReason: 'refused: leader exited',
  });
  assert.ok(Object.isFrozen(limitRefused.termination));
  assert.deepEqual(limitRefused.termination, { sigterm: 'not-attempted', escalation: 'none', verified: false });
  assert.match(limitRefused.message, /refused a signal delivery \(refused: leader exited\)/);
  assert.match(limitRefused.message, /NO termination attempt was made/);
});
