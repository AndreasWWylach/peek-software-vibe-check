// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Bounded, dependency-free wrappers around `node:child_process`
 * for invoking external provider binaries (semgrep, osv-scanner, …).
 *
 * WP1-A corrections (WP1A-F01–F05) — the truthful execution contract:
 *
 * **Execution budget** (`DEFAULT_TIMEOUT_MS` = 120 s, `PHPSTAN_TIMEOUT_MS` =
 * 300 s per-invocation ceiling, `DEFAULT_PROBE_TIMEOUT_MS` = 15 s for
 * availability probes). When the budget elapses, the wrapper settles its
 * promise IMMEDIATELY with `ProviderTimeoutError` — settlement never waits for
 * the child, because `close` can be delayed indefinitely by descendants
 * retaining inherited output pipes (F02).
 *
 * **Termination grace** (`TERMINATION_GRACE_MS` = 5 s). On budget expiry or
 * capture overflow, SIGTERM is ATTEMPTED, then SIGKILL after the grace period.
 * On POSIX the child is spawned `detached` (own process group) so the signals
 * target the whole group — best effort only: descendants that created their
 * OWN process groups or sessions are NOT reached, and on Windows termination
 * targets the direct child process only. Termination is ATTEMPTED, never
 * verified: this module makes no claim that a signaled child actually died
 * (F05). Because of the detached spawn, an engine killed with SIGKILL does not
 * reap its analyzers on POSIX.
 *
 * **Explicit termination outcomes (S04).** The guarded termination operation
 * RETURNS an outcome: `'attempted'` (a signal-delivery operation was actually
 * invoked — best effort, never verified success) or a `'refused: …'` guard
 * refusal (leader already exited, or invalid target). Delivered termination
 * evidence derives from that outcome, never from process state alone: a
 * guard-refused operation is NEVER represented as attempted.
 *
 * **No signal is ever sent after the leader has exited.** The escalation
 * timer is cleared the moment the child's `exit` event fires; settlement and
 * final cleanup happen on `exit`, never on `close` (descendants can retain
 * inherited output pipes indefinitely). Sending SIGKILL to a process group
 * after the leader died would target a potentially RECYCLED pid and kill an
 * unrelated process group — that hazard is eliminated by construction. Note:
 * `exited` is an OBSERVED leader-exit event (the Node `exit` event), not an
 * atomic process-identity guarantee — the pid-reuse window is narrowed by
 * construction and by the fixture identity contracts, but not eliminated.
 *
 * **Post-exit drain (R03/A03).** On `exit` the read ends stay attached for a
 * bounded drain period (`POST_EXIT_DRAIN_MS` = 500 ms) so bytes still in
 * flight from immediately-before-exit writes are captured. Success requires
 * NORMAL stream completion (`end` with all bytes consumed). A premature
 * close without `end`, a stream error, or expiry of the drain boundary with
 * open pipes yields `ProviderCaptureIncompleteError` — incomplete output is
 * NEVER an ordinary successful capture. Byte accounting stays active through
 * the drain.
 *
 * **Single failure lifecycle (R05/A05).** `createTerminationLifecycle` is
 * the one authoritative initiating-failure gate: the first event (execution
 * budget or capture overflow) retires every other timer, issues ONE SIGTERM,
 * schedules ONE escalation + one final settlement, and settles the promise
 * with its own typed failure. A losing event no-ops entirely — no competing
 * termination lifecycles, no duplicate escalation.
 *
 * **Immutable delivery-time evidence (R04/A04).** Termination evidence
 * attached to a delivered error is a FROZEN snapshot of the facts known at
 * delivery time: SIGTERM = attempted / not-attempted, escalation = scheduled
 * or none, verification = false. Scheduled escalation is never described as
 * attempted, and the record is never mutated after delivery; subsequent
 * lifecycle observations (e.g. escalation cancelled by observed exit) stay in
 * a separate closure-internal log and are asserted behaviorally in fixtures.
 *
 * **Final settlement boundary (F02).** Once the outcome is final (success
 * after complete drain, or a typed failure), the wrapper destroys its read
 * ends, removes listeners and `unref()`s the child, so the engine process is
 * free to exit even when a stray analyzer subtree keeps output pipes open. A
 * belt-and-braces `finalSettlement` timer covers the pathological case where
 * `exit` itself never fires — it only detaches, never signals. A surviving
 * subtree is a DOCUMENTED limitation, not a claim of isolation.
 *
 * **Capture budgets** (F03). stdout and stderr each have an independent byte
 * budget (`MAX_STDOUT_BYTES`/`MAX_STDERR_BYTES` = 64 MiB). Incoming chunks are
 * counted as BYTES before any text decoding; text is decoded once at the end
 * from the concatenated buffer, so UTF-8 multibyte characters survive chunk
 * boundaries. Overflow triggers the termination lifecycle and raises
 * `ProviderCaptureLimitError` — bounded capture is never silently truncated
 * into a plausible-looking result, and output retention stops at the failure
 * point.
 *
 * **Environment allow-list** (`PROC_ENV_ALLOWLIST`). Analyzer subprocesses
 * receive only allow-listed variables plus call-site overrides — deny by
 * default, so credential-shaped variables are not inherited. This is
 * INHERITED-ENVIRONMENT HYGIENE, not credential isolation: HOME,
 * COMPOSER_HOME, tool caches and PHP-ini entries remain readable side
 * channels and are documented as such (F05). The only override path is the
 * call-site `options.env`; an audit of production call sites found none —
 * every production invocation runs under the plain allow-list.
 *
 * **Process outcome evidence** (F04). `runCommandCapture` exposes
 * `{ status, stdout, stderr, signal }`: a signal-terminated process has
 * `status: null` + its signal, an ordinary nonzero exit has its numeric code
 * + `signal: null`. Provider-side interpretation of these fields belongs to
 * WP1-B/C.
 *
 * **Launcher resolution ≠ execution evidence (WP1-R03).** `resolveBinary`
 * resolves the LAUNCHER only (PATH lookup or declared path). It does not
 * establish which analyzer actually executes (project-local phar delegation,
 * wrapper scripts, …); that evidence is gathered inside the analysis
 * invocation context in WP1-B.
 */
import { spawn } from 'node:child_process';
import { accessSync, constants as FS_CONSTANTS } from 'node:fs';
import { delimiter as PATH_DELIMITER, join } from 'node:path';

// ---------------------------------------------------------------------------
// Budgets and boundaries (D-WP1-2 conditional, WP1-R02/R04, WP1A-F05)
// ---------------------------------------------------------------------------

/** Default wall-clock execution budget for one provider invocation (120 s — D-WP1-2). */
export const DEFAULT_TIMEOUT_MS = 120_000;

/**
 * PHPStan per-invocation budget ceiling (300 s — D-WP1-2). WP1-B enforces the
 * 300 s budget CUMULATIVELY across the bounded truncation-retry attempts.
 */
export const PHPSTAN_TIMEOUT_MS = 300_000;

/** Default wall-clock budget for a `--version` availability probe. */
export const DEFAULT_PROBE_TIMEOUT_MS = 15_000;

/** Termination grace: delay between the SIGTERM and SIGKILL attempts. */
export const TERMINATION_GRACE_MS = 5_000;

/**
 * Final settlement boundary: after the SIGKILL attempt, this long before the
 * wrapper detaches from a child whose `close` never fires.
 */
export const FINAL_SETTLEMENT_MS = 5_000;

/**
 * Post-exit drain boundary (R03/A03): after the leader exits, the wrapper
 * waits at most this long for both output streams to complete normally.
 * Expiry with open pipes yields `ProviderCaptureIncompleteError`.
 */
export const POST_EXIT_DRAIN_MS = 500;

/** Independent per-stream capture budget in BYTES (counted before decoding). */
export const MAX_STDOUT_BYTES = 64 * 1024 * 1024;

/** Independent per-stream capture budget in BYTES (counted before decoding). */
export const MAX_STDERR_BYTES = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Environment allow-list (WP1-R02/F05: documented allow-list, justified exceptions)
// ---------------------------------------------------------------------------

/**
 * The only environment variables analyzer subprocesses inherit. Justifications:
 *
 * - `PATH` — binary lookup (required).
 * - `HOME` — analyzer cache/config side channel; EXPOSURE ACCOUNTED (a
 *   repository-trusted analyzer may read `~/.config`, `~/.cache`, …).
 * - `COMPOSER_HOME` — composer/PHPStan cache + config; EXPOSURE ACCOUNTED.
 * - `XDG_CACHE_HOME`/`XDG_CONFIG_HOME` — modern-tool cache/config locations.
 * - `TMPDIR`/`TEMP`/`TMP` — temp files (e.g. the isolated phpstan.neon dir).
 * - `LANG`/`LC_ALL`/`LC_CTYPE` — locale; analyzers emit locale-dependent text.
 * - `GOPATH`/`GOCACHE`/`GOMODCACHE`/`GOROOT` — Go toolchain (gosec).
 * - `PHP_INI_SCAN_DIR`/`PHPRC` — PHP runtime config the phar uses; EXPOSURE
 *   ACCOUNTED (points at user-level ini files, not repository config).
 * - `NO_COLOR`/`FORCE_COLOR`/`CLICOLOR`/`CLICOLOR_FORCE`/`TERM` — keep analyzer
 *   output ANSI-free for machine parsing.
 * - `SEMGREP_SEND_METRICS_OPT_OUT`/`SEMGREP_ENABLE_VERSION_CHECK` — semgrep
 *   telemetry opt-out (privacy, engine never phones home).
 * - `GITLEAKS_CONFIG` — explicit user-level gitleaks config override.
 * - `TRIVY_CACHE_DIR`/`TRIVY_DB_REPOSITORY` — trivy cache/db location.
 * - `JAVA_HOME` — semgrep's Java support requires it.
 * - `SSL_CERT_FILE`/`SSL_CERT_DIR` — corporate-CA contexts for the OSV lookup.
 *
 * Everything else — including every credential-shaped variable — is excluded
 * by construction (allow-list, not deny-list).
 */
export const PROC_ENV_ALLOWLIST = Object.freeze([
  'PATH',
  'HOME',
  'COMPOSER_HOME',
  'XDG_CACHE_HOME',
  'XDG_CONFIG_HOME',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'GOPATH',
  'GOCACHE',
  'GOMODCACHE',
  'GOROOT',
  'PHP_INI_SCAN_DIR',
  'PHPRC',
  'NO_COLOR',
  'FORCE_COLOR',
  'CLICOLOR',
  'CLICOLOR_FORCE',
  'TERM',
  'SEMGREP_SEND_METRICS_OPT_OUT',
  'SEMGREP_ENABLE_VERSION_CHECK',
  'GITLEAKS_CONFIG',
  'TRIVY_CACHE_DIR',
  'TRIVY_DB_REPOSITORY',
  'JAVA_HOME',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
]);

/**
 * Build the analyzer subprocess environment: only allow-listed variables pass
 * through (case-insensitive on Windows), plus explicit call-site overrides —
 * any override is a deliberate, call-site-justified exception. Audit (F05):
 * no production call site passes overrides; the only current users are
 * contract fixtures.
 * @param {Record<string, string | undefined>} [overrides]
 * @returns {Record<string, string | undefined>}
 */
export function buildProviderEnv(overrides = {}) {
  const allow = new Set(
    process.platform === 'win32' ? PROC_ENV_ALLOWLIST.map((key) => key.toUpperCase()) : PROC_ENV_ALLOWLIST,
  );
  /** @type {Record<string, string | undefined>} */
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    const lookup = process.platform === 'win32' ? key.toUpperCase() : key;
    if (allow.has(lookup)) env[key] = value;
  }
  return { ...env, ...overrides };
}

// ---------------------------------------------------------------------------
// Errors — typed failures, never silent degradation
// ---------------------------------------------------------------------------

/** The binary could not be spawned at all (ENOENT, permission, …). */
export class ProviderSpawnError extends Error {
  /**
   * @param {string} command
   * @param {Error} cause
   */
  constructor(command, cause) {
    super(`\`${command}\` could not be run: ${cause.message}`, { cause });
    this.name = 'ProviderSpawnError';
  }
}

/** The subprocess exceeded its wall-clock execution budget. */
export class ProviderTimeoutError extends Error {
  /**
   * @param {string} command
   * @param {string[]} args
   * @param {number} timeoutMs
   * @param {boolean} [terminationAttempted] - the ACTUAL outcome of the guarded
   *   termination operation (S04): true when a signal-delivery operation was
   *   invoked, false when the termination guard refused before any delivery.
   *   Defaults to true for callers constructing the historical contract shape.
   */
  constructor(command, args, timeoutMs, terminationAttempted = true) {
    super(
      `\`${command} ${args.join(' ')}\` exceeded its ${timeoutMs} ms execution budget — ` +
        (terminationAttempted
          ? `SIGTERM termination attempt initiated; SIGKILL escalation scheduled after the ` +
            `${TERMINATION_GRACE_MS} ms grace period ` +
            `(escalation is scheduled, not attempted, and is cancelled if process exit is observed); `
          : `the termination guard refused a signal delivery (invalid target) — NO termination attempt was made; `) +
        `termination outcome not independently verified. Partial output was discarded.`,
    );
    this.name = 'ProviderTimeoutError';
    /**
     * Immutable delivery-time termination record (R04/A04/S04): a frozen
     * snapshot of the facts known when this error was delivered — derived
     * from the termination operation's ACTUAL outcome, never from process
     * state alone. Never mutated.
     * @type {{ sigterm: 'attempted' | 'not-attempted'; escalation: 'scheduled' | 'none'; verified: false }}
     */
    this.termination = Object.freeze(
      terminationAttempted
        ? { sigterm: 'attempted', escalation: 'scheduled', verified: false }
        : { sigterm: 'not-attempted', escalation: 'none', verified: false },
    );
  }
}

/** stdout/stderr exceeded its independent byte budget and was aborted. */
export class ProviderCaptureLimitError extends Error {
  /**
   * @param {string} command
   * @param {'stdout' | 'stderr'} stream
   * @param {number} limitBytes
   * @param {{ terminationAttempted?: boolean; refusalReason?: string }} [options] -
   *   `terminationAttempted`: the ACTUAL outcome of the guarded termination
   *   operation (S04) — true when a signal-delivery operation was invoked.
   *   `refusalReason`: the guard's refusal outcome when not attempted
   *   (truthful at delivery time; defaults to the leader-already-exited case).
   */
  constructor(command, stream, limitBytes, options = {}) {
    const attempted = options.terminationAttempted ?? true;
    const refusalReason = options.refusalReason ?? 'the process had already exited';
    super(
      `\`${command}\` exceeded the ${stream} capture budget (${limitBytes} bytes) — output retention stopped; ` +
        (attempted
          ? `SIGTERM termination attempt initiated; SIGKILL escalation scheduled after the ` +
            `${TERMINATION_GRACE_MS} ms grace period (scheduled, not attempted; cancelled if process exit is observed).`
          : `the termination guard refused a signal delivery (${refusalReason}) — NO termination attempt was made.`) +
        ` Termination outcome not independently verified. Output was discarded rather than truncated silently.`,
    );
    this.name = 'ProviderCaptureLimitError';
    /**
     * Immutable delivery-time termination record (R04/A04).
     * @type {{ sigterm: 'attempted' | 'not-attempted'; escalation: 'scheduled' | 'none'; verified: false }}
     */
    this.termination = Object.freeze(
      attempted
        ? { sigterm: 'attempted', escalation: 'scheduled', verified: false }
        : { sigterm: 'not-attempted', escalation: 'none', verified: false },
    );
  }
}

/**
 * The subprocess exited, but stdout/stderr did not complete within the
 * bounded post-exit drain — a descendant may be retaining inherited pipes,
 * or a stream closed abnormally. Incomplete output is NEVER represented as
 * an ordinary successful capture (R03/A03).
 */
export class ProviderCaptureIncompleteError extends Error {
  /**
   * @param {string} command
   * @param {{ status: number | null; signal: string | null; stdoutBytes: number; stderrBytes: number; drainMs: number }} facts
   */
  constructor(command, facts) {
    super(
      `\`${command}\` exited (${facts.status === null ? `signal ${facts.signal}` : `exit ${facts.status}`}) but its ` +
        `stdout/stderr streams did not complete within the ${facts.drainMs} ms post-exit drain boundary ` +
        `(captured ${facts.stdoutBytes} stdout + ${facts.stderrBytes} stderr bytes) — output completeness could not ` +
        `be established, so this is reported as an incomplete capture, not a successful one.`,
    );
    this.name = 'ProviderCaptureIncompleteError';
    this.status = facts.status;
    this.signal = facts.signal;
    this.stdoutBytes = facts.stdoutBytes;
    this.stderrBytes = facts.stderrBytes;
    this.drainMs = facts.drainMs;
  }
}

// ---------------------------------------------------------------------------
// Availability probe (WP1A-F01: bounded, asynchronous, non-throwing)
// ---------------------------------------------------------------------------

/**
 * Shared signal-target validation contract (R01/A01): a signal may be sent
 * only to a strictly positive, integer process or process-group id —
 * `kill(-1, sig)` is a Linux BROADCAST to every signalable process, `0`
 * targets the caller's own process group, and `1` is init. Node does not
 * validate negative pids, so this predicate is load-bearing in production
 * AND is imported by the contract fixtures to validate recording and
 * interception paths alike.
 *
 * S02: this is the SIGNAL-TARGET contract. Negative process-group ids are
 * deliberately permitted here — they are legitimate `process.kill` targets
 * on POSIX. INDIVIDUAL process identity (fixture identities, child pids,
 * `ChildProcess.prototype.kill` wrappers) must use `isValidIndividualPid`
 * instead: a group id is never an individual identity.
 * @param {unknown} pid
 * @returns {boolean}
 */
export function isSafeSignalTarget(pid) {
  return typeof pid === 'number' && Number.isInteger(pid) && pid !== 0 && pid !== 1 && pid !== -1;
}

/**
 * Individual process-identity contract (S02): a valid individual process id
 * is a strictly positive integer greater than 1. Negative process-group
 * targets, `0`, `1`, non-integers and non-numbers are NEVER individual
 * identities. Used for fixture identity parsing, child-pid validation and
 * child-process wrappers; distinct from `isSafeSignalTarget`, which also
 * admits intentionally constructed process-group targets.
 * @param {unknown} pid
 * @returns {boolean}
 */
export function isValidIndividualPid(pid) {
  return typeof pid === 'number' && Number.isInteger(pid) && pid > 1;
}

/**
 * Is `command` available on PATH? Runs a `--version` probe through the SAME
 * bounded execution path as analysis invocations (execution budget + SIGTERM
 * → SIGKILL escalation), so a pathological `--version` that ignores SIGTERM
 * can no longer hang the engine (WP1A-F01). Non-throwing: any spawn failure,
 * budget expiry or capture overflow yields `false`.
 * @param {string} command — the binary name, e.g. "semgrep".
 * @param {{ timeoutMs?: number; env?: Record<string, string | undefined> }} [options]
 * @returns {Promise<boolean>} true when the binary exists and exits 0 for `--version`.
 */
export async function commandAvailable(command, options = {}) {
  try {
    const { status } = await runCommandCapture(command, ['--version'], {
      timeoutMs: options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS,
      env: options.env,
    });
    return status === 0;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Launcher resolution (WP1-R03: launcher ≠ executed analyzer)
// ---------------------------------------------------------------------------

/**
 * Resolve the LAUNCHER for `command` — where the engine would find the binary
 * it spawns. Provenance:
 *   - `'declared'` — the caller passed an explicit path (`options.path`).
 *   - `'path'`     — found by searching the (allow-listed) PATH directories.
 *   - `'unknown'`  — not resolvable.
 *
 * **This is NOT execution evidence (WP1-R03).** A resolved launcher does not
 * establish which analyzer actually executes: a project-local phar may
 * delegate analysis to a vendored version (the SolidInvoice case), and a
 * wrapper script may exec something else entirely. The effective executed
 * analyzer identity is established inside the analysis invocation context in
 * WP1-B; until then the result stays `unknown` in provider execution records.
 *
 * @param {string} command — binary name.
 * @param {{ path?: string; env?: Record<string, string | undefined> }} [options]
 * @returns {{ path: string | null; provenance: 'declared' | 'path' | 'unknown' }}
 */
export function resolveBinary(command, options = {}) {
  if (options.path) {
    return { path: options.path, provenance: /** @type {const} */ ('declared') };
  }
  const env = options.env ?? process.env;
  const pathEntries = String(env.PATH ?? '').split(PATH_DELIMITER);
  const candidates =
    process.platform === 'win32' ? [command, `${command}.exe`, `${command}.cmd`, `${command}.bat`] : [command];
  for (const dir of pathEntries) {
    if (!dir) continue;
    for (const name of candidates) {
      const candidate = join(dir, name);
      try {
        accessSync(candidate, FS_CONSTANTS.X_OK);
        return { path: candidate, provenance: /** @type {const} */ ('path') };
      } catch {
        // Not here (or not executable) — keep searching.
      }
    }
  }
  return { path: null, provenance: /** @type {const} */ ('unknown') };
}

// ---------------------------------------------------------------------------
// Bounded capture core (WP1A-F02/F03/F04)
// ---------------------------------------------------------------------------

/** @typedef {{ cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number; maxStdoutBytes?: number; maxStderrBytes?: number; postExitDrainMs?: number }} CaptureOptions */

/**
 * One captured subprocess outcome (F04): `status` is the numeric exit code, or
 * `null` when the process was terminated by `signal`.
 * @typedef {{ status: number | null; stdout: string; stderr: string; signal: string | null }} CaptureResult
 */

/**
 * Internal termination-lifecycle dependencies for the failure gate.
 * @typedef {Object} TerminationDeps
 * @property {(signal: NodeJS.Signals) => string} terminate — guarded delivery
 *   attempt (S04): returns an explicit outcome, `'attempted'` when a
 *   signal-delivery operation was actually invoked, or a `'refused: …'`
 *   reason when the guard refused before any delivery.
 * @property {(fn: () => void, ms: number) => void} schedule
 * @property {() => void} clearAll — retire every outstanding timer.
 * @property {(fn: (outcome: string) => Error, outcome: string) => void} settle —
 *   deliver the initiating failure; the factory receives the ACTUAL
 *   termination outcome so the delivered evidence is truthful (S04).
 * @property {() => void} finalize — idempotent detach; never signals.
 * @property {() => boolean} exited — is the leader already gone?
 */

/**
 * Single-failure lifecycle gate (R05/A05): the FIRST failure event is the one
 * authoritative initiating failure per invocation. It retires every other
 * timer (including the execution-budget timer), issues ONE SIGTERM, schedules
 * exactly one SIGKILL escalation (executed only while the leader is alive)
 * and one final settlement, and settles with its own typed failure. Any later
 * event no-ops entirely — no competing termination lifecycles, no duplicate
 * escalation.
 *
 * S04: `sentSignals` records only ACTUAL delivery attempts — the guarded
 * termination operation's outcome is authoritative, and guard refusals are
 * never recorded as attempts. The delivered error is built from the same
 * outcome. S01: the escalation and final-settlement timers exist only where
 * the initiating failure legitimately requires continued bounded termination
 * activity; a guard-refused SIGTERM schedules no escalation.
 *
 * Exported for contract tests: `tests/proc-lifecycle.test.mjs` drives both
 * event orderings (timeout-first, overflow-first) DETERMINISTICALLY with mock
 * timers and non-delivering signal doubles.
 * @param {TerminationDeps} deps
 * @returns {{ initiate: (kind: 'timeout' | 'overflow' | 'overflow-after-exit', makeError: (outcome: string) => Error) => boolean; readonly initiated: string | null; readonly sentSignals: ReadonlySet<string> }}
 */
export function createTerminationLifecycle(deps) {
  /** @type {string | null} */
  let initiated = null;
  /** @type {Set<string>} */
  const sentSignals = new Set();

  /**
   * @param {'timeout' | 'overflow' | 'overflow-after-exit'} kind
   * @param {(outcome: string) => Error} makeError
   * @returns {boolean} true when this call became the initiating failure.
   */
  const initiate = (kind, makeError) => {
    if (initiated !== null) return false;
    initiated = kind;
    deps.clearAll();
    /** The actual outcome of the guarded termination operation (S04). */
    let outcome = 'refused: leader exited';
    if (!deps.exited()) {
      outcome = deps.terminate('SIGTERM');
      if (outcome === 'attempted') {
        sentSignals.add('SIGTERM');
        deps.schedule(() => {
          if (!deps.exited() && deps.terminate('SIGKILL') === 'attempted') {
            sentSignals.add('SIGKILL');
          }
        }, TERMINATION_GRACE_MS);
      }
    }
    deps.schedule(deps.finalize, TERMINATION_GRACE_MS + FINAL_SETTLEMENT_MS);
    deps.settle(makeError, outcome);
    return true;
  };

  return { initiate, get initiated() { return initiated; }, get sentSignals() { return sentSignals; } };
}

/**
 * Spawn, byte-budgeted-capture and terminate one subprocess.
 *
 * Lifecycle (WP1A-F02, S01/S04):
 * - Settlement happens on the child's `exit` event (or the post-exit drain
 *   completing) — NEVER on `close` (descendants may retain inherited output
 *   pipes indefinitely).
 * - ONE authoritative settlement mechanism covers success AND failure (S01):
 *   a terminal capture outcome retires every obsolete timer (the pending
 *   drain callback included). FAILURE settlement preserves the termination
 *   lifecycle — escalation and final-settlement timers persist until the
 *   leader's `exit` or they fire, because the initiating failure legitimately
 *   requires continued bounded termination activity.
 * - On budget expiry or capture overflow the promise settles IMMEDIATELY with
 *   the typed failure; output retention stops at the failure point.
 * - Termination escalation (SIGTERM now, SIGKILL after the grace period) runs
 *   only while the leader is ALIVE. The moment `exit` fires, every timer is
 *   cleared and NO further signal is sent — a post-exit signal would target a
 *   potentially recycled pid and kill an unrelated process group. `exited` is
 *   an OBSERVED exit event, not an atomic process-identity guarantee.
 * - Termination evidence derives from the guarded operation's ACTUAL outcome
 *   (S04): guard refusals are never represented as attempted deliveries.
 * - Final settlement (destroy read ends, remove listeners, unref) runs on
 *   `exit` and via a belt-and-braces timer; it only detaches, never signals.
 * - Byte budgets are enforced on incoming BUFFERS before text decoding; text
 *   is decoded once at the end, preserving UTF-8 across chunk boundaries.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {CaptureOptions} options
 * @returns {Promise<CaptureResult>}
 */
function capture(command, args, options) {
  return new Promise((resolve, reject) => {
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxStdout = options.maxStdoutBytes ?? MAX_STDOUT_BYTES;
    const maxStderr = options.maxStderrBytes ?? MAX_STDERR_BYTES;
    const drainMs = options.postExitDrainMs ?? POST_EXIT_DRAIN_MS;

    const child = spawn(command, args, {
      cwd: options.cwd,
      env: buildProviderEnv(options.env),
      stdio: ['ignore', 'pipe', 'pipe'],
      // POSIX: own process group so the termination attempts can reach the
      // child's tree (best effort — descendants with their own groups/sessions
      // are NOT reached; see the file header).
      detached: process.platform !== 'win32',
      windowsHide: true,
    });

    /** @type {Buffer[]} */
    const stdoutChunks = [];
    /** @type {Buffer[]} */
    const stderrChunks = [];
    /** @type {{ value: number }} */
    const stdoutCounter = { value: 0 };
    /** @type {{ value: number }} */
    const stderrCounter = { value: 0 };
    let settled = false;
    /** True once the leader's `exit` event fired — after this, NO signal may
     * be sent (the pid can be recycled). */
    let exited = false;
    let finalized = false;
    /** Normal stream completion flags (A03): `end` with all bytes consumed. */
    let stdoutEnded = false;
    let stderrEnded = false;
    /** Non-normal stream state: an `error`, or a premature `close` without `end`. */
    let streamError = false;
    /** Process outcome captured at `exit` (F04). */
    /** @type {number | null} */
    let exitCode = null;
    /** @type {string | null} */
    let exitSignal = null;
    /**
     * Post-delivery lifecycle observations (A04): kept SEPARATE from any
     * delivered error's immutable termination record. Used only for internal
     * reasoning; asserted behaviorally by fixtures.
     * @type {string[]}
     */
    const lifecycleLog = [];

    /** @type {NodeJS.Timeout[]} */
    const timers = [];
    const clearTimers = () => {
      for (const timer of timers) clearTimeout(timer);
      timers.length = 0;
    };
    /** @param {() => void} fn @param {number} ms */
    const schedule = (fn, ms) => {
      timers.push(setTimeout(fn, ms));
    };

    // NOTE (F02/S01): settlement is the ONE authoritative terminal action for
    // BOTH outcomes. FAILURE settlement does NOT cancel the termination
    // lifecycle — escalation and final-settlement timers persist until the
    // leader's `exit` (or a spawn error, where no process exists) because the
    // initiating failure legitimately requires continued bounded termination
    // activity. SUCCESS settlement retires every timer: once the capture is
    // complete, no termination activity is legitimate.
    /** @param {() => void} fn */
    const settle = (fn) => {
      if (!settled) {
        settled = true;
        fn();
      }
    };

    /**
     * Best-effort termination ATTEMPT: process group on POSIX, direct child on
     * Windows. Returns an EXPLICIT outcome (S04): `'attempted'` when a
     * signal-delivery operation was actually invoked (best effort — never
     * verified success), or a `'refused: …'` guard refusal before any delivery.
     *
     * Guarded by `exited`: once the leader is gone, no signal is ever sent
     * again — the pid may already belong to an unrelated process group.
     *
     * ALSO guarded against broadcast-capable targets: child.pid must be a
     * valid INDIVIDUAL pid (> 1, S02) and the intentionally constructed
     * process-group target (`-child.pid`) is validated explicitly with the
     * signal-target contract — kill(-1) would broadcast to every signalable
     * process, kill(0) would hit our own group, and 1 is init. Node does not
     * validate negative pids, so these guards are load-bearing, not paranoia.
     * @param {NodeJS.Signals} signal
     * @returns {string} `'attempted'` or a `'refused: …'` guard refusal.
     */
    const terminateWith = (signal) => {
      if (exited) return 'refused: leader exited';
      if (!child.pid || !isValidIndividualPid(child.pid)) return 'refused: invalid target';
      if (process.platform !== 'win32') {
        // The group target is INTENTIONALLY constructed from the validated
        // individual child pid; validate it as a signal target explicitly (S02).
        const groupTarget = -child.pid;
        if (!isSafeSignalTarget(groupTarget)) return 'refused: invalid group target';
        try {
          process.kill(groupTarget, signal);
          return 'attempted';
        } catch {
          // Group gone (or not a leader) — fall through to the direct child.
        }
      }
      try {
        child.kill(signal);
      } catch {
        // Already dead — the delivery operation was still invoked (attempted).
      }
      return 'attempted';
    };

    /**
     * Final settlement (F02): detach everything so the engine process can exit
     * even if a stray analyzer subtree keeps output pipes open (documented
     * limitation). Idempotent; NEVER sends signals.
     */
    function finalSettlement() {
      if (finalized) return;
      finalized = true;
      child.stdout.destroy();
      child.stderr.destroy();
      child.removeAllListeners();
      child.unref();
    }

    /**
     * Stop retaining output (failure paths): detach the data collectors and
     * destroy the read ends — a still-writing child hits EPIPE and usually
     * dies faster. This does NOT settle anything; the failure gate does.
     */
    const stopRetainingOutput = () => {
      child.stdout.removeAllListeners('data');
      child.stderr.removeAllListeners('data');
      child.stdout.destroy();
      child.stderr.destroy();
    };

    /**
     * The one authoritative failure gate for this invocation (R05/A05).
     */
    const gate = createTerminationLifecycle({
      terminate: terminateWith,
      schedule,
      clearAll: clearTimers,
      // The gate produces the typed error from the ACTUAL termination outcome
      // via its factory; this adapter turns it into the capture's single
      // settlement (rejection). The evidence inside the error is truthful (S04).
      settle: (makeError, outcome) => {
        settle(() => reject(makeError(outcome)));
      },
      finalize: finalSettlement,
      exited: () => exited,
    });

    /**
     * Overflow → single failure lifecycle: stop retaining output, then let the
     * gate settle the typed failure immediately. When the leader has already
     * exited, NO termination attempt is made (R04: the error says so).
     * @param {'stdout' | 'stderr'} stream
     * @param {number} limitBytes
     */
    function onOverflow(stream, limitBytes) {
      stopRetainingOutput();
      gate.initiate(exited ? 'overflow-after-exit' : 'overflow', (outcome) =>
        new ProviderCaptureLimitError(command, stream, limitBytes, {
          terminationAttempted: outcome === 'attempted',
          refusalReason: outcome === 'attempted' ? undefined : outcome,
        }),
      );
    }

    /**
     * Byte-budgeted collector (F03): counts BUFFER bytes before any text
     * decoding; text is assembled later from the raw buffers.
     * @param {Buffer[]} chunks
     * @param {{ value: number }} counter
     * @param {number} limitBytes
     * @param {'stdout' | 'stderr'} stream
     */
    const collect = (chunks, counter, limitBytes, stream) =>
      /**
       * @param {Buffer | string} chunk
       */
      (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        counter.value += buf.length;
        if (counter.value > limitBytes) {
          onOverflow(stream, limitBytes);
          return;
        }
        chunks.push(buf);
      };

    child.stdout.on('data', collect(stdoutChunks, stdoutCounter, maxStdout, 'stdout'));
    child.stderr.on('data', collect(stderrChunks, stderrCounter, maxStderr, 'stderr'));

    /**
     * Finalize a SUCCESSFUL capture (R03/A03): both streams completed
     * normally, so every captured byte within the budgets is preserved.
     * One authoritative settlement (S01): retires every obsolete timer (the
     * pending drain callback included) and settles through the shared guard.
     */
    const finalizeSuccess = () => {
      clearTimers();
      settle(() => {
        finalSettlement();
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        resolve({ status: exitCode, stdout, stderr, signal: exitSignal });
      });
    };

    /**
     * Finalize an INCOMPLETE capture: typed failure, never a fake success.
     * Also a terminal capture outcome (S01): retires the drain timer and any
     * other obsolete timer, and settles through the same shared guard — a
     * late incomplete-capture callback can never run after successful
     * settlement.
     */
    const finalizeIncomplete = () => {
      clearTimers();
      settle(() => {
        finalSettlement();
        reject(
          new ProviderCaptureIncompleteError(command, {
            status: exitCode,
            signal: exitSignal,
            stdoutBytes: stdoutCounter.value,
            stderrBytes: stderrCounter.value,
            drainMs,
          }),
        );
      });
    };

    /** Stream events after the leader exited may complete or fail the capture. */
    const maybeFinalizeAfterExit = () => {
      if (!exited || settled) return;
      if (streamError) finalizeIncomplete();
      else if (stdoutEnded && stderrEnded) finalizeSuccess();
    };

    child.stdout.on('end', () => {
      stdoutEnded = true;
      maybeFinalizeAfterExit();
    });
    child.stderr.on('end', () => {
      stderrEnded = true;
      maybeFinalizeAfterExit();
    });
    // A stream error, or a premature close without `end`, is NOT normal
    // completion (A03) — the capture can no longer be complete.
    child.stdout.on('error', () => {
      streamError = true;
      maybeFinalizeAfterExit();
    });
    child.stderr.on('error', () => {
      streamError = true;
      maybeFinalizeAfterExit();
    });
    child.stdout.on('close', () => {
      if (!stdoutEnded) {
        streamError = true;
        maybeFinalizeAfterExit();
      }
    });
    child.stderr.on('close', () => {
      if (!stderrEnded) {
        streamError = true;
        maybeFinalizeAfterExit();
      }
    });

    child.on('error', (err) => {
      // No process was created — retire every timer, detach, and settle with
      // the typed spawn failure.
      clearTimers();
      finalSettlement();
      settle(() => reject(new ProviderSpawnError(command, err)));
    });

    if (timeoutMs > 0) {
      schedule(() => {
        stopRetainingOutput();
        gate.initiate('timeout', (outcome) => new ProviderTimeoutError(command, args, timeoutMs, outcome === 'attempted'));
      }, timeoutMs);
    }

    // The process outcome arrives with `exit` (F02): `close` may be delayed
    // indefinitely by descendants retaining inherited output pipes, so
    // settlement never waits for it. Escalation and budget timers are retired
    // here — no signal is ever sent after the leader exited.
    child.on('exit', (code, signal) => {
      exited = true;
      exitCode = code ?? null;
      exitSignal = signal;
      clearTimers();
      lifecycleLog.push('leader exit observed — scheduled escalation cancelled');
      if (settled) {
        // A failure was already delivered — just detach.
        finalSettlement();
        return;
      }
      if (streamError) {
        finalizeIncomplete();
        return;
      }
      if (stdoutEnded && stderrEnded) {
        finalizeSuccess();
        return;
      }
      // Bounded post-exit drain (R03/A03): wait for normal stream completion,
      // never indefinitely.
      schedule(finalizeIncomplete, drainMs);
    });
  });
}

// ---------------------------------------------------------------------------
// Public wrappers
// ---------------------------------------------------------------------------

/**
 * Run an external command and return its stdout.
 * @param {string} command — binary name.
 * @param {string[]} args — arguments.
 * @param {CaptureOptions} [options]
 * @returns {Promise<string>} captured stdout.
 * @throws {ProviderSpawnError | ProviderTimeoutError | ProviderCaptureLimitError | ProviderCaptureIncompleteError | Error}
 *   when the command cannot be spawned, exceeds its budget/capture limits, or
 *   exits non-zero / is signal-terminated (stderr included in the message).
 */
export async function runCommand(command, args, options = {}) {
  const { status, stdout, stderr, signal } = await capture(command, args, options);
  if (status !== 0) {
    const how = status === null ? `terminated by signal ${signal ?? 'unknown'}` : `failed (exit ${status})`;
    throw new Error(`\`${command} ${args.join(' ')}\` ${how}${stderr.trim() ? `\n${stderr.trim()}` : ''}`);
  }
  return stdout;
}

/**
 * Run an external command and return its full outcome WITHOUT throwing on a
 * non-zero exit (some tools exit non-zero to signal "findings found").
 * F04: `stderr` and `signal` are preserved for downstream provider
 * interpretation; a signal-terminated process has `status: null` and is
 * thereby distinguishable from an ordinary exit-1 diagnostic result.
 * @param {string} command — binary name.
 * @param {string[]} args — arguments.
 * @param {CaptureOptions} [options]
 * @returns {Promise<CaptureResult>}
 * @throws {ProviderSpawnError | ProviderTimeoutError | ProviderCaptureLimitError | ProviderCaptureIncompleteError}
 *   when the binary cannot be spawned at all, exceeds its time budget, or
 *   exceeds a capture budget.
 */
export async function runCommandCapture(command, args, options = {}) {
  return capture(command, args, options);
}
