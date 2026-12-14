// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Bounded, dependency-free wrappers around `node:child_process`
 * for invoking external provider binaries (semgrep, osv-scanner, …).
 *
 * WP1-A — provider execution integrity baseline (D-WP1-2, WP1-R02/R04):
 *
 *  1. **Timeouts.** Every subprocess runs under an explicit wall-clock budget
 *     (`DEFAULT_TIMEOUT_MS` = 120 s; PHPStan uses `PHPSTAN_TIMEOUT_MS` = 300 s
 *     as its per-invocation ceiling — WP1-B will enforce the 300 s budget
 *     CUMULATIVELY across the truncation-retry attempts). On timeout the child
 *     is terminated with SIGTERM, then SIGKILL after `TERMINATION_GRACE_MS`.
 *
 *  2. **Termination boundaries (truthful).** On POSIX the child is spawned
 *     `detached` (its own process group) so termination targets the whole
 *     group — best effort only: descendants that create their OWN process
 *     groups or sessions are NOT reached, and on Windows termination targets
 *     the direct child process only. The engine does NOT claim complete
 *     process-tree termination. Known trade-off, disclosed: because of the
 *     detached spawn, an engine killed with SIGKILL does not reap its
 *     analyzers on POSIX; normal completion and timeout paths always clean up.
 *
 *  3. **Environment allow-list.** Analyzer subprocesses receive ONLY the
 *     allow-listed environment below (`PROC_ENV_ALLOWLIST`) plus call-site
 *     overrides — deny-by-default, so credential-shaped variables
 *     (AWS secrets, GitHub tokens, generic `*_SECRET` entries, …) are never
 *     passed to a repository-trusted analyzer. This is HYGIENE, not isolation: the inherited HOME,
 *     COMPOSER_HOME, tool-cache and PHP-ini entries below are exposed
 *     side-channels and are documented as such.
 *
 *  4. **Capture limits.** stdout/stderr are capped at 64 MiB each
 *     (`MAX_STDOUT_BYTES`/`MAX_STDERR_BYTES`), documented separately from any
 *     timeout/probe overhead. Overflow terminates the child and raises
 *     `ProviderCaptureLimitError` — bounded capture is never silently truncated
 *     into a plausible-looking result.
 *
 *  5. **Launcher resolution ≠ execution evidence (WP1-R03).** `resolveBinary`
 *     resolves the LAUNCHER only (PATH lookup or declared path). It does NOT
 *     establish which analyzer actually executes (project-local phar
 *     delegation, wrapper scripts, …); that evidence is gathered inside the
 *     analysis invocation context in WP1-B.
 *
 * The sync `commandAvailable` availability probe is intentionally kept simple:
 * its `--version` subprocess is env-filtered and time-limited, but a
 * pathological `--version` that ignores SIGTERM could still block — an
 * availability probe is best-effort by design and never part of evidence.
 */
import { spawn, spawnSync } from 'node:child_process';
import { accessSync, constants as FS_CONSTANTS } from 'node:fs';
import { delimiter as PATH_DELIMITER, join } from 'node:path';

// ---------------------------------------------------------------------------
// Budgets and limits (D-WP1-2 conditional, WP1-R04)
// ---------------------------------------------------------------------------

/** Default wall-clock budget for one provider invocation (120 s — D-WP1-2). */
export const DEFAULT_TIMEOUT_MS = 120_000;

/**
 * PHPStan per-invocation ceiling (300 s — D-WP1-2). WP1-B enforces the 300 s
 * budget CUMULATIVELY across the bounded truncation-retry attempts.
 */
export const PHPSTAN_TIMEOUT_MS = 300_000;

/** Grace period between SIGTERM and SIGKILL during timeout termination. */
export const TERMINATION_GRACE_MS = 5_000;

/** Per-stream capture ceiling (same bound the pre-WP1 wrapper used). */
export const MAX_STDOUT_BYTES = 64 * 1024 * 1024;

/** Per-stream capture ceiling for stderr. */
export const MAX_STDERR_BYTES = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Environment allow-list (WP1-R02: documented allow-list, justified exceptions)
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
 * any override is a deliberate, call-site-justified exception.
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

/** The subprocess exceeded its wall-clock budget and was terminated. */
export class ProviderTimeoutError extends Error {
  /**
   * @param {string} command
   * @param {string[]} args
   * @param {number} timeoutMs
   */
  constructor(command, args, timeoutMs) {
    super(
      `\`${command} ${args.join(' ')}\` timed out after ${timeoutMs} ms — terminated with SIGTERM, ` +
        `then SIGKILL after ${TERMINATION_GRACE_MS} ms (POSIX: process group; Windows: direct child only). ` +
        `Any partial output was discarded.`,
    );
    this.name = 'ProviderTimeoutError';
  }
}

/** stdout/stderr capture exceeded the bounded buffer and was aborted. */
export class ProviderCaptureLimitError extends Error {
  /**
   * @param {string} command
   * @param {'stdout' | 'stderr'} stream
   * @param {number} limitBytes
   */
  constructor(command, stream, limitBytes) {
    super(
      `\`${command}\` exceeded the ${stream} capture limit (${limitBytes} bytes) — ` +
        `the subprocess was terminated and its output discarded rather than truncated silently.`,
    );
    this.name = 'ProviderCaptureLimitError';
  }
}

// ---------------------------------------------------------------------------
// Availability probe (kept synchronous — best-effort by design)
// ---------------------------------------------------------------------------

/**
 * Is `command` available on PATH? (non-throwing, fast `--version` probe)
 *
 * The probe subprocess receives the SAME filtered environment as analysis
 * invocations and a 15 s time limit. It is deliberately best-effort: an
 * availability probe is never part of execution evidence.
 * @param {string} command — the binary name, e.g. "semgrep".
 * @returns {boolean} true when the binary exists and exits 0 for `--version`.
 */
export function commandAvailable(command) {
  const result = spawnSync(command, ['--version'], {
    stdio: 'ignore',
    env: buildProviderEnv(),
    timeout: 15_000,
    killSignal: 'SIGTERM',
  });
  return !result.error && result.status === 0;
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
// Bounded capture core
// ---------------------------------------------------------------------------

/** @typedef {{ cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number; maxStdoutBytes?: number; maxStderrBytes?: number }} CaptureOptions */

/**
 * Spawn, bounded-capture and (on timeout) terminate one subprocess.
 *
 * Guarantees:
 * - The child NEVER outlives `timeoutMs` (SIGTERM, then SIGKILL after a grace
 *   period — best-effort group termination, see the file header).
 * - Capture overflow NEVER silently truncates: the child is terminated and a
 *   `ProviderCaptureLimitError` is raised.
 * - A child killed by an external signal is reported with exit status 1, never
 *   as a zero-status success.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {CaptureOptions} options
 * @returns {Promise<{ status: number; stdout: string; stderr: string; signal: string | null }>}
 */
function capture(command, args, options) {
  return new Promise((resolve, reject) => {
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxStdout = options.maxStdoutBytes ?? MAX_STDOUT_BYTES;
    const maxStderr = options.maxStderrBytes ?? MAX_STDERR_BYTES;

    const child = spawn(command, args, {
      cwd: options.cwd,
      env: buildProviderEnv(options.env),
      stdio: ['ignore', 'pipe', 'pipe'],
      // POSIX: own process group so termination can reach the child's tree
      // (best effort — descendants with their own groups/sessions are NOT
      // reached; see the file header).
      detached: process.platform !== 'win32',
      windowsHide: true,
    });

    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    /** @type {NodeJS.Timeout | null} */
    let timeoutTimer = null;
    /** @type {NodeJS.Timeout | null} */
    let forceTimer = null;

    /**
     * Mark the capture settled exactly once (error, close, or overflow),
     * clearing BOTH timers — an early settle must never leave the default
     * budget timer keeping the process alive.
     * @param {() => void} fn
     */
    const settle = (fn) => {
      if (settled) return;
      settled = true;
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (forceTimer) clearTimeout(forceTimer);
      fn();
    };

    /**
     * Best-effort termination: process group on POSIX, direct child on Windows.
     * @param {NodeJS.Signals} signal
     */
    const terminateWith = (signal) => {
      if (!child.pid) return;
      if (process.platform !== 'win32') {
        try {
          process.kill(-child.pid, signal);
          return;
        } catch {
          // Group gone (or not a leader) — fall through to the direct child.
        }
      }
      try {
        child.kill(signal);
      } catch {
        // Already dead.
      }
    };

    /**
     * Stream collector with a hard byte cap. Overflow = terminate + reject:
     * bounded capture never silently truncates.
     * @param {'stdout' | 'stderr'} stream
     * @param {number} limitBytes
     */
    const collect = (stream, limitBytes) =>
      /**
       * @param {Buffer | string} chunk
       */
      (chunk) => {
        const text = String(chunk);
        const buffer = stream === 'stdout' ? stdout : stderr;
        if (buffer.length + text.length > limitBytes) {
          terminateWith('SIGTERM');
          settle(() => reject(new ProviderCaptureLimitError(command, stream, limitBytes)));
          return;
        }
        if (stream === 'stdout') stdout += text;
        else stderr += text;
      };

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', collect('stdout', maxStdout));
    child.stderr.on('data', collect('stderr', maxStderr));

    child.on('error', (err) => {
      settle(() => reject(new ProviderSpawnError(command, err)));
    });

    // `timeoutTimer` is declared with `let` above (settle() clears it on every
    // early-settle path, including spawn errors where `close` never fires).
    timeoutTimer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            terminateWith('SIGTERM');
            forceTimer = setTimeout(() => terminateWith('SIGKILL'), TERMINATION_GRACE_MS);
          }, timeoutMs)
        : null;

    child.on('close', (code, signal) => {
      settle(() => {
        if (timedOut) {
          reject(new ProviderTimeoutError(command, args, timeoutMs));
          return;
        }
        // A signal-killed child must never look like a zero-status success.
        resolve({ status: code ?? 1, stdout, stderr, signal });
      });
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
 * @throws {ProviderSpawnError | ProviderTimeoutError | ProviderCaptureLimitError | Error}
 *   when the command cannot be spawned, exceeds its budget/capture limits, or
 *   exits non-zero (stderr included in the message).
 */
export async function runCommand(command, args, options = {}) {
  const { status, stdout, stderr } = await capture(command, args, options);
  if (status !== 0) {
    throw new Error(
      `\`${command} ${args.join(' ')}\` failed (exit ${status})${stderr.trim() ? `\n${stderr.trim()}` : ''}`,
    );
  }
  return stdout;
}

/**
 * Run an external command and return its stdout + exit status WITHOUT throwing
 * on a non-zero exit (some tools exit non-zero to signal "findings found").
 * @param {string} command — binary name.
 * @param {string[]} args — arguments.
 * @param {CaptureOptions} [options]
 * @returns {Promise<{ status: number; stdout: string }>}
 * @throws {ProviderSpawnError | ProviderTimeoutError | ProviderCaptureLimitError}
 *   when the binary cannot be spawned at all, exceeds its time budget, or
 *   exceeds a capture limit.
 */
export async function runCommandCapture(command, args, options = {}) {
  const { status, stdout } = await capture(command, args, options);
  return { status, stdout };
}
