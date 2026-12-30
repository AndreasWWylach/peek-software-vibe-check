// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview PHPStan provider — PHP static analysis (deep mode, opt-in).
 *
 * PHPStan catches entire categories Semgrep cannot: undefined classes/methods
 * (the hallmark of AI hallucination), type mismatches, and contract violations.
 * It is **not** a security teardown source — findings map to the QA pillar as
 * advisories (reported, unscored).
 *
 * Gating (offline, deterministic — a pinned PHAR + the project's own autoloader):
 * - runs only when a Composer application (a directory with `composer.json`)
 *   is resolvable within the effective scan scope AND that application has
 *   `vendor/autoload.php` (dependencies installed);
 * - the repository root is not necessarily the application root: nested
 *   Composer apps inside scan targets are discovered (e.g. `api/` in a
 *   mixed-stack monorepo); multiple installable apps are reported as
 *   `unsupported` — never silently picking the first one;
 * - plain PHP apps run at level 5 with no extension needed;
 * - framework apps need the matching extension (larastan for Laravel,
 *   phpstan-symfony for Symfony/Pimcore, phpstan-doctrine for Doctrine) — the
 *   app's own `vendor/` copy is used when present, else the engine's vendored
 *   copy (`rules/vendored/phpstan/`) is loaded via `--autoload-file` + neon
 *   `includes:`. Larastan is NOT vendored (it needs the app's Illuminate), so
 *   a Laravel app without larastan is reported as unsupported, never as a
 *   completed zero-finding analysis.
 *
 * A minimal neon is generated in the OS temp dir (absolute paths, never written
 * into the user's repo): level 5, the config targets as `paths`, and the
 * Pimcore dynamic-constants stub when present. PHPStan auto-discovers the
 * vendor extensions via extension-installer.
 *
 * Only the **hallucination class** is reported (`*.notFound` / `*.undefined`
 * identifiers — undefined classes/methods/functions): style rules (e.g.
 * ergebnis/*) and type-mismatch flood a real framework app with noise and are
 * dropped. This keeps the QA advisory section a sharp signal, not a dump.
 */
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { IGNORED_DIRS } from '../ignore.mjs';
import {
  buildProviderEnv,
  commandAvailable,
  DEFAULT_PROBE_TIMEOUT_MS,
  PHPSTAN_TIMEOUT_MS,
  ProviderCaptureIncompleteError,
  ProviderCaptureLimitError,
  ProviderSpawnError,
  ProviderTimeoutError,
  resolveBinary,
  runCommandCapture,
} from '../proc.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../assessment.mjs').EffectiveIdentity} EffectiveIdentity */
/** @typedef {import('../assessment.mjs').ExecutionEvidence} ExecutionEvidence */
/** @typedef {import('../assessment.mjs').ExecutionAttemptEvidence} ExecutionAttemptEvidence */
/** @typedef {import('../assessment.mjs').EvidencePopulationSelection} EvidencePopulationSelection */
/** @typedef {import('../assessment.mjs').PhpstanShapeFamily} PhpstanShapeFamily */
/** @typedef {import('../assessment.mjs').CaptureIntegrity} CaptureIntegrity */

/** Framework marker → vendor dir of the matching phpstan extension. */
const FRAMEWORK_EXTENSIONS = /** @type {Record<string, string>} */ ({
  laravel: 'larastan/larastan',
  symfony: 'phpstan/phpstan-symfony',
  pimcore: 'phpstan/phpstan-symfony',
  doctrine: 'phpstan/phpstan-doctrine',
});

/** Absolute root of the vendored PHPStan extensions (`rules/vendored/phpstan/`). */
const VENDORED_EXT_ROOT = fileURLToPath(new URL('../../rules/vendored/phpstan', import.meta.url));

/** Identifiers that are the high-signal "hallucination" class (undefined X). */
// The admitted diagnostic population (undefined-symbol families). Kept
// behaviorally identical to SUPPORTED_PHPSTAN_DIAGNOSTIC_RE in
// ../assessment.mjs — pinned by tests/increment5-closure.test.mjs.
export const PHPSTAN_KEEP_RE = /(method|class|function|property|constant|variable|trait|interface)\.(notFound|undefined)/;

/**
 * I4-01: the analyzer's own documented memory-limit recommendation
 * (`--memory-limit=1G` — PHPStan's official docs recommend 1G for real
 * applications; the ambient PHP memory_limit, 128M in the validation
 * boundary, is BELOW that contract). The memory flag is a RECORDED
 * execution parameter — it is NOT the resource-correctness correction
 * (that is the vendor dependency-directory exclusion in the generated
 * configuration): bounded boundary probes demonstrated that the memory
 * flag alone still exhausts parallel workers while the dependency
 * population is traversed.
 */
export const PHPSTAN_MEMORY_LIMIT = '1G';

// ---------------------------------------------------------------------------
// WP1-B — strict cumulative budget, bounded evidence, identity, retry (B01–B05, D-B01–D-B03, E01–E03)
// ---------------------------------------------------------------------------

/**
 * Minimum retry-eligibility threshold (D-B01 ACCEPTED, 10 s — an initial
 * engineering constant, not an empirically optimized threshold): the retry
 * runs only when the REMAINING cumulative budget is at least this value.
 */
export const PHPSTAN_RETRY_MIN_BUDGET_MS = 10_000;

/** Bounded version-string contract (E01): applied before anything is persisted. */
const PHPSTAN_VERSION_RE = /^\d{1,4}(\.\d{1,4}){1,3}(?:[-+][0-9A-Za-z][0-9A-Za-z.-]{0,31})?$/;
/** Maximum length for any persisted string-shaped evidence field. */
const EVIDENCE_STRING_MAX = 64;
/** Maximum length for a resolved launcher path (E01: resolveBinary output only). */
const LAUNCHER_PATH_MAX = 4096;

/**
 * F01/N01: the OBSERVED-signal contract — purely SYNTACTIC. A label matching
 * this shape is persisted verbatim as an observed process outcome; it does
 * NOT establish OS recognition or semantic validity (a conforming but
 * invented label like SIGFAKE passes deliberately and is documented as such).
 * The engine's ACTIVE signal-delivery vocabulary is a separate concern owned
 * by src/proc.mjs (untouched). Total length ≤ 32 via 29 payload chars + SIG.
 * Schema and constructor carry the IDENTICAL contract.
 */
export const SIGNAL_OBSERVATION_RE = /^SIG[A-Z0-9]{1,29}$/;

/**
 * Bounded observation handling (F01): malformed/oversized observations are
 * normalized to null (the schema cannot carry them) — the termination fact
 * is NOT lost: it is carried by the classified executionStatus
 * (analyzer-failure) and the fixed classification reason, never by an
 * exception that aborts provider result construction.
 * @param {unknown} raw
 * @returns {{ signal: string | null; recognized: boolean }}
 */
export function sanitizeSignalObservation(raw) {
  if (raw === null || raw === undefined) return { signal: null, recognized: true };
  if (typeof raw === 'string' && SIGNAL_OBSERVATION_RE.test(raw)) return { signal: raw, recognized: true };
  return { signal: null, recognized: false };
}

/** Controlled structural discriminator labels (E01) — never raw output. */
const DISCRIMINATOR_LABELS = new Set([
  'files-map',
  'error-details-field',
  'result-passed',
  'result-failed-no-details',
  'unrecognized-structure',
  'empty-output',
  'invalid-json',
]);

/**
 * Validate and bound an extracted version string (E01). Returns the bounded
 * string or null. Arbitrary analyzer output never survives this function.
 * @param {unknown} raw
 * @returns {string | null}
 */
export function sanitizePhpstanVersion(raw) {
  const text = String(raw ?? '').trim();
  if (text.length === 0 || text.length > EVIDENCE_STRING_MAX) return null;
  if (!PHPSTAN_VERSION_RE.test(text)) return null;
  return text;
}

/**
 * Strict cumulative-budget retry planner (B01/D-B01): remaining budget is the
 * cumulative budget minus MONOTONIC elapsed time — never negative, never
 * increased to satisfy the retry threshold. No flooring.
 * @param {number} firstElapsedMs — monotonic elapsed time of the first attempt.
 * @param {number} cumulativeBudgetMs — the total analysis budget.
 * @param {number} minRetryBudgetMs — the retry-eligibility threshold.
 * @returns {{ retry: boolean; remainingMs: number; reason: string }}
 */
export function planPhpstanRetry(firstElapsedMs, cumulativeBudgetMs, minRetryBudgetMs) {
  const elapsed = Math.max(0, Number(firstElapsedMs) || 0);
  const remainingMs = Math.max(0, cumulativeBudgetMs - elapsed);
  if (remainingMs <= 0) {
    return { retry: false, remainingMs: 0, reason: 'cumulative analysis budget exhausted' };
  }
  if (remainingMs < minRetryBudgetMs) {
    return {
      retry: false,
      remainingMs,
      reason: `remaining budget (${remainingMs} ms) is below the retry eligibility threshold (${minRetryBudgetMs} ms)`,
    };
  }
  return { retry: true, remainingMs, reason: '' };
}

/**
 * Bounded evidence constructor (E01/E02): validates every field at
 * construction time so schema constraints and construction-time validation
 * agree. Throws TypeError on any violation — arbitrary output never enters
 * persisted evidence through string-valued fields.
 * @param {object} input
 * @param {import('../assessment.mjs').LauncherEvidence | null} input.launcher
 * @param {import('../assessment.mjs').LauncherVersionProbeEvidence | null} input.launcherVersionProbe
 * @param {import('../assessment.mjs').OutputShapeEvidence | null} input.outputShape
 * @param {import('../assessment.mjs').ExecutedIdentityEvidence | null} input.executedIdentity
 * @param {ExecutionAttemptEvidence[]} input.attempts
 * @param {EvidencePopulationSelection} input.populationSelection
 * @returns {ExecutionEvidence}
 */
export function makeExecutionEvidence({ launcher, launcherVersionProbe, outputShape, executedIdentity, attempts, populationSelection }) {
  // C05: fixed, field-specific validation messages — rejected values are
  // NEVER echoed into exceptions (bounded or not).
  if (launcher !== null && launcher !== undefined) {
    if (launcher.path !== null && (typeof launcher.path !== 'string' || launcher.path.length === 0 || launcher.path.length > LAUNCHER_PATH_MAX)) {
      throw new TypeError('launcher.path must be a bounded non-empty string or null');
    }
    if (!['path', 'project-local', 'declared', 'unknown', null].includes(launcher.provenance)) {
      throw new TypeError('launcher.provenance is outside the controlled provenance domain');
    }
  }
  if (launcherVersionProbe !== null && launcherVersionProbe !== undefined) {
    if (launcherVersionProbe.version !== null && sanitizePhpstanVersion(launcherVersionProbe.version) !== launcherVersionProbe.version) {
      throw new TypeError('launcherVersionProbe.version failed the bounded version contract');
    }
    if (!['ok', 'failed', 'skipped'].includes(launcherVersionProbe.status)) {
      throw new TypeError('launcherVersionProbe.status is outside the controlled status domain');
    }
  }
  if (outputShape !== null && outputShape !== undefined) {
    if (!['classic-2.3', '2.4-json', 'unknown'].includes(outputShape.family)) {
      throw new TypeError('outputShape.family is outside the controlled family domain');
    }
    if (outputShape.discriminator !== null && !DISCRIMINATOR_LABELS.has(outputShape.discriminator)) {
      throw new TypeError('outputShape.discriminator is not a controlled label');
    }
  }
  if (executedIdentity !== null && executedIdentity !== undefined) {
    if (executedIdentity.version !== null && sanitizePhpstanVersion(executedIdentity.version) !== executedIdentity.version) {
      throw new TypeError('executedIdentity.version failed the bounded version contract');
    }
    if (!['path', 'project-local', 'declared', 'unknown', null].includes(executedIdentity.provenance)) {
      throw new TypeError('executedIdentity.provenance is outside the controlled provenance domain');
    }
    const unresolved = executedIdentity.unresolved;
    if (typeof unresolved?.version !== 'boolean' || typeof unresolved?.provenance !== 'boolean') {
      throw new TypeError('executedIdentity.unresolved must carry boolean version/provenance flags');
    }
    // C04/D04: both directions of identity consistency. `unknown` + unresolved
    // is legitimate; asserted values require resolved flags; resolved flags
    // require the corresponding asserted value.
    if (unresolved.version === false && executedIdentity.version === null) {
      throw new TypeError('executedIdentity asserts a resolved version flag without a version value');
    }
    if (executedIdentity.version !== null && unresolved.version === true) {
      throw new TypeError('executedIdentity asserts a version value while flagging it unresolved');
    }
    if (unresolved.provenance === false && (executedIdentity.provenance === null || executedIdentity.provenance === 'unknown')) {
      throw new TypeError('executedIdentity asserts a resolved provenance flag without an established provenance');
    }
    if ((executedIdentity.provenance === null || executedIdentity.provenance === 'unknown') && unresolved.provenance === false) {
      throw new TypeError('executedIdentity asserts an unresolved provenance while flagging it resolved');
    }
    // R02: asserted provenance values require RESOLVED flags (both directions).
    if (executedIdentity.provenance !== null && executedIdentity.provenance !== 'unknown' && unresolved.provenance === true) {
      throw new TypeError('executedIdentity asserts a provenance value while flagging it unresolved');
    }
  }
  if (!Array.isArray(attempts) || attempts.length < 1 || attempts.length > 2) {
    throw new TypeError('executionEvidence.attempts must contain 1 or 2 attempts');
  }
  for (let i = 0; i < attempts.length; i += 1) {
    const attempt = attempts[i];
    if (attempt.attempt !== i + 1) {
      throw new TypeError('attempt ids must be unique, ordered and contiguous from 1');
    }
    if (!['classic-2.3', '2.4-json', 'unknown'].includes(attempt.shapeFamily)) {
      throw new TypeError('attempt.shapeFamily is outside the controlled family domain');
    }
    if (!['ok', 'tool-error', 'analyzer-failure'].includes(attempt.executionStatus)) {
      throw new TypeError('attempt.executionStatus is outside the controlled status domain');
    }
    if (!['ok', 'timeout', 'incomplete-capture', 'buffer-exhausted', 'spawn-failed'].includes(attempt.captureIntegrity)) {
      throw new TypeError('attempt.captureIntegrity is outside the controlled integrity domain');
    }
    if (!['complete', 'partial', 'truncated', 'unknown'].includes(attempt.completeness)) {
      throw new TypeError('attempt.completeness is outside the controlled completeness domain');
    }
    // C02/D04: executionStatus ok requires a successful capture. (Analyzer
    // failure with a successful capture is LEGITIMATE and is NOT rejected.)
    if (attempt.executionStatus === 'ok' && attempt.captureIntegrity !== 'ok') {
      throw new TypeError('executionStatus ok requires a successful capture');
    }
    // R02/D04: a failed capture cannot establish ANY diagnostic-retrieval
    // conclusion — completeness must remain unknown.
    if (attempt.captureIntegrity !== 'ok' && attempt.completeness !== 'unknown') {
      throw new TypeError('a failed capture cannot establish diagnostic completeness');
    }
    if (attempt.exitStatus !== null && (!Number.isInteger(attempt.exitStatus) || attempt.exitStatus < 0 || attempt.exitStatus > Number.MAX_SAFE_INTEGER)) {
      throw new TypeError('attempt.exitStatus must be a non-negative safe integer or null');
    }
    if (attempt.signal !== null && !SIGNAL_OBSERVATION_RE.test(attempt.signal)) {
      throw new TypeError('attempt.signal is outside the bounded signal-observation domain');
    }
    // P01: the malformed-observation marker is OPTIONAL (historical records
    // lack it — absence is never normalized to false). When present it must
    // be a boolean consistent with the persisted evidence.
    if (attempt.malformedSignalObserved !== undefined && typeof attempt.malformedSignalObserved !== 'boolean') {
      throw new TypeError('attempt.malformedSignalObserved must be a boolean when present');
    }
    if (attempt.malformedSignalObserved === true) {
      if (attempt.signal !== null) {
        throw new TypeError('a malformed signal observation must be persisted with a null signal (bounded away)');
      }
      if (attempt.executionStatus !== 'analyzer-failure') {
        throw new TypeError('a malformed signal observation cannot coexist with a non-failing execution status');
      }
      if (attempt.captureIntegrity !== 'ok') {
        throw new TypeError('a malformed signal observation requires a successful capture');
      }
    }
    if (attempt.budgetMs !== null && (!Number.isInteger(attempt.budgetMs) || attempt.budgetMs < 0)) {
      throw new TypeError('attempt.budgetMs must be a non-negative integer or null');
    }
    // C06/D04 accounting invariants: non-negative safe integers or null.
    for (const field of /** @type {const} */ (['reportedDiagnostics', 'rawDiagnostics', 'retainedDiagnostics', 'excludedDiagnostics', 'malformedDiagnostics', 'toolErrors'])) {
      const value = attempt[field];
      if (value !== null && value !== undefined && (!Number.isSafeInteger(value) || value < 0)) {
        throw new TypeError(`attempt.${field} must be a non-negative safe integer or null`);
      }
    }
    if (typeof attempt.populationEnumerated !== 'boolean') {
      throw new TypeError('attempt.populationEnumerated must be a boolean');
    }
    if (attempt.populationEnumerated === true) {
      const raw = attempt.rawDiagnostics;
      const retained = attempt.retainedDiagnostics;
      const excluded = attempt.excludedDiagnostics;
      const malformed = attempt.malformedDiagnostics;
      if (raw === null || raw === undefined || retained === null || retained === undefined || excluded === null || excluded === undefined || malformed === null || malformed === undefined) {
        throw new TypeError('an enumerated population requires known raw/retained/excluded/malformed counts');
      }
      if (raw !== retained + excluded + malformed) {
        throw new TypeError('diagnostic accounting does not reconcile (raw = retained + excluded + malformed)');
      }
    } else {
      // D03: a non-enumerated population cannot carry purported full-
      // population reconciliation totals; independently known
      // reportedDiagnostics and toolErrors survive.
      for (const field of /** @type {const} */ (['rawDiagnostics', 'retainedDiagnostics', 'excludedDiagnostics', 'malformedDiagnostics'])) {
        if (attempt[field] !== null && attempt[field] !== undefined) {
          throw new TypeError(`attempt.${field} must be null when the population is not enumerated`);
        }
      }
    }
    // E01/E06: the constructor validates the AUTHORITATIVE conclusion via the
    // SHARED predicate — it never invents an independent consistency
    // contract. Complete retrieval requires reported/raw equality,
    // raw-population reconciliation, structural validity and successful
    // execution integrity in one predicate.
    if (attempt.completeness === 'complete' && !completeRetrievalSatisfied(attempt)) {
      throw new TypeError('complete retrieval requires successful capture and execution integrity, contract-conform exit evidence, an enumerable reconciled population with a count anchor, measured-zero tool errors and zero malformed entries');
    }
  }
  const reasons = ['initial-retained', 'retry-accepted', 'retry-rejected', 'retry-not-eligible', 'no-valid-evidence'];
  if (!reasons.includes(populationSelection.reason)) {
    throw new TypeError('populationSelection.reason is outside the controlled reason domain');
  }
  // C04 population-selection consistency table.
  const second = attempts.find((a) => a.attempt === 2);
  switch (populationSelection.reason) {
    case 'initial-retained':
    case 'retry-not-eligible':
      if (attempts.length !== 1 || populationSelection.attempt !== 1) {
        throw new TypeError('initial-retained/retry-not-eligible requires exactly one attempt selecting attempt 1');
      }
      break;
    case 'retry-rejected': {
      if (attempts.length !== 2 || populationSelection.attempt !== 1 || !second) {
        throw new TypeError('retry-rejected requires exactly two attempts selecting attempt 1');
      }
      // E06: actual replacement authority must have FAILED — the inverse of
      // the shared predicate (reconstructable from persisted evidence).
      if (replacementAuthoritySatisfied(attempts[0].shapeFamily, second)) {
        throw new TypeError('retry-rejected requires a second attempt that does not satisfy replacement authority');
      }
      break;
    }
    case 'retry-accepted': {
      if (attempts.length !== 2 || populationSelection.attempt !== 2 || !second) {
        throw new TypeError('retry-accepted requires exactly two attempts selecting attempt 2');
      }
      // D04/E06: actual replacement-authority conditions must hold (shared
      // predicate — the constructor does not reinvent them).
      if (!replacementAuthoritySatisfied(attempts[0].shapeFamily, second)) {
        throw new TypeError('retry-accepted requires a second attempt satisfying replacement authority (successful capture and execution, complete retrieval, unchanged shape family, contract-conform exit)');
      }
      break;
    }
    case 'no-valid-evidence':
      // Executed attempts are preserved; the selection carries none.
      if (populationSelection.attempt !== null) {
        throw new TypeError('no-valid-evidence requires a null selected attempt');
      }
      break;
    default:
      break;
  }
  // R08/E06: a second attempt exists ONLY after an authorized bounded retry —
  // the reconstructable subset of initial eligibility (legitimate truncation
  // with successful capture and execution). The remaining-budget proposition
  // is NOT reconstructable from persisted evidence and is not claimed here.
  if (attempts.length === 2) {
    const firstAttempt = attempts[0];
    if (firstAttempt.completeness !== 'truncated' || firstAttempt.captureIntegrity !== 'ok' || firstAttempt.executionStatus !== 'ok') {
      throw new TypeError('a second attempt requires a first attempt that was a legitimately truncated successful execution');
    }
  }
  return {
    launcher: launcher ?? null,
    launcherVersionProbe: launcherVersionProbe ?? null,
    outputShape: outputShape ?? null,
    executedIdentity: executedIdentity ?? null,
    attempts,
    populationSelection,
  };
}

/**
 * Derive the effective-identity conclusion from the bounded evidence (B02,
 * F01/C01). IN-MEMORY conclusion — never persisted inside the evidence
 * record. The triple is populated ONLY when the executed identity is
 * POSITIVELY established (path provenance with both flags resolved and a
 * non-null executed version). NO launcher-version fallback exists; unresolved
 * identity yields null/unknown, never launcher attributes.
 * @param {ExecutionEvidence} evidence
 * @returns {EffectiveIdentity}
 */
export function deriveEffectiveIdentity(evidence) {
  const executed = evidence.executedIdentity;
  if (
    executed &&
    executed.provenance === 'path' &&
    executed.version !== null &&
    executed.unresolved.version === false &&
    executed.unresolved.provenance === false
  ) {
    return {
      binary: evidence.launcher?.path ?? null,
      version: executed.version,
      provenance: 'path',
    };
  }
  return { binary: null, version: null, provenance: 'unknown' };
}

/**
 * Semantic-context classifier (B03/D-B03): `adequate` requires POSITIVE
 * activation evidence — negative evidence (no load error) is insufficient.
 * @param {{ frameworkMarkers: boolean; extensionIncluded: boolean; extensionLoadFailure: boolean; positiveActivationEvidence: boolean }} input
 * @returns {{ semanticContext: 'adequate' | 'incomplete' | 'unknown'; reason: string | null }}
 */
export function classifySemanticContext({ frameworkMarkers, extensionIncluded, extensionLoadFailure, positiveActivationEvidence }) {
  if (!frameworkMarkers) {
    return { semanticContext: 'unknown', reason: 'no framework markers — semantic context not claimed' };
  }
  if (extensionLoadFailure) {
    return { semanticContext: 'incomplete', reason: 'framework extension loading failed during analysis' };
  }
  if (!extensionIncluded) {
    return { semanticContext: 'incomplete', reason: 'framework markers present but no extension is included in the effective configuration' };
  }
  if (!positiveActivationEvidence) {
    return {
      semanticContext: 'unknown',
      reason: 'extension selected and included, but activation is not positively evidenced by this single run',
    };
  }
  return { semanticContext: 'adequate', reason: null };
}

/**
 * Classify a capture failure into the bounded capture-integrity enum (B05/E01).
 * Unknown errors are NOT silently reclassified — they propagate so the
 * registry records a truthful failure.
 * @param {unknown} err
 * @returns {CaptureIntegrity}
 */
function classifyCaptureFailure(err) {
  if (err instanceof ProviderTimeoutError) return 'timeout';
  if (err instanceof ProviderCaptureLimitError) return 'buffer-exhausted';
  if (err instanceof ProviderCaptureIncompleteError) return 'incomplete-capture';
  if (err instanceof ProviderSpawnError) return 'spawn-failed';
  throw err;
}

/**
 * The phpstan error identifier for a message, falling back to message-derived
 * ids when the `identifier` field is absent (older phpstan).
 * @param {Record<string, any>} msg
 * @returns {string}
 */
export function phpstanIdentifier(msg) {
  const id = String(msg.identifier ?? '');
  if (id) return id;
  const m = String(msg.message ?? '');
  if (/undefined method/i.test(m)) return 'method.notFound';
  if (/undefined property/i.test(m)) return 'property.notFound';
  if (/function .*not found/i.test(m)) return 'function.notFound';
  if (/class .*not found/i.test(m)) return 'class.notFound';
  return 'phpstan';
}

/**
 * Resolve which framework extensions are loadable, and from where.
 *
 * Precedence: the app's own `vendor/` extension (version-accurate, loaded via
 * PHPStan's extension-installer) → the engine's vendored copy (loaded via
 * `--autoload-file` + neon `includes:`) → missing (skip with a note).
 *
 * @param {Record<string, boolean>} stack
 * @param {string} appRoot — resolved Composer application root (vendor context).
 * @returns {{ includes: string[]; autoloadFile: string | null; vendored: string[]; missing: string[] }}
 */
export function resolveExtensions(stack, appRoot) {
  /** @type {string[]} absolute `extension.neon` + `rules.neon` to include. */
  const includes = [];
  /** @type {string[]} */
  const vendored = [];
  /** @type {string[]} */
  const missing = [];
  /** @type {Set<string>} dedupe by extension package name (pimcore + symfony share one). */
  const seen = new Set();

  for (const marker of Object.keys(FRAMEWORK_EXTENSIONS)) {
    if (!stack[marker]) continue;
    const ext = FRAMEWORK_EXTENSIONS[marker];
    if (seen.has(ext)) continue;
    seen.add(ext);

    // The app ships the extension itself — extension-installer auto-discovers it.
    if (existsSync(join(appRoot, 'vendor', ...ext.split('/')))) continue;

    const vendoredDir = join(VENDORED_EXT_ROOT, 'vendor', ...ext.split('/'));
    if (existsSync(join(vendoredDir, 'extension.neon')) && existsSync(join(vendoredDir, 'rules.neon'))) {
      vendored.push(ext);
      includes.push(join(vendoredDir, 'extension.neon'), join(vendoredDir, 'rules.neon'));
    } else {
      missing.push(ext);
    }
  }

  const vendoredAutoload = join(VENDORED_EXT_ROOT, 'vendor', 'autoload.php');
  const autoloadFile = vendored.length > 0 && existsSync(vendoredAutoload) ? vendoredAutoload : null;
  return { includes, autoloadFile, vendored, missing };
}

/**
 * Walk a directory tree collecting dirs that contain `composer.json`.
 * Junk dirs (vendor, node_modules, …) and symlinks are never descended into —
 * a `composer.json` nested under `vendor/` must never masquerade as an
 * application root.
 * @param {string} dir
 * @param {Set<string>} out — absolute application roots.
 */
function collectComposerApps(dir, out) {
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
      if (IGNORED_DIRS.has(entry.name)) continue;
      // Test/fixture directories never define the app's stack — a fixture
      // composer app must not masquerade as a real application.
      if (/^(tests?|__tests__|fixtures?|spec|mocks?)$/i.test(entry.name)) continue;
      collectComposerApps(abs, out);
    } else if (entry.isFile() && entry.name === 'composer.json') {
      out.add(dir);
    }
  }
}

/**
 * Discover Composer application roots in the repository.
 *
 * The repository root (when it holds a `composer.json`) plus every directory
 * below it that holds one — vendor/node_modules/test-fixture directories are
 * never counted. Deterministic order: shallowest first, then lexicographic.
 * Discovery is repository-wide so applications OUTSIDE the configured targets
 * can be explicitly disclosed (excluded-by-scope) rather than silently
 * invisible.
 *
 * @param {string} repoRoot
 * @returns {string[]} absolute application roots.
 */
export function discoverComposerApps(repoRoot) {
  /** @type {Set<string>} */
  const roots = new Set();
  collectComposerApps(repoRoot, roots);
  return [...roots].sort(
    (a, b) => a.length - b.length || a.localeCompare(b),
  );
}

/**
 * Decide how (or whether) PHPStan can execute for this repo.
 *
 * REG-006/023 execution-integrity contract: a provider that does not run
 * must never be recorded as completing with zero findings. This planner
 * returns an explicit skip status + reason, or an executable application
 * root (+ optional limitations for apps it could not cover) AND the
 * app-scoped analysis paths (I-01: the declared scope is the executed scope).
 *
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {{ action: 'run'; appRoot: string; analysisPaths: string[]; dependencyDirs: string[]; limitations: string[] }
 *   | { action: 'skip'; status: 'not-applicable' | 'missing-prerequisite' | 'unsupported' | 'excluded-by-scope'; reason: string }}
 */
export function planPhpstanRun(repoRoot, targets) {
  const apps = discoverComposerApps(repoRoot);
  if (apps.length === 0) {
    return {
      action: 'skip',
      status: 'not-applicable',
      reason:
        'No Composer application detected in scope (no composer.json under the repository root or scan targets) — PHPStan cannot establish an application context.',
    };
  }

  const withAutoload = apps.filter((app) =>
    existsSync(join(app, 'vendor', 'autoload.php')),
  );
  const withoutAutoload = apps.filter(
    (app) => !withAutoload.includes(app),
  );

  if (withAutoload.length > 1) {
    return {
      action: 'skip',
      status: 'unsupported',
      reason: `Multiple Composer applications with installed dependencies were detected (${withAutoload.join(', ')}). Per-application analysis orchestration is not supported — analyze each application root separately.`,
    };
  }

  if (withAutoload.length === 0) {
    return {
      action: 'skip',
      status: 'missing-prerequisite',
      reason: `Composer application(s) without installed dependencies: ${apps.join(', ')} — vendor/autoload.php missing. Run composer install to enable PHPStan.`,
    };
  }

  const appRoot = withAutoload[0];
  const analysisPaths = analysisPathsFor(targets, appRoot);
  if (analysisPaths.length === 0) {
    return {
      action: 'skip',
      status: 'excluded-by-scope',
      reason: `The Composer application at ${appRoot} lies outside the configured scan targets — no PHP analysis scope to execute.`,
    };
  }

  /** @type {string[]} */
  const limitations = [];
  if (withoutAutoload.length > 0) {
    limitations.push(
      `Composer application(s) without installed dependencies were not analyzed: ${withoutAutoload.join(', ')}.`,
    );
  }

  // I4-F01: the ACTUAL dependency-exclusion boundary — Composer-managed
  // vendor directories under the analysis scope only (derived from the
  // existing Composer application discovery). A directory merely NAMED
  // vendor without a composer.json parent is application-owned and is NOT
  // excluded. No generalized dependency-discovery subsystem.
  const dependencyDirs = composerDependencyDirs(repoRoot, analysisPaths);
  // Honest scope communication: a configured target lying INSIDE an
  // established dependency directory is disclosed — the exclusion never
  // silently swallows an explicitly configured application target.
  const conflicts = targetsInsideDependencyDirs(targets, dependencyDirs);
  for (const conflict of conflicts) {
    limitations.push(
      `configured target ${relative(repoRoot, conflict.target).replace(/^[/\\]+/, '') || conflict.target} lies inside the Composer-managed dependency directory ${relative(repoRoot, conflict.dir).replace(/^[/\\]+/, '') || conflict.dir} — that portion is excluded from analysis and scanning; application-owned content there was not analyzed (scope disclosed)`,
    );
  }
  return { action: 'run', appRoot, analysisPaths, dependencyDirs, limitations };
}

/**
 * I4-F01: the actual dependency-directory exclusion boundary. A directory
 * named `vendor` is a Composer-managed dependency directory ONLY when its
 * parent is a discovered Composer application root (a directory carrying a
 * `composer.json` — the Composer convention for `composer install`).
 *
 * Bounded contract: existing Composer application discovery is reused; the
 * returned set contains EXISTING `<app>/vendor` directories that lie inside
 * (or equal) one of the configured analysis paths — exactly the population
 * PHPStan would otherwise traverse. Application-owned source under an
 * unrelated directory named `vendor` (no composer.json parent) is never
 * excluded.
 *
 * @param {string} repoRoot
 * @param {string[]} analysisPaths — absolute phpstan `paths` (the executed scope).
 * @returns {string[]} absolute dependency directories (deterministic order).
 */
export function composerDependencyDirs(repoRoot, analysisPaths) {
  const apps = discoverComposerApps(repoRoot);
  /** @type {string[]} */
  const dirs = [];
  for (const app of apps) {
    const vendor = join(app, 'vendor');
    if (!existsSync(vendor)) continue;
    // In-scope when the dependency directory lies under an analysis path
    // (PHPStan would traverse it), OR an analysis path lies INSIDE the
    // dependency directory (a configured target inside vendor — excluded and
    // disclosed by the caller, never silently left "covered").
    const vendorPrefix = vendor.endsWith('/') ? vendor : `${vendor}/`;
    const inScope = analysisPaths.some((path) => {
      const pathPrefix = path.endsWith('/') ? path : `${path}/`;
      return vendor === path || vendor.startsWith(pathPrefix) || path.startsWith(vendorPrefix);
    });
    if (!inScope) continue;
    dirs.push(vendor);
  }
  return dirs.sort();
}

/**
 * I4-F01: configured targets lying INSIDE an established dependency
 * directory — disclosed by the caller, never silently swallowed.
 * @param {string[]} targets — absolute configured target paths.
 * @param {string[]} dependencyDirs — absolute dependency directories.
 * @returns {Array<{ target: string; dir: string }>}
 */
export function targetsInsideDependencyDirs(targets, dependencyDirs) {
  /** @type {Array<{ target: string; dir: string }>} */
  const conflicts = [];
  for (const target of targets) {
    const normalized = target.replace(/[/\\]+$/, '');
    for (const dir of dependencyDirs) {
      const prefix = dir.endsWith('/') ? dir : `${dir}/`;
      if (normalized === dir || normalized.startsWith(prefix)) {
        conflicts.push({ target, dir });
        break;
      }
    }
  }
  return conflicts;
}

/** Default monotonic elapsed measure (B01). */
const defaultMeasureElapsed = /** @type {(started: number) => number} */ ((started) => Math.round(performance.now() - started));

/**
 * R03/E02: smallest safe injected-runner seam. Returns the ACTUAL provider
 * execution function. `attemptRunner` / `probeRunner` replace only the
 * subprocess invocation (identical signature and semantics to the WP1-A
 * bounded `runCommandCapture`) — tests inject scripted plain-object
 * outcomes; no hazardous subprocesses and no real signal delivery.
 * `measureElapsed` bounds the monotonic budget accounting so retry-budget
 * fixtures are deterministic. Production defaults are the unchanged WP1-A
 * runners.
 * @param {{ attemptRunner?: typeof runCommandCapture; probeRunner?: typeof runCommandCapture; measureElapsed?: (started: number) => number }} [deps]
 * @returns {(config: ScanConfig, ctx: RunContext) => Promise<Finding[] | import('../types.mjs').ProviderResult>}
 */
export function createPhpstanOrchestrator({ attemptRunner = runCommandCapture, probeRunner = runCommandCapture, measureElapsed = defaultMeasureElapsed } = {}) {
  return async function runPhpstanOrchestrated(config, ctx) {
    const plan = planPhpstanRun(ctx.repoRoot, ctx.targets);
    if (plan.action === 'skip') {
      ctx.log(`  skipping (${plan.status}): ${plan.reason}`);
      return {
        findings: [],
        status: plan.status,
        reason: plan.reason,
      };
    }
    const appRoot = plan.appRoot;

    const { includes, autoloadFile, vendored, missing } = resolveExtensions(ctx.stack ?? {}, appRoot);
    if (missing.length > 0) {
      const reason = `framework detected but the Composer application lacks the phpstan extension (${missing.join(', ')}) — PHPStan cannot analyze this framework reliably`;
      ctx.log(`  skipping (unsupported): ${reason}`);
      return {
        findings: [],
        status: 'unsupported',
        reason,
      };
    }
    if (vendored.length > 0) {
      ctx.log(`  using vendored phpstan extension(s): ${vendored.join(', ')}`);
    }

    // E01: launcher identity from the accepted binary-resolution mechanism
    // ONLY — never from analyzer output.
    const launcherResolved = resolveBinary('phpstan', { env: buildProviderEnv() });
    const launcher = {
      path: launcherResolved.path,
      provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcherResolved.provenance),
    };

    // Bounded launcher version probe in the ANALYSIS invocation context
    // (same cwd/env, separate probe budget — D-B01 budget classes).
    const probeCommand = launcher.path ?? 'phpstan';
    /** @type {{ version: string | null; status: 'ok' | 'failed' | 'skipped' }} */
    let launcherVersionProbe = { version: null, status: 'skipped' };
    try {
      const probe = await probeRunner(probeCommand, ['--version'], {
        cwd: appRoot,
        timeoutMs: DEFAULT_PROBE_TIMEOUT_MS,
      });
      if (probe.status === 0 && probe.signal === null) {
        const version = extractVersionToken(probe.stdout);
        launcherVersionProbe = { version, status: version !== null ? 'ok' : 'failed' };
      } else {
        launcherVersionProbe = { version: null, status: 'failed' };
      }
    } catch {
      launcherVersionProbe = { version: null, status: 'failed' };
    }

    const excludes = (config.exclude ?? []).map((entry) => String(entry));
    const neon = writeNeon(ctx, includes, appRoot, plan.analysisPaths, excludes, plan.dependencyDirs);
    /** @type {string[]} */
    const args = [
      'analyse',
      '-c',
      neon,
      '--no-progress',
      '--no-ansi',
      '--error-format=json',
      // I4-01: recorded execution parameter — the analyzer's documented
      // memory-limit recommendation (see PHPSTAN_MEMORY_LIMIT). The
      // cumulative 300 s analysis budget is untouched.
      `--memory-limit=${PHPSTAN_MEMORY_LIMIT}`,
    ];
    if (autoloadFile) args.push('--autoload-file', autoloadFile);
    try {
      // --- Attempt 1 under the full cumulative budget (B01). ---
      const first = await runPhpstanAttempt({ args, appRoot, budgetMs: PHPSTAN_TIMEOUT_MS, repoRoot: ctx.repoRoot, runner: attemptRunner, measureElapsed });
      const parsed1 = first.parsed;
      // C02/D01: the shared classifier decides ALL execution-integrity
      // dimensions; selection below routes exclusively on its result.
      const firstClassification = classifyAttemptIntegrity({
        captureOutcome:
          first.outcome === 'captured'
            ? { outcome: 'captured' }
            : { outcome: 'failed', captureIntegrity: first.captureIntegrity },
        exitStatus: first.status,
        signal: first.signal,
        parsed: parsed1,
        fatalStderr: first.stderr,
      });
      /** @type {ExecutionAttemptEvidence[]} */
      const attempts = [attemptRecord(1, first, PHPSTAN_TIMEOUT_MS)];

      // F03: BLOCKING limitations (unresolved coverage consequences) vs
      // INFORMATIONAL history (recovery notes, disclosures). Both are
      // persisted; only blocking limitations can prevent completion.
      /** @type {string[]} */
      const blockingLimitations = [...plan.limitations];
      /** @type {string[]} */
      const history = [];
      discloseMalformedSignalObservation(1, first, history);
      /** @type {Finding[]} */
      let findings = [];
      /** @type {EvidencePopulationSelection} */
      let populationSelection = { attempt: null, reason: 'no-valid-evidence' };
      /** @type {ReturnType<typeof classifySemanticContext>['semanticContext']} */
      let semanticContext = 'unknown';
      /** @type {string | null} */
      let semanticReason = null;
      /** @type {import('../assessment.mjs').ExecutionStatus | null} */
      let declaredStatus = null;
      /** @type {string | undefined} */
      let failureReason;

      let selectedParsed = parsed1;
      let selectedConclusion = firstClassification;

      if (first.outcome === 'capture-failed' || parsed1 === null) {
        declaredStatus = 'failed';
        failureReason =
          first.outcome === 'capture-failed'
            ? `phpstan capture failed (${first.captureIntegrity}): ${first.error}`
            : `phpstan produced no parsed output${firstClassification.reason ? ` (${firstClassification.reason})` : ''}`;
        ctx.log(`  ${failureReason}`);
      } else if (initialRetryEligible(firstClassification, first.status, first.signal, parsed1)) {
        // R08/E06: the bounded -v retry is recovery for LEGITIMATELY
        // truncated diagnostic output ONLY — initial capture, execution
        // integrity, signal and exit contract must all pass first. A
        // general analyzer failure never acquires retry authority from a
        // truncation marker alone.
        const retryPlan = planPhpstanRetry(first.elapsedMs, PHPSTAN_TIMEOUT_MS, PHPSTAN_RETRY_MIN_BUDGET_MS);
        const firstInput = { parsed: parsed1, classification: firstClassification };
        if (!retryPlan.retry) {
          findings = parsed1.findings;
          declaredStatus = 'partially-completed';
          populationSelection = { attempt: 1, reason: 'retry-not-eligible' };
          history.push(
            `phpstan truncated its output${parsed1.hint ? ` (hint: ${parsed1.hint})` : ''}; ${retryPlan.reason} — original evidence preserved.`,
          );
        } else {
          const retryArgs = [...args, '-v'];
          const second = await runPhpstanAttempt({
            args: retryArgs,
            appRoot,
            budgetMs: retryPlan.remainingMs,
            repoRoot: ctx.repoRoot,
            runner: attemptRunner,
            measureElapsed,
          });
          attempts.push(attemptRecord(2, second, retryPlan.remainingMs));
          discloseMalformedSignalObservation(2, second, history);
          const authority = replacementAuthority(parsed1, second);
          const parsed2 = second.parsed;
          const decision = decidePopulation({
            first: firstInput,
            retry: { plan: retryPlan, authority },
          });
          if (decision.attempt === 2 && decision.reason === 'retry-accepted' && parsed2) {
            findings = parsed2.findings;
            populationSelection = { attempt: 2, reason: 'retry-accepted' };
            selectedParsed = parsed2;
            selectedConclusion = classifyAttemptIntegrity({
              captureOutcome: { outcome: 'captured' },
              exitStatus: second.status,
              signal: second.signal,
              parsed: parsed2,
              fatalStderr: second.stderr,
            });
            history.push(
              `phpstan truncation recovered by the bounded -v retry (${retryPlan.remainingMs} ms remaining budget).`,
            );
          } else {
            findings = parsed1.findings;
            declaredStatus = 'partially-completed';
            populationSelection = { attempt: 1, reason: 'retry-rejected' };
            history.push(
              `phpstan truncated its output; the -v retry did not establish replacement authority (${authority.reason}) — original evidence preserved.`,
            );
          }
        }
      } else if (parsed1 !== null && parsed1.truncated) {
        // Truncated but NOT retry-eligible (signal termination, failed
        // capture or contract-violating exit): original evidence preserved,
        // NO second invocation (E06).
        findings = parsed1.findings;
        declaredStatus = 'partially-completed';
        populationSelection = { attempt: 1, reason: 'retry-not-eligible' };
        history.push(
          `phpstan truncated its output but the initial execution is not retry-eligible (${firstClassification.reason ?? 'execution integrity failure'}) — original evidence preserved.`,
        );
      } else {
        const decision = decidePopulation({ first: { parsed: parsed1, classification: firstClassification }, retry: null });
        if (decision.attempt === 1 && decision.reason === 'initial-retained') {
          findings = parsed1.findings;
          populationSelection = { attempt: 1, reason: 'initial-retained' };
          if (parsed1.toolError) {
            history.push(`${parsed1.reason} (exit ${first.status ?? 'n/a'})`);
          } else if (firstClassification.executionStatus !== 'ok') {
            // C02/D01: successful capture with analyzer failure is
            // legitimate — findings are retained, completeness is capped
            // by the classifier and the deviation is disclosed.
            history.push(
              `execution integrity: ${firstClassification.reason ?? 'analyzer failure'} — findings retained with capped completeness.`,
            );
          } else if (parsed1.completeness !== 'complete') {
            history.push(
              `phpstan completeness '${parsed1.completeness}'${parsed1.completenessReason ? `: ${parsed1.completenessReason}` : ''}.`,
            );
          }
        } else {
          declaredStatus = 'failed';
          failureReason = `${firstClassification.reason ?? parsed1.reason} (exit ${first.status ?? 'n/a'})`;
          ctx.log(`  ${failureReason}`);
        }
      }

      // B03/D-B03 semantic context from the SELECTED attempt's evidence.
      const selectedParsedEvidence = selectedParsed;
      const extensionLoadFailure =
        selectedParsedEvidence !== null &&
        selectedParsedEvidence.toolError &&
        /extension|config|neon/i.test(selectedParsedEvidence.reason);
      const stackInfo = ctx.stack ?? {};
      const appVendored = appVendorExtensionsPresent(stackInfo, appRoot);
      const semantic = classifySemanticContext({
        frameworkMarkers: appVendored.any,
        extensionIncluded: appVendored.any && missing.length === 0 && (vendored.length > 0 || appVendored.all),
        extensionLoadFailure,
        positiveActivationEvidence: false,
      });
      semanticContext = semantic.semanticContext;
      semanticReason = semantic.reason;
      // The semantic-context disclosure is informational: it is appended to
      // the record's limitations AFTER outcome derivation — it blocks
      // completion only through the E03 branch (framework markers present
      // and context not adequate), never as a generic limitation.
      /** @type {string | null} */
      const semanticNote = semantic.reason !== null && semantic.semanticContext !== 'adequate' ? `semantic context ${semantic.semanticContext}: ${semantic.reason}.` : null;

      // E02/E01: build the bounded evidence at construction time; the derived
      // conclusion (effectiveIdentity) is IN-MEMORY only.
      const selectedShape = selectedParsedEvidence ? { family: selectedParsedEvidence.shapeFamily, discriminator: selectedParsedEvidence.discriminator } : null;
      // R06: executed identity stays UNRESOLVED — launcher/probe/shape remain
      // preserved evidence components, never stand-ins.
      const executedIdentity = computeExecutedIdentity(launcher, launcherVersionProbe, selectedShape);
      const executionEvidence = makeExecutionEvidence({
        launcher,
        launcherVersionProbe,
        outputShape: selectedShape,
        executedIdentity,
        attempts,
        populationSelection,
      });
      const effectiveIdentity = deriveEffectiveIdentity(executionEvidence);

      // R01/E01/E03: the AUTHORITATIVE outcome derives final status and
      // completeness from the SELECTED attempt's classified conclusion —
      // provider completeness, selected-attempt completeness, limitations and
      // final status cannot contradict each other by construction.
      if (declaredStatus === 'failed') {
        const failedLimitations = [...blockingLimitations, ...history];
        return {
          findings,
          status: 'failed',
          reason: failureReason,
          limitations: failedLimitations.length > 0 ? failedLimitations : undefined,
          completeness: selectedConclusion.completeness,
          semanticContext,
          effectiveIdentity,
          executionEvidence,
        };
      }
      const outcome = deriveProviderOutcome({
        conclusion: selectedConclusion,
        findings,
        hasFrameworkMarkers: appVendored.any,
        semanticContext,
        blockingLimitations,
      });
      const limitations = [...blockingLimitations, ...history];
      if (outcome.note !== null) limitations.push(outcome.note);
      if (semanticNote !== null) limitations.push(semanticNote);
      const record = {
        findings,
        limitations: limitations.length > 0 ? limitations : undefined,
        completeness: outcome.completeness,
        semanticContext,
        effectiveIdentity,
        executionEvidence,
      };
      if (outcome.status !== null) {
        return { ...record, status: outcome.status };
      }
      // The historical success contract: only a clean COMPLETE conclusion
      // with no BLOCKING limitations reaches the registry's completed-*
      // default (the evidence record still travels through — Option B
      // chain; informational semantic disclosures are preserved).
      return record;
    } finally {
      rmSync(dirname(neon), { recursive: true, force: true });
    }
  };
}

const defaultPhpstanOrchestrator = createPhpstanOrchestrator();

/** @type {Provider} */
export const phpstanProvider = {
  id: 'phpstan',
  name: 'PHPStan (PHP)',
  available: () => commandAvailable('phpstan'),
  applicable: (config) => config.languages.some((lang) => lang.toLowerCase() === 'php'),
  run: (config, ctx) => defaultPhpstanOrchestrator(config, ctx),
};

/**
 * Extract the first bounded version-shaped token from analyzer output (E01:
 * validated + bounded — arbitrary output never survives).
 * @param {string} text
 * @returns {string | null}
 */
function extractVersionToken(text) {
  const match = String(text).match(/\d+\.\d+(\.\d+)?(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?/);
  return match ? sanitizePhpstanVersion(match[0]) : null;
}

/**
 * Which framework markers have their extension present in the app's own
 * vendor (extension-installer auto-discovery includes them).
 * @param {Record<string, boolean>} stack
 * @param {string} appRoot
 * @returns {{ any: boolean; all: boolean }}
 */
function appVendorExtensionsPresent(stack, appRoot) {
  const seen = new Set();
  let any = false;
  let all = true;
  for (const marker of Object.keys(FRAMEWORK_EXTENSIONS)) {
    if (!stack[marker]) continue;
    const ext = FRAMEWORK_EXTENSIONS[marker];
    if (seen.has(ext)) continue;
    seen.add(ext);
    any = true;
    if (!existsSync(join(appRoot, 'vendor', ...ext.split('/')))) all = false;
  }
  return { any, all };
}

/**
 * Compute the executed-identity EVIDENCE (F01/C01, R06). Executed identity is
 * NEVER established from launcher/probe/shape agreement alone: establishment
 * requires a TYPED positive observation of the executed analyzer (a bounded
 * `{ version, provenance }` record produced by execution-specific evidence)
 * — none exists today and none is introduced here (no instrumentation,
 * privileges or dependencies). Launcher, probe and shape remain preserved
 * EVIDENCE COMPONENTS, never stand-ins for unresolved identity.
 * @param {import('../assessment.mjs').LauncherEvidence | null} launcher — preserved evidence component.
 * @param {import('../assessment.mjs').LauncherVersionProbeEvidence | null} probe — preserved evidence component.
 * @param {import('../assessment.mjs').OutputShapeEvidence | null} shape — preserved evidence component.
 * @returns {import('../assessment.mjs').ExecutedIdentityEvidence}
 */
export function computeExecutedIdentity(launcher, probe, shape) {
  return {
    version: null,
    provenance: 'unknown',
    unresolved: { version: true, provenance: true },
  };
}

/**
 * Exact version-family boundary (R06): `2.3` / `2.3.x` ⇒ `classic-2.3`;
 * `2.4` / `2.4.x` ⇒ `2.4-json`. `2.30.x` and `2.40.x` match NOTHING — prefix
 * bucketing is never applied. Pure and exported so the boundary stays
 * testable for any future identity work.
 * @param {string} version
 * @returns {PhpstanShapeFamily | null}
 */
export function familyOfVersion(version) {
  if (/^2\.3(?:\.|$)/.test(version)) return 'classic-2.3';
  if (/^2\.4(?:\.|$)/.test(version)) return '2.4-json';
  return null;
}

/**
 * One bounded execution attempt (C02/E01): capture integrity, analyzer
 * execution status and diagnostic completeness are THREE INDEPENDENT
 * dimensions produced by the shared classifier.
 * @param {1 | 2} attempt
 * @param {Awaited<ReturnType<typeof runPhpstanAttempt>>} outcome
 * @param {number} budgetMs
 * @returns {ExecutionAttemptEvidence}
 */
export function attemptRecord(attempt, outcome, budgetMs) {
  const parsed = outcome.parsed;
  const classification = classifyAttemptIntegrity({
    captureOutcome:
      outcome.outcome === 'captured'
        ? { outcome: 'captured' }
        : { outcome: 'failed', captureIntegrity: outcome.captureIntegrity },
    exitStatus: outcome.status,
    signal: outcome.signal,
    parsed,
    fatalStderr: outcome.stderr,
  });
  return {
    attempt,
    shapeFamily: parsed?.shapeFamily ?? 'unknown',
    executionStatus: classification.executionStatus,
    captureIntegrity: classification.captureIntegrity,
    completeness: classification.completeness,
    exitStatus: outcome.status,
    // F01: malformed/oversized observations are bounded to null (the schema
    // cannot carry them); the termination fact survives via executionStatus
    // analyzer-failure + the classification reason + the run's disclosure.
    signal: sanitizeSignalObservation(outcome.signal).signal,
    // P01: an observed-but-unrepresentable signal is bounded to null AND
    // marked — `false` means the corrected implementation observed no
    // malformed signal; historical records simply lack the field (absence is
    // never normalized to false).
    malformedSignalObserved: outcome.signal !== null && !sanitizeSignalObservation(outcome.signal).recognized,
    budgetMs,
    reportedDiagnostics: parsed?.reportedDiagnostics ?? null,
    rawDiagnostics: parsed?.rawDiagnostics ?? null,
    retainedDiagnostics: parsed?.retainedDiagnostics ?? null,
    excludedDiagnostics: parsed?.excludedDiagnostics ?? null,
    malformedDiagnostics: parsed?.malformedDiagnostics ?? null,
    toolErrors: parsed?.toolErrors ?? null,
    populationEnumerated: parsed?.populationEnumerated ?? false,
  };
}

/**
 * P01 bounded disclosure: an observed-but-unrepresentable signal observation
 * on EITHER attempt is disclosed explicitly with the attempt number. The
 * sanitizer bounds the value to null; the attempt flag distinguishes the
 * observation from a genuinely absent one. Conforming labels and absent
 * observations produce no disclosure.
 * @param {1 | 2} attemptNo
 * @param {Awaited<ReturnType<typeof runPhpstanAttempt>>} outcome
 * @param {string[]} history
 */
function discloseMalformedSignalObservation(attemptNo, outcome, history) {
  if (outcome.signal !== null && !sanitizeSignalObservation(outcome.signal).recognized) {
    history.push(`attempt ${attemptNo}: unrecognized signal observation — process termination could not be excluded (bounded).`);
  }
}

/**
 * Bounded attempt execution: production runs over the shared WP1-A lifecycle
 * runner; tests inject the scripted runner (R03/E02). Monotonic elapsed time
 * is the budget accounting source (B01).
 * @param {{ args: string[]; appRoot: string; budgetMs: number; repoRoot: string; runner: typeof runCommandCapture; measureElapsed: (started: number) => number }} input
 */
async function runPhpstanAttempt({ args, appRoot, budgetMs, repoRoot, runner, measureElapsed }) {
  const started = performance.now();
  try {
    const { status, stdout, stderr, signal } = await runner('phpstan', args, { cwd: appRoot, timeoutMs: budgetMs });
    const elapsedMs = measureElapsed(started);
    return {
      outcome: /** @type {'captured'} */ ('captured'),
      status,
      signal,
      signalRecognized: sanitizeSignalObservation(signal).recognized,
      elapsedMs,
      parsed: parsePhpstanRun(stdout, repoRoot),
      // I4-01: bounded stderr is retained for the failure classification
      // (resource exhaustion vs unrecognized output). The capture runner
      // already bounds stderr to its independent byte budget.
      stderr: String(stderr ?? ''),
    };
  } catch (err) {
    const elapsedMs = measureElapsed(started);
    return {
      outcome: /** @type {'capture-failed'} */ ('capture-failed'),
      status: null,
      signal: null,
      elapsedMs,
      parsed: null,
      stderr: '',
      captureIntegrity: classifyCaptureFailure(err),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * I4-01 bounded fatal-stderr classification: the only diagnostic text ever
 * examined is the bounded capture of the analyzer's own stderr, and only
 * when NO parseable output exists. Distinguishes the demonstrated
 * exit-255 memory exhaustion from other fatal exits — resource exhaustion
 * must never read as a generic unrecognized-output failure.
 * @param {string | null | undefined} stderr
 * @returns {'resource-exhaustion' | 'fatal-error' | 'configuration-error' | null}
 */
export function classifyFatalStderr(stderr) {
  const head = String(stderr ?? '').slice(0, 1000);
  if (head.trim().length === 0) return null;
  if (/memory limit|Allowed memory size|memory_limit/i.test(head)) return 'resource-exhaustion';
  if (/invalid configuration|config file at path|does not exist/i.test(head)) return 'configuration-error';
  if (/fatal error|parse error|uncaught/i.test(head)) return 'fatal-error';
  return null;
}

/**
 * The shared execution-integrity classifier (C02/D01): applied identically to
 * initial execution, retry execution, attempt recording, population selection
 * and replacement authority. Three independent dimensions; a successful
 * capture with analyzer failure is LEGITIMATE.
 * @param {{ captureOutcome: { outcome: 'captured' } | { outcome: 'failed'; captureIntegrity: CaptureIntegrity }; exitStatus: number | null; signal: string | null; parsed: ReturnType<typeof parsePhpstanRun> | null; fatalStderr?: string | null }} input
 * @returns {{ captureIntegrity: CaptureIntegrity; executionStatus: 'ok' | 'tool-error' | 'analyzer-failure'; completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; reason: string | null }}
 */
export function classifyAttemptIntegrity({ captureOutcome, exitStatus, signal, parsed, fatalStderr = null }) {
  if (captureOutcome.outcome === 'failed') {
    return {
      captureIntegrity: captureOutcome.captureIntegrity,
      executionStatus: 'analyzer-failure',
      completeness: 'unknown',
      reason: `capture failed (${captureOutcome.captureIntegrity})`,
    };
  }
  const captureIntegrity = /** @type {CaptureIntegrity} */ ('ok');

  // Signal termination (F01): capture succeeded, the analyzer did not
  // complete. ANY observed signal — recognized crash/termination labels AND
  // syntactically conforming-but-unrecognized labels — prevents successful
  // execution. Malformed observations are bounded here (never a thrown
  // constructor error) and disclosed in the reason.
  if (signal !== null) {
    const recognized = SIGNAL_OBSERVATION_RE.test(signal);
    return {
      captureIntegrity,
      executionStatus: 'analyzer-failure',
      completeness: parsed && parsed.completeness === 'complete' ? 'partial' : (parsed?.completeness ?? 'unknown'),
      reason: recognized ? 'signal-terminated execution' : 'unrecognized signal observation — process termination cannot be excluded',
    };
  }

  // I4-01: when NO parseable output exists, the analyzer's own bounded
  // stderr distinguishes resource exhaustion / fatal crash / configuration
  // rejection from a generic unrecognized-output failure. Resource
  // exhaustion must never read as an unrecognized output family (the
  // Invoice Ninja exit-255 demonstration).
  if (parsed === null) {
    const kind = classifyFatalStderr(fatalStderr);
    if (kind === 'resource-exhaustion') {
      return {
        captureIntegrity,
        executionStatus: 'analyzer-failure',
        completeness: 'unknown',
        reason: 'resource exhaustion (PHP memory limit exceeded) — analyzer execution incomplete',
      };
    }
    if (kind === 'fatal-error') {
      return {
        captureIntegrity,
        executionStatus: 'analyzer-failure',
        completeness: 'unknown',
        reason: 'phpstan fatal error (analyzer crash)',
      };
    }
    if (kind === 'configuration-error') {
      return {
        captureIntegrity,
        executionStatus: 'analyzer-failure',
        completeness: 'unknown',
        reason: 'phpstan configuration error (generated configuration rejected)',
      };
    }
  }

  const contract = exitContractConform(parsed, exitStatus);
  if (!contract.conform) {
    return {
      captureIntegrity,
      executionStatus: 'analyzer-failure',
      completeness: parsed && parsed.completeness === 'complete' ? 'partial' : (parsed?.completeness ?? 'unknown'),
      reason: contract.reason,
    };
  }

  if (parsed === null) {
    return { captureIntegrity, executionStatus: 'analyzer-failure', completeness: 'unknown', reason: 'no parsed output' };
  }
  if (!parsed.ok) {
    return {
      captureIntegrity,
      executionStatus: parsed.toolError ? 'tool-error' : 'analyzer-failure',
      completeness: parsed.toolError && parsed.findings.length > 0 ? parsed.completeness : 'unknown',
      reason: parsed.reason,
    };
  }
  return { captureIntegrity, executionStatus: 'ok', completeness: parsed.completeness, reason: null };
}

/**
 * Exit-status contract per output shape (C02/D01): membership in {0,1} is NOT
 * sufficient — the exit must be consistent with the shape AND with the
 * diagnostic population/tool errors for the classic shape.
 * @param {ReturnType<typeof parsePhpstanRun> | null} parsed
 * @param {number | null} exitStatus
 * @returns {{ conform: boolean; reason: string | null }}
 */
function exitContractConform(parsed, exitStatus) {
  if (exitStatus === null) return { conform: false, reason: 'missing exit-status evidence' };
  const family = parsed?.shapeFamily ?? 'unknown';
  if (family === 'unknown') return { conform: false, reason: 'unrecognized output family' };
  if (family === 'classic-2.3') {
    if (exitStatus !== 0 && exitStatus !== 1) return { conform: false, reason: 'exit status outside the classic 0/1 contract' };
    const raw = parsed?.rawDiagnostics ?? null;
    const toolErrors = parsed?.toolErrors ?? null;
    if (exitStatus === 0 && ((raw !== null && raw > 0) || (toolErrors !== null && toolErrors > 0))) {
      return { conform: false, reason: 'exit 0 with a non-empty diagnostic population or tool errors' };
    }
    if (exitStatus === 1 && raw !== null && raw === 0 && (toolErrors === null || toolErrors === 0)) {
      return { conform: false, reason: 'exit 1 with an empty diagnostic population' };
    }
    return { conform: true, reason: null };
  }
  // 2.4-json: passed ⇒ 0; failed-with-details ⇒ 1.
  if (parsed?.discriminator === 'result-passed') return exitStatus === 0 ? { conform: true, reason: null } : { conform: false, reason: '2.4 passed result with a non-zero exit status' };
  if (parsed?.discriminator === 'error-details-field') return exitStatus === 1 ? { conform: true, reason: null } : { conform: false, reason: '2.4 failed-with-diagnostics with a non-one exit status' };
  return exitStatus === 0 || exitStatus === 1 ? { conform: true, reason: null } : { conform: false, reason: 'exit status outside the supported 0/1 contract' };
}

/**
 * B05 replacement authority: the retry may replace the original population
 * only when all five conditions hold. Recognized JSON and reconciled counts
 * never override execution-integrity failures.
 * @param {ReturnType<typeof parsePhpstanRun>} first
 * @param {Awaited<ReturnType<typeof runPhpstanAttempt>>} second
 * @returns {{ ok: boolean; reason: string }}
 */
export function replacementAuthority(first, second) {
  const parsed2 = second.parsed;
  if (second.outcome !== 'captured') {
    return { ok: false, reason: `retry capture failed (${second.captureIntegrity})` };
  }
  if (!parsed2) {
    return { ok: false, reason: 'retry produced no parsed output' };
  }
  const classification = classifyAttemptIntegrity({
    captureOutcome: { outcome: 'captured' },
    exitStatus: second.status,
    signal: second.signal,
    parsed: parsed2,
    fatalStderr: second.stderr,
  });
  if (classification.captureIntegrity !== 'ok' || classification.executionStatus !== 'ok') {
    return { ok: false, reason: classification.reason ?? 'retry execution integrity not established' };
  }
  // F04: live authority delegates to the SAME predicate the constructor
  // verifies — the complete-retrieval consistency contract over the actual
  // attempt evidence, never a caller-supplied completeness label.
  const attempt2Evidence = attemptRecord(2, second, 0);
  if (!replacementAuthoritySatisfied(first.shapeFamily, attempt2Evidence)) {
    return {
      ok: false,
      reason: `retry retrieval is '${parsed2.completeness}'${parsed2.completenessReason ? ` (${parsed2.completenessReason})` : ''} — the complete-retrieval consistency contract is not satisfied`,
    };
  }
  return { ok: true, reason: '' };
}

// ---------------------------------------------------------------------------
// E01/E06 — shared semantic predicates and provider-outcome derivation
// ONE consistency contract consumed by the classifier, the evidence
// constructor, retry eligibility, replacement authority, population selection
// and provider-outcome derivation. No consumer keeps its own interpretation.
// ---------------------------------------------------------------------------

/**
 * Complete diagnostic retrieval (E01): successful capture AND execution,
 * null signal, contract-conform exit, recognized shape family, enumerable
 * population, non-null safe-integer anchor, measured-zero tool errors, zero
 * malformed entries, reported/raw count EQUALITY and raw-population
 * reconciliation (raw = retained + excluded + malformed) with the
 * per-exit population reconciliation (exit 0 ⇒ empty population, exit 1 ⇒
 * non-empty population).
 * @param {ExecutionAttemptEvidence} attempt
 * @returns {boolean}
 */
export function completeRetrievalSatisfied(attempt) {
  if (attempt.captureIntegrity !== 'ok' || attempt.executionStatus !== 'ok' || attempt.completeness !== 'complete') return false;
  if (attempt.signal !== null) return false;
  // P01 defense-in-depth: a marked unrepresentable observation can never
  // satisfy complete retrieval, regardless of other evidence dimensions.
  if (attempt.malformedSignalObserved === true) return false;
  if (attempt.exitStatus !== 0 && attempt.exitStatus !== 1) return false;
  if (attempt.shapeFamily === 'unknown') return false;
  if (attempt.populationEnumerated !== true) return false;
  const { reportedDiagnostics, rawDiagnostics, retainedDiagnostics, excludedDiagnostics, malformedDiagnostics, toolErrors } = attempt;
  if (
    reportedDiagnostics === null || reportedDiagnostics === undefined ||
    rawDiagnostics === null || rawDiagnostics === undefined ||
    retainedDiagnostics === null || retainedDiagnostics === undefined ||
    excludedDiagnostics === null || excludedDiagnostics === undefined ||
    malformedDiagnostics === null || malformedDiagnostics === undefined
  ) {
    return false;
  }
  if (malformedDiagnostics !== 0) return false;
  if (toolErrors !== 0) return false;
  if (reportedDiagnostics !== rawDiagnostics) return false;
  if (rawDiagnostics !== retainedDiagnostics + excludedDiagnostics + malformedDiagnostics) return false;
  if (attempt.exitStatus === 0 && rawDiagnostics > 0) return false;
  if (attempt.exitStatus === 1 && rawDiagnostics === 0) return false;
  return true;
}

/**
 * Replacement-authority satisfaction over PERSISTED attempt evidence (B05/E06):
 * the exact conditions the constructor verifies for `retry-accepted` (and the
 * inverse for `retry-rejected`). Shared with the live `replacementAuthority`
 * decision through the same classifier contract.
 * @param {PhpstanShapeFamily} firstShapeFamily
 * @param {ExecutionAttemptEvidence} second
 * @returns {boolean}
 */
export function replacementAuthoritySatisfied(firstShapeFamily, second) {
  // F04: replacement authority depends on the COMPLETE-RETRIEVAL consistency
  // contract (the shared predicate), never on a bare completeness label.
  if (!completeRetrievalSatisfied(second)) return false;
  if (second.shapeFamily !== firstShapeFamily) return false;
  return true;
}

/**
 * Initial retry eligibility (R08/E06): the bounded `-v` retry is recovery
 * for LEGITIMATELY truncated diagnostic output only. Requires successful
 * capture, successful execution integrity, a null signal and a
 * contract-conform exit — a general analyzer-failure retry never acquires
 * authority from a truncation marker alone.
 * @param {ReturnType<typeof classifyAttemptIntegrity>} classification
 * @param {number | null} exitStatus
 * @param {string | null} signal
 * @param {ReturnType<typeof parsePhpstanRun> | null} parsed
 * @returns {boolean}
 */
export function initialRetryEligible(classification, exitStatus, signal, parsed) {
  // F04: the gate is the AUTHORITATIVE CLASSIFIED truncation — the parsed
  // marker alone never establishes eligibility.
  if (classification.completeness !== 'truncated') return false;
  if (classification.captureIntegrity !== 'ok' || classification.executionStatus !== 'ok') return false;
  if (signal !== null) return false;
  if (parsed === null || parsed.truncated !== true) return false;
  if (!exitContractConform(parsed, exitStatus).conform) return false;
  return true;
}

/**
 * R01/E01/E03 authoritative provider-outcome derivation: the final provider
 * status and completeness come from the SELECTED attempt's classified
 * conclusion. Complete diagnostic retrieval NEVER establishes adequate
 * semantic context (E03): where required framework context is incomplete or
 * unresolved, the partially-completed status survives. `limitations` here are
 * BLOCKING limitations (plan and execution-integrity notes); the
 * informational semantic-context disclosure is appended by the caller and
 * never blocks completion by itself.
 * `null` status = the registry's completed-* default (only for a clean
 * complete conclusion without blocking limitations).
 * @param {{ conclusion: ReturnType<typeof classifyAttemptIntegrity>; findings: Finding[]; hasFrameworkMarkers: boolean; semanticContext: 'adequate' | 'incomplete' | 'unknown'; limitations: string[] }} input
 * @returns {{ status: 'partially-completed' | null; completeness: 'complete' | 'partial' | 'truncated' | 'unknown' }}
 */
/**
 * R01/E01/E03/F02/F03 authoritative provider-outcome derivation: the final
 * provider status and completeness come from the SELECTED attempt's
 * classified conclusion. Complete diagnostic retrieval NEVER establishes
 * adequate semantic context (E03): where required framework context is
 * incomplete or unresolved, the partially-completed status survives.
 * `blockingLimitations` carry unresolved CONSEQUENCES (plan-level coverage
 * gaps); informational history is appended by the caller and NEVER blocks
 * completion.
 * `null` status = the registry's completed-* default (only for a clean
 * complete conclusion without blocking limitations).
 * @param {{ conclusion: ReturnType<typeof classifyAttemptIntegrity>; findings: Finding[]; hasFrameworkMarkers: boolean; semanticContext: 'adequate' | 'incomplete' | 'unknown'; blockingLimitations: string[] }} input
 * @returns {{ status: 'partially-completed' | null; completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; note: string | null }}
 */
export function deriveProviderOutcome({ conclusion, findings, hasFrameworkMarkers, semanticContext, blockingLimitations }) {
  const completeness = conclusion.completeness;
  if (completeness !== 'complete') {
    return {
      status: 'partially-completed',
      completeness,
      note: completeness === 'unknown' ? 'diagnostic completeness not established — provider completion withheld.' : null,
    };
  }
  if (hasFrameworkMarkers && semanticContext !== 'adequate') {
    return { status: 'partially-completed', completeness, note: null };
  }
  if (blockingLimitations.length > 0) {
    return { status: 'partially-completed', completeness, note: null };
  }
  return { status: null, completeness, note: null };
}

/**
 * C04 population-selection decision — PURE and shared by the provider run
 * path and the registry-chain fixtures, so selection fixtures exercise the
 * actual production code.
 * @param {{ first: { parsed: ReturnType<typeof parsePhpstanRun> | null; classification: ReturnType<typeof classifyAttemptIntegrity> } | null; retry: { plan: { retry: boolean; reason: string }; authority: { ok: boolean; reason: string } } | null }} input
 * @returns {{ attempt: 1 | 2 | null; reason: 'initial-retained' | 'retry-not-eligible' | 'retry-rejected' | 'retry-accepted' | 'no-valid-evidence' }}
 */
export function decidePopulation({ first, retry }) {
  if (first === null) return { attempt: null, reason: 'no-valid-evidence' };
  const { parsed, classification } = first;
  if (parsed === null) return { attempt: null, reason: 'no-valid-evidence' };
  if (!parsed.truncated) {
    // E06 retention rule: independently valid findings are preserved for ANY
    // recognized population — the selection table is never overridden and
    // retention NEVER implies complete retrieval (status and completeness
    // come exclusively from the authoritative conclusion).
    if (parsed.findings.length > 0) return { attempt: 1, reason: 'initial-retained' };
    if (classification.executionStatus === 'ok') return { attempt: 1, reason: 'initial-retained' };
    return { attempt: null, reason: 'no-valid-evidence' };
  }
  if (retry === null || !retry.plan.retry) return { attempt: 1, reason: 'retry-not-eligible' };
  if (retry.authority.ok) return { attempt: 2, reason: 'retry-accepted' };
  return { attempt: 1, reason: 'retry-rejected' };
}

/**
 * Compute the analysis paths PHPStan may actually scan for a resolved app.
 *
 * The configured targets define the requested source scope; the resolved
 * `appRoot` defines the dependency/ownership context. Analysis is the
 * INTERSECTION of the two (I-01):
 *   - a target inside the app is kept as-is (narrower scope honored);
 *   - a target that CONTAINS the app is narrowed to the app root (never
 *     broaden ownership);
 *   - a target outside the app (another application, e.g. `client/` next to
 *     a Laravel `api/`) is DROPPED — the planner declared it not analyzed.
 *
 * @param {string[]} targets — absolute existing target paths.
 * @param {string} appRoot — absolute resolved Composer application root.
 * @returns {string[]} absolute analysis paths (deterministic order).
 */
export function analysisPathsFor(targets, appRoot) {
  const sep = appRoot.endsWith('/') ? '' : '/';
  /** @type {string[]} */
  const paths = [];
  for (const target of targets) {
    const normalized = target.replace(/[/\\]+$/, '');
    if (normalized === appRoot || normalized.startsWith(`${appRoot}${sep}`)) {
      paths.push(target);
    } else if (appRoot.startsWith(`${normalized}/`)) {
      paths.push(appRoot);
    }
  }
  return [...new Set(paths)].sort();
}

/**
 * Pure neon-line builder (I-01 regression evidence): the exact lines written
 * into the generated PHPStan configuration, including `paths` (analysis
 * scope) and `excludePaths` (configured exclusions reaching PHPStan).
 *
 * @param {{ targets: string[]; includes: string[]; appRoot: string; excludes: string[]; stack: Record<string, boolean> | undefined; tmpDir: string; dependencyDirs?: string[] }} input
 * @returns {string[]}
 */
export function buildNeonLines({ targets, includes, appRoot, excludes, stack, tmpDir, dependencyDirs = [] }) {
  const lines = ['parameters:', '    level: 5', '    paths:'];
  for (const target of targets) lines.push(`        - ${target}`);

  // I4-01 + I4-F01: Composer-managed dependency directories (established by
  // application discovery — the caller passes the ACTUAL boundary) are
  // excluded from BOTH analysis and scanning (`analyseAndScan`);
  // dependency/type resolution stays available through the Composer
  // autoloader (vendor/autoload.php). Application analysis scope (`paths`)
  // is unchanged and NO unconditional `*/vendor/*` wildcard is emitted — a
  // directory merely NAMED vendor without a composer.json parent is
  // application-owned and stays analyzed.
  /** @type {Set<string>} */
  const exclusionPatterns = new Set();
  for (const dir of dependencyDirs) {
    exclusionPatterns.add(`${dir.replace(/[/\\]+$/, '')}/*`);
  }

  // Configured exclusions must reach the actual PHPStan execution. Config
  // `exclude` entries are repo-relative path prefixes (e.g. `vendor`); emit
  // the classic segment wildcard (matches at any depth, including nested
  // Composer apps) plus the absolute repo-root prefix. PHPStan matches
  // excludePaths with fnmatch against the analysed file paths. Semantics
  // preserved: config exclusions apply to analysis AND scanning (the
  // historical bare-list behaviour).
  for (const entry of excludes) {
    const normalized = entry.replace(/^[/\\]+|[/\\]+$/g, '');
    if (normalized) {
      exclusionPatterns.add(`*/${normalized}/*`);
      exclusionPatterns.add(`${join(appRoot, normalized)}/*`);
    }
  }
  if (exclusionPatterns.size > 0) {
    lines.push('    excludePaths:');
    lines.push('        analyseAndScan:');
    for (const pattern of exclusionPatterns) lines.push(`        - ${pattern}`);
  }

  lines.push(`    tmpDir: ${tmpDir}`);
  lines.push('    reportUnmatchedIgnoredErrors: false');

  // Pimcore ships a stub for its dynamic constants — required for precision.
  if (stack?.pimcore) {
    const stub = join(appRoot, 'vendor', 'pimcore', 'pimcore', 'stubs', 'dynamic-constants.php');
    if (existsSync(stub)) {
      lines.splice(lines.indexOf('    reportUnmatchedIgnoredErrors: false'), 0, '    scanFiles:', `        - ${stub}`);
    }
  }

  // Vendored framework extensions. Absolute paths: the neon lives in a temp
  // dir, so relative `includes:` would not resolve against the vendored copy.
  if (includes.length > 0) {
    lines.push('', 'includes:');
    for (const file of includes) lines.push(`    - ${file}`);
  }
  return lines;
}

/**
 * Generate a minimal phpstan neon in the OS temp dir (absolute paths only).
 * @param {RunContext} ctx
 * @param {string[]} includes — absolute `extension.neon`/`rules.neon` paths for vendored extensions.
 * @param {string} appRoot — resolved Composer application root (vendor context).
 * @param {string[]} analysisPaths — app-scoped analysis paths (I-01).
 * @param {string[]} excludes — config `exclude` entries (repo-relative prefixes).
 * @param {string[]} dependencyDirs — I4-F01 Composer-managed dependency directories under the analysis scope.
 * @returns {string} absolute path to the generated `.neon` file.
 */
function writeNeon(ctx, includes, appRoot, analysisPaths, excludes, dependencyDirs) {
  const scanDir = mkdtempSync(join(tmpdir(), 'vibe-check-phpstan-'));
  const lines = buildNeonLines({
    targets: analysisPaths,
    includes,
    appRoot,
    excludes,
    stack: ctx.stack,
    tmpDir: join(scanDir, 'cache'),
    dependencyDirs,
  });
  const neon = join(scanDir, 'phpstan.neon');
  writeFileSync(neon, `${lines.join('\n')}\n`, 'utf8');
  return neon;
}

/**
 * Parse `phpstan --error-format=json` into QA advisory findings PLUS the
 * bounded execution evidence (WP1-B/B04/C03/C06): output-shape family +
 * controlled discriminator, the seven diagnostic-accounting quantities
 * (raw/retained/excluded/malformed/tool errors/reported anchor/enumerated),
 * truncation detection and the format-specific completeness conclusion.
 *
 * Structural validation happens on the ORIGINAL JSON BEFORE any coercion:
 * plain-object containers, array entry populations, string `message` shapes,
 * non-negative SAFE-integer anchors. Malformed entries are counted, never
 * coerced into valid diagnostics; malformed containers leave the population
 * un-enumerated (D02/D03). Contradictory discriminator/result/truncation/
 * anchor combinations never establish completeness (C03).
 *
 * Completeness (B04/D04): `complete` requires an enumerable population, zero
 * malformed entries, zero tool-level errors, a safe-integer reported anchor
 * AND exact reported/raw reconciliation. Accounting equality alone is never
 * sufficient.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {{ ok: boolean; toolError: boolean; findings: Finding[]; reason: string;
 *   shapeFamily: PhpstanShapeFamily; discriminator: string | null;
 *   truncated: boolean | null; hint: string | null;
 *   reportedDiagnostics: number | null; rawDiagnostics: number | null;
 *   retainedDiagnostics: number | null; excludedDiagnostics: number | null;
 *   malformedDiagnostics: number | null; toolErrors: number | null;
 *   parseErrors: number;
 *   populationEnumerated: boolean;
 *   completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; completenessReason: string | null }}
 */
export function parsePhpstanRun(stdout, repoRoot) {
  /** @type {{ ok: boolean; toolError: boolean; findings: Finding[]; reason: string;
   *   shapeFamily: PhpstanShapeFamily; discriminator: string | null;
   *   truncated: boolean | null; hint: string | null;
   *   reportedDiagnostics: number | null; rawDiagnostics: number | null;
   *   retainedDiagnostics: number | null; excludedDiagnostics: number | null;
   *   malformedDiagnostics: number | null; toolErrors: number | null;
   *   parseErrors: number;
   *   populationEnumerated: boolean;
   *   completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; completenessReason: string | null }} */
  const base = {
    ok: false,
    toolError: false,
    findings: /** @type {Finding[]} */ ([]),
    reason: '',
    shapeFamily: /** @type {PhpstanShapeFamily} */ ('unknown'),
    discriminator: null,
    truncated: null,
    hint: null,
    reportedDiagnostics: null,
    rawDiagnostics: null,
    retainedDiagnostics: null,
    excludedDiagnostics: null,
    malformedDiagnostics: null,
    toolErrors: null,
    parseErrors: 0,
    populationEnumerated: false,
    completeness: /** @type {'complete' | 'partial' | 'truncated' | 'unknown'} */ ('unknown'),
    completenessReason: null,
  };

  const text = String(stdout ?? '');
  if (text.trim().length === 0) {
    base.reason = 'empty phpstan output';
    base.discriminator = 'empty-output';
    base.completenessReason = 'empty phpstan output';
    return base;
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    base.reason = 'unrecognized phpstan output (not valid JSON)';
    base.discriminator = 'invalid-json';
    base.completenessReason = base.reason;
    return base;
  }

  const filesValue = parsed?.files;
  const detailsValue = parsed?.error_details;

  // Classic shape (phpstan 2.3): `files` map — MUST be a plain object (C03).
  // Empirical admission (E04): the classic formatter ALWAYS emits the
  // top-level `errors` array (the tool-error channel — empty even on
  // diagnostic runs; holds only non-file/tool errors), `totals`, and message
  // entries {message, line|null, ignorable, tip?, identifier?, fixable?}.
  if (filesValue !== undefined && filesValue !== null) {
    base.shapeFamily = 'classic-2.3';
    base.discriminator = 'files-map';
    base.reportedDiagnostics = safeDiagnosticCount(parsed?.totals?.file_errors);
    // Measured tool-error channel; null when the array is ABSENT (unknown —
    // never a fabricated zero, R07/E04).
    base.toolErrors = Array.isArray(parsed?.errors) ? parsed.errors.length : null;

    if (isPlainObject(filesValue)) {
      const account = accountClassicFiles(/** @type {Record<string, unknown>} */ (filesValue));
      base.populationEnumerated = account.enumerated;
      base.rawDiagnostics = account.enumerated ? account.raw : null;
      base.retainedDiagnostics = account.enumerated ? account.retained : null;
      base.excludedDiagnostics = account.enumerated ? account.excluded : null;
      base.malformedDiagnostics = account.enumerated ? account.malformed : null;
      base.parseErrors = account.enumerated ? account.parseErrors : 0;
      const files = buildClassicMessages(/** @type {Record<string, unknown>} */ (filesValue));
      base.findings = findingsFromFiles(files, repoRoot);
    } else {
      // Malformed CONTAINER: the population cannot be enumerated (D02/D03).
      base.populationEnumerated = false;
      base.reason = 'classic files map is not a plain object — diagnostic population not enumerable';
    }

    // Cross-shape contradiction (R07/E04): presence of ANY 2.4 discriminator
    // key (result / error_details / truncated) in a classic output. Valid
    // per-file evidence is preserved; completeness and replacement authority
    // are withheld.
    if ('result' in parsed || 'error_details' in parsed || 'truncated' in parsed) {
      base.ok = false;
      if (base.reason.length === 0) {
        base.reason = 'contradictory classic output (2.4 result/error_details/truncation fields present)';
      }
      base.completenessReason = base.reason;
      return base;
    }
    if (!isPlainObject(filesValue)) {
      base.ok = false;
      base.completenessReason = base.reason;
      return base;
    }
    if (base.toolErrors !== null && base.toolErrors > 0) {
      // Tool-level errors: per-file evidence preserved, NEVER a clean
      // completion (I-02/D01). Accounted separately, never mixed into the
      // per-file population.
      base.toolError = true;
      base.ok = false;
      base.reason = 'phpstan reported tool-level errors';
      const completeness = resolveCompleteness(base);
      base.completeness = completeness.completeness;
      base.completenessReason = completeness.reason;
      return base;
    }
    base.ok = true;
    const completeness = resolveCompleteness(base);
    base.completeness = completeness.completeness;
    base.completenessReason = completeness.reason;
    return base;
  }

  // phpstan 2.4 shape: success `{result:"passed",errors:0}` (exit 0);
  // diagnostics `{result:"failed",errors:N,error_details:{…}}` (exit 1);
  // `result:"failed"` WITHOUT details = tool-level failure.
  if (detailsValue !== undefined && detailsValue !== null) {
    base.shapeFamily = '2.4-json';
    base.discriminator = 'error-details-field';
    base.reportedDiagnostics = safeDiagnosticCount(parsed?.errors);
    // F05/N04 Option A: the 2.4 details shape carries NO observable
    // tool-error channel — toolErrors stays NULL (unknown), never an
    // unsupported zero-count assumption.

    if (isPlainObject(detailsValue)) {
      const account = account24Details(/** @type {Record<string, unknown>} */ (detailsValue));
      base.populationEnumerated = account.enumerated;
      base.rawDiagnostics = account.enumerated ? account.raw : null;
      base.retainedDiagnostics = account.enumerated ? account.retained : null;
      base.excludedDiagnostics = account.enumerated ? account.excluded : null;
      base.malformedDiagnostics = account.enumerated ? account.malformed : null;
      base.parseErrors = account.enumerated ? account.parseErrors : 0;
      const files = build24Messages(/** @type {Record<string, unknown>} */ (detailsValue));
      base.findings = findingsFromFiles(files, repoRoot);
    } else {
      base.populationEnumerated = false;
      base.reason = '2.4 error_details is not a plain object — diagnostic population not enumerable';
    }

    base.truncated = parsed?.truncated === true;
    base.hint = typeof parsed?.hint === 'string' ? String(parsed.hint).slice(0, 160) : null;

    // Format admission (R07/E04): the details shape REQUIRES result ===
    // 'failed' and a boolean-or-absent truncation flag. Anything else is a
    // contradiction — valid entries preserved, no completeness, no retry
    // authority.
    // F05/N04 Option A: the details shape carries NO observable tool-error
    // channel (official 2.4.0 is classic-only; the shape's provenance is an
    // unverifiable vendor capture) — toolErrors stays NULL (unknown).
    base.toolErrors = null;
    if (parsed?.result === undefined) {
      base.ok = false;
      base.reason = '2.4 error_details without the required result field';
      base.completenessReason = base.reason;
      return base;
    }
    if (parsed?.result !== 'failed') {
      base.ok = false;
      base.reason = `contradictory 2.4 output (result ${String(parsed?.result).slice(0, 40)} with error_details present)`;
      base.completenessReason = base.reason;
      return base;
    }
    if ('truncated' in parsed && typeof parsed.truncated !== 'boolean') {
      base.ok = false;
      base.reason = 'malformed 2.4 truncation flag (non-boolean)';
      base.completenessReason = base.reason;
      return base;
    }
    if (!isPlainObject(detailsValue)) {
      base.ok = false;
      base.completenessReason = base.reason;
      return base;
    }
    base.ok = true;
    if (base.truncated) {
      base.completeness = 'truncated';
      base.completenessReason = `phpstan truncated its output${base.hint ? ` (hint: ${base.hint})` : ''}`;
      return base;
    }
    const completeness = resolveCompleteness(base);
    base.completeness = completeness.completeness;
    base.completenessReason = completeness.reason;
    return base;
  }

  if (parsed && typeof parsed === 'object' && 'result' in parsed) {
    base.shapeFamily = '2.4-json';
    if (parsed.result === 'passed') {
      base.discriminator = 'result-passed';
      // C03/D04: the anchor must be a non-negative safe integer. A missing
      // anchor is UNKNOWN — never a fabricated zero.
      const errorsAnchor = safeDiagnosticCount(parsed?.errors);
      base.reportedDiagnostics = errorsAnchor;
      base.populationEnumerated = true;
      base.rawDiagnostics = 0;
      base.retainedDiagnostics = 0;
      base.excludedDiagnostics = 0;
      base.malformedDiagnostics = 0;
      // F05/N04 Option A: passed output carries NO observable tool-error
      // channel — no unsupported zero-count assumption in ANY branch.
      base.toolErrors = null;
      // E04: the empirically captured 2.4 passed output is exactly
      // {tool, result:'passed', errors:0}. Presence of error_details (ANY
      // value, including null) or truncated (ANY value) is an evidence-
      // insufficient combination — contradiction, never completeness, never
      // retry authority.
      if ('error_details' in parsed || 'truncated' in parsed) {
        base.ok = false;
        base.reason = 'contradictory 2.4 output (passed with error_details/truncation fields present)';
        base.completenessReason = base.reason;
        return base;
      }
      base.ok = true;
      // F05/N04 Option A: passed output carries NO observable tool-error
      // channel — completeness is UNKNOWN in every branch, never 'complete'
      // and never a fabricated 'partial'.
      base.completeness = 'unknown';
      if (errorsAnchor === null) {
        base.completenessReason = 'no analyzer-reported count evidence (2.4 errors anchor missing)';
      } else if (errorsAnchor !== 0) {
        base.completenessReason = `contradictory 2.4 output (result passed with ${errorsAnchor} reported errors)`;
      } else {
        base.completenessReason = 'zero-diagnostic valid output (result passed, anchor 0) — no observable tool-error channel';
      }
      return base;
    }
    if (parsed.result === 'failed') {
      base.discriminator = 'result-failed-no-details';
      base.toolError = true;
      // F05/N04: observed tool-failure CLASS with an UNMEASURED count — the
      // output carries no number; null, never a fabricated one.
      base.toolErrors = null;
      base.reportedDiagnostics = safeDiagnosticCount(parsed?.errors);
      base.populationEnumerated = false;
      base.reason = 'phpstan reported a failed run without per-file diagnostics';
      base.completenessReason = base.reason;
      return base;
    }
    base.discriminator = 'unrecognized-structure';
    base.reason = `unrecognized phpstan result value: ${String(parsed.result).slice(0, 80)}`;
    base.completenessReason = base.reason;
    return base;
  }

  base.discriminator = 'unrecognized-structure';
  base.reason = 'unrecognized phpstan output structure';
  base.completenessReason = base.reason;
  return base;
}

/**
 * A non-negative SAFE integer, else null (C03: anchors are never merely
 * finite numbers).
 * @param {unknown} value
 * @returns {number | null}
 */
function safeDiagnosticCount(value) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return null;
  return value;
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Validate a diagnostic entry BEFORE any coercion (C03/R09/E05): every field
 * the engine CONSUMES must already carry its supported shape. Empirically
 * supported absent/nullable values (E04): `line` may be null (the formatter
 * emits `getLine()` verbatim); `identifier` may be absent (the formatter
 * omits null identifiers; null is tolerated as absent-equivalent).
 * Non-conforming consumed fields are counted malformed — never coerced,
 * never silently dropped.
 * @param {unknown} entry
 * @returns {boolean}
 */
function isValidDiagnosticEntry(entry) {
  if (!isPlainObject(entry)) return false;
  const e = /** @type {Record<string, unknown>} */ (entry);
  if (typeof e.message !== 'string') return false;
  if (e.identifier !== undefined && e.identifier !== null && typeof e.identifier !== 'string') return false;
  if (e.line !== undefined && e.line !== null) {
    if (typeof e.line !== 'number' || !Number.isSafeInteger(e.line) || e.line < 0) return false;
  }
  return true;
}

/**
 * Account one messages array: valid entries, retained (scanner-filter pass),
 * excluded and malformed — counted BEFORE normalization (C06/D02). Malformed
 * entries inside an enumerable array do NOT prevent enumeration.
 * @param {unknown[]} messages
 * @returns {{ raw: number; retained: number; excluded: number; malformed: number; parseErrors: number }}
 */
function accountMessages(messages) {
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  let parseErrors = 0;
  for (const entry of messages) {
    if (!isValidDiagnosticEntry(entry)) {
      malformed += 1;
      continue;
    }
    const e = /** @type {Record<string, any>} */ (entry);
    const identifier = phpstanIdentifier(e);
    // I4-01: PHPStan declares its result incomplete when files cannot be
    // parsed (stderr: "Result is incomplete because of severe errors").
    // Parse-error diagnostics carry that declaration INSIDE the JSON
    // population — counted separately so completeness never claims a clean
    // scan over unparseable sources.
    if (identifier === 'phpstan.parse' || /^syntax error\b/i.test(String(e.message ?? ''))) parseErrors += 1;
    if (PHPSTAN_KEEP_RE.test(identifier)) retained += 1;
    else excluded += 1;
  }
  return { raw: messages.length, retained, excluded, malformed, parseErrors };
}

/**
 * Classic-shape accounting (D02): a `files` map is enumerable iff every file
 * value is a plain object with an array `messages`. Malformed entries inside
 * a valid messages array are counted, not fatal.
 * @param {Record<string, unknown>} files
 * @returns {{ enumerated: boolean; raw: number; retained: number; excluded: number; malformed: number; parseErrors: number }}
 */
function accountClassicFiles(files) {
  let raw = 0;
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  let parseErrors = 0;
  for (const value of Object.values(files)) {
    if (!isPlainObject(value) || !Array.isArray(/** @type {Record<string, unknown>} */ (value).messages)) {
      return { enumerated: false, raw: 0, retained: 0, excluded: 0, malformed: 0, parseErrors: 0 };
    }
    const account = accountMessages(/** @type {unknown[]} */ (/** @type {Record<string, unknown>} */ (value).messages));
    raw += account.raw;
    retained += account.retained;
    excluded += account.excluded;
    malformed += account.malformed;
    parseErrors += account.parseErrors;
  }
  return { enumerated: true, raw, retained, excluded, malformed, parseErrors };
}

/**
 * 2.4 error_details accounting (D02): enumerable iff every value is an array
 * of diagnostic entries.
 * @param {Record<string, unknown>} details
 * @returns {{ enumerated: boolean; raw: number; retained: number; excluded: number; malformed: number; parseErrors: number }}
 */
function account24Details(details) {
  let raw = 0;
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  let parseErrors = 0;
  for (const value of Object.values(details)) {
    if (!Array.isArray(value)) {
      return { enumerated: false, raw: 0, retained: 0, excluded: 0, malformed: 0, parseErrors: 0 };
    }
    const account = accountMessages(value);
    raw += account.raw;
    retained += account.retained;
    excluded += account.excluded;
    malformed += account.malformed;
    parseErrors += account.parseErrors;
  }
  return { enumerated: true, raw, retained, excluded, malformed, parseErrors };
}

/**
 * Build the classic `files`-map in the shape `findingsFromFiles` consumes,
 * preserving ONLY valid entries (malformed entries are accounted, never
 * coerced into findings — C03).
 * @param {Record<string, unknown>} files
 * @returns {Record<string, Record<string, any>>}
 */
function buildClassicMessages(files) {
  /** @type {Record<string, Record<string, any>>} */
  const out = {};
  for (const [absPath, value] of Object.entries(files)) {
    if (!isPlainObject(value) || !Array.isArray(/** @type {Record<string, unknown>} */ (value).messages)) continue;
    const messages = /** @type {unknown[]} */ (/** @type {Record<string, unknown>} */ (value).messages);
    out[absPath] = { errors: messages.length, messages: messages.filter(isValidDiagnosticEntry) };
  }
  return out;
}

/**
 * Build the 2.4 `files`-map equivalent; malformed entries never coerced (C03).
 * @param {Record<string, unknown>} details
 * @returns {Record<string, Record<string, any>>}
 */
function build24Messages(details) {
  /** @type {Record<string, Record<string, any>>} */
  const out = {};
  for (const [absPath, value] of Object.entries(details)) {
    if (!Array.isArray(value)) continue;
    const messages = /** @type {unknown[]} */ (value).filter(isValidDiagnosticEntry);
    out[absPath] = { errors: messages.length, messages };
  }
  return out;
}

/**
 * B04/D04 completeness conclusion. `complete` requires: an enumerable raw
 * population, a safe-integer reported anchor, ZERO malformed entries, ZERO
 * tool-level errors and exact reported/raw reconciliation. Accounting
 * equality alone never establishes completeness.
 * @param {{ populationEnumerated: boolean; rawDiagnostics: number | null; reportedDiagnostics: number | null; malformedDiagnostics: number | null; toolErrors: number | null; parseErrors?: number }} facts
 * @returns {{ completeness: 'complete' | 'partial' | 'unknown'; reason: string | null }}
 */
function resolveCompleteness(facts) {
  if (!facts.populationEnumerated || facts.rawDiagnostics === null) {
    return { completeness: 'unknown', reason: 'diagnostic population not fully enumerable' };
  }
  if (facts.reportedDiagnostics === null) {
    return { completeness: 'unknown', reason: 'no analyzer-reported count evidence' };
  }
  // R07/E04: an UNOBSERVED tool-error channel is never a measured zero.
  if (facts.toolErrors === null) {
    return { completeness: 'unknown', reason: 'tool-error channel not observed — completeness not established' };
  }
  if (facts.toolErrors > 0) {
    return {
      completeness: facts.rawDiagnostics > 0 ? 'partial' : 'unknown',
      reason: 'tool-level errors present — diagnostic completeness not established',
    };
  }
  if ((facts.malformedDiagnostics ?? 0) > 0) {
    return { completeness: 'partial', reason: 'malformed diagnostic entries present — structure invalid' };
  }
  // I4-01: PHPStan's own incompleteness declaration over unparseable
  // sources — usable evidence retained, completeness withheld.
  if ((facts.parseErrors ?? 0) > 0) {
    return {
      completeness: 'partial',
      reason: `phpstan declared the result incomplete — ${facts.parseErrors} parse-error diagnostic(s) over unparseable source(s)`,
    };
  }
  if (facts.reportedDiagnostics !== facts.rawDiagnostics) {
    return {
      completeness: 'partial',
      reason: `count mismatch — analyzer reported ${facts.reportedDiagnostics}, raw parsed population is ${facts.rawDiagnostics}`,
    };
  }
  return { completeness: 'complete', reason: `counts reconciled (${facts.rawDiagnostics} diagnostics)` };
}

/**
 * The classic JSON shape parser (backward-compatible wrapper): returns only
 * the findings, empty when the output is malformed. Execution integrity
 * decisions belong to `parsePhpstanRun`.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parsePhpstanJson(stdout, repoRoot) {
  return parsePhpstanRun(stdout, repoRoot).findings;
}

/**
 * Convert the `files.<path>.messages` map into QA advisory findings
 * (hallucination class only — unchanged selection policy).
 * @param {Record<string, Record<string, any>>} files
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
function findingsFromFiles(files, repoRoot) {
  /** @type {Finding[]} */
  const findings = [];
  for (const [absPath, file] of Object.entries(files)) {
    const messages = /** @type {Array<Record<string, any>> | undefined} */ (file?.messages);
    if (!Array.isArray(messages)) continue;
    for (const msg of messages) {
      const identifier = phpstanIdentifier(msg);
      if (!PHPSTAN_KEEP_RE.test(identifier)) continue;
      findings.push(toFinding(absPath, msg, identifier, repoRoot));
    }
  }
  return findings;
}

/**
 * Convert one phpstan message into a QA advisory finding.
 * @param {string} absPath
 * @param {Record<string, any>} msg
 * @param {string} ruleId — the phpstan error identifier (e.g. `method.notFound`).
 * @param {string} repoRoot
 * @returns {Finding}
 */
function toFinding(absPath, msg, ruleId, repoRoot) {
  const file = absPath.startsWith(repoRoot)
    ? absPath.slice(repoRoot.length).replace(/^[/\\]+/, '')
    : absPath.replace(/^[/\\]+/, '');
  const message = String(msg.message ?? '');
  const line = typeof msg.line === 'number' ? /** @type {number} */ (msg.line) : null;
  const severity = /** @type {Severity} */ ('medium');

  return {
    id: `phpstan:${ruleId}:${file}:${line ?? 0}`,
    kind: 'hygiene',
    file,
    line,
    column: null,
    severity,
    pillar: 'qa',
    teardownId: null,
    title: message,
    message: null,
    fixSummary: null,
    source: { provider: 'phpstan', ruleId },
    dependency: null,
    advisory: true,
  };
}
