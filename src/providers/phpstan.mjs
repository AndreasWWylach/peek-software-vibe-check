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
import { dirname, join } from 'node:path';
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
const PHPSTAN_KEEP_RE = /(method|class|function|property|constant|variable|trait|interface)\.(notFound|undefined)/;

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
    // C02/D04 execution-integrity invariants. NOTE (C02): analyzer failure
    // with a successful capture is LEGITIMATE — the rejected implication is
    // analyzer-failure ⇒ capture-failure, which is NOT enforced.
    if (attempt.executionStatus === 'ok' && attempt.captureIntegrity !== 'ok') {
      throw new TypeError('executionStatus ok requires a successful capture');
    }
    if (attempt.completeness === 'complete' && attempt.executionStatus !== 'ok') {
      throw new TypeError('complete retrieval requires successful execution integrity');
    }
    if (attempt.exitStatus !== null && (!Number.isInteger(attempt.exitStatus) || attempt.exitStatus < 0)) {
      throw new TypeError('attempt.exitStatus must be a non-negative integer or null');
    }
    if (attempt.signal !== null && !/^SIG[A-Z0-9]{1,31}$/.test(attempt.signal)) {
      throw new TypeError('attempt.signal must be a bounded supported signal label or null');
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
    case 'retry-rejected':
      if (attempts.length !== 2 || populationSelection.attempt !== 1) {
        throw new TypeError('retry-rejected requires exactly two attempts selecting attempt 1');
      }
      break;
    case 'retry-accepted': {
      if (attempts.length !== 2 || populationSelection.attempt !== 2 || !second) {
        throw new TypeError('retry-accepted requires exactly two attempts selecting attempt 2');
      }
      // D04: actual replacement-authority conditions must hold.
      if (second.captureIntegrity !== 'ok' || second.executionStatus !== 'ok' || second.completeness !== 'complete') {
        throw new TypeError('retry-accepted requires a successful, complete second attempt');
      }
      if (second.shapeFamily !== attempts[0].shapeFamily) {
        throw new TypeError('retry-accepted requires an unchanged output shape family');
      }
      if (!(second.exitStatus === 0 || second.exitStatus === 1)) {
        throw new TypeError('retry-accepted requires a contract-conform exit status');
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
 * @returns {{ action: 'run'; appRoot: string; analysisPaths: string[]; limitations: string[] }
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
  return { action: 'run', appRoot, analysisPaths, limitations };
}

/** @type {Provider} */
export const phpstanProvider = {
  id: 'phpstan',
  name: 'PHPStan (PHP)',
  available: () => commandAvailable('phpstan'),
  applicable: (config) => config.languages.some((lang) => lang.toLowerCase() === 'php'),
  async run(config, ctx) {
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
      const probe = await runCommandCapture(probeCommand, ['--version'], {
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
    const neon = writeNeon(ctx, includes, appRoot, plan.analysisPaths, excludes);
    /** @type {string[]} */
    const args = ['analyse', '-c', neon, '--no-progress', '--no-ansi', '--error-format=json'];
    if (autoloadFile) args.push('--autoload-file', autoloadFile);
    try {
      // --- Attempt 1 under the full cumulative budget (B01). ---
      const first = await runPhpstanAttempt({ args, appRoot, budgetMs: PHPSTAN_TIMEOUT_MS, repoRoot: ctx.repoRoot });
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
      });
      /** @type {ExecutionAttemptEvidence[]} */
      const attempts = [attemptRecord(1, first, PHPSTAN_TIMEOUT_MS)];

      /** @type {string[]} */
      const limitations = [...plan.limitations];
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

      if (first.outcome === 'capture-failed' || parsed1 === null) {
        declaredStatus = 'failed';
        failureReason =
          first.outcome === 'capture-failed'
            ? `phpstan capture failed (${first.captureIntegrity}): ${first.error}`
            : `phpstan produced no parsed output${firstClassification.reason ? ` (${firstClassification.reason})` : ''}`;
        ctx.log(`  ${failureReason}`);
      } else if (parsed1.truncated) {
        // Bounded -v retry, strict cumulative budget (B01/D-B01). The pure
        // C04 selector decides both the not-eligible and accepted/rejected
        // outcomes (retry fixtures exercise this exact path).
        const retryPlan = planPhpstanRetry(first.elapsedMs, PHPSTAN_TIMEOUT_MS, PHPSTAN_RETRY_MIN_BUDGET_MS);
        const firstInput = { parsed: parsed1, classification: firstClassification };
        const preDecision = decidePopulation({ first: firstInput, retry: null });
        if (!retryPlan.retry && preDecision.reason === 'retry-not-eligible') {
          findings = parsed1.findings;
          declaredStatus = 'partially-completed';
          populationSelection = { attempt: 1, reason: 'retry-not-eligible' };
          limitations.push(
            `phpstan truncated its output${parsed1.hint ? ` (hint: ${parsed1.hint})` : ''}; ${retryPlan.reason} — original evidence preserved.`,
          );
        } else {
          const retryArgs = [...args, '-v'];
          const second = await runPhpstanAttempt({
            args: retryArgs,
            appRoot,
            budgetMs: retryPlan.remainingMs,
            repoRoot: ctx.repoRoot,
          });
          attempts.push(attemptRecord(2, second, retryPlan.remainingMs));
          const authority = replacementAuthority(parsed1, second);
          const parsed2 = second.parsed;
          const decision = decidePopulation({
            first: firstInput,
            retry: { plan: retryPlan, authority },
          });
          if (decision.attempt === 2 && decision.reason === 'retry-accepted' && parsed2) {
            findings = parsed2.findings;
            declaredStatus = findings.length > 0 ? 'completed-with-findings' : 'completed-without-findings';
            populationSelection = { attempt: 2, reason: 'retry-accepted' };
            selectedParsed = parsed2;
            limitations.push(
              `phpstan truncation recovered by the bounded -v retry (${retryPlan.remainingMs} ms remaining budget).`,
            );
          } else {
            findings = parsed1.findings;
            declaredStatus = 'partially-completed';
            populationSelection = { attempt: 1, reason: 'retry-rejected' };
            limitations.push(
              `phpstan truncated its output; the -v retry did not establish replacement authority (${authority.reason}) — original evidence preserved.`,
            );
          }
        }
      } else {
        const decision = decidePopulation({ first: { parsed: parsed1, classification: firstClassification }, retry: null });
        if (decision.attempt === 1 && decision.reason === 'initial-retained') {
          findings = parsed1.findings;
          populationSelection = { attempt: 1, reason: 'initial-retained' };
          if (parsed1.toolError) {
            declaredStatus = 'partially-completed';
            limitations.push(`${parsed1.reason} (exit ${first.status ?? 'n/a'})`);
          } else if (firstClassification.executionStatus !== 'ok') {
            // C02/D01: successful capture with analyzer failure is
            // legitimate — findings are retained, completeness is capped
            // by the classifier and the deviation is disclosed.
            declaredStatus = 'partially-completed';
            limitations.push(
              `execution integrity: ${firstClassification.reason ?? 'analyzer failure'} — findings retained with capped completeness.`,
            );
          } else if (plan.limitations.length > 0) {
            declaredStatus = 'partially-completed';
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
      if (semantic.reason !== null && semantic.semanticContext !== 'adequate') {
        limitations.push(`semantic context ${semantic.semanticContext}: ${semantic.reason}.`);
      }

      // E02/E01: build the bounded evidence at construction time; the derived
      // conclusion (effectiveIdentity) is IN-MEMORY only.
      const selectedShape = selectedParsedEvidence ? { family: selectedParsedEvidence.shapeFamily, discriminator: selectedParsedEvidence.discriminator } : null;
      // F01: only POSITIVE execution-specific evidence establishes executed
      // identity — the provider has none, so it stays unresolved (launcher
      // attributes never stand in).
      const executedIdentity = computeExecutedIdentity(launcher, launcherVersionProbe, selectedShape, false);
      const executionEvidence = makeExecutionEvidence({
        launcher,
        launcherVersionProbe,
        outputShape: selectedShape,
        executedIdentity,
        attempts,
        populationSelection,
      });
      const effectiveIdentity = deriveEffectiveIdentity(executionEvidence);

      if (declaredStatus !== null) {
        return {
          findings,
          status: declaredStatus,
          reason: failureReason,
          limitations: limitations.length > 0 ? limitations : undefined,
          completeness: selectedParsedEvidence?.completeness ?? 'unknown',
          semanticContext,
          effectiveIdentity,
          executionEvidence,
        };
      }
      // The historical success contract: a record WITHOUT an explicit status
      // lets the registry declare completed-with/without-findings — the
      // evidence record still travels through (Option B persistence chain).
      if (limitations.length > 0) {
        return {
          findings,
          status: 'partially-completed',
          limitations,
          completeness: selectedParsedEvidence?.completeness ?? 'unknown',
          semanticContext,
          effectiveIdentity,
          executionEvidence,
        };
      }
      return {
        findings,
        completeness: selectedParsedEvidence?.completeness ?? 'unknown',
        semanticContext,
        effectiveIdentity,
        executionEvidence,
      };
    } finally {
      rmSync(dirname(neon), { recursive: true, force: true });
    }
  },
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
 * Compute the executed-identity EVIDENCE (F01/C01). Executed identity is
 * established ONLY by POSITIVE execution-specific evidence: when
 * `positiveExecutionEvidence` is provided (an explicit, bounded observation
 * identifying the executed analyzer), the launcher probe version maps into a
 * SUPPORTED output-family pair, and the recorded components agree. The
 * ABSENCE of a known project-local installation is NEUTRAL — delegation
 * outside recognized paths is un-rulable and keeps the identity unresolved.
 * Unsupported version families remain unknown.
 * @param {import('../assessment.mjs').LauncherEvidence | null} launcher
 * @param {import('../assessment.mjs').LauncherVersionProbeEvidence | null} probe
 * @param {import('../assessment.mjs').OutputShapeEvidence | null} shape
 * @param {boolean} positiveExecutionEvidence — positive execution-specific evidence (provider supplies false: none available without intrusive instrumentation).
 * @returns {import('../assessment.mjs').ExecutedIdentityEvidence}
 */
export function computeExecutedIdentity(launcher, probe, shape, positiveExecutionEvidence) {
  if (
    positiveExecutionEvidence &&
    launcher !== null &&
    probe !== null &&
    probe.status === 'ok' &&
    probe.version !== null &&
    shape !== null &&
    shape.family !== 'unknown' &&
    supportedFamilyOf(probe.version) === shape.family
  ) {
    return {
      version: probe.version,
      provenance: 'path',
      unresolved: { version: false, provenance: false },
    };
  }
  return {
    version: null,
    provenance: 'unknown',
    unresolved: { version: true, provenance: true },
  };
}

/** Supported version-family ↔ output-shape pairs (F01: nothing else maps). */
const SUPPORTED_VERSION_FAMILIES = /** @type {Map<string, PhpstanShapeFamily>} */ (
  new Map([
    ['2.3', 'classic-2.3'],
    ['2.4', '2.4-json'],
  ])
);

/**
 * The supported output-shape family for a probe version, or null for
 * unsupported families (never bucketed into a default).
 * @param {string} version
 * @returns {PhpstanShapeFamily | null}
 */
function supportedFamilyOf(version) {
  for (const [prefix, family] of SUPPORTED_VERSION_FAMILIES) {
    if (version.startsWith(prefix)) return family;
  }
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
function attemptRecord(attempt, outcome, budgetMs) {
  const parsed = outcome.parsed;
  const classification = classifyAttemptIntegrity({
    captureOutcome:
      outcome.outcome === 'captured'
        ? { outcome: 'captured' }
        : { outcome: 'failed', captureIntegrity: outcome.captureIntegrity },
    exitStatus: outcome.status,
    signal: outcome.signal,
    parsed,
  });
  return {
    attempt,
    shapeFamily: parsed?.shapeFamily ?? 'unknown',
    executionStatus: classification.executionStatus,
    captureIntegrity: classification.captureIntegrity,
    completeness: classification.completeness,
    exitStatus: outcome.status,
    signal: outcome.signal,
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
 * Bounded attempt execution over the shared WP1-A lifecycle. Monotonic
 * elapsed time is the budget accounting source (B01).
 * @param {{ args: string[]; appRoot: string; budgetMs: number; repoRoot: string }} input
 */
async function runPhpstanAttempt({ args, appRoot, budgetMs, repoRoot }) {
  const started = performance.now();
  try {
    const { status, stdout, signal } = await runCommandCapture('phpstan', args, { cwd: appRoot, timeoutMs: budgetMs });
    const elapsedMs = Math.round(performance.now() - started);
    return {
      outcome: /** @type {'captured'} */ ('captured'),
      status,
      signal,
      elapsedMs,
      parsed: parsePhpstanRun(stdout, repoRoot),
    };
  } catch (err) {
    const elapsedMs = Math.round(performance.now() - started);
    return {
      outcome: /** @type {'capture-failed'} */ ('capture-failed'),
      status: null,
      signal: null,
      elapsedMs,
      parsed: null,
      captureIntegrity: classifyCaptureFailure(err),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * The shared execution-integrity classifier (C02/D01): applied identically to
 * initial execution, retry execution, attempt recording, population selection
 * and replacement authority. Three independent dimensions; a successful
 * capture with analyzer failure is LEGITIMATE.
 * @param {{ captureOutcome: { outcome: 'captured' } | { outcome: 'failed'; captureIntegrity: CaptureIntegrity }; exitStatus: number | null; signal: string | null; parsed: ReturnType<typeof parsePhpstanRun> | null }} input
 * @returns {{ captureIntegrity: CaptureIntegrity; executionStatus: 'ok' | 'tool-error' | 'analyzer-failure'; completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; reason: string | null }}
 */
export function classifyAttemptIntegrity({ captureOutcome, exitStatus, signal, parsed }) {
  if (captureOutcome.outcome === 'failed') {
    return {
      captureIntegrity: captureOutcome.captureIntegrity,
      executionStatus: 'analyzer-failure',
      completeness: 'unknown',
      reason: `capture failed (${captureOutcome.captureIntegrity})`,
    };
  }
  const captureIntegrity = /** @type {CaptureIntegrity} */ ('ok');

  // Signal termination: capture succeeded, the analyzer did not complete.
  if (signal !== null) {
    return {
      captureIntegrity,
      executionStatus: 'analyzer-failure',
      completeness: parsed && parsed.completeness === 'complete' ? 'partial' : (parsed?.completeness ?? 'unknown'),
      reason: 'signal-terminated execution',
    };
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
  });
  if (classification.captureIntegrity !== 'ok' || classification.executionStatus !== 'ok') {
    return { ok: false, reason: classification.reason ?? 'retry execution integrity not established' };
  }
  if (parsed2.completeness !== 'complete') {
    return {
      ok: false,
      reason: `retry completeness is '${parsed2.completeness}'${parsed2.completenessReason ? ` (${parsed2.completenessReason})` : ''}`,
    };
  }
  if (parsed2.shapeFamily !== first.shapeFamily) {
    return { ok: false, reason: 'retry output shape family changed' };
  }
  return { ok: true, reason: '' };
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
    if (classification.executionStatus === 'ok') return { attempt: 1, reason: 'initial-retained' };
    // A recognized population survives analyzer failure: tool-level failures
    // with findings and contradictory-execution captures with findings are
    // both retained (disclosed via limitations).
    if (parsed.findings.length > 0 && (parsed.toolError || parsed.ok)) return { attempt: 1, reason: 'initial-retained' };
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
 * @param {{ targets: string[]; includes: string[]; appRoot: string; excludes: string[]; stack: Record<string, boolean> | undefined; tmpDir: string }} input
 * @returns {string[]}
 */
export function buildNeonLines({ targets, includes, appRoot, excludes, stack, tmpDir }) {
  const lines = ['parameters:', '    level: 5', '    paths:'];
  for (const target of targets) lines.push(`        - ${target}`);

  // Configured exclusions must reach the actual PHPStan execution. Config
  // `exclude` entries are repo-relative path prefixes (e.g. `vendor`); emit
  // the classic segment wildcard (matches at any depth, including nested
  // Composer apps) plus the absolute repo-root prefix. PHPStan matches
  // excludePaths with fnmatch against the analysed file paths.
  if (excludes.length > 0) {
    lines.push('    excludePaths:');
    for (const entry of excludes) {
      const normalized = entry.replace(/^[/\\]+|[/\\]+$/g, '');
      if (normalized) {
        lines.push(`        - */${normalized}/*`);
        lines.push(`        - ${join(appRoot, normalized)}/*`);
      }
    }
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
 * @returns {string} absolute path to the generated `.neon` file.
 */
function writeNeon(ctx, includes, appRoot, analysisPaths, excludes) {
  const scanDir = mkdtempSync(join(tmpdir(), 'vibe-check-phpstan-'));
  const lines = buildNeonLines({
    targets: analysisPaths,
    includes,
    appRoot,
    excludes,
    stack: ctx.stack,
    tmpDir: join(scanDir, 'cache'),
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
  if (filesValue !== undefined && filesValue !== null) {
    base.shapeFamily = 'classic-2.3';
    base.discriminator = 'files-map';
    base.reportedDiagnostics = safeDiagnosticCount(parsed?.totals?.file_errors);
    base.toolErrors = Array.isArray(parsed?.errors) ? parsed.errors.length : null;

    // Contradiction: classic shape carrying 2.4-only fields (D01/C03).
    if (('result' in parsed) || parsed?.truncated === true) {
      base.ok = false;
      base.reason = 'contradictory classic output (2.4 result/truncation fields present)';
      base.completenessReason = base.reason;
      return base;
    }

    if (!isPlainObject(filesValue)) {
      // Malformed CONTAINER: the population cannot be enumerated (D02/D03).
      base.populationEnumerated = false;
      base.ok = false;
      base.reason = 'classic files map is not a plain object — diagnostic population not enumerable';
      base.completenessReason = base.reason;
      return base;
    }

    const account = accountClassicFiles(/** @type {Record<string, unknown>} */ (filesValue));
    base.populationEnumerated = account.enumerated;
    base.rawDiagnostics = account.enumerated ? account.raw : null;
    base.retainedDiagnostics = account.enumerated ? account.retained : null;
    base.excludedDiagnostics = account.enumerated ? account.excluded : null;
    base.malformedDiagnostics = account.enumerated ? account.malformed : null;

    const files = buildClassicMessages(/** @type {Record<string, unknown>} */ (filesValue));
    base.findings = findingsFromFiles(files, repoRoot);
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
    base.truncated = parsed?.truncated === true;
    base.hint = typeof parsed?.hint === 'string' ? String(parsed.hint).slice(0, 160) : null;
    base.reportedDiagnostics = safeDiagnosticCount(parsed?.errors);
    base.toolErrors = 0;

    // Contradiction: passed with per-file diagnostics, or failed/truncated
    // combinations that the 2.4 contract does not support.
    if (parsed?.result === 'passed') {
      base.ok = false;
      base.reason = 'contradictory 2.4 output (result passed with error_details present)';
      base.completenessReason = base.reason;
      return base;
    }

    if (!isPlainObject(detailsValue)) {
      base.populationEnumerated = false;
      base.ok = false;
      base.reason = '2.4 error_details is not a plain object — diagnostic population not enumerable';
      base.completenessReason = base.reason;
      return base;
    }

    const account = account24Details(/** @type {Record<string, unknown>} */ (detailsValue));
    base.populationEnumerated = account.enumerated;
    base.rawDiagnostics = account.enumerated ? account.raw : null;
    base.retainedDiagnostics = account.enumerated ? account.retained : null;
    base.excludedDiagnostics = account.enumerated ? account.excluded : null;
    base.malformedDiagnostics = account.enumerated ? account.malformed : null;
    const files = build24Messages(/** @type {Record<string, unknown>} */ (detailsValue));
    base.findings = findingsFromFiles(files, repoRoot);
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
      base.toolErrors = 0;
      if (parsed?.truncated === true) {
        base.ok = false;
        base.reason = 'contradictory 2.4 output (result passed with truncation)';
        base.completenessReason = base.reason;
        return base;
      }
      base.ok = true;
      if (errorsAnchor === null) {
        base.completeness = 'unknown';
        base.completenessReason = 'no analyzer-reported count evidence (2.4 errors anchor missing)';
      } else if (errorsAnchor !== 0) {
        base.completeness = 'partial';
        base.completenessReason = `contradictory 2.4 output (result passed with ${errorsAnchor} reported errors)`;
      } else {
        base.completeness = 'complete';
        base.completenessReason = 'zero-diagnostic valid output (result passed, anchor 0)';
      }
      return base;
    }
    if (parsed.result === 'failed') {
      base.discriminator = 'result-failed-no-details';
      base.toolError = true;
      base.toolErrors = 1;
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
 * Validate a diagnostic entry BEFORE any coercion (C03): a plain object with
 * a string `message`.
 * @param {unknown} entry
 * @returns {boolean}
 */
function isValidDiagnosticEntry(entry) {
  return isPlainObject(entry) && typeof /** @type {Record<string, unknown>} */ (entry).message === 'string';
}

/**
 * Account one messages array: valid entries, retained (scanner-filter pass),
 * excluded and malformed — counted BEFORE normalization (C06/D02). Malformed
 * entries inside an enumerable array do NOT prevent enumeration.
 * @param {unknown[]} messages
 * @returns {{ raw: number; retained: number; excluded: number; malformed: number }}
 */
function accountMessages(messages) {
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  for (const entry of messages) {
    if (!isValidDiagnosticEntry(entry)) {
      malformed += 1;
      continue;
    }
    const identifier = phpstanIdentifier(/** @type {Record<string, any>} */ (entry));
    if (PHPSTAN_KEEP_RE.test(identifier)) retained += 1;
    else excluded += 1;
  }
  return { raw: messages.length, retained, excluded, malformed };
}

/**
 * Classic-shape accounting (D02): a `files` map is enumerable iff every file
 * value is a plain object with an array `messages`. Malformed entries inside
 * a valid messages array are counted, not fatal.
 * @param {Record<string, unknown>} files
 * @returns {{ enumerated: boolean; raw: number; retained: number; excluded: number; malformed: number }}
 */
function accountClassicFiles(files) {
  let raw = 0;
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  for (const value of Object.values(files)) {
    if (!isPlainObject(value) || !Array.isArray(/** @type {Record<string, unknown>} */ (value).messages)) {
      return { enumerated: false, raw: 0, retained: 0, excluded: 0, malformed: 0 };
    }
    const account = accountMessages(/** @type {unknown[]} */ (/** @type {Record<string, unknown>} */ (value).messages));
    raw += account.raw;
    retained += account.retained;
    excluded += account.excluded;
    malformed += account.malformed;
  }
  return { enumerated: true, raw, retained, excluded, malformed };
}

/**
 * 2.4 error_details accounting (D02): enumerable iff every value is an array
 * of diagnostic entries.
 * @param {Record<string, unknown>} details
 * @returns {{ enumerated: boolean; raw: number; retained: number; excluded: number; malformed: number }}
 */
function account24Details(details) {
  let raw = 0;
  let retained = 0;
  let excluded = 0;
  let malformed = 0;
  for (const value of Object.values(details)) {
    if (!Array.isArray(value)) {
      return { enumerated: false, raw: 0, retained: 0, excluded: 0, malformed: 0 };
    }
    const account = accountMessages(value);
    raw += account.raw;
    retained += account.retained;
    excluded += account.excluded;
    malformed += account.malformed;
  }
  return { enumerated: true, raw, retained, excluded, malformed };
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
 * @param {{ populationEnumerated: boolean; rawDiagnostics: number | null; reportedDiagnostics: number | null; malformedDiagnostics: number | null; toolErrors: number | null }} facts
 * @returns {{ completeness: 'complete' | 'partial' | 'unknown'; reason: string | null }}
 */
function resolveCompleteness(facts) {
  if (!facts.populationEnumerated || facts.rawDiagnostics === null) {
    return { completeness: 'unknown', reason: 'diagnostic population not fully enumerable' };
  }
  if (facts.reportedDiagnostics === null) {
    return { completeness: 'unknown', reason: 'no analyzer-reported count evidence' };
  }
  if ((facts.toolErrors ?? 0) > 0) {
    return {
      completeness: facts.rawDiagnostics > 0 ? 'partial' : 'unknown',
      reason: 'tool-level errors present — diagnostic completeness not established',
    };
  }
  if ((facts.malformedDiagnostics ?? 0) > 0) {
    return { completeness: 'partial', reason: 'malformed diagnostic entries present — structure invalid' };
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
