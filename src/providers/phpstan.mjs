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
  if (launcher !== null && launcher !== undefined) {
    if (launcher.path !== null && (typeof launcher.path !== 'string' || launcher.path.length === 0 || launcher.path.length > LAUNCHER_PATH_MAX)) {
      throw new TypeError(`launcher.path must be a bounded non-empty string or null (E01): ${String(launcher.path).slice(0, 40)}`);
    }
    if (!['path', 'project-local', 'declared', 'unknown', null].includes(launcher.provenance)) {
      throw new TypeError(`launcher.provenance out of domain (E01): ${String(launcher.provenance)}`);
    }
  }
  if (launcherVersionProbe !== null && launcherVersionProbe !== undefined) {
    if (launcherVersionProbe.version !== null && sanitizePhpstanVersion(launcherVersionProbe.version) !== launcherVersionProbe.version) {
      throw new TypeError(`launcherVersionProbe.version failed the bounded version contract (E01): ${String(launcherVersionProbe.version).slice(0, 40)}`);
    }
    if (!['ok', 'failed', 'skipped'].includes(launcherVersionProbe.status)) {
      throw new TypeError(`launcherVersionProbe.status out of domain (E01): ${String(launcherVersionProbe.status)}`);
    }
  }
  if (outputShape !== null && outputShape !== undefined) {
    if (!['classic-2.3', '2.4-json', 'unknown'].includes(outputShape.family)) {
      throw new TypeError(`outputShape.family out of domain (E01): ${String(outputShape.family)}`);
    }
    if (outputShape.discriminator !== null && !DISCRIMINATOR_LABELS.has(outputShape.discriminator)) {
      throw new TypeError(`outputShape.discriminator is not a controlled label (E01): ${String(outputShape.discriminator).slice(0, 40)}`);
    }
  }
  if (executedIdentity !== null && executedIdentity !== undefined) {
    if (executedIdentity.version !== null && sanitizePhpstanVersion(executedIdentity.version) !== executedIdentity.version) {
      throw new TypeError(`executedIdentity.version failed the bounded version contract (E01): ${String(executedIdentity.version).slice(0, 40)}`);
    }
    if (!['path', 'project-local', 'declared', 'unknown', null].includes(executedIdentity.provenance)) {
      throw new TypeError(`executedIdentity.provenance out of domain (E01): ${String(executedIdentity.provenance)}`);
    }
    if (typeof executedIdentity.unresolved?.version !== 'boolean' || typeof executedIdentity.unresolved?.provenance !== 'boolean') {
      throw new TypeError('executedIdentity.unresolved must carry boolean version/provenance flags (E01)');
    }
  }
  if (!Array.isArray(attempts) || attempts.length < 1 || attempts.length > 2) {
    throw new TypeError('executionEvidence.attempts must contain 1 or 2 attempts (E02)');
  }
  // E02: attempt ids unique, ordered and contiguous from 1.
  for (let i = 0; i < attempts.length; i += 1) {
    const attempt = attempts[i];
    if (attempt.attempt !== i + 1) {
      throw new TypeError(`attempt ids must be unique, ordered and contiguous from 1 (E02): got ${attempt.attempt} at index ${i}`);
    }
    if (!['classic-2.3', '2.4-json', 'unknown'].includes(attempt.shapeFamily)) {
      throw new TypeError(`attempt ${attempt.attempt} shapeFamily out of domain (E01): ${String(attempt.shapeFamily)}`);
    }
    if (!['ok', 'tool-error', 'analyzer-failure'].includes(attempt.executionStatus)) {
      throw new TypeError(`attempt ${attempt.attempt} executionStatus out of domain (E01): ${String(attempt.executionStatus)}`);
    }
    if (!['ok', 'timeout', 'incomplete-capture', 'buffer-exhausted', 'spawn-failed'].includes(attempt.captureIntegrity)) {
      throw new TypeError(`attempt ${attempt.attempt} captureIntegrity out of domain (E01): ${String(attempt.captureIntegrity)}`);
    }
    if (!['complete', 'partial', 'truncated', 'unknown'].includes(attempt.completeness)) {
      throw new TypeError(`attempt ${attempt.attempt} completeness out of domain (E01): ${String(attempt.completeness)}`);
    }
    // E02: a failed capture or incompatible execution status can never
    // establish complete retrieval — enforced at construction, not only in
    // the parsing layer.
    if (attempt.completeness === 'complete' && (attempt.captureIntegrity !== 'ok' || attempt.executionStatus === 'analyzer-failure')) {
      throw new TypeError(
        `attempt ${attempt.attempt}: a failed capture or analyzer failure cannot carry complete retrieval (E02)`,
      );
    }
    if (attempt.exitStatus !== null && (!Number.isInteger(attempt.exitStatus) || attempt.exitStatus < 0)) {
      throw new TypeError(`attempt ${attempt.attempt} exitStatus must be a non-negative integer or null (E01): ${String(attempt.exitStatus)}`);
    }
    if (attempt.signal !== null && !/^SIG[A-Z0-9]+$/.test(attempt.signal)) {
      throw new TypeError(`attempt ${attempt.attempt} signal must be a controlled signal label or null (E01): ${String(attempt.signal)}`);
    }
    if (attempt.budgetMs !== null && (!Number.isInteger(attempt.budgetMs) || attempt.budgetMs < 0)) {
      throw new TypeError(`attempt ${attempt.attempt} budgetMs must be a non-negative integer or null (E01): ${String(attempt.budgetMs)}`);
    }
  }
  const reasons = ['initial-retained', 'retry-accepted', 'retry-rejected', 'retry-not-eligible', 'no-valid-evidence'];
  if (!reasons.includes(populationSelection.reason)) {
    throw new TypeError(`populationSelection.reason out of domain (E03): ${String(populationSelection.reason)}`);
  }
  if (populationSelection.attempt === null && populationSelection.reason !== 'no-valid-evidence') {
    throw new TypeError('populationSelection.attempt may be null only with reason no-valid-evidence (E03)');
  }
  if (populationSelection.attempt !== null && !attempts.some((a) => a.attempt === populationSelection.attempt)) {
    throw new TypeError('populationSelection.attempt must reference an existing attempt (E03)');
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
 * D-B02). IN-MEMORY conclusion — never persisted inside the evidence record.
 * Launcher attributes populate the triple ONLY when the launcher is
 * established as the executed analyzer (`provenance === 'path'`); an
 * unresolved identity yields null/unknown, never launcher attributes.
 * @param {ExecutionEvidence} evidence
 * @returns {EffectiveIdentity}
 */
export function deriveEffectiveIdentity(evidence) {
  const executed = evidence.executedIdentity;
  const launcher = evidence.launcher;
  if (executed && executed.provenance === 'path' && executed.unresolved.version === false && executed.unresolved.provenance === false) {
    return {
      binary: launcher?.path ?? null,
      version: executed.version ?? (launcher?.path ? evidence.launcherVersionProbe?.version ?? null : null),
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

    // C4-07 delegation signal: a project-local phpstan MAY be delegated to —
    // its mere existence does not establish delegation, but it makes the
    // executed identity UNVERIFIABLE from launcher evidence alone.
    const projectLocalPhpstan = projectLocalPhpstanExists(appRoot);

    const excludes = (config.exclude ?? []).map((entry) => String(entry));
    const neon = writeNeon(ctx, includes, appRoot, plan.analysisPaths, excludes);
    /** @type {string[]} */
    const args = ['analyse', '-c', neon, '--no-progress', '--no-ansi', '--error-format=json'];
    if (autoloadFile) args.push('--autoload-file', autoloadFile);
    try {
      // --- Attempt 1 under the full cumulative budget (B01). ---
      const first = await runPhpstanAttempt({ args, appRoot, budgetMs: PHPSTAN_TIMEOUT_MS, repoRoot: ctx.repoRoot });
      const parsed1 = first.parsed;
      /** @type {ExecutionAttemptEvidence[]} */
      const attempts = [attemptRecord(1, first, parsed1, PHPSTAN_TIMEOUT_MS)];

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
        failureReason = `phpstan capture failed (${first.captureIntegrity}): ${first.error}`;
        ctx.log(`  ${failureReason}`);
      } else if (parsed1.truncated) {
        // Bounded -v retry, strict cumulative budget (B01/D-B01).
        const retryPlan = planPhpstanRetry(first.elapsedMs, PHPSTAN_TIMEOUT_MS, PHPSTAN_RETRY_MIN_BUDGET_MS);
        if (!retryPlan.retry) {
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
          attempts.push(attemptRecord(2, second, second.parsed, retryPlan.remainingMs));
          const authority = replacementAuthority(parsed1, second);
          const parsed2 = second.parsed;
          if (authority.ok && parsed2) {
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
      } else if (parsed1.ok && !parsed1.toolError) {
        findings = parsed1.findings;
        populationSelection = { attempt: 1, reason: 'initial-retained' };
        if (plan.limitations.length > 0) declaredStatus = 'partially-completed';
      } else if (parsed1.toolError && parsed1.findings.length > 0) {
        findings = parsed1.findings;
        declaredStatus = 'partially-completed';
        populationSelection = { attempt: 1, reason: 'initial-retained' };
        limitations.push(`${parsed1.reason} (exit ${first.status ?? 'n/a'})`);
      } else {
        declaredStatus = 'failed';
        failureReason = `${parsed1.reason} (exit ${first.status ?? 'n/a'})`;
        ctx.log(`  ${failureReason}`);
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
      const executedIdentity = computeExecutedIdentity(launcher, launcherVersionProbe, selectedShape, projectLocalPhpstan);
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
 * C4-07: whether a project-local phpstan exists that the launcher MAY
 * delegate to. Existence is a delegation SIGNAL, never proof.
 * @param {string} appRoot
 * @returns {boolean}
 */
function projectLocalPhpstanExists(appRoot) {
  return (
    existsSync(join(appRoot, 'vendor', 'bin', 'phpstan')) ||
    existsSync(join(appRoot, 'vendor', 'phpstan', 'phpstan', 'phpstan.phar'))
  );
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
 * Compute the executed-identity EVIDENCE (B02). The launcher is established
 * as the executed analyzer only when there is no project-local delegation
 * signal, the probe succeeded and the probe version family is consistent with
 * the analysis output-shape family. Everything else stays unknown — launcher
 * attributes never stand in for unresolved executed identity.
 * @param {import('../assessment.mjs').LauncherEvidence | null} launcher
 * @param {import('../assessment.mjs').LauncherVersionProbeEvidence | null} probe
 * @param {import('../assessment.mjs').OutputShapeEvidence | null} shape
 * @param {boolean} projectLocalPhpstan
 * @returns {import('../assessment.mjs').ExecutedIdentityEvidence}
 */
export function computeExecutedIdentity(launcher, probe, shape, projectLocalPhpstan) {
  if (
    launcher &&
    !projectLocalPhpstan &&
    probe &&
    probe.status === 'ok' &&
    probe.version !== null &&
    shape &&
    shape.family !== 'unknown' &&
    versionFamily(probe.version) === shapeFamilyKey(shape.family)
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

/**
 * @param {string} version
 * @returns {'2.4' | '2.3'}
 */
function versionFamily(version) {
  return version.startsWith('2.4') ? '2.4' : '2.3';
}

/**
 * @param {PhpstanShapeFamily} family
 * @returns {'2.4' | '2.3' | null}
 */
function shapeFamilyKey(family) {
  if (family === '2.4-json') return '2.4';
  if (family === 'classic-2.3') return '2.3';
  return null;
}

/**
 * One bounded execution attempt (E01): only typed/enum fields.
 * @param {1 | 2} attempt
 * @param {Awaited<ReturnType<typeof runPhpstanAttempt>>} outcome
 * @param {ReturnType<typeof parsePhpstanRun> | null} parsed
 * @param {number} budgetMs
 * @returns {ExecutionAttemptEvidence}
 */
function attemptRecord(attempt, outcome, parsed, budgetMs) {
  const executionStatus = outcome.outcome === 'captured' ? (parsed?.toolError ? 'tool-error' : 'ok') : 'analyzer-failure';
  return {
    attempt,
    shapeFamily: parsed?.shapeFamily ?? 'unknown',
    executionStatus,
    captureIntegrity: outcome.outcome === 'captured' ? 'ok' : outcome.captureIntegrity,
    completeness: parsed?.completeness ?? 'unknown',
    exitStatus: outcome.status,
    signal: outcome.signal,
    budgetMs,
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
 * B05 replacement authority: the retry may replace the original population
 * only when all five conditions hold. Recognized JSON and reconciled counts
 * never override execution-integrity failures.
 * @param {ReturnType<typeof parsePhpstanRun>} first
 * @param {Awaited<ReturnType<typeof runPhpstanAttempt>>} second
 * @returns {{ ok: boolean; reason: string }}
 */
export function replacementAuthority(first, second) {
  if (second.outcome !== 'captured') {
    return { ok: false, reason: `retry capture failed (${second.captureIntegrity})` };
  }
  const parsed2 = second.parsed;
  if (!parsed2) {
    return { ok: false, reason: 'retry produced no parsed output' };
  }
  if (!parsed2.ok || parsed2.toolError) {
    return {
      ok: false,
      reason: parsed2.toolError ? 'retry output is a tool-level failure' : `retry output not recognized (${parsed2.reason})`,
    };
  }
  // Acceptable execution status under the supported contract: exit 0/1 with
  // recognized output. A signal-terminated retry (status null) is rejected.
  if (!(second.status === 0 || second.status === 1)) {
    return { ok: false, reason: `retry exit status ${String(second.status)} is not acceptable under the PHPStan contract` };
  }
  // Positive completeness (recognized output + raw-layer reconciliation).
  if (parsed2.completeness !== 'complete') {
    return {
      ok: false,
      reason: `retry completeness is '${parsed2.completeness}'${parsed2.completenessReason ? ` (${parsed2.completenessReason})` : ''}`,
    };
  }
  // Condition 1 (compatible scope/context) holds by construction: identical
  // neon/config/appRoot — only `-v` differs.
  if (parsed2.shapeFamily !== first.shapeFamily) {
    return { ok: false, reason: `retry output shape family changed (${first.shapeFamily} → ${parsed2.shapeFamily})` };
  }
  return { ok: true, reason: '' };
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
 * bounded execution evidence (WP1-B/B04): output-shape family + controlled
 * discriminator, raw-diagnostic accounting (BEFORE scanner filtering),
 * analyzer-reported count anchors, malformed-entry accounting, truncation
 * detection and the format-specific completeness conclusion.
 *
 * Two output shapes are accepted (phpstan 2.4 changed the JSON contract for
 * failed runs — a repo that pins its own phpstan version delegates the run to
 * its local phar, so BOTH may appear in one campaign):
 *
 *   2.3 classic: `{"totals":{...},"files":{"<abs>":{"messages":[...]}},"errors":[]}`
 *   2.4 failed:  `{"tool":"phpstan","result":"failed","errors":N,
 *                 "error_details":{"<abs>":[{line,message,identifier,...}]}}`
 *
 * Completeness (B04): `complete` requires recognized structure, no malformed
 * entries, an analyzer-reported count anchor AND equality between the
 * reported count and the RAW parsed diagnostic population. Absence of a
 * truncation marker is never positive evidence; count equality alone is
 * insufficient when structure or execution integrity is invalid.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {{ ok: boolean; toolError: boolean; findings: Finding[]; reason: string;
 *   shapeFamily: PhpstanShapeFamily; discriminator: string | null;
 *   truncated: boolean | null; hint: string | null;
 *   rawDiagnostics: number | null; reportedErrors: number | null; malformedEntries: number;
 *   completeness: 'complete' | 'partial' | 'truncated' | 'unknown'; completenessReason: string | null }}
 */
export function parsePhpstanRun(stdout, repoRoot) {
  /** @type {{ ok: boolean; toolError: boolean; findings: Finding[]; reason: string;
   *   shapeFamily: PhpstanShapeFamily; discriminator: string | null;
   *   truncated: boolean | null; hint: string | null;
   *   rawDiagnostics: number | null; reportedErrors: number | null; malformedEntries: number;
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
    rawDiagnostics: null,
    reportedErrors: null,
    malformedEntries: 0,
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

  const reported = Number.isFinite(parsed?.errors) ? Number(parsed.errors) : null;

  /** @type {Record<string, Record<string, any>> | undefined} */
  let files = parsed?.files;
  if (files && typeof files === 'object') {
    // Classic shape (phpstan 2.3, empirically verified): success is
    // `{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}`
    // (exit 0); diagnostic runs carry the file map and EXIT 1 — the top-level
    // `errors` array stays empty. A NON-EMPTY top-level `errors` array is a
    // tool-level/internal error (config, internal analysis error) — per-file
    // evidence is preserved but the run is NOT a clean completion.
    base.shapeFamily = 'classic-2.3';
    base.discriminator = 'files-map';
    base.rawDiagnostics = rawClassicCount(files, base);
    base.reportedErrors = Number.isFinite(parsed?.totals?.file_errors) ? Number(parsed.totals.file_errors) : null;
    const topErrors = Array.isArray(parsed?.errors) ? parsed.errors : [];
    if (topErrors.length > 0) {
      base.toolError = true;
      base.findings = findingsFromFiles(files, repoRoot);
      base.reason = `phpstan reported non-file errors: ${String(topErrors[0]).slice(0, 160)}`;
      base.completeness = 'unknown';
      base.completenessReason = 'tool-level errors present — diagnostic completeness not established';
      return base;
    }
    base.ok = true;
    base.findings = findingsFromFiles(files, repoRoot);
    const completeness = resolveCompleteness(base, 'classic totals.file_errors reconciliation');
    base.completeness = completeness.completeness;
    base.completenessReason = completeness.reason;
    return base;
  }

  // phpstan 2.4 shape (empirically verified with the pinned 2.4.0 phar):
  // success = `{"tool":"phpstan","result":"passed","errors":0}` (exit 0);
  // diagnostic runs = `result: "failed"` WITH `error_details` (exit 1);
  // `result: "failed"` WITHOUT `error_details` = tool-level failure.
  const details = parsed?.error_details;
  if (details && typeof details === 'object') {
    base.shapeFamily = '2.4-json';
    base.discriminator = 'error-details-field';
    base.truncated = parsed?.truncated === true;
    base.hint = typeof parsed?.hint === 'string' ? String(parsed.hint).slice(0, 160) : null;
    files = {};
    for (const [absPath, entries] of Object.entries(details)) {
      if (!Array.isArray(entries)) {
        base.malformedEntries += 1;
        continue;
      }
      files[absPath] = {
        errors: entries.length,
        messages: entries.map((entry) => ({
          message: String(entry?.message ?? ''),
          line: Number.isFinite(entry?.line) ? entry.line : null,
          identifier: String(entry?.identifier ?? ''),
          ignorable: Boolean(entry?.ignorable),
        })),
      };
    }
    base.rawDiagnostics = rawClassicCount(files, base);
    base.reportedErrors = reported;
    base.ok = true;
    base.findings = findingsFromFiles(files, repoRoot);
    if (base.truncated) {
      base.completeness = 'truncated';
      base.completenessReason = `phpstan truncated its output${base.hint ? ` (hint: ${base.hint})` : ''}`;
    } else {
      const completeness = resolveCompleteness(base, '2.4 errors-count reconciliation');
      base.completeness = completeness.completeness;
      base.completenessReason = completeness.reason;
    }
    return base;
  }
  if (parsed && typeof parsed === 'object' && 'result' in parsed) {
    base.shapeFamily = '2.4-json';
    if (parsed.result === 'passed') {
      base.discriminator = 'result-passed';
      base.ok = true;
      base.rawDiagnostics = 0;
      base.reportedErrors = reported ?? 0;
      base.completeness = 'complete';
      base.completenessReason = 'zero-diagnostic valid output (result passed)';
      return base;
    }
    if (parsed.result === 'failed') {
      base.discriminator = 'result-failed-no-details';
      base.toolError = true;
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
 * Count the RAW diagnostic population (pre-filter, B04) and malformed
 * entries for a `files` map.
 * @param {Record<string, Record<string, any>>} files
 * @param {{ malformedEntries: number }} out
 * @returns {number} raw diagnostic count.
 */
function rawClassicCount(files, out) {
  let raw = 0;
  for (const file of Object.values(files)) {
    const messages = file?.messages;
    if (!Array.isArray(messages)) {
      out.malformedEntries += 1;
      continue;
    }
    for (const msg of messages) {
      if (msg && typeof msg === 'object') raw += 1;
      else out.malformedEntries += 1;
    }
  }
  return raw;
}

/**
 * B04 completeness conclusion: recognized structure + no malformed entries +
 * a reported count anchor + equality with the RAW population. Marker absence
 * is never evidence; equality alone is insufficient (structure/integrity
 * already validated by the caller's shape handling).
 * @param {{ rawDiagnostics: number | null; reportedErrors: number | null; malformedEntries: number }} facts
 * @param {string} anchorDescription
 * @returns {{ completeness: 'complete' | 'partial' | 'unknown'; reason: string | null }}
 */
function resolveCompleteness(facts, anchorDescription) {
  if (facts.rawDiagnostics === null) {
    return { completeness: 'unknown', reason: 'no raw diagnostic population evidence' };
  }
  if (facts.malformedEntries > 0) {
    return { completeness: 'partial', reason: `${facts.malformedEntries} malformed diagnostic entries — structure invalid` };
  }
  if (facts.reportedErrors === null) {
    return { completeness: 'unknown', reason: `no analyzer-reported count evidence (${anchorDescription})` };
  }
  if (facts.reportedErrors !== facts.rawDiagnostics) {
    return {
      completeness: 'partial',
      reason: `count mismatch — analyzer reported ${facts.reportedErrors}, raw parsed population is ${facts.rawDiagnostics}`,
    };
  }
  return { completeness: 'complete', reason: `${anchorDescription} reconciled (${facts.rawDiagnostics} diagnostics)` };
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
