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
import { commandAvailable, PHPSTAN_TIMEOUT_MS, runCommandCapture } from '../proc.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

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

    const excludes = (config.exclude ?? []).map((entry) => String(entry));
    const neon = writeNeon(ctx, includes, appRoot, plan.analysisPaths, excludes);
    /** @type {string[]} */
    const args = ['analyse', '-c', neon, '--no-progress', '--no-ansi', '--error-format=json'];
    if (autoloadFile) args.push('--autoload-file', autoloadFile);
    try {
      // D-WP1-2: 300 s per-invocation ceiling; WP1-B enforces the cumulative
      // budget across the truncation-retry attempts.
      const { status, stdout } = await runCommandCapture('phpstan', args, { cwd: appRoot, timeoutMs: PHPSTAN_TIMEOUT_MS });
      // I-02a: recognized output structure is NOT equivalent to a completed
      // analysis. Tool-level errors (non-file errors in the classic shape,
      // `result: failed` without diagnostics in 2.4) keep their per-file
      // evidence but must not be recorded as a clean zero-finding success.
      const parsed = parsePhpstanRun(stdout, ctx.repoRoot);
      if (!parsed.ok) {
        if (parsed.toolError && parsed.findings.length > 0) {
          return {
            findings: parsed.findings,
            status: 'partially-completed',
            limitations: [
              ...plan.limitations,
              `${parsed.reason} (exit ${status})`,
            ],
          };
        }
        const reason = `${parsed.reason} (exit ${status})`;
        ctx.log(`  ${reason}`);
        return {
          findings: [],
          status: 'failed',
          reason,
        };
      }
      if (plan.limitations.length > 0) {
        return {
          findings: parsed.findings,
          status: 'partially-completed',
          limitations: plan.limitations,
        };
      }
      return parsed.findings;
    } finally {
      rmSync(dirname(neon), { recursive: true, force: true });
    }
  },
};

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
 * Parse `phpstan --error-format=json` into QA advisory findings.
 *
 * Two output shapes are accepted (phpstan 2.4 changed the JSON contract for
 * failed runs — a repo that pins its own phpstan version delegates the run to
 * its local phar, so BOTH may appear in one campaign):
 *
 *   2.3 classic: `{"totals":{...},"files":{"<abs>":{"messages":[...]}},"errors":[]}`
 *   2.4 failed:  `{"tool":"phpstan","result":"failed","errors":N,
 *                 "error_details":{"<abs>":[{line,message,identifier,...}]}}`
 *
 * A parser that only knew the 2.3 shape would silently return ZERO findings
 * on 2.4-failed runs — the exact silent-zero class the execution telemetry
 * contract forbids.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {{ ok: boolean; toolError: boolean; findings: Finding[]; reason: string }}
 */
export function parsePhpstanRun(stdout, repoRoot) {
  const text = String(stdout ?? '');
  if (text.trim().length === 0) {
    return {
      ok: false,
      toolError: false,
      findings: [],
      reason: 'empty phpstan output',
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      ok: false,
      toolError: false,
      findings: [],
      reason: 'unrecognized phpstan output (not valid JSON)',
    };
  }

  /** @type {Record<string, Record<string, any>> | undefined} */
  let files = parsed?.files;
  if (files && typeof files === 'object') {
    // Classic shape (phpstan 2.3, empirically verified): success is
    // `{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}`
    // (exit 0); diagnostic runs carry the file map and EXIT 1 — the top-level
    // `errors` array stays empty. A NON-EMPTY top-level `errors` array is a
    // tool-level/internal error (config, internal analysis error) — per-file
    // evidence is preserved but the run is NOT a clean completion.
    const topErrors = Array.isArray(parsed?.errors) ? parsed.errors : [];
    if (topErrors.length > 0) {
      return {
        ok: false,
        toolError: true,
        findings: findingsFromFiles(files, repoRoot),
        reason: `phpstan reported non-file errors: ${String(topErrors[0]).slice(0, 160)}`,
      };
    }
    return { ok: true, toolError: false, findings: findingsFromFiles(files, repoRoot), reason: '' };
  }

  // phpstan 2.4 shape (empirically verified with the pinned 2.4.0 phar):
  // success = `{"tool":"phpstan","result":"passed","errors":0}` (exit 0);
  // diagnostic runs = `result: "failed"` WITH `error_details` (exit 1);
  // `result: "failed"` WITHOUT `error_details` = tool-level failure.
  const details = parsed?.error_details;
  if (details && typeof details === 'object') {
    files = {};
    for (const [absPath, entries] of Object.entries(details)) {
      if (!Array.isArray(entries)) continue;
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
    return { ok: true, toolError: false, findings: findingsFromFiles(files, repoRoot), reason: '' };
  }
  if (parsed && typeof parsed === 'object' && 'result' in parsed) {
    if (parsed.result === 'passed') {
      return { ok: true, toolError: false, findings: [], reason: '' };
    }
    if (parsed.result === 'failed') {
      return {
        ok: false,
        toolError: true,
        findings: [],
        reason: 'phpstan reported a failed run without per-file diagnostics',
      };
    }
    return {
      ok: false,
      toolError: false,
      findings: [],
      reason: `unrecognized phpstan result value: ${String(parsed.result).slice(0, 80)}`,
    };
  }

  return {
    ok: false,
    toolError: false,
    findings: [],
    reason: 'unrecognized phpstan output structure',
  };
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
