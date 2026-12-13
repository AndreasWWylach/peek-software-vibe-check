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
import { commandAvailable, runCommandCapture } from '../proc.mjs';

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
      collectComposerApps(abs, out);
    } else if (entry.isFile() && entry.name === 'composer.json') {
      out.add(dir);
    }
  }
}

/**
 * Discover Composer application roots within the effective scan scope.
 *
 * The repository root (when it holds a `composer.json`) plus every directory
 * under a scan target that holds one. Deterministic order: shallowest first,
 * then lexicographic — the root app is always the first candidate.
 *
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {string[]} absolute application roots.
 */
export function discoverComposerApps(repoRoot, targets) {
  /** @type {Set<string>} */
  const roots = new Set();
  if (existsSync(join(repoRoot, 'composer.json'))) roots.add(repoRoot);
  for (const target of targets) {
    collectComposerApps(target, roots);
  }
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
 * root (+ optional limitations for apps it could not cover).
 *
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {{ action: 'run'; appRoot: string; limitations: string[] }
 *   | { action: 'skip'; status: 'not-applicable' | 'missing-prerequisite' | 'unsupported'; reason: string }}
 */
export function planPhpstanRun(repoRoot, targets) {
  const apps = discoverComposerApps(repoRoot, targets);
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

  /** @type {string[]} */
  const limitations = [];
  if (withoutAutoload.length > 0) {
    limitations.push(
      `Composer application(s) without installed dependencies were not analyzed: ${withoutAutoload.join(', ')}.`,
    );
  }
  return { action: 'run', appRoot: withAutoload[0], limitations };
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

    const neon = writeNeon(ctx, includes, appRoot);
    /** @type {string[]} */
    const args = ['analyse', '-c', neon, '--no-progress', '--no-ansi', '--error-format=json'];
    if (autoloadFile) args.push('--autoload-file', autoloadFile);
    try {
      const { stdout } = runCommandCapture('phpstan', args, { cwd: appRoot });
      const findings = parsePhpstanJson(stdout, ctx.repoRoot);
      if (plan.limitations.length > 0) {
        return {
          findings,
          status: 'partially-completed',
          limitations: plan.limitations,
        };
      }
      return findings;
    } finally {
      rmSync(dirname(neon), { recursive: true, force: true });
    }
  },
};

/**
 * Generate a minimal phpstan neon in the OS temp dir (absolute paths only).
 * @param {RunContext} ctx
 * @param {string[]} includes — absolute `extension.neon`/`rules.neon` paths for vendored extensions.
 * @param {string} appRoot — resolved Composer application root (vendor context).
 * @returns {string} absolute path to the generated `.neon` file.
 */
function writeNeon(ctx, includes, appRoot) {
  const existing = ctx.targets.filter((target) => existsSync(target));
  const scanDir = mkdtempSync(join(tmpdir(), 'vibe-check-phpstan-'));

  /** @type {string[]} */
  const lines = ['parameters:', '    level: 5', '    paths:'];
  for (const target of existing) lines.push(`        - ${target}`);
  lines.push(`    tmpDir: ${join(scanDir, 'cache')}`);
  lines.push('    reportUnmatchedIgnoredErrors: false');

  // Pimcore ships a stub for its dynamic constants — required for precision.
  if (ctx.stack?.pimcore) {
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
 * @returns {Finding[]}
 */
export function parsePhpstanJson(stdout, repoRoot) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  /** @type {Record<string, Record<string, any>> | undefined} */
  let files = parsed?.files;
  if (!files || typeof files !== 'object') {
    // phpstan 2.4 failed-run shape: convert error_details entries to the
    // classic `files.<path>.messages` structure.
    const details = parsed?.error_details;
    if (!details || typeof details !== 'object') return [];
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
  }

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
