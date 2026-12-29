// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview CSRF protection provider — LastMile "Hardener" framework.
 *
 * Cross-site request forgery only applies to apps authenticated by COOKIES —
 * bearer-token apps (JWT in Authorization headers) are immune by default. So
 * the check has two gates:
 *
 *   1. Cookie-based auth must be DETECTED (session libraries, next-auth,
 *      Supabase SSR, PHP `session_start`). Token-only apps stay silent.
 *   2. CSRF protection evidence must be ABSENT — token middleware/libraries
 *      (csurf, lusca, Flask-WTF, Symfony/Laravel built-ins), token handling in
 *      code (`csrfToken`, `X-CSRF-Token`, …), or a `SameSite=Lax|Strict`
 *      cookie attribute, which neutralizes classic CSRF.
 *
 * Absence of evidence is a signal, not a proof — protection may live at a
 * gateway, or every state-changing route may be token-checked elsewhere. So
 * the finding is an **advisory** (reported, not scored), worded accordingly.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { IGNORED_DIRS } from '../ignore.mjs';
import { pyprojectPackageNames } from '../stack.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */

/** npm deps that imply cookie/session-based authentication. */
const NPM_COOKIE_AUTH = new Set([
  'express-session',
  'cookie-session',
  'iron-session',
  '@fastify/session',
  'fastify-session',
  'next-auth',
  '@supabase/ssr',
  '@supabase/auth-helpers-nextjs',
]);

/** npm deps that implement CSRF protection (token middleware/generators). */
const NPM_CSRF_DEPS = new Set([
  'csurf',
  'lusca',
  'csrf',
  'tiny-csrf',
  'next-csrf',
  'edge-csrf',
  '@edge-csrf/nextjs',
  '@fastify/csrf-protection',
  'fastify-csrf-protect',
]);

/** Python packages: cookie/session auth (django is its own case — see below). */
const PY_COOKIE_AUTH = new Set(['flask', 'flask-login']);

/** Python packages: CSRF protection. */
const PY_CSRF_DEPS = new Set(['flask-wtf', 'django']);

/** composer packages: CSRF protection is built in (forms/session tokens). */
const COMPOSER_CSRF_BUILTIN = new Set([
  'symfony/security-csrf',
  'laravel/framework',
  // Framework bundles ship the CSRF token infrastructure by default
  // (Symfony forms generate tokens unless explicitly disabled).
  'symfony/framework-bundle',
  'pimcore/pimcore',
]);

/** Source file extensions whose text is scanned for CSRF evidence. */
const CODE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.php']);

/**
 * Evidence of CSRF protection or SameSite mitigation in application code.
 * `sameSite`/`SameSite` anywhere is accepted: Strict/Lax neutralize classic
 * CSRF, and `none` is only valid WITH the attribute being set explicitly
 * (cookie libs default to Lax when the option is absent).
 */
const CSRF_EVIDENCE_RE =
  /\bcsrfToken\b|\b_csrf\b|X-CSRF-Token|CSRFProtect|flask_wtf|\bcsrf_protect\b|generate_csrf|\bcsrf_token\b|verifyCsrf|checkCsrf|SameSite|sameSite/;

/** PHP cookie sessions start here — a strong cookie-auth signal. */
const PHP_SESSION_RE = /\bsession_start\s*\(/;

/**
 * PHP session-scan bound in UTF-16 code units (`String.prototype.slice`
 * semantics — NOT a byte limit). C6-F04: exceedance is disclosed.
 */
const PHP_SESSION_BOUND = 40000;

/**
 * Per-file CSRF-evidence scan bound in UTF-16 code units (`String.prototype.slice`
 * semantics — NOT a byte limit). C6-F04: exceedance is disclosed.
 */
const CSRF_EVIDENCE_BOUND = 200000;

/** @type {Provider} */
export const csrfProvider = {
  id: 'csrf',
  name: 'CSRF protection',
  available: () => Promise.resolve(true),
  applicable: () => true,
  async run(_config, ctx) {
    /** @type {string[]} */
    const discoveryFailures = [];
    const files = collectAll(ctx.repoRoot, ctx.targets, discoveryFailures);
    const discoveryIncomplete = discoveryFailures.length > 0;
    const discoveryLimitations = discoveryFailures.map((f) => `directory ${f} could not be listed — its inputs were not inspected`);
    if (files.length === 0) {
      ctx.log('  no readable inputs — nothing to scan');
      if (discoveryIncomplete) {
        // I3-F01 (C7-INV-01): zero ENUMERATED inputs mean nothing was
        // inspected — no observation basis exists, so the established
        // no-usable-evidence non-success ('failed') applies, never a
        // partially-completed observation claim.
        return {
          findings: [],
          status: 'failed',
          reason: 'discovery incomplete — inputs could not be enumerated; no inspection performed (no observation basis)',
          limitations: discoveryLimitations,
        };
      }
      // C6A-R03: no inspection population was measured — counts stay unknown.
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no readable inputs found — nothing to inspect',
      };
    }

    const auth = detectCookieAuth(ctx.repoRoot, files);
    if (auth.kind === 'none') {
      if (auth.incomplete || discoveryIncomplete) {
        if (discoveryIncomplete && !auth.incomplete) {
          if (auth.eligible === 0) {
            // I3-F01: incomplete discovery over a population with NO
            // enumerated authentication inputs — nothing usable was
            // inspected, so the established no-usable-evidence non-success
            // ('failed') applies, never a partially-completed claim.
            return {
              findings: [],
              status: 'failed',
              reason: 'discovery incomplete — no cookie-authentication inputs were inspected; absence not established (no observation basis)',
              limitations: [...auth.limitations, ...discoveryLimitations],
            };
          }
          // I3-03 / C7-INV-01: incomplete DISCOVERY withholds the clean
          // non-applicability conclusion — cookie-auth inputs may exist
          // beyond the enumerated population; enumerated authentication
          // inputs WERE inspected (usable evidence).
          return {
            findings: [],
            status: 'partially-completed',
            reason: 'cookie-based-authentication absence not established — discovery incomplete',
            limitations: [...auth.limitations, ...discoveryLimitations],
          };
        }
        // C6-F04: cookie-auth absence is NOT established while auth evidence
        // could not be fully read or lies beyond an inspection bound — never
        // a typed non-applicability.
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'cookie-based-authentication absence not established — auth evidence inspection incomplete',
          limitations: [...auth.limitations, ...discoveryLimitations],
        };
      }
      // Stage 2C (C02/S2A-Q04): a Go application context is recognized (Go
      // module) but cookie-authentication applicability is NOT established
      // from Go presence alone (no inference from framework recognition,
      // cookie syntax or dependencies), and CSRF inspection is not supported
      // for Go stacks. Typed 'unsupported' — distinguishable from positive
      // non-applicability, establishes NO observation basis, never fabricates
      // usable partial evidence.
      if (ctx.stack?.['go'] === true) {
        return {
          findings: [],
          status: 'unsupported',
          reason: 'Go application context recognized — cookie-based-authentication applicability is not established and CSRF inspection is not supported for Go stacks; absence not established',
          limitations: ['Go application context recognized (Go module); cookie-based-authentication applicability is not established and CSRF inspection is not supported for Go stacks — CSRF absence not established'],
        };
      }
      ctx.log('  no cookie-based auth detected — CSRF not applicable');
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no cookie-based authentication detected — CSRF not applicable',
      };
    }
    // S2C-F01: a recognized Go context alongside supported authentication is
    // DISCLOSED — supported authentication evidence does not cover the Go
    // portion; no Go cookie-auth inference from the Go marker alone.
    const goContext = ctx.stack?.['go'] === true;
    const goLimitation = 'Go application context recognized (Go module); Go-side cookie-based-authentication applicability is not established and CSRF inspection is not supported for Go stacks — supported authentication evidence does not cover the Go portion';
    if (auth.kind === 'builtin-protected') {
      ctx.log(`  CSRF built in (${auth.label}) — nothing to flag`);
      // I3-F01: positive evidence never erases discovery limitations — an
      // unlistable portion keeps the outcome partial and is disclosed.
      const builtinLimitations = [
        `CSRF protection built in (${auth.label}) — nothing to flag`,
        ...auth.limitations,
        ...discoveryLimitations,
        ...(goContext ? [goLimitation] : []),
      ];
      if (auth.incomplete || goContext || discoveryIncomplete) {
        return {
          findings: [],
          status: 'partially-completed',
          reason: auth.incomplete
            ? 'built-in CSRF protection retained; authentication evidence inspection incomplete (disclosed)'
            : discoveryIncomplete
              ? 'built-in CSRF protection retained; discovery incomplete (disclosed)'
              : 'built-in CSRF protection retained; Go inspection unsupported (disclosed)',
          limitations: builtinLimitations,
        };
      }
      return { findings: [], limitations: [`CSRF protection built in (${auth.label}) — nothing to flag`] };
    }

    const evidence = findCsrfEvidence(ctx.repoRoot, files);
    ctx.log(`  cookie auth: ${auth.label}; CSRF evidence: ${evidence.found ? 'yes' : 'no'}`);

    // C6A-R02: auth-phase and evidence-phase failures are both retained —
    // positive evidence never erases an observed failure. S2C-F01: the Go
    // limitation is disclosed alongside usable supported evidence.
    const merged = [
      ...auth.limitations,
      ...evidence.limitations,
      ...discoveryLimitations,
      ...(goContext ? [goLimitation] : []),
    ];

    // S2C-F01-B (M01/M02): zero eligible evidence inputs — cookie-auth
    // recognition alone is NOT usable protection evidence (S2A-Q04). No
    // absence finding over an uninspected population, never a partial or
    // completed basis.
    if (evidence.eligible === 0 && evidence.analyzed === 0 && evidence.readFailures === 0 && evidence.boundExceeded === 0) {
      if (goContext) {
        return {
          findings: [],
          status: 'unsupported',
          reason: 'no eligible evidence inputs and Go-side CSRF inspection is not supported — no usable inspection evidence established',
          limitations: merged,
        };
      }
      if (discoveryIncomplete) {
        // I3-F01: incomplete discovery with nothing inspected — the
        // established no-usable-evidence non-success applies.
        return {
          findings: [],
          status: 'failed',
          reason: 'discovery incomplete — no eligible evidence inputs inspected; no observation basis (authentication recognition is not protection evidence)',
          limitations: merged,
        };
      }
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no eligible evidence inputs for the recognized authentication context — CSRF inspection not applicable (nothing to inspect)',
      };
    }

    if (evidence.found) {
      // Positive protection evidence preserved; early termination means only
      // a prefix of the evidence population was visited — counts omitted
      // (C6A-R03). Failures observed in either phase are never erased (C6A-R02).
      const positives = [`cookie auth (${auth.label}); CSRF protection evidence detected — nothing to flag`];
      return merged.length > 0 || auth.incomplete
        ? { findings: [], status: 'partially-completed', reason: 'positive CSRF-protection evidence retained; inspection incomplete (disclosed)', limitations: [...positives, ...merged] }
        : { findings: [], limitations: positives };
    }
    if (evidence.eligible > 0 && evidence.analyzed === 0 && evidence.boundExceeded === 0 && evidence.readFailures > 0) {
      // C6A-R04 (final): a population consisting entirely of failed source
      // reads is not usable evidence inspection — never a partial completion.
      // A successfully inspected BOUNDED file is usable partial evidence and
      // prevents `failed` even when other files are unreadable (consistent
      // with cors).
      return {
        findings: [],
        status: 'failed',
        reason: `all ${evidence.eligible} eligible source file(s) could not be read — no usable CSRF-protection evidence inspection`,
        limitations: merged,
        counts: evidence.counts,
      };
    }
    if (evidence.incomplete || auth.incomplete) {
      // C6-F04: protection-absence is NOT established while some files could
      // not be read or exceed the inspection bound — suppress the unsupported
      // absence finding and disclose.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'CSRF-protection absence not established — incomplete inspection',
        limitations: merged,
        counts: evidence.counts,
      };
    }
    if (discoveryIncomplete) {
      // I3-03 / C7-INV-01: incomplete DISCOVERY withholds the absence
      // finding — inputs beyond the enumerated population are not inspected.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'CSRF-protection absence not established — discovery incomplete',
        limitations: merged,
        counts: evidence.counts,
      };
    }
    return goContext
      ? {
          findings: [noCsrfFinding(auth, ctx)],
          status: 'partially-completed',
          reason: 'CSRF-protection absence is not established for the Go portion — Go inspection unsupported (disclosed)',
          limitations: merged,
          counts: evidence.counts,
        }
      : { findings: [noCsrfFinding(auth, ctx)], counts: evidence.counts };
  },
};

/**
 * Detect cookie-based authentication from manifests + PHP session usage.
 * `django` counts as protected by default (its CSRF middleware is on unless
 * explicitly disabled), so it is folded into the `protected` bucket by the
 * caller — here it is reported as `builtin-protected`.
 *
 * C6-F04: unreadable manifests and PHP files beyond the session-scan bound
 * make the ABSENCE conclusion incomplete — never established.
 * @param {string} repoRoot
 * @param {string[]} files — repo-relative paths.
 * @returns {{ kind: 'none' | 'cookie-auth' | 'builtin-protected'; label: string; incomplete: boolean; limitations: string[]; eligible: number }}
 */
export function detectCookieAuth(repoRoot, files) {
  /** @type {Set<string>} */
  const cookieAuth = new Set();
  /** @type {Set<string>} */
  const builtin = new Set();
  /** @type {boolean} */
  let phpSession = false;
  let incomplete = false;
  // I3-F01: count ENUMERATED authentication inputs — an incomplete discovery
  // over a population with no authentication inputs establishes no
  // observation basis (eligible = 0).
  let eligible = 0;
  /** @type {string[]} */
  const limitations = [];

  for (const file of files) {
    const base = file.split(/[\\/]/).pop() ?? '';
    const isAuthInput =
      base === 'package.json' ||
      base === 'requirements.txt' ||
      base === 'pyproject.toml' ||
      base === 'composer.json' ||
      base === 'composer.lock' ||
      base.endsWith('.php');
    if (isAuthInput) eligible += 1;
    if (base === 'package.json') {
      const { deps, ok } = readJsonDeps(join(repoRoot, file));
      if (!ok) {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its cookie-auth/CSRF dependencies were not inspected`);
        continue;
      }
      for (const name of Object.keys(deps)) {
        if (NPM_COOKIE_AUTH.has(name)) cookieAuth.add(name);
        if (NPM_CSRF_DEPS.has(name)) builtin.add(name);
      }
    } else if (base === 'requirements.txt') {
      const { pkgs, ok } = readRequirements(join(repoRoot, file));
      if (!ok) {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its cookie-auth/CSRF dependencies were not inspected`);
        continue;
      }
      for (const pkg of pkgs) {
        if (PY_COOKIE_AUTH.has(pkg)) cookieAuth.add(pkg);
        if (PY_CSRF_DEPS.has(pkg)) builtin.add(pkg);
      }
    } else if (base === 'pyproject.toml') {
      // I3-01: uv-format pyproject arrays (`[dependency-groups]` with quoted
      // entries) carry the Python cookie-auth/CSRF dependencies — the former
      // detector only read requirements.txt, so a Django app with only a
      // pyproject.toml read as "no cookie-based authentication".
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its cookie-auth/CSRF dependencies were not inspected`);
        continue;
      }
      for (const pkg of pyprojectPackageNames(content)) {
        if (PY_COOKIE_AUTH.has(pkg)) cookieAuth.add(pkg);
        if (PY_CSRF_DEPS.has(pkg)) builtin.add(pkg);
      }
    } else if (base === 'composer.json') {
      const { deps, ok } = readJsonDeps(join(repoRoot, file));
      if (!ok) {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its CSRF dependencies were not inspected`);
        continue;
      }
      for (const name of Object.keys(deps)) {
        if (COMPOSER_CSRF_BUILTIN.has(name)) builtin.add(name);
      }
    } else if (base === 'composer.lock') {
      // Transitive packages live only in the lockfile — Pimcore's
      // symfony/security-csrf is a classic case.
      const { names, ok } = readComposerLockNames(join(repoRoot, file));
      if (!ok) {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its CSRF dependencies were not inspected`);
        continue;
      }
      for (const name of names) {
        if (COMPOSER_CSRF_BUILTIN.has(name)) builtin.add(name);
      }
    } else if (base.endsWith('.php') && !phpSession) {
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        limitations.push(`source file ${file} could not be read — its PHP session bootstrap was not inspected`);
        continue;
      }
      // Bound the scan: only the session bootstrap matters. C6-F04: content
      // beyond PHP_SESSION_BOUND UTF-16 code units is not inspected.
      if (PHP_SESSION_RE.test(content.slice(0, PHP_SESSION_BOUND))) {
        phpSession = true;
      } else if (content.length > PHP_SESSION_BOUND) {
        incomplete = true;
        limitations.push(`source file ${file} exceeds the ${PHP_SESSION_BOUND.toLocaleString('en-US')}-UTF-16-code-unit session-scan bound — session evidence beyond the bound is not established`);
      }
    }
  }

  if (builtin.size > 0) {
    return { kind: 'builtin-protected', label: [...builtin].join(', '), incomplete, limitations, eligible };
  }
  if (phpSession) {
    return { kind: 'cookie-auth', label: 'PHP session_start', incomplete, limitations, eligible };
  }
  if (cookieAuth.size > 0) {
    return { kind: 'cookie-auth', label: [...cookieAuth].join(', '), incomplete, limitations, eligible };
  }
  return { kind: 'none', label: '', incomplete, limitations, eligible };
}

/**
 * Does any source file contain CSRF-protection evidence?
 *
 * C6-F04: read failures and inspection-bound exceedance make the ABSENCE
 * conclusion incomplete; positive evidence found within the inspected content
 * is preserved.
 * @param {string} repoRoot
 * @param {string[]} files
 * @returns {{ found: boolean; incomplete: boolean; readFailures: number; boundExceeded: number; eligible: number; analyzed: number; limitations: string[]; counts: { eligibleFiles: number; analyzedFiles: number; skippedFiles: number } }}
 */
export function findCsrfEvidence(repoRoot, files) {
  let eligible = 0;
  let analyzed = 0;
  let readFailures = 0;
  let boundExceeded = 0;
  const limitations = [];
  for (const file of files) {
    const dot = file.lastIndexOf('.');
    if (dot === -1 || !CODE_EXTS.has(file.slice(dot).toLowerCase())) continue;
    eligible += 1;
    let content = '';
    try {
      content = readFileSync(join(repoRoot, file), 'utf8');
    } catch {
      readFailures += 1;
      limitations.push(`source file ${file} could not be read — its CSRF-protection evidence was not inspected`);
      continue;
    }
    // Bound the scan per file — evidence shows up in middleware/session setup.
    // C6-F04: the bound is UTF-16 code units (`String.prototype.slice`
    // semantics), NOT bytes; exceedance is disclosed.
    const beyondBound = content.length > CSRF_EVIDENCE_BOUND;
    if (beyondBound) {
      boundExceeded += 1;
      limitations.push(`source file ${file} exceeds the ${CSRF_EVIDENCE_BOUND.toLocaleString('en-US')}-UTF-16-code-unit inspection bound — CSRF evidence beyond the bound is not established`);
    } else {
      analyzed += 1;
    }
    const inspected = beyondBound ? content.slice(0, CSRF_EVIDENCE_BOUND) : content;
    if (CSRF_EVIDENCE_RE.test(inspected)) {
      return {
        found: true,
        incomplete: false,
        readFailures,
        boundExceeded,
        eligible,
        analyzed,
        limitations,
        counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures + boundExceeded },
      };
    }
  }
  return {
    found: false,
    incomplete: readFailures > 0 || boundExceeded > 0,
    readFailures,
    boundExceeded,
    eligible,
    analyzed,
    limitations,
    counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures + boundExceeded },
  };
}

/**
 * The "no CSRF protection" advisory.
 * @param {{ kind: 'none' | 'cookie-auth' | 'builtin-protected'; label: string; incomplete: boolean; limitations: string[] }} auth
 * @param {RunContext} ctx
 * @returns {Finding}
 */
function noCsrfFinding(auth, ctx) {
  const anchor = ctx.targets[0] ? toRepoFile(ctx.targets[0], ctx.repoRoot) : '.';
  return {
    id: 'csrf:no-csrf-protection',
    kind: 'hygiene',
    file: anchor,
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: null,
    title: 'Cookie-based authentication without detected CSRF protection',
    message: `Cookie/session authentication was detected (${auth.label}), but no CSRF protection was found — no token middleware (csurf, lusca, Flask-WTF, Symfony/Laravel built-ins), no token handling in code (csrfToken, X-CSRF-Token, …), and no SameSite=Lax|Strict cookie attribute. Any state-changing endpoint that trusts the session cookie can be triggered cross-site. Protection may live at a gateway or in code the scanner cannot see — if so, this is a false positive.`,
    fixSummary: 'Add CSRF protection: Express → csurf/lusca middleware or sameSite on the session cookie; Next.js → a csrf token per mutating request or sameSite strict (next-auth protects only its own endpoints); Flask → Flask-WTF CSRFProtect; PHP → per-form tokens (Symfony forms/Laravel do this by default).',
    source: { provider: 'csrf', ruleId: 'no-csrf-protection' },
    dependency: null,
    // Advisory: absence-of-evidence is a signal, not a proven defect.
    advisory: true,
  };
}

/**
 * Package names declared in a composer.lock (`packages` + `packages-dev`).
 * @param {string} file
 * @returns {{ names: Set<string>; ok: boolean }}
 */
function readComposerLockNames(file) {
  /** @type {Set<string>} */
  const names = new Set();
  let data;
  try {
    data = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return { names, ok: false };
  }
  for (const key of ['packages', 'packages-dev']) {
    const list = /** @type {Array<Record<string, unknown>> | undefined} */ (data?.[key]);
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (typeof item?.name === 'string') names.add(item.name);
    }
  }
  return { names, ok: true };
}

/**
 * The dependency maps of a JSON manifest (all dep sections merged).
 * @param {string} file
 * @returns {{ deps: Record<string, unknown>; ok: boolean }}
 */
function readJsonDeps(file) {
  let data;
  try {
    data = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return { deps: {}, ok: false };
  }
  /** @type {Record<string, unknown>} */
  const merged = {};
  for (const key of ['dependencies', 'devDependencies', 'peerDependencies', 'require', 'require-dev']) {
    const deps = /** @type {Record<string, unknown> | undefined} */ (data?.[key]);
    if (deps && typeof deps === 'object') Object.assign(merged, deps);
  }
  return { deps: merged, ok: true };
}

/**
 * Package names declared in a requirements.txt.
 * @param {string} file
 * @returns {{ pkgs: Set<string>; ok: boolean }}
 */
function readRequirements(file) {
  /** @type {Set<string>} */
  const packages = new Set();
  let content = '';
  try {
    content = readFileSync(file, 'utf8');
  } catch {
    return { pkgs: packages, ok: false };
  }
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
    packages.add(trimmed.split(/[<>=~!*[\s#]/)[0].trim().toLowerCase());
  }
  return { pkgs: packages, ok: true };
}

/**
 * Recursively collect repo-relative file paths under targets + root manifests.
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @param {string[]} [failures] - receives repo-relative unlistable entries.
 * @returns {string[]} repo-relative paths (deduplicated).
 */
function collectAll(repoRoot, targets, failures = []) {
  /** @type {string[]} */
  const out = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const target of targets) walk(target, repoRoot, out, seen, failures);
  for (const base of ['package.json', 'requirements.txt', 'pyproject.toml', 'composer.json', 'composer.lock']) {
    if (existsSync(join(repoRoot, base)) && !seen.has(base)) out.push(base);
  }
  return out;
}

/**
 * Walk a directory (or single file target), collecting repo-relative paths.
 * I3-03: unlistable directories are RECORDED (never silently skipped).
 * @param {string} dir
 * @param {string} repoRoot
 * @param {string[]} out
 * @param {Set<string>} seen
 * @param {string[]} [failures]
 */
function walk(dir, repoRoot, out, seen, failures = []) {
  let stat;
  try {
    stat = statSync(dir);
  } catch {
    failures.push(toRepoFile(dir, repoRoot) || '.');
    return;
  }
  if (stat.isFile()) {
    const repoFile = toRepoFile(dir, repoRoot);
    if (!seen.has(repoFile)) {
      seen.add(repoFile);
      out.push(repoFile);
    }
    return;
  }
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    failures.push(toRepoFile(dir, repoRoot) || '.');
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      walk(abs, repoRoot, out, seen, failures);
    } else {
      const repoFile = toRepoFile(abs, repoRoot);
      if (!seen.has(repoFile)) {
        seen.add(repoFile);
        out.push(repoFile);
      }
    }
  }
}

/**
 * Normalize an absolute path to a repo-relative one.
 * @param {string} abs
 * @param {string} repoRoot
 * @returns {string}
 */
function toRepoFile(abs, repoRoot) {
  if (isAbsolute(abs)) return relative(repoRoot, abs).replace(/^[/\\]+/, '');
  return abs.replace(/^[/\\]+/, '');
}
