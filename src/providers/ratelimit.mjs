// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Rate-limiting provider — LastMile "Hardener" framework.
 *
 * Detects a web-server framework (Express/Next/Koa/Fastify/NestJS/Hono, or
 * Flask/FastAPI/Django/Starlette), then checks for evidence that request
 * rate limiting exists anywhere in the repo: a rate-limiting dependency, a
 * recognizable usage pattern, or committed reverse-proxy config
 * (`limit_req`).
 *
 * Rate limiting commonly lives at a managed gateway OUTSIDE the repo
 * (Cloudflare, AWS WAF, API Gateway) — invisible to a local scanner. So the
 * finding is an **advisory** (reported, not scored), worded accordingly.
 * Absence of evidence is a signal, not a proof.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { isIgnoredDir } from '../ignore.mjs';
import { detectServerFrameworks, pyprojectPackageNames } from '../stack.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */

/** npm dependency names that imply a web server owns the rate-limit decision.
 * C7-B1: the manifest-recognition mechanics + dependency-name sets are the
 * shared `detectServerFrameworks` from `src/stack.mjs`.
 */

/** npm rate-limiting packages. */
const NPM_RATELIMIT_DEPS = new Set([
  'express-rate-limit',
  'rate-limiter-flexible',
  'express-slow-down',
  '@nestjs/throttler',
  '@fastify/rate-limit',
  'fastify-rate-limit',
  'koa-ratelimit',
  '@upstash/ratelimit',
  '@upstash/redis', // the store behind upstash/ratelimit - only counts WITH @upstash/ratelimit
]);

/** Python rate-limiting packages. */
const PY_RATELIMIT_DEPS = new Set(['flask-limiter', 'flask_limiter', 'slowapi', 'django-ratelimit', 'django-axes']);

/** Source file extensions whose text is scanned for rate-limit evidence. */
const CODE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.php']);

/** Reverse-proxy config file extensions whose text is scanned for `limit_req`. */
const CONF_EXTS = new Set(['.conf', '.nginx', '.cfg']);

/** Evidence that rate limiting is wired in application code. */
const RATELIMIT_EVIDENCE_RE =
  /\brateLimit\b|\brate_limit\b|Limiter\s*\(|@limiter\b|@ratelimit\b|@Throttle\s*\(|throttle:\s*['"]|ThrottleRequests|DEFAULT_THROTTLE|ScopedRateThrottle|RATELIMIT_\w+|slidingWindow\s*\(|tokenBucket\s*\(|fixedWindow\s*\(/;

/** Evidence in committed reverse-proxy config. */
const NGINX_LIMIT_RE = /\blimit_req(_zone)?\b/;

/** @type {Provider} */
export const rateLimitProvider = {
  id: 'ratelimit',
  name: 'Rate limiting',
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

    const { frameworks, incomplete: frameworkIncomplete, limitations: frameworkLimitations } = detectServerFrameworks(ctx.repoRoot, files, { composer: true });
    if (frameworks.size === 0) {
      if (frameworkIncomplete) {
        // C6-F04: framework absence is NOT established while framework
        // evidence could not be fully read — never a typed non-applicability.
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'web-server framework absence not established — framework evidence could not be fully read',
          limitations: frameworkLimitations,
        };
      }
      // Stage 2C (C02/S2A-Q04): a Go application context is recognized (Go
      // module) but server applicability is NOT established from Go presence
      // alone, and framework-specific rate-limiting inspection is not
      // supported for Go stacks. Typed 'unsupported' — distinguishable from
      // positive non-applicability, establishes NO observation basis, never
      // fabricates usable partial evidence.
      if (ctx.stack?.['go'] === true) {
        return {
          findings: [],
          status: 'unsupported',
          reason: 'Go application context recognized — server applicability is not established and rate-limiting inspection is not supported for Go stacks; absence not established',
          limitations: ['Go application context recognized (Go module); rate-limiting inspection is not supported for Go stacks — rate-limiting absence not established'],
        };
      }
      if (discoveryIncomplete) {
        // I3-F01 (C7-INV-01): no framework recognized while discovery was
        // incomplete — the clean non-applicability conclusion is withheld;
        // no observation basis exists (nothing recognized, nothing scanned).
        return {
          findings: [],
          status: 'failed',
          reason: 'no server framework recognized; discovery incomplete — rate-limiting non-applicability not established (no observation basis)',
          limitations: [...frameworkLimitations, ...discoveryLimitations],
        };
      }
      ctx.log('  no server framework detected — skipping');
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no server framework detected — rate-limiting inspection not applicable',
      };
    }

    const evidence = findRateLimitEvidence(ctx.repoRoot, files);
    ctx.log(`  server(s): ${[...frameworks].join(', ')}; rate-limit evidence: ${evidence.found ? 'yes' : 'no'}`);

    // C6A-R01: manifest inspection failures observed during framework
    // detection remain disclosed after applicability is established.
    // S2C-F01: a recognized Go context alongside supported inspection is
    // DISCLOSED — supported-framework inspection does not cover the Go
    // portion; usable supported evidence keeps partial, no usable evidence
    // never manufactures partial.
    const goContext = ctx.stack?.['go'] === true;
    const merged = [
      ...frameworkLimitations,
      ...evidence.limitations,
      ...discoveryLimitations,
      ...(goContext
        ? ['Go application context recognized (Go module); Go-specific rate-limiting inspection is not supported — supported-framework inspection does not cover the Go portion']
        : []),
    ];

    // S2C-F01-B (M01/M02): zero eligible inputs — framework recognition alone
    // is NOT usable inspection evidence (S2A-Q04). No absence finding over an
    // uninspected population, never a partial or completed basis. I3-F01:
    // incomplete discovery here yields 'failed' — no observation basis.
    if (evidence.eligible === 0 && evidence.analyzed === 0 && evidence.readFailures === 0) {
      if (goContext) {
        return {
          findings: [],
          status: 'unsupported',
          reason: 'no eligible inputs and Go-specific rate-limiting inspection is not supported — no usable inspection evidence established',
          limitations: merged,
        };
      }
      if (discoveryIncomplete) {
        return {
          findings: [],
          status: 'failed',
          reason: 'discovery incomplete — no eligible inputs inspected; no observation basis (framework recognition is not inspection)',
          limitations: merged,
        };
      }
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no eligible inputs for the recognized server framework — rate-limiting inspection not applicable (nothing to inspect)',
      };
    }

    if (evidence.found) {
      // C6A-R02: positive evidence never erases observed failures — early
      // termination is preserved, but failures observed before it remain
      // visible and keep the status partial. Counts are omitted (a prefix of
      // the population was visited — C6A-R03).
      const positives = [`rate-limiting evidence detected (recognized frameworks: ${[...frameworks].join(', ')}) — nothing to flag`];
      return merged.length > 0
        ? { findings: [], status: 'partially-completed', reason: 'positive rate-limiting evidence retained; inspection incomplete (disclosed)', limitations: [...positives, ...merged] }
        : { findings: [], limitations: positives };
    }
    if (evidence.eligible > 0 && evidence.analyzed === 0 && evidence.readFailures > 0) {
      // C6A-R04: a population consisting entirely of failed source reads is
      // not usable evidence inspection — never a partial completion.
      return {
        findings: [],
        status: 'failed',
        reason: `all ${evidence.eligible} eligible source file(s) could not be read — no usable rate-limiting evidence inspection`,
        limitations: merged,
        counts: evidence.counts,
      };
    }
    if (evidence.incomplete) {
      // C6-F04: rate-limiting absence is NOT established while some files or
      // manifests could not be read — suppress the unsupported absence finding.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'rate-limiting absence not established — incomplete inspection',
        limitations: merged,
        counts: evidence.counts,
      };
    }
    // I3-03 / C7-INV-01: incomplete DISCOVERY also withholds the absence
    // finding — inputs beyond the enumerated population are not inspected.
    if (discoveryIncomplete) {
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'rate-limiting absence not established — discovery incomplete',
        limitations: merged,
        counts: evidence.counts,
      };
    }
    // C6A-R01/R02: the absence finding is supported by the complete evidence
    // scan; a framework-DETECTION failure (applicability already established)
    // keeps the finding but is disclosed and keeps the status partial.
    return frameworkIncomplete
      ? {
          findings: [noRateLimitingFinding(frameworks, ctx)],
          status: 'partially-completed',
          reason: 'rate-limiting absence finding retained; framework evidence inspection incomplete (disclosed)',
          limitations: merged,
          counts: evidence.counts,
        }
      : goContext
        ? {
            findings: [noRateLimitingFinding(frameworks, ctx)],
            status: 'partially-completed',
            reason: 'rate-limiting absence is not established for the Go portion — Go inspection unsupported (disclosed)',
            limitations: merged,
            counts: evidence.counts,
          }
        : { findings: [noRateLimitingFinding(frameworks, ctx)], counts: evidence.counts };
  },
};

/**
 * Does the repo contain any rate-limiting evidence: a rate-limit dependency,
 * a usage pattern in code, or `limit_req` in committed reverse-proxy config?
 *
 * C6-F04: read failures are distinguished from genuine absence — evidence
 * absence is only established when every eligible input was fully read.
 * @param {string} repoRoot
 * @param {string[]} files
 * @returns {{ found: boolean; incomplete: boolean; readFailures: number; eligible: number; analyzed: number; limitations: string[]; counts: { eligibleFiles: number; analyzedFiles: number; skippedFiles: number } }}
 */
function findRateLimitEvidence(repoRoot, files) {
  /** @type {Set<string>} */
  const npmDeps = new Set();
  /** @type {Set<string>} */
  const pyDeps = new Set();
  let eligible = 0;
  let analyzed = 0;
  let readFailures = 0;
  const limitations = [];
  let manifestFailure = false;

  for (const file of files) {
    const base = file.split(/[\\/]/).pop() ?? '';
    const ext = file.slice(file.lastIndexOf('.')).toLowerCase();

    if (base === 'package.json') {
      if (!collectNpmDeps(join(repoRoot, file), npmDeps)) {
        manifestFailure = true;
        limitations.push(`manifest ${file} could not be read — its rate-limiting dependencies were not inspected`);
      }
      continue;
    }
    if (base === 'requirements.txt' || base === 'pyproject.toml') {
      if (!collectPyDeps(join(repoRoot, file), pyDeps)) {
        manifestFailure = true;
        limitations.push(`manifest ${file} could not be read — its rate-limiting dependencies were not inspected`);
      }
      continue;
    }

    if (!(CODE_EXTS.has(ext) || CONF_EXTS.has(ext))) continue;
    eligible += 1;
    let content = '';
    try {
      content = readFileSync(join(repoRoot, file), 'utf8');
    } catch {
      readFailures += 1;
      limitations.push(`source file ${file} could not be read — its rate-limit evidence was not inspected`);
      continue;
    }
    analyzed += 1;
    if (CODE_EXTS.has(ext) && RATELIMIT_EVIDENCE_RE.test(content)) {
      return { found: true, incomplete: false, readFailures, eligible, analyzed, limitations, counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures } };
    }
    if (CONF_EXTS.has(ext) && NGINX_LIMIT_RE.test(content)) {
      return { found: true, incomplete: false, readFailures, eligible, analyzed, limitations, counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures } };
    }
  }

  for (const dep of npmDeps) {
    if (NPM_RATELIMIT_DEPS.has(dep) && dep !== '@upstash/redis') {
      return { found: true, incomplete: false, readFailures, eligible, analyzed, limitations, counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures } };
    }
    if (dep === '@upstash/redis' && npmDeps.has('@upstash/ratelimit')) {
      return { found: true, incomplete: false, readFailures, eligible, analyzed, limitations, counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures } };
    }
  }
  for (const dep of pyDeps) {
    if (PY_RATELIMIT_DEPS.has(dep)) {
      return { found: true, incomplete: false, readFailures, eligible, analyzed, limitations, counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures } };
    }
  }
  return {
    found: false,
    incomplete: readFailures > 0 || manifestFailure,
    readFailures,
    eligible,
    analyzed,
    limitations,
    counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures },
  };
}

/**
 * @param {string} abs
 * @param {Set<string>} out
 * @returns {boolean} false when the manifest could not be read.
 */
function collectNpmDeps(abs, out) {
  let data;
  try {
    data = JSON.parse(readFileSync(abs, 'utf8'));
  } catch {
    return false;
  }
  for (const key of ['dependencies', 'devDependencies', 'peerDependencies']) {
    const deps = /** @type {Record<string, unknown> | undefined} */ (data?.[key]);
    if (!deps || typeof deps !== 'object') continue;
    for (const name of Object.keys(deps)) out.add(name);
  }
  return true;
}

/**
 * @param {string} abs
 * @param {Set<string>} out
 * @returns {boolean} false when the manifest could not be read.
 */
function collectPyDeps(abs, out) {
  let content = '';
  try {
    content = readFileSync(abs, 'utf8');
  } catch {
    return false;
  }
  if (abs.endsWith('requirements.txt')) {
    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
      out.add(trimmed.split(/[<>=~!*[\s#]/)[0].trim().toLowerCase());
    }
  } else {
    // I3-01: uv-format pyproject arrays (`[dependency-groups]` with quoted
    // entries) are parsed with the shared helper — the former line-based
    // regex could not see them.
    for (const dep of pyprojectPackageNames(content)) {
      if (PY_RATELIMIT_DEPS.has(dep)) out.add(dep);
    }
  }
  return true;
}

/**
 * The "no rate limiting detected" advisory.
 * @param {Set<string>} frameworks
 * @param {RunContext} ctx
 * @returns {Finding}
 */
function noRateLimitingFinding(frameworks, ctx) {
  const anchor = ctx.targets[0] ? relative(ctx.repoRoot, ctx.targets[0]).replace(/^[/\\]+/, '') : '.';
  return {
    id: 'ratelimit:no-rate-limiting',
    kind: 'hygiene',
    file: anchor,
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: null,
    title: 'No rate limiting detected',
    // I3-01: recognition is not established application usage — the finding
    // names manifest-recognized framework dependencies.
    message: `Web-server framework dependencies were recognized from manifest evidence (${[...frameworks].join(', ')}), but no rate-limiting evidence (express-rate-limit, rate-limiter-flexible, flask-limiter, slowapi, django-ratelimit, an nginx limit_req, or a recognizable limiter pattern) was found in the repo. Rate limits may be enforced at a gateway outside the repo (Cloudflare, AWS WAF, API Gateway) — if so, this is a false positive.`,
    fixSummary: 'Add express-rate-limit / @nestjs/throttler (Node) or flask-limiter / slowapi / django-ratelimit (Python) on auth and expensive endpoints, or enforce limits at the reverse proxy (nginx limit_req).',
    source: { provider: 'ratelimit', ruleId: 'no-rate-limiting' },
    dependency: null,
    // Advisory: absence-of-evidence is a signal, not a proven defect.
    advisory: true,
  };
}

/**
 * Recursively collect repo-relative file paths under targets + root manifests
 * and root-level reverse-proxy configs.
 * I3-03: unlistable directories are RECORDED (never silently skipped).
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
  // Root manifests are outside targets but declare the server framework.
  for (const base of ['package.json', 'requirements.txt', 'pyproject.toml', 'composer.json']) {
    if (existsSync(join(repoRoot, base)) && !seen.has(base)) out.push(base);
  }
  // Root-level reverse-proxy configs carry the gateway-side evidence.
  /** @type {import('node:fs').Dirent[]} */
  let entries;
  try {
    entries = readdirSync(repoRoot, { withFileTypes: true });
  } catch {
    entries = [];
    failures.push('.');
  }
  for (const entry of entries) {
    if (entry.isFile() && CONF_EXTS.has(entry.name.slice(entry.name.lastIndexOf('.')).toLowerCase()) && !seen.has(entry.name)) {
      out.push(entry.name);
    }
  }
  return out;
}

/**
 * Walk a directory (or single file target), collecting repo-relative paths.
 * @param {string} dir
 * @param {string} repoRoot
 * @param {string[]} out
 * @param {Set<string>} seen
 * @param {string[]} [failures] - receives repo-relative unlistable entries.
 */
function walk(dir, repoRoot, out, seen, failures = []) {
  let stat;
  try {
    stat = statSync(dir);
  } catch {
    failures.push(relative(repoRoot, dir).replace(/^[/\\]+/, '') || '.');
    return;
  }
  if (stat.isFile()) {
    const repoFile = relative(repoRoot, dir).replace(/^[/\\]+/, '');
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
    failures.push(relative(repoRoot, dir).replace(/^[/\\]+/, '') || '.');
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory() && isIgnoredDir(entry.name)) continue;
    walk(join(dir, entry.name), repoRoot, out, seen, failures);
  }
}
