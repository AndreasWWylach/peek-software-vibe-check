// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Security-headers provider — LastMile "Hardener" framework.
 *
 * Detects a web-server framework (Express/Next/Koa/Fastify/NestJS, or
 * Flask/FastAPI/Django/Starlette), then checks whether application code or
 * config sets response security headers (CSP / HSTS / X-Frame-Options /
 * X-Content-Type-Options / Referrer-Policy / Permissions-Policy).
 *
 * Absence of evidence is a *signal*, not a proof — headers may be set at a
 * reverse proxy the scanner can't see. So the finding is an **advisory**
 * (reported, not scored), worded accordingly.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { isIgnoredDir } from '../ignore.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */

/** npm dependency names that imply a web server owns the response headers. */
const NPM_SERVER_DEPS = new Set(['express', 'next', 'koa', 'fastify', '@nestjs/core', 'hono', 'sveltekit']);

/** Python package names that imply a web server owns the response headers. */
const PY_SERVER_DEPS = new Set(['flask', 'fastapi', 'django', 'starlette', 'aiohttp', 'sanic', 'tornado']);

/** Source file extensions whose text is scanned for header evidence. */
const CODE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py']);

/** Evidence that security headers are configured in application code/config. */
const HEADER_EVIDENCE_RE =
  /Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|\bhelmet\b|django-csp|Talisman|SECURE_HSTS_SECONDS|SECURE_SSL_REDIRECT|SECURE_CONTENT_TYPE_NOSNIFF|X_FRAME_OPTIONS/;

/** @type {Provider} */
export const headersProvider = {
  id: 'headers',
  name: 'Security headers',
  available: () => Promise.resolve(true),
  applicable: () => true,
  async run(_config, ctx) {
    const files = collectAll(ctx.repoRoot, ctx.targets);
    if (files.length === 0) {
      ctx.log('  no readable inputs — nothing to scan');
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no readable inputs found — nothing to inspect',
        counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
      };
    }

    const { frameworks, incomplete: frameworkIncomplete } = detectServerFrameworks(ctx.repoRoot, files);
    if (frameworks.size === 0) {
      if (frameworkIncomplete) {
        // C6-F04: framework absence is NOT established while framework
        // evidence could not be fully read — never a typed non-applicability.
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'web-server framework absence not established — framework evidence could not be fully read',
          limitations: ['server-framework detection was incomplete: one or more manifests could not be read'],
          counts: { eligibleFiles: files.length, analyzedFiles: files.length, skippedFiles: 0 },
        };
      }
      ctx.log('  no server framework detected — skipping');
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no server framework detected — security-headers inspection not applicable',
        counts: { eligibleFiles: files.length, analyzedFiles: files.length, skippedFiles: 0 },
      };
    }

    const evidence = findHeaderEvidence(ctx.repoRoot, files);
    ctx.log(`  server(s): ${[...frameworks].join(', ')}; header evidence: ${evidence.found ? 'yes' : 'no'}`);

    if (evidence.found) {
      // Positively observed evidence — a clean applicable inspection.
      return {
        findings: [],
        limitations: [`security-header evidence detected (${[...frameworks].join(', ')}) — nothing to flag`],
        counts: evidence.counts,
      };
    }
    if (evidence.incomplete) {
      // C6-F04: header absence is NOT established while some files could not
      // be read — suppress the unsupported absence finding and disclose.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'security-header absence not established — incomplete file inspection',
        limitations: evidence.limitations,
        counts: evidence.counts,
      };
    }
    return { findings: [noHeadersFinding(frameworks, ctx)], counts: evidence.counts };
  },
};

/**
 * Detect web-server frameworks from package manifests.
 * @param {string} repoRoot
 * @param {string[]} files — repo-relative paths collected under targets + root.
 * @returns {{ frameworks: Set<string>; incomplete: boolean }}
 */
function detectServerFrameworks(repoRoot, files) {
  /** @type {Set<string>} */
  const frameworks = new Set();
  let incomplete = false;

  for (const file of files) {
    const base = file.split(/[\\/]/).pop() ?? '';
    if (base === 'package.json') {
      let data;
      try {
        data = JSON.parse(readFileSync(join(repoRoot, file), 'utf8'));
      } catch {
        incomplete = true;
        continue;
      }
      for (const key of ['dependencies', 'devDependencies', 'peerDependencies']) {
        const deps = /** @type {Record<string, unknown> | undefined} */ (data?.[key]);
        if (!deps || typeof deps !== 'object') continue;
        for (const name of Object.keys(deps)) {
          if (NPM_SERVER_DEPS.has(name)) frameworks.add(name);
        }
      }
    } else if (base === 'requirements.txt') {
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        continue;
      }
      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
        const pkg = trimmed.split(/[<>=~!*[\s#]/)[0].trim().toLowerCase();
        if (PY_SERVER_DEPS.has(pkg)) frameworks.add(pkg);
      }
    } else if (base === 'pyproject.toml') {
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        continue;
      }
      for (const pkg of PY_SERVER_DEPS) {
        if (new RegExp(`(^|\\s)${pkg}\\s*(=|>|<)`, 'i').test(content)) frameworks.add(pkg);
      }
    }
  }
  return { frameworks, incomplete };
}

/**
 * Does any source file contain security-header configuration evidence?
 *
 * C6-F04: read failures are distinguished from genuine absence — evidence
 * absence is only established when every eligible file was fully read.
 * @param {string} repoRoot
 * @param {string[]} files
 * @returns {{ found: boolean; incomplete: boolean; limitations: string[]; counts: { eligibleFiles: number; analyzedFiles: number; skippedFiles: number } }}
 */
function findHeaderEvidence(repoRoot, files) {
  let eligible = 0;
  let analyzed = 0;
  let skipped = 0;
  const limitations = [];
  let found = false;
  for (const file of files) {
    const ext = file.slice(file.lastIndexOf('.')).toLowerCase();
    if (!CODE_EXTS.has(ext)) continue;
    eligible += 1;
    let content = '';
    try {
      content = readFileSync(join(repoRoot, file), 'utf8');
    } catch {
      skipped += 1;
      limitations.push(`source file ${file} could not be read — its security-header evidence was not inspected`);
      continue;
    }
    analyzed += 1;
    if (HEADER_EVIDENCE_RE.test(content)) {
      found = true;
      break;
    }
  }
  return {
    found,
    incomplete: skipped > 0 && !found,
    limitations,
    counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: skipped },
  };
}

/**
 * The "no security headers" advisory.
 * @param {Set<string>} frameworks
 * @param {RunContext} ctx
 * @returns {Finding}
 */
function noHeadersFinding(frameworks, ctx) {
  const anchor = ctx.targets[0] ? toRepoFile(ctx.targets[0], ctx.repoRoot) : '.';
  return {
    id: 'headers:no-security-headers',
    kind: 'hygiene',
    file: anchor,
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: null,
    title: 'No security headers (CSP/HSTS/X-Frame-Options) detected',
    message: `A web server (${[...frameworks].join(', ')}) was detected, but no evidence of security headers (Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options) was found in application code. Headers may be set at a reverse proxy — if so, this is a false positive.`,
    fixSummary: 'Set CSP, HSTS and X-Frame-Options via helmet() (Express), headers() in next.config.js, or Talisman/django-csp (Python).',
    source: { provider: 'headers', ruleId: 'no-security-headers' },
    dependency: null,
    // Advisory: absence-of-evidence is a signal, not a proven defect.
    advisory: true,
  };
}

/**
 * Recursively collect repo-relative file paths under targets + root manifests.
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {string[]} repo-relative paths (deduplicated).
 */
function collectAll(repoRoot, targets) {
  /** @type {string[]} */
  const out = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const target of targets) walk(target, repoRoot, out, seen);
  // Root manifests are outside targets but declare the server framework.
  for (const base of ['package.json', 'requirements.txt', 'pyproject.toml']) {
    if (existsSync(join(repoRoot, base))) out.push(base);
  }
  return out;
}

/**
 * Walk a directory (or single file target), collecting repo-relative paths.
 * @param {string} dir
 * @param {string} repoRoot
 * @param {string[]} out
 * @param {Set<string>} seen
 */
function walk(dir, repoRoot, out, seen) {
  let stat;
  try {
    stat = statSync(dir);
  } catch {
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
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      walk(abs, repoRoot, out, seen);
    } else {
      const repoFile = toRepoFile(abs, repoRoot);
      if (isIgnoredDir(repoFile)) continue;
      if (!seen.has(repoFile)) {
        seen.add(repoFile);
        out.push(repoFile);
      }
    }
  }
}

/**
 * Normalize an absolute path to a repo-relative one.
 * @param {string} location
 * @param {string} repoRoot
 * @returns {string}
 */
function toRepoFile(location, repoRoot) {
  if (isAbsolute(location)) {
    return relative(repoRoot, location).replace(/^[/\\]+/, '');
  }
  return location.replace(/^[/\\]+/, '');
}
