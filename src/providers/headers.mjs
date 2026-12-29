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
import { detectServerFrameworks, SERVER_FRAMEWORK_FAMILIES } from '../stack.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */

/** npm dependency names that imply a web server owns the response headers.
 * C7-B1: the manifest-recognition mechanics + dependency-name sets are the
 * shared `detectServerFrameworks` from `src/stack.mjs`.
 */

/** Source file extensions whose text is scanned for header evidence. */
const CODE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py']);

/**
 * I3-01: evidence patterns are attributed per language family. `helmet` is a
 * NODE package — a `.py` file mentioning "helmet" (demonstrated: an emoji
 * shortcode `:helmet:` in Zulip's `tools/setup/emoji/emoji_names.py`) is not
 * header-configuration evidence for a Python application. Django-style
 * settings (SECURE_*, Talisman, django-csp, X_FRAME_OPTIONS) are Python
 * evidence only. The generic header NAMES count in any inspected language
 * (custom middleware can set them anywhere).
 */
const JS_HEADER_EVIDENCE_RE =
  /Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|\bhelmet\b/;
const PY_HEADER_EVIDENCE_RE =
  /Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|django-csp|Talisman|SECURE_HSTS_SECONDS|SECURE_SSL_REDIRECT|SECURE_CONTENT_TYPE_NOSNIFF|X_FRAME_OPTIONS/;

/**
 * Language families whose code headers inspection can scan (I3-01). A
 * recognized framework from any OTHER family has no supported header
 * inspection — represented truthfully as 'unsupported', never as
 * "no server framework detected".
 */
const SUPPORTED_HEADER_FAMILIES = new Set(['js', 'py']);

/** @type {Provider} */
export const headersProvider = {
  id: 'headers',
  name: 'Security headers',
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
      // alone, and framework-specific security-header inspection is not
      // supported for Go stacks. Typed 'unsupported' — distinguishable from
      // positive non-applicability, establishes NO observation basis, never
      // fabricates usable partial evidence.
      if (ctx.stack?.['go'] === true) {
        return {
          findings: [],
          status: 'unsupported',
          reason: 'Go application context recognized — server applicability is not established and security-header inspection is not supported for Go stacks; absence not established',
          limitations: ['Go application context recognized (Go module); security-header inspection is not supported for Go stacks — header absence not established'],
        };
      }
      if (discoveryIncomplete) {
        // I3-F01 (C7-INV-01): no framework recognized while discovery was
        // incomplete — the clean non-applicability conclusion is withheld;
        // no observation basis exists (nothing recognized, nothing scanned).
        return {
          findings: [],
          status: 'failed',
          reason: 'no server framework recognized; discovery incomplete — security-headers non-applicability not established (no observation basis)',
          limitations: [...frameworkLimitations, ...discoveryLimitations],
        };
      }
      ctx.log('  no server framework detected — skipping');
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no server framework detected — security-headers inspection not applicable',
      };
    }

    // I3-01: recognized frameworks WITHOUT supported header inspection are
    // represented truthfully. A Laravel app (recognized via composer.json)
    // must never read as "no server framework detected" — typed 'unsupported'
    // with the recognized framework named; absence is not established.
    const unsupportedFrameworks = [...frameworks].filter((f) => !SUPPORTED_HEADER_FAMILIES.has(SERVER_FRAMEWORK_FAMILIES[f] ?? ''));
    if (unsupportedFrameworks.length > 0 && unsupportedFrameworks.length === frameworks.size) {
      return {
        findings: [],
        status: 'unsupported',
        reason: `server framework(s) recognized (${unsupportedFrameworks.join(', ')}) — security-header inspection is not supported for their language family; header absence not established`,
        limitations: [
          `server framework(s) recognized from manifest evidence (${unsupportedFrameworks.join(', ')}) — security-header inspection is not supported for their language family; header absence not established`,
          ...frameworkLimitations,
        ],
      };
    }
    const mixedUnsupported =
      unsupportedFrameworks.length > 0
        ? [`server framework(s) recognized but not inspectable for security headers (${unsupportedFrameworks.join(', ')}) — supported-framework inspection does not cover their portion`]
        : [];

    const evidence = findHeaderEvidence(ctx.repoRoot, files);
    ctx.log(`  server(s): ${[...frameworks].join(', ')}; header evidence: ${evidence.found ? 'yes' : 'no'}`);

    // C6A-R01: manifest inspection failures observed during framework
    // detection remain disclosed after applicability is established.
    // S2C-F01: a recognized Go context alongside supported inspection is
    // DISCLOSED — supported-framework inspection does not cover the Go
    // portion; usable supported evidence keeps partial, no usable evidence
    // never manufactures partial. I3-01: mixed unsupported-framework
    // portions are disclosed the same way.
    const goContext = ctx.stack?.['go'] === true;
    const merged = [
      ...frameworkLimitations,
      ...evidence.limitations,
      ...discoveryLimitations,
      ...(goContext
        ? ['Go application context recognized (Go module); Go-specific security-header inspection is not supported — supported-framework inspection does not cover the Go portion']
        : []),
      ...mixedUnsupported,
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
          reason: 'no eligible inputs and Go-specific security-header inspection is not supported — no usable inspection evidence established',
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
        reason: 'no eligible inputs for the recognized server framework — security-header inspection not applicable (nothing to inspect)',
      };
    }

    if (evidence.found) {
      // C6A-R02: positively observed evidence and observed inspection failures
      // are independent facts — failures observed before the legitimate early
      // termination remain visible and keep the status partial. Counts are
      // omitted (early termination visited only a prefix of the population —
      // C6A-R03). I3-01: the positive names the RECOGNIZED frameworks from
      // manifest evidence — recognition is not established application usage.
      const positives = [`security-header evidence detected (recognized frameworks: ${[...frameworks].join(', ')}) — nothing to flag`];
      return merged.length > 0
        ? { findings: [], status: 'partially-completed', reason: 'positive security-header evidence retained; inspection incomplete (disclosed)', limitations: [...positives, ...merged] }
        : { findings: [], limitations: positives };
    }
    if (evidence.eligible > 0 && evidence.analyzed === 0 && evidence.readFailures > 0) {
      // C6A-R04: a population consisting entirely of failed source reads is
      // not usable evidence inspection — never a partial completion.
      return {
        findings: [],
        status: 'failed',
        reason: `all ${evidence.eligible} eligible source file(s) could not be read — no usable security-header evidence inspection`,
        limitations: merged,
        counts: evidence.counts,
      };
    }
    if (evidence.incomplete) {
      // C6-F04: header absence is NOT established while some files could not
      // be read — suppress the unsupported absence finding and disclose.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'security-header absence not established — incomplete inspection',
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
        reason: 'security-header absence not established — discovery incomplete',
        limitations: merged,
        counts: evidence.counts,
      };
    }
    // C6A-R01/R02: the absence finding is supported by the complete code scan;
    // a framework-DETECTION failure (applicability already established) keeps
    // the finding but is disclosed and keeps the status partial.
    return frameworkIncomplete
      ? {
          findings: [noHeadersFinding(frameworks, ctx)],
          status: 'partially-completed',
          reason: 'security-header absence finding retained; framework evidence inspection incomplete (disclosed)',
          limitations: merged,
          counts: evidence.counts,
        }
      : goContext
        ? {
            findings: [noHeadersFinding(frameworks, ctx)],
            status: 'partially-completed',
            reason: 'security-header absence is not established for the Go portion — Go inspection unsupported (disclosed)',
            limitations: merged,
            counts: evidence.counts,
          }
        : { findings: [noHeadersFinding(frameworks, ctx)], limitations: merged.length > 0 ? merged : undefined, counts: evidence.counts };
  },
};

/**
 * Does any source file contain security-header configuration evidence?
 *
 * I3-01: evidence patterns are attributed per language family — `helmet` is
 * JS-only evidence, the Django SECURE settings / Talisman / django-csp are
 * Python-only evidence; the generic header names count in any inspected
 * language.
 *
 * C6-F04: read failures are distinguished from genuine absence — evidence
 * absence is only established when every eligible file was fully read.
 * @param {string} repoRoot
 * @param {string[]} files
 * @returns {{ found: boolean; incomplete: boolean; readFailures: number; eligible: number; analyzed: number; limitations: string[]; counts: { eligibleFiles: number; analyzedFiles: number; skippedFiles: number } }}
 */
function findHeaderEvidence(repoRoot, files) {
  let eligible = 0;
  let analyzed = 0;
  let readFailures = 0;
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
      readFailures += 1;
      limitations.push(`source file ${file} could not be read — its security-header evidence was not inspected`);
      continue;
    }
    analyzed += 1;
    const isPy = ext === '.py';
    if ((isPy ? PY_HEADER_EVIDENCE_RE : JS_HEADER_EVIDENCE_RE).test(content)) {
      found = true;
      break;
    }
  }
  return {
    found,
    incomplete: readFailures > 0 && !found,
    readFailures,
    eligible,
    analyzed,
    limitations,
    counts: { eligibleFiles: eligible, analyzedFiles: analyzed, skippedFiles: readFailures },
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
    // I3-01: recognition is not established application usage — the finding
    // names manifest-recognized framework dependencies, not "a detected web
    // server".
    message: `Web-server framework dependencies were recognized from manifest evidence (${[...frameworks].join(', ')}), but no evidence of security headers (Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options) was found in inspected code. Headers may be set at a reverse proxy — if so, this is a false positive.`,
    fixSummary: 'Set CSP, HSTS and X-Frame-Options via helmet() (Express), headers() in next.config.js, or Talisman/django-csp (Python).',
    source: { provider: 'headers', ruleId: 'no-security-headers' },
    dependency: null,
    // Advisory: absence-of-evidence is a signal, not a proven defect.
    advisory: true,
  };
}

/**
 * Recursively collect repo-relative file paths under targets + root manifests.
 * I3-03: unlistable directories are RECORDED (never silently skipped) so a
 * zero-input outcome can never be mistaken for positive non-applicability.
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
 * @param {string[]} [failures]
 */
function walk(dir, repoRoot, out, seen, failures = []) {
  let stat;
  try {
    stat = statSync(dir);
  } catch {
    failures.push(toRepoFile(dir, repoRoot));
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
    failures.push(toRepoFile(dir, repoRoot));
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      walk(abs, repoRoot, out, seen, failures);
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
