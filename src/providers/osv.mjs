// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview OSV-Scanner provider — local dependency CVE scan.
 *
 * Shells out to the `osv-scanner` binary (v2 CLI), which natively walks every
 * lockfile ecosystem (package-lock.json, requirements.txt, composer.lock,
 * uv.lock, go.sum, …). This is the only point in the engine that touches the
 * network (public OSV/ecosystem CVE lookups) — per the trust principles.
 *
 * osv-scanner v2 exits NON-ZERO when it finds vulnerabilities, so stdout is
 * captured regardless of exit status. Severity is derived from the scanner's
 * `groups[].max_severity` CVSS score (v2), with a fallback to the
 * `database_specific.severity` word on the detailed vulnerability entries.
 *
 * WP1-C5-B3 execution-integrity adoption (empirical contract, osv-scanner
 * 2.7.1, captures osv-01..05):
 * - Invocation: `osv-scanner scan source --format json --allow-no-lockfiles -r
 *   <existing targets ∪ collected lockfiles>` (cwd repoRoot).
 * - Exit 1 = vulnerabilities found (NORMAL findings-bearing); exit 0 = clean;
 *   exit 127 (resolve failure) / 128 (no sources) = declared failures with
 *   EMPTY stdout — never a JSON.parse throw, never findings.
 * - B3-F01: captured `groups[].max_severity` values are JSON STRINGS — strict
 *   numeric-string conversion + finite [0,10] validation; existing numeric
 *   representations are preserved through the same validation.
 * - B3-F03: a recognized empty result with no package sources is disclosed as
 *   executed-without-applicable-inputs, never manufactured into coverage or
 *   clean evidence without submitted dependency inputs.
 * - B3-F05: outer-container validity never conceals malformed nested package /
 *   advisory / vulnerability populations — disclosed sub-population counters.
 * - C1 process-outcome classification gates evidence admission; per-scan
 *   single-stream reconciliation (RC-2); attribution = repository containment
 *   + membership in the submitted scan set (targets ∪ collected lockfiles) —
 *   never a fabricated `'lockfile'` path, never a fabricated `'unknown'`
 *   package identity.
 * - Network: the engine's sole documented network provider — permitted,
 *   disclosed per-run (B1-F04 wording); no offline guarantee claimed, no
 *   network-policy change.
 */
import { existsSync, readdirSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { IGNORED_DIRS } from '../ignore.mjs';
import { classifyProcessOutcome, reconcilePopulations } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

/** Map OSV database severity strings to our enum. */
const OSV_SEVERITY = /** @type {Record<string, Severity>} */ ({
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
});

/** Ordinal severity rank, for keeping the highest. */
const SEVERITY_ORDER = /** @type {Record<Severity, number>} */ ({ critical: 4, high: 3, medium: 2, low: 1 });

/** Lockfile basenames to pick up at the repo root (outside the scan targets). */
const ROOT_LOCKFILES = [
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'npm-shrinkwrap.json',
  'composer.lock',
  'requirements.txt',
  'Pipfile.lock',
  'poetry.lock',
  // I4-02: uv.lock is a supported osv-scanner input (since v1.9; boundary
  // 2.7.1 verified against the Zulip specimen — PyPI ecosystems admitted).
  // Without this entry the analyzer's uv.lock result was produced but
  // EXCLUDED by the submission-membership attribution gate ('outside the
  // submitted scan set').
  'uv.lock',
  'go.mod',
  'go.sum',
  'Cargo.lock',
  'Gemfile.lock',
  'pom.xml',
  'build.gradle',
];

/**
 * Absolute paths of every lockfile in the repo (root + workspace subdirs),
 * skipping ignored dirs. osv-scanner needs these explicit paths because the
 * config `targets` are source dirs that may not contain the lockfiles.
 * @param {string} repoRoot
 * @returns {string[]}
 */
export function collectRepoLockfiles(repoRoot) {
  /** @type {string[]} */
  const found = [];
  /** @param {string} dir */
  const walk = (dir) => {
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
        walk(abs);
      } else if (entry.isFile() && ROOT_LOCKFILES.includes(entry.name)) {
        found.push(abs);
      }
    }
  };
  walk(repoRoot);
  return found.sort();
}

/**
 * One admitted osv-scanner package (already attributed; the canonical
 * dependency identity is preserved).
 * @typedef {Object} OsvAdmittedPackage
 * @property {string} name — validated non-empty package name (never 'unknown').
 * @property {string | null} version
 * @property {string | null} ecosystem
 * @property {string} file — repo-relative lockfile path.
 * @property {string[]} cveIds
 * @property {string[]} primaryIds
 * @property {Array<{ primary: string; identifiers: string[] }>} groups
 * @property {Severity} severity
 * @property {string | null} title
 */

/**
 * One `osv-scanner scan source --format json` population analysis.
 * @typedef {Object} OsvAnalysis
 * @property {'absent' | 'not-json' | 'invalid' | 'valid'} output
 * @property {string | null} reason
 * @property {number} entries — raw result entries (one per scanned source).
 * @property {number} malformed — structurally invalid result entries.
 * @property {number} unattributable — valid results outside the repository.
 * @property {number} outOfScope — repo-contained results outside the submitted scan set.
 * @property {number} retainedResults — results yielding at least one admitted package finding.
 * @property {number} excludedResults — valid results yielding zero admitted package findings.
 * @property {number} excludedPackages — valid packages without advisory evidence (disclosed, never findings).
 * @property {number} malformedPackages — nested packages without a valid non-empty name (B3-F05).
 * @property {number} malformedAdvisories — nested groups entries without string ids.
 * @property {number} malformedVulnerabilities — nested vulnerability entries without a string id.
 * @property {number} invalidSeverities — max_severity values failing strict conversion/[0,10] (B3-F01).
 * @property {number} invalidIdentities — package/version/ecosystem values that are present but not strings (B3-R03).
 * @property {OsvAdmittedPackage[]} retained
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one `osv-scanner scan source --format json` population. Admission
 * unit = `results[]` entry (one per scanned source); the retained finding unit
 * is the package (preserved per-package model). Nested malformed populations
 * are disclosed, never concealed by outer validity (B3-F05).
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string[]} scanSet — the ACTUAL submitted scan targets + lockfiles (absolute).
 * @returns {OsvAnalysis}
 */
export function analyzeOsvOutput(stdout, repoRoot, scanSet) {
  const text = String(stdout ?? '').trim();
  /** @type {OsvAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    unattributable: 0,
    outOfScope: 0,
    retainedResults: 0,
    excludedResults: 0,
    excludedPackages: 0,
    malformedPackages: 0,
    malformedAdvisories: 0,
    malformedVulnerabilities: 0,
    invalidSeverities: 0,
    invalidIdentities: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'osv-scanner produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'osv-scanner output is not JSON';
    return analysis;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    analysis.output = 'invalid';
    analysis.reason = 'osv-scanner output is not a JSON object';
    return analysis;
  }
  const doc = /** @type {Record<string, unknown>} */ (parsed);
  if (!Array.isArray(doc.results)) {
    analysis.output = 'invalid';
    analysis.reason = 'osv-scanner output carries no results array';
    return analysis;
  }
  analysis.output = 'valid';

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  const submitted = new Set(scanSet.map((p) => normalize(p)));

  for (const entry of doc.results) {
    analysis.entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformed += 1;
      continue;
    }
    const result = /** @type {Record<string, unknown>} */ (entry);
    const rawSource = result.source;
    const sourcePath =
      rawSource !== null && typeof rawSource === 'object' && !Array.isArray(rawSource)
        ? /** @type {Record<string, unknown>} */ (rawSource).path
        : null;
    if (typeof sourcePath !== 'string' || sourcePath.length === 0 || !isAbsolute(sourcePath)) {
      analysis.malformed += 1;
      continue;
    }
    const normalized = normalize(sourcePath);
    // B1-F01 attribution: containment, then submission membership.
    if (!(normalized === root || normalized.startsWith(rootBoundary))) {
      analysis.unattributable += 1;
      continue;
    }
    if (!submitted.has(normalized)) {
      analysis.outOfScope += 1;
      continue;
    }
    const repoFile = relative(root, normalized).replace(/^[/\\]+/, '');

    const packages = result.packages;
    if (!Array.isArray(packages)) {
      analysis.malformed += 1;
      continue;
    }
    let resultFindings = 0;
    for (const pkgEntry of packages) {
      if (pkgEntry === null || typeof pkgEntry !== 'object' || Array.isArray(pkgEntry)) {
        analysis.malformedPackages += 1;
        continue;
      }
      const pkg = /** @type {Record<string, unknown>} */ (pkgEntry);
      const pkgInfo = pkg.package;
      const name =
        pkgInfo !== null && typeof pkgInfo === 'object' && !Array.isArray(pkgInfo)
          ? /** @type {Record<string, unknown>} */ (pkgInfo).name
          : null;
      if (typeof name !== 'string' || name.length === 0) {
        // B3-F05/B3-F06: a package without a validated identity is disclosed,
        // never fabricated into an 'unknown' finding.
        analysis.malformedPackages += 1;
        continue;
      }
      const pkgRecord = /** @type {Record<string, unknown>} */ (pkgInfo);
      // B3-R03: dependency identity components are admitted ONLY as strings;
      // present-but-structured values remain explicitly unresolved (null),
      // never String()-coerced.
      const rawVersion = pkgRecord.version;
      const rawEcosystem = pkgRecord.ecosystem;
      if (rawVersion !== undefined && rawVersion !== null && typeof rawVersion !== 'string') analysis.invalidIdentities += 1;
      if (rawEcosystem !== undefined && rawEcosystem !== null && typeof rawEcosystem !== 'string') analysis.invalidIdentities += 1;
      const version = typeof rawVersion === 'string' ? rawVersion : null;
      const ecosystem = typeof rawEcosystem === 'string' ? rawEcosystem : null;

      // B3-R01: legitimate ABSENCE of nested populations is distinguishable
      // from malformed PRESENCE — non-array containers are disclosed and
      // never silently converted into zero observations.
      const groupsList = pkg.groups;
      const vulnsList = pkg.vulnerabilities;
      const groupsPresent = groupsList !== undefined && groupsList !== null;
      const vulnsPresent = vulnsList !== undefined && vulnsList !== null;
      if (groupsPresent && !Array.isArray(groupsList)) analysis.malformedAdvisories += 1;
      if (vulnsPresent && !Array.isArray(vulnsList)) analysis.malformedVulnerabilities += 1;
      const groups = Array.isArray(groupsList) ? groupsList : [];
      const vulns = Array.isArray(vulnsList) ? vulnsList : [];
      if (groups.length === 0 && vulns.length === 0) {
        // A valid package with no advisory populations yields no finding —
        // disclosed as an excluded package (never manufactured coverage).
        analysis.excludedPackages += 1;
        continue;
      }

      /** @type {string[]} */
      const cveIds = [];
      /** @type {string[]} */
      const primaryIds = [];
      /** @type {Array<{ primary: string; identifiers: string[] }>} */
      const advisoryGroups = [];
      let severity = /** @type {Severity} */ ('medium');

      for (const groupEntry of groups) {
        if (groupEntry === null || typeof groupEntry !== 'object' || Array.isArray(groupEntry)) {
          analysis.malformedAdvisories += 1;
          continue;
        }
        const group = /** @type {Record<string, unknown>} */ (groupEntry);
        const ids = Array.isArray(group.ids)
          ? group.ids.filter((id) => typeof id === 'string')
          : [];
        if (ids.length === 0) {
          analysis.malformedAdvisories += 1;
          continue;
        }
        const groupIdentifiers = [...ids];
        const aliasList = group.aliases;
        if (aliasList !== undefined && aliasList !== null && !Array.isArray(aliasList)) analysis.malformedAdvisories += 1;
        for (const alias of Array.isArray(aliasList) ? aliasList : []) {
          if (typeof alias === 'string') {
            cveIds.push(alias);
            groupIdentifiers.push(alias);
          }
        }
        primaryIds.push(ids[0]);
        advisoryGroups.push({ primary: ids[0], identifiers: [...new Set(groupIdentifiers)] });
        for (const id of ids) cveIds.push(id);
        // B3-F01: captured max_severity values are JSON STRINGS — strict
        // numeric-string conversion + finite [0,10] validation; numeric
        // representations preserved through the same validation.
        const ms = group.max_severity;
        if (ms !== undefined && ms !== null) {
          const score = typeof ms === 'number' ? ms : typeof ms === 'string' ? Number.parseFloat(ms) : Number.NaN;
          if (typeof ms === 'string' && !/^[+-]?(\d+(\.\d+)?|\.\d+)$/.test(ms.trim())) {
            analysis.invalidSeverities += 1;
          } else if (!Number.isFinite(score) || score < 0 || score > 10) {
            analysis.invalidSeverities += 1;
          } else {
            severity = maxSeverity(severity, cvssToSeverity(score));
          }
        }
      }

      for (const vulnEntry of vulns) {
        if (vulnEntry === null || typeof vulnEntry !== 'object' || Array.isArray(vulnEntry)) {
          analysis.malformedVulnerabilities += 1;
          continue;
        }
        const vuln = /** @type {Record<string, unknown>} */ (vulnEntry);
        const id = typeof vuln.id === 'string' && vuln.id.length > 0 ? vuln.id : null;
        if (id === null) {
          analysis.malformedVulnerabilities += 1;
          continue;
        }
        cveIds.push(id);
        primaryIds.push(id);
        const vulnIdentifiers = [id];
        const aliasList = vuln.aliases;
        if (aliasList !== undefined && aliasList !== null && !Array.isArray(aliasList)) analysis.malformedVulnerabilities += 1;
        for (const alias of Array.isArray(aliasList) ? aliasList : []) {
          if (typeof alias === 'string') {
            cveIds.push(alias);
            vulnIdentifiers.push(alias);
          }
        }
        advisoryGroups.push({ primary: id, identifiers: [...new Set(vulnIdentifiers)] });
        const dbSpecific = vuln.database_specific;
        const dbSeverity =
          dbSpecific !== null && typeof dbSpecific === 'object' && !Array.isArray(dbSpecific)
            ? /** @type {Record<string, unknown>} */ (dbSpecific).severity
            : null;
        if (typeof dbSeverity === 'string') {
          const mapped = OSV_SEVERITY[dbSeverity.toUpperCase()];
          if (mapped) severity = maxSeverity(severity, mapped);
        }
      }

      if (advisoryGroups.length === 0) {
        analysis.excludedPackages += 1;
        continue;
      }
      const uniqueCves = [...new Set(cveIds)].sort();
      const uniquePrimaries = [...new Set(primaryIds)].sort();
      analysis.retained.push({
        name,
        version,
        ecosystem,
        file: repoFile,
        cveIds: uniqueCves,
        primaryIds: uniquePrimaries,
        groups: advisoryGroups,
        severity,
        title: uniqueCves[0] ?? null,
      });
      resultFindings += 1;
    }
    // Result-level partition: one stream unit per scanned source.
    if (resultFindings > 0) analysis.retainedResults += 1;
    else analysis.excludedResults += 1;
  }

  // C1 population equations (single enumerable stream over results entries).
  const validApplication = analysis.retainedResults + analysis.excludedResults + analysis.unattributable + analysis.outOfScope;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retainedResults,
      excluded: analysis.excludedResults + analysis.unattributable + analysis.outOfScope,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled !== false;
  return analysis;
}

/** Bounded declared-version token from `osv-scanner --version` (first line). */
const VERSION_OUTPUT_MAX = 120;
const VERSION_RE = /^osv-scanner version: (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * Probe the analyzer's own declared version (first line of the 4-line banner).
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeOsvVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('osv-scanner', ['--version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const firstLine = String(capture.stdout ?? '').split(/\r?\n/, 1)[0].trim();
    if (firstLine.length > VERSION_OUTPUT_MAX) return null;
    const match = VERSION_RE.exec(firstLine);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * Create the osv provider over injectable runner seams.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createOsvProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'osv',
    name: 'OSV-Scanner',
    available: () => commandAvailable('osv-scanner'),
    applicable: () => true,
    async run(_config, ctx) {
      const existing = ctx.targets.filter((target) => existsSync(target));
      // Lockfiles almost always live at the repo root, which the config
      // `targets` (source-scan hints) may exclude — scan them explicitly so a
      // monorepo- or folder-derived target list can't silently skip CVEs.
      const lockfiles = collectRepoLockfiles(ctx.repoRoot);
      const scanSet = [...new Set([...existing, ...lockfiles])];
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };
      if (scanSet.length === 0) {
        ctx.log('  no existing targets and no lockfiles — nothing to scan');
        // B3-F03: absent applicable inputs is a TYPED non-execution, never
        // manufactured coverage.
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason: 'no osv-scanner inputs — no existing targets and no dependency lockfiles',
          limitations: undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const capture = await attemptRunner(
        'osv-scanner',
        ['scan', 'source', '--format', 'json', '--allow-no-lockfiles', '-r', ...scanSet],
        { cwd: ctx.repoRoot },
      );
      // B3-MC02: observed absence of applicable analyzer inputs is established
      // ONLY by the analyzer's own report (capture osv-02/05: stderr carries
      // "No package sources found") — an empty locally-discovered lockfile
      // list alone never establishes analyzer-reported absence.
      const observedNoSources = /No package sources found/.test(String(capture.stderr ?? ''));
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      // Empirical: exit 1 = vulnerabilities found (NORMAL findings-bearing);
      // exit 0 = clean; 127/128/other = declared failures (empty stdout).
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);
      if (!compatible) {
        return {
          findings: [],
          status: 'failed',
          reason: `osv-scanner invocation failed: ${outcome.reason}`,
          limitations: [`osv-scanner invocation failed: ${outcome.reason}`],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }
      const analysis = analyzeOsvOutput(capture.stdout ?? '', ctx.repoRoot, scanSet);
      if (analysis.output !== 'valid') {
        return {
          findings: [],
          status: 'failed',
          reason: `osv-scanner produced no usable analysis evidence: ${analysis.reason ?? 'unusable payload'}`,
          limitations: [analysis.reason ?? 'unusable payload'],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const version = await probeOsvVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('osv-scanner');

      /** @type {string[]} */
      const blockers = [];
      if (analysis.malformed > 0) {
        blockers.push(`osv ${analysis.malformed} malformed result entrie(s) — excluded, never findings`);
      }
      if (analysis.malformedPackages > 0) {
        blockers.push(`osv ${analysis.malformedPackages} package entrie(s) without a validated identity — excluded, never findings (B3-F06)`);
      }
      if (analysis.malformedAdvisories > 0 || analysis.malformedVulnerabilities > 0) {
        blockers.push(`osv ${analysis.malformedAdvisories + analysis.malformedVulnerabilities} malformed advisory/vulnerability entrie(s) — excluded, disclosed (B3-F05)`);
      }
      if (analysis.unattributable > 0) {
        blockers.push(`osv ${analysis.unattributable} result entrie(s) could not be attributed to the repository — excluded`);
      }
      if (analysis.outOfScope > 0) {
        blockers.push(`osv ${analysis.outOfScope} result entrie(s) outside the submitted scan set — excluded`);
      }
      if (!analysis.partitionReconciled) {
        blockers.push('osv result populations do not reconcile — accounting unestablished');
      }
      // B3-R04: an exit-1 findings-bearing contract never independently
      // establishes clean evidence without admitted findings.
      if (outcome.conclusion === 'non-zero-exit' && outcome.status === 1 && analysis.retained.length === 0) {
        blockers.push('osv exited 1 (vulnerabilities declared) with no admitted findings — accounting unestablished, never clean');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (analysis.invalidSeverities > 0) {
        limitations.push(`osv ${analysis.invalidSeverities} max_severity observation(s) failed strict numeric-string/[0,10] validation — ignored, severity evidence preserved elsewhere (B3-F01)`);
      }
      if (analysis.invalidIdentities > 0) {
        limitations.push(`osv ${analysis.invalidIdentities} dependency identity component(s) present but not strings — left unresolved, never coerced (B3-R03)`);
      }
      if (analysis.excludedPackages > 0) {
        limitations.push(`osv ${analysis.excludedPackages} package population(s) without advisory evidence — excluded, never findings`);
      }
      if (lockfiles.length === 0) {
        limitations.push(
          observedNoSources
            ? 'osv-scanner observed no package sources (analyzer-reported) — no applicable dependency inputs (B3-MC02)'
            : 'osv applicable-input coverage unestablished — no lockfiles discovered locally and no analyzer source observation (B3-MC02)',
        );
      }
      limitations.push('osv-scanner performs its documented advisory-API queries — the engine\'s sole documented network provider; no network flags are passed; absence of observed network output does not establish absence of network activity (B1-F04)');
      if (launcher.path === null) limitations.push('osv identity: launcher not resolved');
      if (version === null) limitations.push('osv identity: version declaration unavailable');

      // B3-R04: an execution without established applicable dependency inputs
      // can never silently become an ordinary analyzed-clean completion.
      // MC01/B3: partial completion requires usable analysis evidence —
      // retained findings OR a genuinely clean recognized run WITH submitted
      // dependency inputs.
      const cleanRun =
        outcome.conclusion === 'zero-exit' &&
        analysis.output === 'valid' &&
        analysis.entries === 0 &&
        analysis.malformed === 0 &&
        analysis.unattributable === 0 &&
        analysis.outOfScope === 0;
      const usableEvidence = analysis.retained.length > 0 || (cleanRun && lockfiles.length > 0);
      const status = analysis.retained.length > 0
        ? (blockers.length > 0 ? 'partially-completed' : undefined)
        : blockers.length > 0
          ? 'failed'
          : lockfiles.length === 0
            ? (observedNoSources ? 'not-applicable' : 'partially-completed')
            : undefined;
      const reason = analysis.retained.length === 0 && blockers.length === 0 && lockfiles.length === 0
        ? observedNoSources
          ? 'osv-scanner reported no package sources — no applicable dependency inputs (B3-MC02)'
          : 'osv executed with unestablished applicable-input coverage — no lockfiles discovered locally and no analyzer source observation (B3-MC02)'
        : undefined;
      const findings = analysis.retained.map((item) => toFinding(item));

      return {
        findings,
        status,
        reason,
        limitations: [...new Set(limitations)],
        completeness: 'unknown',
        semanticContext: 'unknown',
        counts: nullCounts,
        effectiveIdentity: {
          binary: launcher.path,
          version,
          provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
        },
      };
    },
  };
  return provider;
}

/** The registry instance (production runners). */
export const osvProvider = createOsvProvider();

/**
 * Build a dependency finding from one admitted package (already attributed).
 * Canonical dependency identity preserved verbatim (id, dependency object,
 * severity bucketing, remediation contract).
 * @param {OsvAdmittedPackage} item
 * @returns {Finding}
 */
function toFinding(item) {
  const uniqueCves = item.cveIds;
  const uniquePrimaries = item.primaryIds;
  return {
    id: `osv:${item.name}:${item.ecosystem ?? ''}`,
    kind: 'dependency',
    file: item.file,
    line: null,
    column: null,
    severity: item.severity,
    pillar: 'security',
    teardownId: null,
    title: item.title ?? `Vulnerable dependency ${item.name}`,
    message: uniqueCves.length > 0 ? `${uniquePrimaries.length} primary identifier(s), ${uniqueCves.length} identifier(s)` : null,
    fixSummary: item.version
      ? `The advisory record reports the affected version: ${item.version}. Reported evidence, not an independently verified compatible upgrade target — consult the advisory or ecosystem database, establish a non-vulnerable release suitable for this project, then upgrade and re-scan.`
      : `Consult the advisory or ecosystem database, establish a non-vulnerable release suitable for this project, then upgrade and re-scan.`,
    source: { provider: 'osv', ruleId: uniqueCves[0] ?? null },
    dependency: {
      package: item.name,
      version: item.version,
      ecosystem: item.ecosystem,
      cveIds: uniqueCves,
      primaryIds: uniquePrimaries,
      groups: item.groups,
    },
  };
}

/**
 * Parse `osv-scanner --format json` output into dependency findings.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseOsvJson(stdout, repoRoot) {
  const parsed = JSON.parse(stdout);
  const results = /** @type {Array<Record<string, any>>} */ (Array.isArray(parsed.results) ? parsed.results : []);
  /** @type {Finding[]} */
  const findings = [];

  for (const result of results) {
    const absolutePath = String(result.source?.path ?? '');
    const file = absolutePath.startsWith(repoRoot)
      ? absolutePath.slice(repoRoot.length).replace(/^[/\\]+/, '')
      : absolutePath || 'lockfile';

    const packages = /** @type {Array<Record<string, any>>} */ (Array.isArray(result.packages) ? result.packages : []);
    for (const pkg of packages) {
      const name = String(pkg.package?.name ?? 'unknown');
      const version = pkg.package?.version != null ? String(pkg.package.version) : null;
      const ecosystem = pkg.package?.ecosystem != null ? String(pkg.package.ecosystem) : null;
      const groups = /** @type {Array<Record<string, any>>} */ (Array.isArray(pkg.groups) ? pkg.groups : []);
      const vulns = /** @type {Array<Record<string, any>>} */ (Array.isArray(pkg.vulnerabilities) ? pkg.vulnerabilities : []);
      if (groups.length === 0 && vulns.length === 0) continue;

      /** @type {string[]} */
      const cveIds = [];
      /** @type {string[]} */
      const primaryIds = [];
      /** @type {Array<{ primary: string; identifiers: string[] }>} */
      const advisoryGroups = [];
      /** @type {string[]} */
      const titles = [];
      let severity = /** @type {Severity} */ ('medium');

      // Preferred: osv-scanner v2 `groups` — one entry per advisory, with the
      // numeric CVSS `max_severity`.
      for (const group of groups) {
        const ids = /** @type {any[]} */ (Array.isArray(group.ids) ? group.ids : []);
        const groupIdentifiers = [];
        for (const id of ids) {
          if (typeof id === 'string') {
            cveIds.push(id);
            groupIdentifiers.push(id);
          }
        }
        for (const alias of /** @type {any[]} */ (Array.isArray(group.aliases) ? group.aliases : [])) {
          if (typeof alias === 'string') {
            cveIds.push(alias);
            groupIdentifiers.push(alias);
          }
        }
        // Canonical identity: the advisory's own id (first entry), which may
        // be aliased by CVEs / GHSA / GO ids in other findings (REG-015).
        if (typeof ids[0] === 'string') {
          primaryIds.push(ids[0]);
          advisoryGroups.push({ primary: ids[0], identifiers: [...new Set(groupIdentifiers)] });
        }
        if (typeof group.max_severity === 'string') {
          const score = Number.parseFloat(group.max_severity);
          if (!Number.isNaN(score)) severity = maxSeverity(severity, cvssToSeverity(score));
        }
      }

      // Fallback: detailed `vulnerabilities` entries (v1 / additional detail).
      for (const vuln of vulns) {
        const id = String(vuln.id ?? '');
        if (id) {
          cveIds.push(id);
          primaryIds.push(id);
          const vulnIdentifiers = [id];
          for (const alias of /** @type {any[]} */ (Array.isArray(vuln.aliases) ? vuln.aliases : [])) {
            if (typeof alias === 'string') {
              cveIds.push(alias);
              vulnIdentifiers.push(alias);
            }
          }
          advisoryGroups.push({ primary: id, identifiers: [...new Set(vulnIdentifiers)] });
        }
        const dbSeverity = vuln.database_specific?.severity;
        if (typeof dbSeverity === 'string') {
          const mapped = OSV_SEVERITY[dbSeverity.toUpperCase()];
          if (mapped) severity = maxSeverity(severity, mapped);
        }
        if (typeof vuln.summary === 'string') titles.push(vuln.summary);
      }

      const uniqueCves = [...new Set(cveIds)].sort();
      const uniquePrimaries = [...new Set(primaryIds)].sort();
      findings.push({
        id: `osv:${name}:${ecosystem ?? ''}`,
        kind: 'dependency',
        file,
        line: null,
        column: null,
        severity,
        pillar: 'security',
        teardownId: null,
        title: titles[0] ?? uniqueCves[0] ?? `Vulnerable dependency ${name}`,
        message: uniqueCves.length > 0 ? `${uniquePrimaries.length} advisory group(s), ${uniqueCves.length} identifier(s)` : null,
        fixSummary: version
          ? `The advisory record reports the affected version: ${version}. Reported evidence, not an independently verified compatible upgrade target — consult the advisory or ecosystem database, establish a non-vulnerable release suitable for this project, then upgrade and re-scan.`
          : `Consult the advisory or ecosystem database, establish a non-vulnerable release suitable for this project, then upgrade and re-scan.`,
        source: { provider: 'osv', ruleId: uniqueCves[0] ?? null },
        dependency: { package: name, version, ecosystem, cveIds: uniqueCves, primaryIds: uniquePrimaries, groups: advisoryGroups },
      });
    }
  }

  return findings;
}

/**
 * Bucket a CVSS base score into the shared severity enum.
 * @param {number} score — 0.0–10.0.
 * @returns {Severity}
 */
function cvssToSeverity(score) {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

/**
 * Return the more severe of two severities.
 * @param {Severity} a
 * @param {Severity} b
 * @returns {Severity}
 */
function maxSeverity(a, b) {
  return SEVERITY_ORDER[b] > SEVERITY_ORDER[a] ? b : a;
}
