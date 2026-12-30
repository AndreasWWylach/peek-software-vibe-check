// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Trivy provider — filesystem vulnerability + secret scanning.
 *
 * Trivy is the "second opinion" engine: its secret scanner (which embeds
 * gitleaks' rules) and its vulnerability DB overlap gitleaks + osv-scanner.
 * Rather than treat that overlap as noise, the engine's corroboration layer
 * collapses findings that two engines agree on and annotates them
 * (`corroboratedBy`). See `src/findings.mjs` → `corroborateFindings`.
 *
 * Finding mapping:
 *   - `Vulnerabilities` → `kind: 'dependency'` (merges with osv-scanner by
 *     package+ecosystem, CVE ids unioned).
 *   - `Secrets` → `kind: 'hygiene'`, advisory (gitleaks is the scoring secret
 *     engine; trivy confirms). The secret VALUE is never echoed into findings.
 *
 * Only `vuln` + `secret` scanners run (`--scanners vuln,secret`) — IaC
 * misconfiguration is checkov's job, so Trivy's misconfig scanner is skipped.
 *
 * WP1-C5-B3 execution-integrity adoption (empirical contract, trivy 0.76.2,
 * captures trivy-01..07):
 * - Invocation: `trivy fs <repoRoot> --scanners vuln,secret --format json
 *   --quiet --skip-dirs <IGNORED_DIRS>`.
 * - Findings-bearing exit IS 0 (34 vulnerabilities incl. 4 CRITICAL → exit 0;
 *   `--exit-code` not passed) — ZERO-EXIT is the only compatible outcome;
 *   exit 1 = FATAL failure with EMPTY stdout (never silent findings).
 * - B3-F04: recognition requires report metadata — `SchemaVersion` + an
 *   `ArtifactName` contained in the submitted scan root; a CLEAN report
 *   legitimately OMITS `Results`; arbitrary or mismatched metadata never
 *   establishes clean evidence.
 * - B3-F02: secret `StartLine`/`EndLine` are NUMERIC — numeric admission
 *   only, no speculative string compatibility.
 * - B3-F05: outer-container validity never conceals malformed nested
 *   vulnerability/secret populations — disclosed sub-population counters.
 * - B3-F06: unknown severity words never fabricate authority and never
 *   suppress evidence — reported as low advisories with disclosure; the
 *   canonical dependency identity, severity mapping and remediation
 *   contracts are preserved.
 * - C1 process-outcome classification gates evidence admission; per-scan
 *   single-stream reconciliation (RC-2); `Match`/`Code` are never consumed
 *   (Code carries RAW source lines — credential non-persistence).
 * - Network: trivy vulnerability-DB updates are the second documented network
 *   consumer — disclosed per-run (B1-F04 wording); no offline guarantee
 *   claimed; DB-update POLICY and coordinate equivalence stay WP1-D.
 */
import { existsSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { IGNORED_DIRS, isEnvFile, isIgnoredDir, isSecretConfigFile, isVendoredPath } from '../ignore.mjs';
import { readLine, shouldSkipSecret } from '../secretClassify.mjs';
import { REPRESENTATION_BOUNDS, classifyProcessOutcome, reconcilePopulations } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

/** Map trivy severity strings to our shared enum. */
const TRIVY_SEVERITY = /** @type {Record<string, Severity>} */ ({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

/** Map trivy package `Type` to OSV-style ecosystem strings (for dedup merge). */
const TRIVY_ECOSYSTEM = /** @type {Record<string, string>} */ ({
  npm: 'npm',
  yarn: 'npm',
  pnpm: 'npm',
  pip: 'PyPI',
  pipenv: 'PyPI',
  poetry: 'PyPI',
  composer: 'Packagist',
  gomod: 'Go',
  gemspec: 'RubyGems',
  bundler: 'RubyGems',
  cargo: 'crates.io',
  pom: 'Maven',
  jar: 'Maven',
  gradle: 'Maven',
  nuget: 'NuGet',
});

/**
 * One `trivy fs --format json` population analysis.
 * @typedef {Object} TrivyAnalysis
 * @property {'absent' | 'not-json' | 'invalid' | 'valid'} output
 * @property {string | null} reason
 * @property {number} entries — raw Results[] containers.
 * @property {number} malformed — structurally invalid result containers (Target invalid).
 * @property {number} unattributable — absolute Targets outside the repository.
 * @property {number} excludedByPolicy — ignored/vendored Targets (deliberate).
 * @property {number} excludedSecrets — classified public-by-design/inert secrets (deliberate).
 * @property {number} retainedResults — results yielding at least one admitted finding.
 * @property {number} excludedResults — valid results yielding zero admitted findings.
 * @property {number} malformedVulns — nested vulnerability entries failing structural admission (B3-F05).
 * @property {number} malformedSecrets — nested secret entries failing structural admission.
 * @property {number} unknownSeverities — vulnerability/secret entries with unrecognized severity words (B3-F06).
 * @property {number} invalidIdentities — installed/fixed version values present but not strings (B3-R03).
 * @property {number} truncatedTitles — titles bounded (RC-5).
 * @property {number} messagesBounded — messages bounded (RC-5).
 * @property {Finding[]} retained
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one `trivy fs --format json` payload. Recognition is metadata-based
 * (B3-F04): the report must identify the submitted scan root via a
 * repo-contained `ArtifactName`; `Results` may legitimately be absent (clean).
 * `Match`/`Code` are never consumed.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root (the submitted scan root).
 * @returns {TrivyAnalysis}
 */
export function analyzeTrivyOutput(stdout, repoRoot) {
  const text = String(stdout ?? '').trim();
  /** @type {TrivyAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    unattributable: 0,
    excludedByPolicy: 0,
    excludedSecrets: 0,
    retainedResults: 0,
    excludedResults: 0,
    malformedVulns: 0,
    malformedSecrets: 0,
    unknownSeverities: 0,
    invalidIdentities: 0,
    truncatedTitles: 0,
    messagesBounded: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'trivy produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'trivy output is not JSON';
    return analysis;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    analysis.output = 'invalid';
    analysis.reason = 'trivy output is not a JSON object';
    return analysis;
  }
  const doc = /** @type {Record<string, unknown>} */ (parsed);
  // B3-F04: report metadata must identify the submitted scan root.
  const artifactName = typeof doc.ArtifactName === 'string' && doc.ArtifactName.length > 0 ? doc.ArtifactName : null;
  // B3-MC01: the supported SchemaVersion is 2 (the empirically established
  // contract — capture trivy-01); any other representation or version never
  // establishes recognition or clean evidence.
  if (doc.SchemaVersion !== 2 || artifactName === null || !isAbsolute(artifactName)) {
    analysis.output = 'invalid';
    analysis.reason = 'trivy report metadata does not identify the submitted scan root — mismatched payload';
    return analysis;
  }
  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  const normalizedArtifact = normalize(artifactName);
  // B3-R02: ArtifactName must be the ACTUAL submitted scan root — an
  // arbitrary descendant never establishes recognition.
  if (normalizedArtifact !== root) {
    analysis.output = 'invalid';
    analysis.reason = 'trivy report ArtifactName does not identify the submitted scan root — mismatched payload';
    return analysis;
  }
  const results = doc.Results;
  if (results === undefined) {
    // Legitimately clean report (capture trivy-03/trivy-06) — recognized.
    analysis.output = 'valid';
    analysis.partitionReconciled = true;
    return analysis;
  }
  // B3-R02: null is not supported by the established contract (captures show
  // ABSENT Results on clean runs) — explicit null is a malformed container.
  if (results === null || !Array.isArray(results)) {
    analysis.output = 'invalid';
    analysis.reason = 'trivy report Results is neither an array nor omitted';
    return analysis;
  }
  analysis.output = 'valid';

  for (const entry of results) {
    analysis.entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformed += 1;
      continue;
    }
    const result = /** @type {Record<string, unknown>} */ (entry);
    const rawTarget = result.Target;
    if (typeof rawTarget !== 'string' || rawTarget.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    // B1-F01 attribution: absolute Targets require containment; relative
    // Targets resolve against the scan root (never strip-leading-slash).
    const targetAbs = isAbsolute(rawTarget) ? normalize(rawTarget) : normalize(join(root, rawTarget));
    if (!(targetAbs === root || targetAbs.startsWith(rootBoundary))) {
      analysis.unattributable += 1;
      continue;
    }
    const file = relative(root, targetAbs).replace(/^[/\\]+/, '');
    if (isIgnoredDir(file) || isVendoredPath(file)) {
      analysis.excludedByPolicy += 1;
      continue;
    }

    const type = typeof result.Type === 'string' ? result.Type : '';
    const ecosystem = TRIVY_ECOSYSTEM[type] ?? null;
    // B3-R01: legitimate ABSENCE of nested populations is distinguishable
    // from malformed PRESENCE — non-array containers are disclosed and never
    // silently converted into zero observations.
    const vulnsRaw = result.Vulnerabilities;
    const secretsRaw = result.Secrets;
    const vulnsPresent = vulnsRaw !== undefined && vulnsRaw !== null;
    const secretsPresent = secretsRaw !== undefined && secretsRaw !== null;
    if (vulnsPresent && !Array.isArray(vulnsRaw)) analysis.malformedVulns += 1;
    if (secretsPresent && !Array.isArray(secretsRaw)) analysis.malformedSecrets += 1;
    const vulnsList = Array.isArray(vulnsRaw) ? vulnsRaw : [];
    const secretsList = Array.isArray(secretsRaw) ? secretsRaw : [];
    let resultFindings = 0;

    for (const vulnEntry of vulnsList) {
      if (vulnEntry === null || typeof vulnEntry !== 'object' || Array.isArray(vulnEntry)) {
        analysis.malformedVulns += 1;
        continue;
      }
      const vuln = /** @type {Record<string, unknown>} */ (vulnEntry);
      const cveId = typeof vuln.VulnerabilityID === 'string' && vuln.VulnerabilityID.length > 0 ? vuln.VulnerabilityID : null;
      const pkgName = typeof vuln.PkgName === 'string' && vuln.PkgName.length > 0 ? vuln.PkgName : null;
      if (cveId === null || pkgName === null) {
        analysis.malformedVulns += 1;
        continue;
      }
      const rawSeverity = typeof vuln.Severity === 'string' ? vuln.Severity.toUpperCase() : '';
      const recognized = TRIVY_SEVERITY[rawSeverity];
      if (!recognized) {
        analysis.unknownSeverities += 1;
      }
      const severity = /** @type {Severity} */ (recognized ?? 'low');
      // B3-R03: dependency identity components are admitted ONLY as strings;
      // present-but-structured values remain explicitly unresolved (null).
      const rawInstalled = vuln.InstalledVersion;
      const rawFixed = vuln.FixedVersion;
      if (rawInstalled !== undefined && rawInstalled !== null && typeof rawInstalled !== 'string') analysis.invalidIdentities += 1;
      if (rawFixed !== undefined && rawFixed !== null && typeof rawFixed !== 'string') analysis.invalidIdentities += 1;
      const installed = typeof rawInstalled === 'string' ? rawInstalled : null;
      // I5-02/F03: the advisory record's fixed-version information is
      // bounded reported evidence (same bound as the legacy parser) — never
      // an interpreted compatible upgrade target.
      const fixed =
        typeof rawFixed === 'string' && rawFixed.length > 0 && rawFixed.length <= 200 ? rawFixed : null;
      const title =
        typeof vuln.Title === 'string' && vuln.Title.length > 0
          ? vuln.Title
          : `${pkgName}: ${cveId}`;
      const description = typeof vuln.Description === 'string' ? vuln.Description : null;
      // RC-5 disclosure corresponds to actual truncation.
      if (title.length > REPRESENTATION_BOUNDS.title) analysis.truncatedTitles += 1;
      if (description !== null && description.length > REPRESENTATION_BOUNDS.message) analysis.messagesBounded += 1;
      analysis.retained.push(toVulnFinding({
        cveId,
        pkgName,
        installed,
        fixed,
        title,
        description,
        severity,
        advisory: !recognized,
        file,
        ecosystem,
      }));
      resultFindings += 1;
    }

    for (const secretEntry of secretsList) {
      if (secretEntry === null || typeof secretEntry !== 'object' || Array.isArray(secretEntry)) {
        analysis.malformedSecrets += 1;
        continue;
      }
      const secret = /** @type {Record<string, unknown>} */ (secretEntry);
      const ruleId = typeof secret.RuleID === 'string' && secret.RuleID.length > 0 ? secret.RuleID : null;
      if (ruleId === null) {
        analysis.malformedSecrets += 1;
        continue;
      }
      // B3-F02: numeric coordinates only — no speculative string handling.
      const line = typeof secret.StartLine === 'number' && Number.isSafeInteger(secret.StartLine) && secret.StartLine > 0 ? /** @type {number} */ (secret.StartLine) : null;
      // Existing classification preserved at admission: public-by-design /
      // inert values are deliberate exclusions (the value is read transiently,
      // never persisted).
      if (line !== null && shouldSkipSecret(readLine(targetAbs, line), targetAbs)) {
        analysis.excludedSecrets += 1;
        continue;
      }
      const rawSeverity = typeof secret.Severity === 'string' ? secret.Severity.toUpperCase() : '';
      const recognized = TRIVY_SEVERITY[rawSeverity];
      if (!recognized) {
        analysis.unknownSeverities += 1;
      }
      const severity = /** @type {Severity} */ (recognized ?? 'low');
      const secretTitle = typeof secret.Title === 'string' && secret.Title.length > 0 ? secret.Title : 'Hardcoded secret';
      const configFile = isEnvFile(file) || isSecretConfigFile(file);
      if ((configFile ? 'Committed secret in config' : secretTitle).length > REPRESENTATION_BOUNDS.title) analysis.truncatedTitles += 1;
      analysis.retained.push(toSecretFinding({
        ruleId,
        title: secretTitle,
        category: typeof secret.Category === 'string' ? secret.Category : 'potential',
        severity,
        file,
        line,
        configFile,
      }));
      resultFindings += 1;
    }

    if (resultFindings > 0) analysis.retainedResults += 1;
    else analysis.excludedResults += 1;
  }

  // C1 population equations (single enumerable stream over Results entries).
  const validApplication = analysis.retainedResults + analysis.excludedResults + analysis.unattributable + analysis.excludedByPolicy;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retainedResults,
      excluded: analysis.excludedResults + analysis.unattributable + analysis.excludedByPolicy,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled !== false;
  return analysis;
}

/** Bounded declared-version token from `trivy --version` (first line). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^Version: (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * Probe the analyzer's own declared version (first line).
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeTrivyVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('trivy', ['--version'], { cwd });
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
 * Create the trivy provider over injectable runner seams.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createTrivyProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'trivy',
    name: 'Trivy (vuln + secrets)',
    available: () => commandAvailable('trivy'),
    applicable: () => true,
    async run(_config, ctx) {
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };
      // Quick gate: skip the (potentially DB-downloading) scan when there is
      // nothing to scan — no dependency manifests anywhere. Typed, never a
      // silent zero-finding completion.
      if (!hasManifests(ctx.repoRoot, ctx.targets)) {
        ctx.log('  no dependency manifests — skipping');
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason: 'no trivy inputs — no dependency manifests in the repository or targets',
          limitations: undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const skipDirs = [...IGNORED_DIRS].join(',');
      const args = [
        'fs', ctx.repoRoot,
        '--scanners', 'vuln,secret',
        '--format', 'json',
        '--quiet',
        '--skip-dirs', skipDirs,
      ];
      const capture = await attemptRunner('trivy', args, { cwd: ctx.repoRoot });
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      // Empirical: findings-bearing exit IS 0 — ZERO-EXIT is the only
      // compatible outcome; exit 1 = FATAL (empty stdout) declared failure.
      const compatible = outcome.conclusion === 'zero-exit';
      if (!compatible) {
        return {
          findings: [],
          status: 'failed',
          reason: `trivy invocation failed: ${outcome.reason}`,
          limitations: [`trivy invocation failed: ${outcome.reason}`],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }
      const analysis = analyzeTrivyOutput(capture.stdout ?? '', ctx.repoRoot);
      if (analysis.output !== 'valid') {
        return {
          findings: [],
          status: 'failed',
          reason: `trivy produced no usable analysis evidence: ${analysis.reason ?? 'unusable payload'}`,
          limitations: [analysis.reason ?? 'unusable payload'],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const version = await probeTrivyVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('trivy');

      /** @type {string[]} */
      const blockers = [];
      if (analysis.malformed > 0) {
        blockers.push(`trivy ${analysis.malformed} malformed result container(s) — excluded, never findings`);
      }
      if (analysis.malformedVulns > 0 || analysis.malformedSecrets > 0) {
        blockers.push(`trivy ${analysis.malformedVulns + analysis.malformedSecrets} malformed vulnerability/secret entrie(s) — excluded, disclosed (B3-F05)`);
      }
      if (analysis.unattributable > 0) {
        blockers.push(`trivy ${analysis.unattributable} result container(s) could not be attributed to the repository — excluded`);
      }
      if (!analysis.partitionReconciled) {
        blockers.push('trivy result populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (analysis.excludedByPolicy > 0) {
        limitations.push(`trivy ${analysis.excludedByPolicy} target(s) excluded by policy (ignored/vendored)`);
      }
      if (analysis.excludedSecrets > 0) {
        limitations.push(`trivy ${analysis.excludedSecrets} secret entrie(s) excluded by classification (public-by-design/inert)`);
      }
      // R06 (WP1-D): unresolved same-line secret multiplicity — retained trivy
      // secret observations that share indistinguishable line-level
      // coordinates cannot be separated into distinct credentials without
      // reading the values (prohibited). Preserved conservatively; disclosed.
      for (const [location, count] of groupSecretsByLine(analysis.retained)) {
        limitations.push(`trivy reported ${count} secret observation(s) at ${location} sharing indistinguishable line-level coordinates — the number of distinct credentials at that location cannot be established from coordinates alone; observations are preserved conservatively`);
      }
      if (analysis.unknownSeverities > 0) {
        limitations.push(`trivy ${analysis.unknownSeverities} entrie(s) with unrecognized severity — reported as low advisories, never fabricated authority (B3-F06)`);
      }
      if (analysis.invalidIdentities > 0) {
        limitations.push(`trivy ${analysis.invalidIdentities} dependency identity component(s) present but not strings — left unresolved, never coerced (B3-R03)`);
      }
      if (analysis.truncatedTitles > 0) {
        limitations.push(`trivy ${analysis.truncatedTitles} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
      }
      if (analysis.messagesBounded > 0) {
        limitations.push(`trivy ${analysis.messagesBounded} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
      }
      limitations.push('trivy vulnerability-DB updates are the second documented network consumer; no network flags are passed; absence of observed update output does not establish absence of network activity (B1-F04); DB-update policy remains WP1-D');
      if (launcher.path === null) limitations.push('trivy identity: launcher not resolved');
      if (version === null) limitations.push('trivy identity: version declaration unavailable');

      // MC01/B3: partial completion requires usable analysis evidence —
      // retained findings OR a genuinely clean recognized report (Results
      // absent or fully accounted with zero admissions).
      const cleanRun =
        outcome.conclusion === 'zero-exit' &&
        analysis.output === 'valid' &&
        analysis.malformed === 0 &&
        analysis.unattributable === 0 &&
        analysis.excludedByPolicy === 0 &&
        analysis.excludedSecrets === 0 &&
        analysis.retainedResults === 0 &&
        analysis.malformedVulns === 0 &&
        analysis.malformedSecrets === 0;
      const usableEvidence = analysis.retained.length > 0 || cleanRun;

      return {
        findings: analysis.retained,
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `trivy produced no usable analysis evidence: ${blockers[0]}` : undefined,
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
export const trivyProvider = createTrivyProvider();

/**
 * R06 (WP1-D): group retained trivy secret observations by their
 * indistinguishable line-level identity (ruleId + file + line). Returns only
 * groups with more than one observation — the disclosed limitation describes
 * the observation count, never an asserted number of distinct credentials.
 * @param {import('../types.mjs').Finding[]} findings — retained provider findings.
 * @returns {Map<string, number>} location label → observation count.
 */
function groupSecretsByLine(findings) {
  /** @type {Map<string, number>} */
  const groups = new Map();
  for (const finding of findings) {
    if (finding.kind !== 'hygiene') continue;
    const key = `${String(finding.source?.ruleId ?? '')}\u0000${finding.file}\u0000${finding.line ?? 'null'}`;
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  /** @type {Map<string, number>} */
  const out = new Map();
  for (const [key, count] of groups) {
    if (count < 2) continue;
    const [ruleId, file, line] = key.split('\u0000');
    out.set(`${file}:${line} (rule ${ruleId})`, count);
  }
  return out;
}

/**
 * PRODUCTION vulnerability finding (strict admission; no fabricated ids or
 * severities — B3-F06). Canonical dependency identity preserved.
 * @param {{ cveId: string; pkgName: string; installed: string | null; fixed: string | null; title: string; description: string | null; severity: Severity; advisory: boolean; file: string; ecosystem: string | null }} v
 * @returns {Finding}
 */
function toVulnFinding(v) {
  return {
    id: `trivy:${v.cveId}:${v.pkgName}`,
    kind: 'dependency',
    file: v.file,
    line: null,
    column: null,
    severity: v.severity,
    pillar: 'security',
    teardownId: null,
    advisory: v.advisory,
    title: v.title.length > REPRESENTATION_BOUNDS.title ? v.title.slice(0, REPRESENTATION_BOUNDS.title) : v.title,
    message: v.description !== null && v.description.length > REPRESENTATION_BOUNDS.message ? v.description.slice(0, REPRESENTATION_BOUNDS.message) : v.description,
    fixSummary: v.fixed
      ? `The advisory record reports a fixed version: ${v.fixed}. This is reported evidence, not an independently verified compatible upgrade target — establish the non-vulnerable release suitable for this project, then upgrade and re-scan.`
      : null,
    source: { provider: 'trivy', ruleId: v.cveId },
    dependency: { package: v.pkgName, version: v.installed, ecosystem: v.ecosystem, cveIds: [v.cveId], fixedVersion: v.fixed },
  };
}

/**
 * PRODUCTION secret finding (strict admission; the secret value is never
 * echoed; `Match`/`Code` never consumed).
 * @param {{ ruleId: string; title: string; category: string; severity: Severity; file: string; line: number | null; configFile: boolean }} s
 * @returns {Finding}
 */
function toSecretFinding(s) {
  const title = s.configFile ? 'Committed secret in config' : s.title;
  return {
    id: `trivy:${s.ruleId}:${s.file}:${s.line ?? 0}`,
    kind: 'hygiene',
    file: s.file,
    line: s.line,
    column: null,
    severity: s.severity,
    pillar: 'security',
    teardownId: null,
    title: title.length > REPRESENTATION_BOUNDS.title ? title.slice(0, REPRESENTATION_BOUNDS.title) : title,
    message: `Trivy detected a ${s.category} secret (rule: ${s.ruleId}).`,
    // I2-04: the observation does not establish that the value is a real,
    // active credential — an unresolved observation must never
    // unconditionally instruct removal or rotation.
    fixSummary: s.configFile
      ? 'Conventional secret placement — ensure the repo stays private (or gitignore this file) and rotate the value if the repo was ever public.'
      : 'Establish whether the detected value is a real, active credential and whether it is exposed. If confirmed: remove it from the exposed location, use an appropriate secret-management mechanism, and rotate it.',
    source: { provider: 'trivy', ruleId: s.ruleId },
    dependency: null,
    // gitleaks is the scoring secret engine; trivy confirms (advisory).
    advisory: true,
  };
}

/**
 * Parse `trivy fs --format json` into findings.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseTrivyJson(stdout, repoRoot) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  const results = /** @type {Array<Record<string, any>> | undefined} */ (parsed?.Results);
  if (!Array.isArray(results)) return [];

  /** @type {Finding[]} */
  const findings = [];
  for (const result of results) {
    const target = String(result.Target ?? '');
    const file = relpath(target, repoRoot);
    if (isIgnoredDir(file)) continue;

    const type = String(result.Type ?? '');
    const ecosystem = TRIVY_ECOSYSTEM[type] ?? null;

    for (const vuln of /** @type {Array<Record<string, any>>} */ (result.Vulnerabilities ?? [])) {
      findings.push(vulnFinding(vuln, file, ecosystem));
    }
    for (const secret of /** @type {Array<Record<string, any>>} */ (result.Secrets ?? [])) {
      // Skip public-by-design / inert values (placeholders, alphabet constants,
      // Firebase Auth REST keys) — same classification as gitleaks.
      const line = typeof secret.StartLine === 'number' ? /** @type {number} */ (secret.StartLine) : null;
      const abs = isAbsolute(file) ? file : join(repoRoot, file);
      if (line != null && shouldSkipSecret(readLine(abs, line), abs)) continue;
      findings.push(secretFinding(secret, file));
    }
  }
  return findings;
}

/**
 * A trivy vulnerability → dependency finding (merges with osv-scanner by package).
 * @param {Record<string, any>} vuln
 * @param {string} file — repo-relative lockfile path.
 * @param {string | null} ecosystem
 * @returns {Finding}
 */
function vulnFinding(vuln, file, ecosystem) {
  const cveId = String(vuln.VulnerabilityID ?? 'CVE-unknown');
  const pkgName = String(vuln.PkgName ?? 'unknown');
  const version = vuln.InstalledVersion != null ? String(vuln.InstalledVersion) : null;
  // I5-02: the advisory record's established fixed version is preserved as
  // evidence — never a fabricated compatible upgrade target. Bounded to the
  // analyzer's own string observation.
  const fixedVersion =
    typeof vuln.FixedVersion === 'string' && vuln.FixedVersion.length > 0 && vuln.FixedVersion.length <= 200
      ? vuln.FixedVersion
      : null;
  const severity = /** @type {Severity} */ (
    TRIVY_SEVERITY[String(vuln.Severity ?? '').toUpperCase()] ?? 'low'
  );

  return {
    id: `trivy:${cveId}:${pkgName}`,
    kind: 'dependency',
    file,
    line: null,
    column: null,
    severity,
    pillar: 'security',
    teardownId: null,
    title: vuln.Title ? String(vuln.Title) : `${pkgName}: ${cveId}`,
    message: vuln.Description ? String(vuln.Description) : null,
    fixSummary: fixedVersion
      ? `The advisory record reports a fixed version: ${fixedVersion}. This is reported evidence, not an independently verified compatible upgrade target — establish the non-vulnerable release suitable for this project, then upgrade and re-scan.`
      : null,
    source: { provider: 'trivy', ruleId: cveId },
    dependency: { package: pkgName, version, ecosystem, cveIds: [cveId], fixedVersion },
  };
}

/**
 * A trivy secret → advisory hygiene finding. The secret value is never echoed.
 * @param {Record<string, any>} secret
 * @param {string} file — repo-relative path of the file containing the secret.
 * @returns {Finding}
 */
function secretFinding(secret, file) {
  const ruleId = String(secret.RuleID ?? 'secret');
  const severity = /** @type {Severity} */ (
    TRIVY_SEVERITY[String(secret.Severity ?? '').toUpperCase()] ?? 'medium'
  );
  const line = typeof secret.StartLine === 'number' ? /** @type {number} */ (secret.StartLine) : null;

  // A secret in a conventional config / env file (`.env`, `config/`,
  // `parameters.yaml`, …) is the framework's documented placement — e.g. a
  // single-source-of-truth repo that keeps live config in git (auto-deploy, no
  // staging). Report it as an advisory that respects that choice, rather than
  // a "remove the secret" lecture.
  const configFile = isEnvFile(file) || isSecretConfigFile(file);

  return {
    id: `trivy:${ruleId}:${file}:${line ?? 0}`,
    kind: 'hygiene',
    file,
    line,
    column: null,
    severity,
    pillar: 'security',
    teardownId: null,
    title: configFile ? 'Committed secret in config' : String(secret.Title ?? 'Hardcoded secret'),
    message: `Trivy detected a ${String(secret.Category ?? 'potential')} secret (rule: ${ruleId}).`,
    fixSummary: configFile
      ? 'Conventional secret placement — ensure the repo stays private (or gitignore this file) and rotate the value if the repo was ever public.'
      // I2-04: an unresolved credential observation must not
      // unconditionally instruct removal or rotation.
      : 'Establish whether the detected value is a real, active credential and whether it is exposed. If confirmed: remove it from the exposed location, use an appropriate secret-management mechanism, and rotate it.',
    source: { provider: 'trivy', ruleId },
    dependency: null,
    // gitleaks is the scoring secret engine; trivy confirms (advisory).
    advisory: true,
  };
}

/** Dependency-manifest basenames (any ecosystem). */
const MANIFEST_NAMES = new Set(['package.json', 'composer.json', 'requirements.txt', 'pyproject.toml', 'go.mod', 'Cargo.toml', 'Gemfile', 'pom.xml', 'build.gradle']);

/**
 * Does the repo have any dependency manifest (cheap gate before a scan that
 * may download trivy's vulnerability DB)? Checks the repo root AND the scan
 * targets (monorepos keep manifests in subdirs).
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {boolean}
 */
function hasManifests(repoRoot, targets) {
  for (const name of MANIFEST_NAMES) {
    if (existsSync(join(repoRoot, name))) return true;
  }
  for (const target of targets) {
    if (containsManifest(target)) return true;
  }
  return false;
}

/**
 * Recursively search a directory for any dependency manifest.
 * @param {string} dir
 * @returns {boolean}
 */
function containsManifest(dir) {
  let stat;
  try {
    stat = statSync(dir);
  } catch {
    return false;
  }
  if (stat.isFile()) return MANIFEST_NAMES.has(dir.split(/[\\/]/).pop() ?? '');
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      if (containsManifest(join(dir, entry.name))) return true;
    } else if (MANIFEST_NAMES.has(entry.name)) {
      return true;
    }
  }
  return false;
}

/**
 * Normalize a path to repo-relative (trivy `Target` is usually already relative).
 * @param {string} location
 * @param {string} repoRoot
 * @returns {string}
 */
function relpath(location, repoRoot) {
  if (isAbsolute(location) && location.startsWith(repoRoot)) {
    return location.slice(repoRoot.length).replace(/^[/\\]+/, '');
  }
  return location.replace(/^[/\\]+/, '');
}
