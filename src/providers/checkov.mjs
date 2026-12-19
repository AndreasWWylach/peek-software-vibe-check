// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Checkov provider — infrastructure-as-code + IAM policy scanning.
 *
 * Checkov is the reference tool for static IaC analysis (Terraform,
 * CloudFormation, Kubernetes, Dockerfile, Serverless, ARM/Bicep). Its AWS IAM
 * checks flag the canonical wildcard smells (`Action: "*"`, `Resource: "*"`).
 *
 * WP1-C5-B2 execution-integrity adoption (empirical contract, checkov 3.4.15,
 * captures ck-01..08):
 * - Invocation: `checkov --output json --quiet --skip-framework secrets
 *   [--file <abs>]* [--directory <abs>]*` (cwd repoRoot). Exit 1 = failed
 *   checks present (NORMAL findings-bearing — never a tooling failure);
 *   exit 0 covers BOTH clean runs AND parse-error runs.
 * - Payload shapes (B2-F01): multi-framework runs emit a top-level ARRAY of
 *   per-framework reports; single-framework/clean runs emit a top-level DICT.
 *   A SUMMARY-ONLY object (no `results`) with a valid zero-count summary is a
 *   RECOGNIZED output shape — missing `results` is not inherently malformed.
 *   Declared summary counters and enumerated diagnostic populations are
 *   DISTINCT: no admission entries are ever manufactured from summary
 *   aggregates; only `failed_checks[]` is enumerated.
 * - Parsing errors are measurable ONLY via `summary.parsing_errors` (capture
 *   ck-04: exit 0, `results.failed_checks: []`, summary declares 1) — a
 *   declared >0 count is a tooling blocker (visible execution failure); an
 *   ABSENT or MALFORMED count is uncertainty, never measured zero.
 * - B2-F02: a missing or malformed rule identifier never acquires authority
 *   through a fabricated fallback — at least one of `check_id`/`bc_check_id`
 *   must be a non-empty string (an unfamiliar but structurally valid id is
 *   admitted under the existing authority policy).
 * - B2-F03: attribution requires repository containment AND
 *   submission-boundary membership; `file_abs_path` (absolute) and
 *   `file_path` (scan-root-relative) keep their distinct semantics — failed
 *   attribution is never repaired by stripping leading slashes or inventing
 *   paths.
 * - B2-F04: no network-contact flags are passed; the absence of observed
 *   network-related output does NOT establish absence of network activity —
 *   no offline guarantee is claimed.
 * - Existing discovery, IAM severity heuristic, Dockerfile pillar selection,
 *   advisory semantics and secrets-framework exclusion are preserved.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { isIgnoredDir } from '../ignore.mjs';
import { REPRESENTATION_BOUNDS, classifyProcessOutcome, reconcilePopulations } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */

/** File basenames / extensions that are IaC by name alone (no content read). */
const IAC_NAME_RE =
  /(^Dockerfile(\..*)?$)|(^docker-compose\.(ya?ml)$)|(^compose\.(ya?ml)$)|(\.tf\.json$)|(\.tf$)|(^serverless\.(ya?ml|json)$)|(\.bicep$)|(\.template(\.(json|ya?ml))?$)/i;

/** Extensions whose *content* may mark them as IaC (CloudFormation / K8s). */
const IAC_CONTENT_EXTS = new Set(['.yaml', '.yml', '.json']);

/** CloudFormation marker (AWS template). */
const CFN_RE = /AWSTemplateFormatVersion/;
/** Kubernetes manifest marker: `apiVersion:` + `kind:` + `metadata:` all present. */
const K8S_RE = /\bapiVersion\s*:\s*\S+[\s\S]*\bkind\s*:\s*\S+[\s\S]*\bmetadata\s*:/;

/** Map checkov's severity strings to our shared enum (used only when present). */
const CHECKOV_SEVERITY = /** @type {Record<string, Severity>} */ ({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

/**
 * Checkov 3.x JSON omits per-check severity (it is `null`), so findings are
 * ranked by a curated list + name heuristic instead. IAM privilege checks — the
 * `*` wildcard smells and privilege paths — are ranked high and scored; all
 * other checks fall back to medium (advisory). Both current and older checkov
 * ids are kept (checkov has renamed these checks across releases).
 */
const IAM_PRIVILEGE_CHECK_IDS = new Set([
  'CKV_AWS_62', // full "*-*" administrative privileges
  'CKV_AWS_63', // Action: "*"
  'CKV_AWS_355', // Resource: "*" for restrictable actions
  'CKV2_AWS_40', // full IAM privileges
  'CKV_AWS_286', // privilege escalation
  'CKV_AWS_287', // credentials exposure
  'CKV_AWS_288', // data exfiltration
  'CKV_AWS_289', // permissions management / resource exposure
  'CKV_AWS_290', // write access without constraints
  'CKV_AWS_109', 'CKV_AWS_110', 'CKV_AWS_111', // older ids for the same smells
]);
const IAM_PRIVILEGE_NAME_RE =
  /IAM.*(wildcard|privilege|administrative|exfiltration|escalation|permissions management|write access|credentials exposure)/i;

/** @type {Provider} */
export const checkovProvider = createCheckovProvider();

/** Bounded declared-version token from `checkov --version` ("3.4.15"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * One admitted checkov failed check (already attributed; authority-relevant
 * fields only).
 * @typedef {Object} CheckovAdmittedItem
 * @property {string} ruleId — validated `check_id` or `bc_check_id` (never fabricated).
 * @property {string} checkName
 * @property {string} file — repo-relative attributed path.
 * @property {number | null} line
 * @property {string} rawResource
 * @property {string} guideline — analyzer text (RC-5 fixSummary bound applies).
 */

/**
 * One `checkov --output json` population analysis.
 * @typedef {Object} CheckovAnalysis
 * @property {'absent' | 'not-json' | 'invalid' | 'valid'} output
 * @property {string | null} reason
 * @property {number} entries — raw failed-check entries (enumerated only).
 * @property {number} malformed — structurally invalid failed checks.
 * @property {number} malformedContainers — reports/frameworks whose results shape is invalid.
 * @property {number} unattributable — valid checks outside the repository.
 * @property {number} outOfScope — repo-contained checks outside the submitted boundaries.
 * @property {'absent' | 'malformed' | 'declared'} parsingState — `summary.parsing_errors` container state (B2-F01).
 * @property {number} parsingErrors — declared tooling errors (only when declared).
 * @property {number} truncatedTitles — titles bounded (RC-5).
 * @property {number} messagesBounded — messages bounded (RC-5).
 * @property {number} fixSummariesBounded — fix summaries bounded (RC-5).
 * @property {CheckovAdmittedItem[]} retained
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one `checkov --output json` population. Only `failed_checks[]`
 * entries are admitted (B2-F01: summary counters never manufacture admission
 * entries); `summary.parsing_errors` is an independent declared tooling
 * count. Summary-only shapes are recognized.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string[]} boundaries — absolute submitted boundaries (--file paths + --directory roots).
 * @returns {CheckovAnalysis}
 */
export function analyzeCheckovOutput(stdout, repoRoot, boundaries = []) {
  const text = String(stdout ?? '').trim();
  /** @type {CheckovAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    malformedContainers: 0,
    unattributable: 0,
    outOfScope: 0,
    parsingState: 'absent',
    parsingErrors: 0,
    truncatedTitles: 0,
    messagesBounded: 0,
    fixSummariesBounded: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'checkov produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'checkov output is not JSON';
    return analysis;
  }
  const reports = Array.isArray(parsed)
    ? parsed
    : parsed !== null && typeof parsed === 'object'
      ? [parsed]
      : null;
  if (reports === null) {
    analysis.output = 'invalid';
    analysis.reason = 'checkov output is neither a JSON object nor a JSON array';
    return analysis;
  }
  analysis.output = 'valid';

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  let anyFailedPopulation = false;
  let summarySeen = false;
  let summaryMalformed = false;

  for (const report of reports) {
    if (report === null || typeof report !== 'object' || Array.isArray(report)) {
      analysis.malformedContainers += 1;
      continue;
    }
    const doc = /** @type {Record<string, unknown>} */ (report);

    // B2-F01: declared summary counters (parsing_errors) are an independent
    // tooling population — never admission entries.
    if (doc.summary !== null && typeof doc.summary === 'object' && !Array.isArray(doc.summary)) {
      summarySeen = true;
      const pe = /** @type {Record<string, unknown>} */ (doc.summary).parsing_errors;
      if (typeof pe === 'number' && Number.isSafeInteger(pe) && pe >= 0) {
        analysis.parsingErrors += pe;
      } else {
        summaryMalformed = true;
      }
    }

    const results = doc.results;
    if (results === undefined || results === null) {
      // B2-F01: a recognized summary-only shape (no results key) — zero
      // enumerated failed checks; NOT inherently malformed.
      continue;
    }
    if (typeof results !== 'object' || Array.isArray(results)) {
      analysis.malformedContainers += 1;
      continue;
    }
    const failed = /** @type {Record<string, unknown>} */ (results).failed_checks;
    if (failed === undefined || failed === null) {
      continue; // results present without failed_checks — zero enumerated population
    }
    if (!Array.isArray(failed)) {
      analysis.malformedContainers += 1;
      continue;
    }
    anyFailedPopulation = true;

    for (const entry of failed) {
      analysis.entries += 1;
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        analysis.malformed += 1;
        continue;
      }
      const check = /** @type {Record<string, unknown>} */ (entry);
      // B2-F02: a missing/malformed rule identifier is malformed — never a
      // fabricated fallback. An unfamiliar but structurally valid id is
      // admitted under the existing authority policy.
      const ruleId =
        typeof check.check_id === 'string' && check.check_id.length > 0
          ? check.check_id
          : typeof check.bc_check_id === 'string' && check.bc_check_id.length > 0
            ? check.bc_check_id
            : null;
      if (ruleId === null) {
        analysis.malformed += 1;
        continue;
      }
      const checkName =
        typeof check.check_name === 'string' && check.check_name.length > 0 ? check.check_name : ruleId;
      const guideline = typeof check.guideline === 'string' ? check.guideline : '';
      const rawResource = typeof check.resource === 'string' ? check.resource : '';

      // B2-F03: attribution requires containment AND submission-boundary
      // membership. file_abs_path (absolute) and file_path (scan-root-
      // relative) keep their distinct semantics; failed attribution is never
      // repaired by stripping leading slashes.
      let absolutePath = null;
      if (typeof check.file_abs_path === 'string' && check.file_abs_path.length > 0 && isAbsolute(check.file_abs_path)) {
        absolutePath = normalize(check.file_abs_path);
      } else if (typeof check.file_path === 'string' && check.file_path.length > 0) {
        // scan-root-relative semantics: resolve against the scan root
        // (repoRoot) — documented resolution, not repair.
        absolutePath = normalize(join(root, check.file_path.replace(/^[/\\]+/, '')));
      }
      if (absolutePath === null || !(absolutePath === root || absolutePath.startsWith(rootBoundary))) {
        analysis.unattributable += 1;
        continue;
      }
      let withinBoundary = false;
      for (const boundary of boundaries) {
        const normalizedBoundary = normalize(boundary);
        const prefix = normalizedBoundary.endsWith(sep) ? normalizedBoundary : normalizedBoundary + sep;
        if (absolutePath === normalizedBoundary || absolutePath.startsWith(prefix)) {
          withinBoundary = true;
          break;
        }
      }
      if (!withinBoundary) {
        analysis.outOfScope += 1;
        continue;
      }
      const repoFile = relative(root, absolutePath).replace(/^[/\\]+/, '');

      const range = Array.isArray(check.file_line_range) ? check.file_line_range : [];
      const line = typeof range[0] === 'number' && Number.isSafeInteger(range[0]) && range[0] > 0 ? /** @type {number} */ (range[0]) : null;

      // RC-5 disclosure corresponds to ACTUAL truncation (same inputs as
      // toFinding).
      if (checkName.length > REPRESENTATION_BOUNDS.title) analysis.truncatedTitles += 1;
      const suffix = resourceSuffix(rawResource);
      const effectiveTitleLength = Math.min(checkName.length, REPRESENTATION_BOUNDS.title);
      if (effectiveTitleLength + suffix.length > REPRESENTATION_BOUNDS.message) analysis.messagesBounded += 1;
      if (guideline.length > REPRESENTATION_BOUNDS.fixSummary) analysis.fixSummariesBounded += 1;

      analysis.retained.push({
        ruleId,
        checkName,
        file: repoFile,
        line,
        rawResource,
        guideline,
      });
    }
  }

  analysis.parsingState = summaryMalformed
    ? 'malformed'
    : summarySeen || analysis.parsingErrors > 0
      ? 'declared'
      : 'absent';

  // C1 population equations: only the ENUMERATED failed-check population is
  // reconciled; the declared parsing-error count is a tooling disclosure,
  // never admission entries (B2-F01). A not-applicable population (summary-
  // only recognized shape) reconciles — only a genuine FAILURE is a blocker.
  const validApplication = analysis.retained.length + analysis.unattributable + analysis.outOfScope;
  const stream = anyFailedPopulation
    ? {
        admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
        retention: {
          validApplication,
          retained: analysis.retained.length,
          excluded: analysis.unattributable + analysis.outOfScope,
        },
      }
    : null;
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled !== false;
  return analysis;
}

/**
 * The `resource` suffix kept in finding messages (path-like resources are
 * dropped to avoid leaking local absolute paths).
 * @param {string} rawResource
 * @returns {string}
 */
function resourceSuffix(rawResource) {
  return rawResource && !rawResource.startsWith('/') ? ` — resource: ${rawResource}` : '';
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("3.4.15") under a zero-exit conclusion establishes a declared version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeCheckovVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('checkov', ['--version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const token = String(capture.stdout ?? '').trim();
    if (token.length > VERSION_OUTPUT_MAX) return null;
    const match = VERSION_RE.exec(token);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * Create the checkov provider over injectable runner seams.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createCheckovProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'checkov',
    name: 'Checkov (IaC)',
    available: () => commandAvailable('checkov'),
    applicable: () => true,
    async run(_config, ctx) {
      const iacFiles = findIaCFiles(ctx.repoRoot, ctx.targets);
      if (iacFiles.length === 0) {
        ctx.log('  no IaC files detected — skipping');
        return [];
      }

      ctx.log(`  ${iacFiles.length} IaC file(s) — scanning`);
      // Empirical ck-09: --file targets are silently dropped when --directory
      // is present — two separate invocations preserve every discovered file.
      const groups = buildScanGroups(ctx.repoRoot, iacFiles);
      /** @type {Array<{ args: string[]; boundaries: string[] }>} */
      const invocations = [];
      if (groups.fileArgs.length > 0) {
        invocations.push({
          args: [...baseScanArgs(), ...groups.fileArgs.map((file) => ['--file', file]).flat()],
          boundaries: groups.fileArgs,
        });
      }
      if (groups.directoryArgs.length > 0) {
        invocations.push({
          args: [...baseScanArgs(), ...groups.directoryArgs.map((dir) => ['--directory', dir]).flat()],
          boundaries: groups.directoryArgs,
        });
      }

      const launcher = resolveBinary('checkov');
      const version = await probeCheckovVersion(probeRunner, ctx.repoRoot);
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };
      const identity = () => ({
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      });
      const identityLimitations = () => {
        const notes = [];
        if (launcher.path === null) notes.push('checkov identity: launcher not resolved');
        if (version === null) notes.push('checkov identity: version declaration unavailable');
        return notes;
      };

      /** @type {import('../types.mjs').Finding[]} */
      const findings = [];
      /** @type {string[]} */
      const invocationFailures = [];
      let parsingErrorsTotal = 0;
      let malformedContainersTotal = 0;
      let malformedTotal = 0;
      let unattributableTotal = 0;
      let outOfScopeTotal = 0;
      let truncatedTotal = 0;
      let messagesBoundedTotal = 0;
      let fixSummariesBoundedTotal = 0;
      let cleanInvocations = 0;
      let parsingStateOverall = /** @type {'absent' | 'malformed' | 'declared'} */ ('absent');
      let partitionsReconciled = true;

      for (const invocation of invocations) {
        const capture = await attemptRunner('checkov', invocation.args, { cwd: ctx.repoRoot });
        const outcome = classifyProcessOutcome(capture.status, capture.signal);
        // Exit 1 = failed checks present (NORMAL findings-bearing); exit 0
        // covers clean AND parse-error runs — the payload resolves them.
        const compatible =
          outcome.conclusion === 'zero-exit' ||
          (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);
        if (!compatible) {
          invocationFailures.push(outcome.reason);
          continue;
        }
        const analysis = analyzeCheckovOutput(capture.stdout ?? '', ctx.repoRoot, invocation.boundaries);
        if (analysis.output !== 'valid') {
          invocationFailures.push(analysis.reason ?? 'unusable payload');
          continue;
        }
        if (!analysis.partitionReconciled) partitionsReconciled = false;
        parsingErrorsTotal += analysis.parsingErrors;
        malformedContainersTotal += analysis.malformedContainers;
        malformedTotal += analysis.malformed;
        unattributableTotal += analysis.unattributable;
        outOfScopeTotal += analysis.outOfScope;
        truncatedTotal += analysis.truncatedTitles;
        messagesBoundedTotal += analysis.messagesBounded;
        fixSummariesBoundedTotal += analysis.fixSummariesBounded;
        if (analysis.parsingState === 'malformed') parsingStateOverall = 'malformed';
        else if (analysis.parsingState === 'declared' && parsingStateOverall !== 'malformed') parsingStateOverall = 'declared';
        if (analysis.entries === 0 && analysis.malformed === 0 && analysis.unattributable === 0 && analysis.outOfScope === 0 && analysis.parsingErrors === 0) {
          cleanInvocations += 1;
        }
        findings.push(...analysis.retained.map((item) => toFinding(item)));
      }

      /** @type {string[]} */
      const blockers = [];
      if (invocationFailures.length > 0) {
        blockers.push(`checkov ${invocationFailures.length} invocation(s) failed: ${invocationFailures.slice(0, 3).join('; ')}${invocationFailures.length > 3 ? `; +${invocationFailures.length - 3} more` : ''}`);
      }
      if (parsingErrorsTotal > 0) {
        blockers.push(`checkov declared ${parsingErrorsTotal} parsing error(s) — affected files were not analyzed, findings incomplete`);
      }
      if (malformedContainersTotal > 0) {
        blockers.push(`checkov ${malformedContainersTotal} malformed report container(s) — excluded, never findings`);
      }
      if (malformedTotal > 0) {
        blockers.push(`checkov ${malformedTotal} malformed failed-check entrie(s) — excluded, never findings`);
      }
      if (unattributableTotal > 0) {
        blockers.push(`checkov ${unattributableTotal} failed-check entrie(s) could not be attributed to the repository — excluded`);
      }
      if (outOfScopeTotal > 0) {
        blockers.push(`checkov ${outOfScopeTotal} failed-check entrie(s) outside the submitted boundaries — excluded (B2-F03)`);
      }
      if (!partitionsReconciled) {
        blockers.push('checkov failed-check populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (parsingStateOverall === 'absent') {
        limitations.push('checkov parsing-error count absent — parse errors not measurable (uncertainty preserved)');
      }
      if (parsingStateOverall === 'malformed') {
        limitations.push('checkov parsing-error count malformed — parse errors not measurable (uncertainty preserved, never measured zero)');
      }
      if (truncatedTotal > 0) {
        limitations.push(`checkov ${truncatedTotal} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
      }
      if (messagesBoundedTotal > 0) {
        limitations.push(`checkov ${messagesBoundedTotal} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
      }
      if (fixSummariesBoundedTotal > 0) {
        limitations.push(`checkov ${fixSummariesBoundedTotal} fix summarie(s) bounded to ${REPRESENTATION_BOUNDS.fixSummary} chars for safe storage`);
      }
      // B2-F04: no network-contact flags are passed; the absence of observed
      // network-related output does not establish absence of network activity.
      limitations.push('checkov network activity: no network-contact flags are passed; absence of observed network output does not establish absence of network activity (B2-F04)');
      limitations.push(...identityLimitations());

      // MC01/B2: partial completion requires usable analysis evidence —
      // retained failed-check findings OR a genuinely clean invocation.
      const usableEvidence = findings.length > 0 || cleanInvocations > 0;
      return {
        findings,
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `checkov produced no usable analysis evidence: ${blockers[0]}` : undefined,
        limitations: [...new Set(limitations)],
        completeness: 'unknown',
        semanticContext: 'unknown',
        counts: nullCounts,
        effectiveIdentity: identity(),
      };
    },
  };
  return provider;
}

/**
 * Build a finding from one admitted failed check (already attributed). RC-5
 * bounds apply to analyzer-derived title/message/fixSummary (disclosed; the
 * admission counters use the same inputs). Existing severity heuristic,
 * pillar selection and advisory semantics preserved.
 * @param {CheckovAdmittedItem} item
 * @returns {Finding}
 */
function toFinding(item) {
  const checkId = item.ruleId;
  const checkName = item.checkName;
  const rawSeverity = ''; // production items carry no severity field — the curated heuristic applies (checkov 3.x leaves severity null)
  const isIamPrivilege = IAM_PRIVILEGE_CHECK_IDS.has(checkId) || IAM_PRIVILEGE_NAME_RE.test(checkName);
  const severity = /** @type {Severity} */ (isIamPrivilege ? 'high' : 'medium');
  const line = item.line;

  const title = checkName;
  const suffix = resourceSuffix(item.rawResource);
  const fixSummary = item.guideline || null;

  const isRuntime = /CKV_DOCKER_|dockerfile|container/i.test(checkId + title);
  const pillar = /** @type {Pillar} */ (isRuntime ? 'runtime' : 'security');

  const advisory = severity === 'medium' || severity === 'low';

  return {
    id: `checkov:${checkId}:${item.file}:${line ?? 0}`,
    kind: 'hygiene',
    file: item.file,
    line,
    column: null,
    severity,
    pillar,
    teardownId: null,
    title: title.length > REPRESENTATION_BOUNDS.title ? title.slice(0, REPRESENTATION_BOUNDS.title) : title,
    message: (title + suffix).length > REPRESENTATION_BOUNDS.message ? (title + suffix).slice(0, REPRESENTATION_BOUNDS.message) : title + suffix,
    fixSummary: fixSummary !== null && fixSummary.length > REPRESENTATION_BOUNDS.fixSummary ? fixSummary.slice(0, REPRESENTATION_BOUNDS.fixSummary) : fixSummary,
    source: { provider: 'checkov', ruleId: checkId },
    dependency: null,
    advisory,
  };
}

/**
 * Build the targeted checkov invocations — scan only the discovered IaC
 * files/dirs, never the whole repo root.
 *
 * EMPIRICAL (capture ck-09-mixed-disjoint): when `--directory` is present,
 * checkov silently DROPS `--file` targets outside those directory roots
 * (the dockerfile framework report is entirely absent; exit 0). Mixing the
 * two flag classes therefore loses root-level Dockerfiles whenever
 * Terraform dirs are scanned. The bounded correction: TWO separate
 * invocations — one for `--file` targets, one for the topmost Terraform
 * `--directory` roots — each with its own submission boundaries.
 *
 * @param {string} repoRoot
 * @param {string[]} iacFiles — repo-relative IaC paths.
 * @returns {{ fileArgs: string[]; directoryArgs: string[] }}
 */
export function buildScanGroups(repoRoot, iacFiles) {
  /** @type {string[]} */
  const fileArgs = [];
  /** @type {Set<string>} */
  const tfDirs = new Set();
  for (const file of iacFiles) {
    if (file.endsWith('.tf') || file.endsWith('.tf.json')) {
      tfDirs.add(dirname(file));
    } else {
      fileArgs.push(join(repoRoot, file));
    }
  }
  // Keep only the topmost Terraform dirs — a nested dir is already covered by
  // its ancestor's recursive scan, so passing both would double-scan.
  const dirs = [...tfDirs].sort();
  /** @type {string[]} */
  const minimal = [];
  for (const dir of dirs) {
    if (minimal.some((d) => dir === d || dir.startsWith(`${d}/`))) continue;
    minimal.push(dir);
  }
  const directoryArgs = minimal.map((dir) => (dir === '.' ? repoRoot : join(repoRoot, dir)));
  return { fileArgs, directoryArgs };
}

/**
 * Build one checkov invocation's base args (secrets framework is skipped —
 * gitleaks owns secrets; checkov's secret scan flags illustrative examples).
 * @returns {string[]}
 */
function baseScanArgs() {
  return ['--output', 'json', '--quiet', '--skip-framework', 'secrets'];
}

/**
 * Parse `checkov --output json` into findings.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseCheckovJson(stdout, repoRoot) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  // checkov 3.x emits a top-level ARRAY of per-framework reports; older/newer
  // paths emit a single `{ results: { failed_checks } }` object. Accept both.
  const failed = Array.isArray(parsed)
    ? parsed.flatMap((el) => /** @type {Array<Record<string, any>>} */ (el?.results?.failed_checks ?? []))
    : /** @type {Array<Record<string, any>>} */ (parsed?.results?.failed_checks ?? []);
  return failed.map((result) => legacyToFinding(result, repoRoot));
}

/**
 * LEGACY finding construction (historical `toFinding` semantics — provider
 * fixtures): loose attribution and the `'checkov'` id fallback are preserved
 * for the legacy parse contract only; production admission never repairs
 * attribution or fabricates identifiers (B2-F02/B2-F03).
 * @param {Record<string, any>} result
 * @param {string} repoRoot
 * @returns {Finding}
 */
function legacyToFinding(result, repoRoot) {
  const checkId = String(result.check_id ?? result.bc_check_id ?? 'checkov');
  const checkName = String(result.check_name ?? checkId);
  // checkov 3.x leaves `severity` null in JSON — use it when present, else fall
  // back to the curated IAM-privilege map (high) and default everything else to
  // medium (advisory). We rank conservatively because we can't see the severity.
  const rawSeverity = String(result.severity ?? '').toUpperCase();
  const isIamPrivilege = IAM_PRIVILEGE_CHECK_IDS.has(checkId) || IAM_PRIVILEGE_NAME_RE.test(checkName);
  const severity = /** @type {Severity} */ (CHECKOV_SEVERITY[rawSeverity] ?? (isIamPrivilege ? 'high' : 'medium'));
  const absolutePath = String(result.file_abs_path ?? result.file_path ?? '');
  const file = absolutePath.startsWith(repoRoot)
    ? absolutePath.slice(repoRoot.length).replace(/^[/\\]+/, '')
    : absolutePath.replace(/^[/\\]+/, '');

  const range = Array.isArray(result.file_line_range) ? result.file_line_range : [];
  const line = typeof range[0] === 'number' ? /** @type {number} */ (range[0]) : null;

  const title = checkName;
  // checkov's `resource` is a meaningful address for Terraform/K8s (e.g.
  // `aws_iam_policy.wild`) but an absolute file path for Dockerfile checks —
  // only keep it when it is not a path (avoid leaking local absolute paths).
  const rawResource = String(result.resource ?? '');
  const resource = rawResource && !rawResource.startsWith('/') ? ` — resource: ${rawResource}` : '';
  const fixSummary = result.guideline ? String(result.guideline) : null;

  // Dockerfile/container checks are runtime-infra posture, not app security.
  const isRuntime = /CKV_DOCKER_|dockerfile|container/i.test(checkId + title);
  const pillar = /** @type {Pillar} */ (isRuntime ? 'runtime' : 'security');

  // Precision over volume: best-practice MEDIUM/LOW checks are advisory; only
  // the provably-dangerous CRITICAL/HIGH misconfigs (incl. IAM wildcards) score.
  const advisory = severity === 'medium' || severity === 'low';

  return {
    id: `checkov:${checkId}:${file}:${line ?? 0}`,
    kind: 'hygiene',
    file,
    line,
    column: null,
    severity,
    pillar,
    teardownId: null,
    title,
    message: `${title}${resource}`,
    fixSummary,
    source: { provider: 'checkov', ruleId: checkId },
    dependency: null,
    advisory,
  };
}

/**
 * Is this file infrastructure-as-code (by name or by content)?
 * @param {string} repoFile — repo-relative path.
 * @param {string | null} content — file text (only needed for yaml/json).
 * @returns {boolean}
 */
export function isIaCFile(repoFile, content = null) {
  const base = repoFile.split(/[\\/]/).pop() ?? '';
  if (IAC_NAME_RE.test(base)) return true;

  const ext = repoFile.slice(repoFile.lastIndexOf('.')).toLowerCase();
  if (!IAC_CONTENT_EXTS.has(ext)) return false;
  if (content === null) return false;
  return CFN_RE.test(content) || K8S_RE.test(content);
}

/**
 * Collect repo-relative IaC file paths under targets + repo root.
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {string[]} repo-relative paths (deduplicated).
 */
export function findIaCFiles(repoRoot, targets) {
  /** @type {string[]} */
  const out = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const target of targets) walk(target, repoRoot, out, seen);
  // Root-level IaC (docker-compose.yml, Dockerfile, *.tf) lives outside targets.
  for (const name of ['docker-compose.yml', 'docker-compose.yaml', 'Dockerfile']) {
    const rootFile = join(repoRoot, name);
    if (existsSync(rootFile)) out.push(name);
  }
  return out;
}

/**
 * Walk a directory (or single file target), collecting IaC files.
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
    if (!seen.has(repoFile) && isIaCFile(repoFile, readIfSmall(dir))) {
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
      if (seen.has(repoFile)) continue;
      if (isIaCFile(repoFile, readIfSmall(abs))) {
        seen.add(repoFile);
        out.push(repoFile);
      }
    }
  }
}

/**
 * Read a file's text if it is small enough to scan (bounded IO).
 * @param {string} abs — absolute path.
 * @returns {string | null} content, or null when too large / unreadable.
 */
function readIfSmall(abs) {
  try {
    const stat = statSync(abs);
    if (stat.size > 256 * 1024) return null;
    return readFileSync(abs, 'utf8');
  } catch {
    return null;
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
