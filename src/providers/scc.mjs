// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview scc provider — monolithic-file detection (file-size metric).
 *
 * scc counts lines of code per file. A file that balloons past a threshold is
 * the classic "monolithic file" smell (TD-019): UI, business logic, and data
 * access collapsed into one unreviewable blob. Offline and deterministic —
 * pure line counting, no network.
 *
 * WP1-C5-B2 execution-integrity adoption (empirical contract, scc 3.5.0,
 * captures scc-01..05):
 * - Invocation per EXISTING target: `scc --by-file --format json
 *   --no-complexity --no-cocomo --no-gitignore --exclude-dir <IGNORED_DIRS>
 *   --exclude-ext <NON_CODE_EXTS> <target>` (cwd repoRoot).
 * - The ONLY accepted process-outcome contract is ZERO-EXIT (B2): a missing
 *   target exits 1 with NON-JSON text ON STDOUT (capture scc-04-missing) —
 *   never a findings outcome; the legacy `runCommand` throw path is replaced
 *   by a declared per-target failure.
 * - Payload = JSON ARRAY of language groups; the measurable admission
 *   population is the per-file `Files[]` entries. Per-language group
 *   aggregates (Count/Code/…) are NEVER consumed as finding counts or
 *   coverage evidence.
 * - VALID admitted and attributable file measurements are usable analysis
 *   evidence independently of the TD-019 threshold (B2): below-threshold
 *   measurements are retained evidence, not findings. A successful
 *   measurement target with no threshold breaches combined with a failed
 *   target establishes partial completion.
 * - Deliberately excluded measurements (Code 0 / ignored dirs / vendored /
 *   non-code extensions) are distinguished from below-threshold measurements
 *   and from malformed or unattributable entries — all partitions disclosed.
 * - The complexity-disabled policy is preserved (`--no-complexity` stays).
 * - C1 process-outcome classification gates evidence admission; per-target
 *   single-stream reconciliation (RC-2); reconciliation failure participates
 *   in the integrity outcome.
 *
 * WP1-C5-B2 correctness closure (§3): a genuinely CLEAN, recognized
 * measurement response (zero-exit, valid JSON array, ZERO file entries) is
 * usable analysis evidence — a clean target combined with a failed target
 * establishes partial completion (MC01). Policy-excluded-only responses
 * remain disclosed measurements that do NOT independently establish partial
 * completion (consistent with the accepted contract).
 */
import { existsSync } from 'node:fs';
import { isAbsolute, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { lookupTeardown } from '../catalog.mjs';
import { IGNORED_DIRS, NON_CODE_EXTS, isIgnoredDir, isVendoredPath } from '../ignore.mjs';
import { classifyProcessOutcome, reconcilePopulations } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */
/** @typedef {import('../catalog.mjs').TeardownFact} TeardownFact */

/** The teardown this provider maps to (file-size metric → monolithic file). */
const TEARDOWN_ID = 'TD-019';

/** Fallbacks when the vendored catalog does not yet carry TD-019. */
const DEFAULTS = {
  pillar: /** @type {Pillar} */ ('architecture'),
  severity: /** @type {Severity} */ ('high'),
  fixSummary:
    'Split the feature into layers — a validation schema, a service for business logic, a repository for data access, and a thin UI — so each part is testable and replaceable on its own.',
};

/**
 * Extensions that count as "code" for the monolithic-file smell (TD-019).
 * Stylesheets and markup are excluded — a 500-line CSS file is a different,
 * milder smell than a 500-line source file mixing UI, logic, and data access.
 */
const CODE_EXTS = new Set([
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.pyi', '.php', '.go', '.rb', '.java', '.kt', '.swift',
  '.cs', '.rs', '.c', '.h', '.cpp', '.hpp', '.cc',
]);

/**
 * Whether a file path names a source-code file (extension-based).
 * Files with no extension are treated as code (they are unusual enough to flag).
 * @param {string} location
 * @returns {boolean}
 */
function hasCodeExt(location) {
  const dot = location.lastIndexOf('.');
  if (dot === -1) return true;
  return CODE_EXTS.has(location.slice(dot).toLowerCase());
}

/** Bounded declared-version token from `scc --version` ("scc version 3.5.0"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^scc version (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * One scc `--by-file --format json` output population analysis for ONE target.
 * @typedef {Object} SccAnalysis
 * @property {'absent' | 'not-json' | 'non-array' | 'valid-array'} output
 * @property {string | null} reason
 * @property {number} entries — raw per-file entries across language groups.
 * @property {number} malformed — structurally invalid file entries.
 * @property {number} unattributable — valid entries outside the repository.
 * @property {number} outOfScope — repo-contained entries outside the submitted target.
 * @property {number} excludedByPolicy — Code 0 / ignored / vendored / non-code-ext entries (deliberate).
 * @property {number} belowThreshold — valid attributable measurements under the TD-019 threshold.
 * @property {Array<{ location: string; lines: number; code: number }>} retained — measurements at/above the threshold.
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one scc `--by-file --format json` output population for ONE target.
 * Only per-file `Files[]` entries are admitted; language-group aggregates are
 * never consumed (B2). Structural admission: `Location` non-empty string,
 * `Code`/`Lines` safe nonnegative integers — malformed values never reach
 * finding construction through coercion.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string} target — the ACTUAL absolute invocation target.
 * @param {number} threshold — the configured TD-019 code-line threshold.
 * @returns {SccAnalysis}
 */
export function analyzeSccOutput(stdout, repoRoot, target, threshold) {
  const text = String(stdout ?? '').trim();
  /** @type {SccAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    unattributable: 0,
    outOfScope: 0,
    excludedByPolicy: 0,
    belowThreshold: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'scc produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'scc output is not JSON';
    return analysis;
  }
  if (!Array.isArray(parsed)) {
    analysis.output = 'non-array';
    analysis.reason = 'scc output is not a JSON array';
    return analysis;
  }
  analysis.output = 'valid-array';

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  const boundary = normalize(target);
  const targetPrefix = boundary.endsWith(sep) ? boundary : boundary + sep;

  for (const group of parsed) {
    if (group === null || typeof group !== 'object' || Array.isArray(group)) continue; // aggregates not consumed
    const list = /** @type {Record<string, unknown>} */ (group).Files;
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      analysis.entries += 1;
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        analysis.malformed += 1;
        continue;
      }
      const file = /** @type {Record<string, unknown>} */ (entry);
      // B1-F02: structural validity FIRST — every consumed field validated.
      if (typeof file.Location !== 'string' || file.Location.length === 0) {
        analysis.malformed += 1;
        continue;
      }
      if (typeof file.Code !== 'number' || !Number.isSafeInteger(file.Code) || file.Code < 0) {
        analysis.malformed += 1;
        continue;
      }
      if (typeof file.Lines !== 'number' || !Number.isSafeInteger(file.Lines) || file.Lines < 0) {
        analysis.malformed += 1;
        continue;
      }

      // B1-F01 attribution: containment, then submission membership.
      const normalized = isAbsolute(file.Location) ? normalize(file.Location) : null;
      if (normalized === null || !(normalized === root || normalized.startsWith(rootBoundary))) {
        analysis.unattributable += 1;
        continue;
      }
      if (!(normalized === boundary || normalized.startsWith(targetPrefix))) {
        analysis.outOfScope += 1;
        continue;
      }
      const repoFile = relative(root, normalized).replace(/^[/\\]+/, '');

      // Deliberate policy exclusions — distinguished from below-threshold and
      // from malformed/unattributable entries.
      if (file.Code === 0 || isIgnoredDir(repoFile) || isVendoredPath(repoFile) || !hasCodeExt(repoFile)) {
        analysis.excludedByPolicy += 1;
        continue;
      }
      if (file.Code < threshold) {
        analysis.belowThreshold += 1;
        continue;
      }
      analysis.retained.push({ location: file.Location, lines: file.Lines, code: file.Code });
    }
  }

  // C1 population equations (single enumerable stream): the admitted
  // population partitions into retained + below-threshold + deliberate policy
  // exclusions; attribution failures are part of the excluded partition.
  const validApplication =
    analysis.retained.length +
    analysis.belowThreshold +
    analysis.excludedByPolicy +
    analysis.unattributable +
    analysis.outOfScope;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded:
        analysis.belowThreshold +
        analysis.excludedByPolicy +
        analysis.unattributable +
        analysis.outOfScope,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled === true;
  return analysis;
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("scc version 3.5.0") under a zero-exit conclusion establishes a declared
 * version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeSccVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('scc', ['--version'], { cwd });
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
 * Create the scc provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createSccProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'scc',
    name: 'scc (file-size metrics)',
    available: () => commandAvailable('scc'),
    // scc is language-agnostic: it counts any source file it recognises, so it
    // runs whenever the binary is present (gated only by `available`).
    applicable: () => true,
    async run(config, ctx) {
      const threshold = readThreshold(config);
      if (threshold === null) {
        ctx.log('  TD-019 disabled (set ruleParams.maxFileLines to enable)');
        ctx.noteDisabled?.(
          'scc:TD-019',
          'monolithic-file detection (TD-019) is opt-in — set `ruleParams.maxFileLines` in the config to enable it.',
        );
        return [];
      }

      const configured = ctx.targets;
      const existing = configured.filter((target) => existsSync(target));
      const missing = configured.length - existing.length;
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };

      if (existing.length === 0) {
        ctx.log('  no existing targets — the analyzer did not execute');
        // MC01: NO execution never establishes partial completion.
        return {
          findings: [],
          status: missing > 0 ? 'failed' : 'excluded-by-scope',
          reason:
            missing > 0
              ? 'scc configured targets do not exist — the analyzer did not execute'
              : 'no scc targets — the analyzer did not execute',
          limitations: missing > 0 ? [`scc ${missing} configured target(s) do not exist — not submitted`] : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const fact = await lookupTeardown(TEARDOWN_ID);
      /** @type {Finding[]} */
      const findings = [];
      /** @type {string[]} */
      const targetFailures = [];
      let malformedTotal = 0;
      let unattributableTotal = 0;
      let outOfScopeTotal = 0;
      let belowThresholdTotal = 0;
      let cleanTargets = 0;
      let partitionsReconciled = true;

      const args = [
        '--by-file', '--format', 'json', '--no-complexity', '--no-cocomo', '--no-gitignore',
        '--exclude-dir', [...IGNORED_DIRS].join(','),
        '--exclude-ext', [...NON_CODE_EXTS].join(','),
      ];

      for (const target of existing) {
        const capture = await attemptRunner('scc', [...args, target], { cwd: ctx.repoRoot });
        const outcome = classifyProcessOutcome(capture.status, capture.signal);
        // B2: ONLY the empirically established zero-exit measurement contract
        // is accepted — exit 1 is a declared failure (missing/unreadable
        // target), never a findings outcome.
        const compatible = outcome.conclusion === 'zero-exit';
        if (!compatible) {
          targetFailures.push(`${target} — ${outcome.reason}`);
          continue;
        }
        const analysis = analyzeSccOutput(capture.stdout ?? '', ctx.repoRoot, target, threshold);
        if (analysis.output !== 'valid-array') {
          targetFailures.push(`${target} — ${analysis.reason}`);
          continue;
        }
        if (!analysis.partitionReconciled) partitionsReconciled = false;
        malformedTotal += analysis.malformed;
        unattributableTotal += analysis.unattributable;
        outOfScopeTotal += analysis.outOfScope;
        belowThresholdTotal += analysis.belowThreshold;
        // Closure §3: a genuinely clean recognized measurement response (valid
        // array, zero file entries) is usable measurement evidence.
        if (analysis.entries === 0 && analysis.malformed === 0 && analysis.unattributable === 0 && analysis.outOfScope === 0) {
          cleanTargets += 1;
        }
        for (const file of analysis.retained) {
          findings.push(toFinding(file, ctx.repoRoot, threshold, fact));
        }
      }

      const version = await probeSccVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('scc');

      /** @type {string[]} */
      const blockers = [];
      if (targetFailures.length > 0) {
        blockers.push(`scc ${targetFailures.length} target invocation(s) failed: ${targetFailures.slice(0, 3).join('; ')}${targetFailures.length > 3 ? `; +${targetFailures.length - 3} more` : ''}`);
      }
      if (malformedTotal > 0) {
        blockers.push(`scc ${malformedTotal} malformed file entrie(s) — excluded, never findings`);
      }
      if (unattributableTotal > 0) {
        blockers.push(`scc ${unattributableTotal} file entrie(s) could not be attributed to the repository — excluded`);
      }
      if (outOfScopeTotal > 0) {
        blockers.push(`scc ${outOfScopeTotal} file entrie(s) outside the submitted targets — excluded (B1-F01 membership)`);
      }
      if (!partitionsReconciled) {
        blockers.push('scc file populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (belowThresholdTotal > 0) {
        limitations.push(`scc ${belowThresholdTotal} measurement(s) below the ${threshold}-code-line threshold — usable analysis evidence, never findings`);
      }
      if (cleanTargets > 0) {
        limitations.push(`scc ${cleanTargets} target(s) measured with zero code files — recognized clean measurement evidence`);
      }
      if (missing > 0) {
        limitations.push(`scc ${missing} configured target(s) do not exist — not submitted`);
      }
      if (launcher.path === null) {
        limitations.push('scc identity: launcher not resolved');
      }
      if (version === null) {
        limitations.push('scc identity: version declaration unavailable');
      }

      // MC01/B2: partial completion requires usable provider-specific
      // evidence — retained findings, valid admitted below-threshold
      // measurements, OR a genuinely clean recognized measurement response
      // (closure §3) — all successful measurement outcomes are usable.
      const usableEvidence = findings.length > 0 || belowThresholdTotal > 0 || cleanTargets > 0;
      return {
        findings,
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `scc produced no usable analysis evidence: ${blockers[0]}` : undefined,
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
export const sccProvider = createSccProvider();

/**
 * Read the size threshold — `ruleParams.maxFileLines`. Returns null when unset:
 * the right line limit is project-specific (and unanswerable by the engine), so
 * TD-019 is opt-in — no threshold, no monolithic-file findings.
 * @param {ScanConfig} config
 * @returns {number | null}
 */
function readThreshold(config) {
  const value = config.ruleParams?.maxFileLines;
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.floor(value);
  }
  return null;
}

/**
 * Parse `scc --by-file --format json` output into per-file line counts.
 * @param {string} stdout
 * @returns {Array<{ location: string; lines: number; code: number }>}
 */
export function parseSccJson(stdout) {
  const parsed = JSON.parse(stdout);
  const groups = Array.isArray(parsed) ? parsed : [];
  /** @type {Array<{ location: string; lines: number; code: number }>} */
  const files = [];
  for (const group of groups) {
    const list = Array.isArray(group?.Files) ? group.Files : [];
    for (const entry of list) {
      const location = String(entry?.Location ?? '');
      if (!location) continue;
      files.push({
        location,
        lines: Number(entry?.Lines ?? 0),
        code: Number(entry?.Code ?? 0),
      });
    }
  }
  return files;
}

/**
 * Build a TD-019 finding from a file-size entry.
 * @param {{ location: string; lines: number; code: number }} file
 * @param {string} repoRoot
 * @param {number} threshold
 * @param {TeardownFact | undefined} fact — catalog facts, when vendored.
 * @returns {Finding}
 */
function toFinding(file, repoRoot, threshold, fact) {
  const repoFile = repoRelative(file.location, repoRoot);
  return {
    id: `scc:${repoFile}`,
    kind: 'teardown',
    file: repoFile,
    line: null,
    column: null,
    severity: fact?.severity ?? DEFAULTS.severity,
    pillar: fact?.pillar ?? DEFAULTS.pillar,
    teardownId: TEARDOWN_ID,
    title: 'Monolithic file',
    message: `${file.lines} lines (${file.code} of them code) — over the ${threshold}-code-line limit for a single file.`,
    fixSummary: fact?.fixSummary ?? DEFAULTS.fixSummary,
    source: { provider: 'scc', ruleId: 'monolithic-file' },
    dependency: null,
  };
}

/**
 * Normalize an scc `Location` to a repo-relative path (handles absolute targets).
 * @param {string} location
 * @param {string} repoRoot
 * @returns {string}
 */
function repoRelative(location, repoRoot) {
  if (isAbsolute(location)) {
    return relative(repoRoot, location).replace(/^[/\\]+/, '');
  }
  return location.replace(/^[/\\]+/, '');
}
