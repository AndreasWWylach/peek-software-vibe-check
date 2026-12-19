// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Madge provider — circular-dependency detection (architecture graph).
 *
 * Madge builds the module dependency graph and reports import cycles. A cycle
 * is an architectural flaw: two or more modules that depend on each other
 * cannot be reasoned about or tested in isolation — the classic "pattern
 * fragmentation" smell (TD-021). The invocation below passes no
 * network-contact flags; beyond the captured evidence no offline guarantee
 * is claimed (B1-F04: no execution-trust expansion).
 *
 * WP1-C5-B1 execution-integrity adoption (empirical contract, madge 8.0.0):
 * - Invocation per EXISTING target: `madge --circular --json --no-spinner
 *   --extensions js,mjs,cjs,jsx,ts,tsx <target>` (per-target strategy
 *   preserved, B1-D03; no combined invocation).
 * - Cycles found → exit 1 with a JSON array of cycle arrays (paths RELATIVE
 *   TO THE TARGET). Clean → exit 0 with `[]`.
 * - Missing target → exit 1 with NON-JSON error text ON STDOUT (capture
 *   madge-03-missing). Non-JSON stdout is a DECLARED failure of that target —
 *   never an uncaught parser exception, never a clean outcome. A failed
 *   target invocation is never concealed by a successful one.
 * - Accounting unit = CYCLE (B1-D03/D04): each admitted cycle array is one
 *   retained observation; no node/edge populations are manufactured.
 *   Cross-target deduplication is downstream normalization; per-target C1
 *   equations apply pre-deduplication (excluded = ignored/vendored cycles).
 * - C1 process-outcome classification applies to every target invocation and
 *   GATES EVIDENCE ADMISSION (B1-R01): an incompatible process outcome — or a
 *   non-JSON payload — admits NO cycles from that target, whatever the
 *   payload contains. A failed target is never concealed by a successful one.
 * - Attribution boundary (B1-F01): cycle entries must be TARGET-RELATIVE
 *   paths per the captured contract; ABSOLUTE entries violate the invocation
 *   boundary and are excluded as out-of-scope. Re-anchored paths require
 *   repository containment; legitimate parent-relative dependency traversal
 *   within the repository is admitted.
 * - B1-R04: ALL targets failed = a failed run (never partial completion); a
 *   mixed outcome is partially-completed with the successful targets'
 *   evidence retained.
 *
 * - Per-target single-stream reconciliation via `reconcilePopulations`
 *   (RC-2); a failed reconciliation is a blocker (never silent, B1-R05);
 *   RC-5 bounds apply to engine-built cycle titles/messages (disclosed).
 *
 * Legacy exports `parseMadgeJson` / `isIgnoredCycle` preserve the historical
 * parse contract (provider fixtures).
 */
import { existsSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { isIgnoredDir, isVendoredPath } from '../ignore.mjs';
import { lookupTeardown } from '../catalog.mjs';
import {
  REPRESENTATION_BOUNDS,
  classifyProcessOutcome,
  reconcilePopulations,
} from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */
/** @typedef {import('../catalog.mjs').TeardownFact} TeardownFact */

/** The teardown this provider maps to (architecture graph → pattern fragmentation). */
const TEARDOWN_ID = 'TD-021';

/** Fallbacks when the vendored catalog does not yet carry TD-021. */
const DEFAULTS = {
  pillar: /** @type {Pillar} */ ('architecture'),
  severity: /** @type {Severity} */ ('high'),
  fixSummary: 'Break the import cycle — extract a shared module or invert a dependency.',
};

/** Bounded declared-version token from `madge --version` ("8.0.0"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/** The production invocation extensions (stable, engine-owned). */
const MADGE_EXTENSIONS = 'js,mjs,cjs,jsx,ts,tsx';

/**
 * One admitted cycle (original evidence, already re-anchored to repo-relative
 * paths).
 * @typedef {Object} MadgeAdmittedCycle
 * @property {string[]} files — repo-relative module paths in the cycle.
 */

/**
 * One target invocation's output analysis.
 * @typedef {Object} MadgeTargetAnalysis
 * @property {'absent' | 'not-json' | 'non-array' | 'valid-array'} output
 * @property {string | null} reason
 * @property {number} entries — raw cycle arrays.
 * @property {number} malformed — structurally invalid cycle arrays.
 * @property {number} unattributable — valid cycles with non-anchorable paths.
 * @property {number} outOfScope — cycles with absolute entries (violate the target-relative contract).
 * @property {number} excluded — ignored/vendored cycles (deliberate policy).
 * @property {MadgeAdmittedCycle[]} retained
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one madge `--circular --json` output population for ONE target.
 * Paths are reported relative to the target and re-anchored against the
 * actual invocation target (B1-D03); attribution requires repository
 * containment of the re-anchored path.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string} target — the actual absolute invocation target.
 * @returns {MadgeTargetAnalysis}
 */
export function analyzeMadgeTargetOutput(stdout, repoRoot, target) {
  const text = String(stdout ?? '').trim();
  /** @type {MadgeTargetAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    unattributable: 0,
    outOfScope: 0,
    excluded: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'madge produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'madge output is not JSON';
    return analysis;
  }
  if (!Array.isArray(parsed)) {
    analysis.output = 'non-array';
    analysis.reason = 'madge output is not a JSON array';
    return analysis;
  }
  analysis.output = 'valid-array';

  const root = resolve(repoRoot);
  for (const entry of parsed) {
    analysis.entries += 1;
    // B1-F02: structural validity of every consumed cycle entry.
    if (!Array.isArray(entry) || entry.length < 2) {
      analysis.malformed += 1;
      continue;
    }
    let typeValid = true;
    // B1-F01: absolute entries violate the target-relative coordinate
    // contract of the accepted invocation boundary — out-of-scope, never
    // admitted through containment alone.
    let hasAbsoluteEntry = false;
    for (const file of entry) {
      if (typeof file !== 'string' || file.length === 0) {
        typeValid = false;
        break;
      }
      if (isAbsolute(file)) hasAbsoluteEntry = true;
    }
    if (!typeValid) {
      analysis.malformed += 1;
      continue;
    }
    if (hasAbsoluteEntry) {
      analysis.outOfScope += 1;
      continue;
    }
    /** @type {string[]} */
    const anchored = [];
    let attributable = true;
    for (const file of /** @type {string[]} */ (entry)) {
      // Re-anchor against the ACTUAL invocation target (B1-D03).
      const absolute = resolve(target, file);
      if (absolute === root || absolute.startsWith(root + '/') || absolute.startsWith(root + '\\')) {
        anchored.push(relative(root, absolute).replace(/^[/\\]+/, ''));
      } else {
        attributable = false;
        break;
      }
    }
    if (!attributable) {
      analysis.unattributable += 1;
      continue;
    }
    if (isIgnoredCycle(anchored)) {
      analysis.excluded += 1;
      continue;
    }
    analysis.retained.push({ files: anchored });
  }

  // Per-target C1 equations (pre cross-target deduplication): raw =
  // validApplication + malformed; retention partitions validApplication into
  // retained + excluded (ignored/vendored policy, attribution failures and
  // invocation-boundary violations). A failed reconciliation is never silent.
  const validApplication = analysis.retained.length + analysis.excluded + analysis.unattributable + analysis.outOfScope;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded: analysis.excluded + analysis.unattributable + analysis.outOfScope,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled === true;
  return analysis;
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("8.0.0") under a zero-exit conclusion establishes a declared version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeMadgeVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('madge', ['--version'], { cwd });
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
 * Create the Madge provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createMadgeProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'madge',
    name: 'Madge (architecture graph)',
    available: () => commandAvailable('madge'),
    applicable: (config) =>
      (config.languages ?? []).some((language) => ['javascript', 'typescript'].includes(language)),
    async run(_config, ctx) {
      const configured = ctx.targets;
      const existing = configured.filter((target) => existsSync(target));
      const missing = configured.length - existing.length;

      if (existing.length === 0) {
        ctx.log('  no existing targets — the analyzer did not execute');
        // B1-R04: NO execution never establishes partial completion.
        return {
          findings: [],
          status: missing > 0 ? 'failed' : 'excluded-by-scope',
          reason:
            missing > 0
              ? 'madge configured targets do not exist — the analyzer did not execute'
              : 'no madge targets — the analyzer did not execute',
          limitations: missing > 0 ? [`madge ${missing} configured target(s) do not exist — not submitted`] : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      /** @type {Set<string>} */
      const cycles = new Set();
      /** @type {string[]} */
      const targetFailures = [];
      let malformedTotal = 0;
      let unattributableTotal = 0;
      let outOfScopeTotal = 0;
      let cleanTargets = 0;
      let partitionsReconciled = true;

      // B1-D03: per-target invocation strategy preserved; a failed target
      // invocation is recorded and NEVER concealed by a successful one.
      for (const target of existing) {
        const capture = await attemptRunner(
          'madge',
          ['--circular', '--json', '--no-spinner', '--extensions', MADGE_EXTENSIONS, target],
          { cwd: ctx.repoRoot },
        );
        const outcome = classifyProcessOutcome(capture.status, capture.signal);
        const compatible =
          outcome.conclusion === 'zero-exit' ||
          (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);

        // B1-R01: C1 precedence gates EVIDENCE ADMISSION for this target.
        if (!compatible) {
          targetFailures.push(`${target} — ${outcome.reason}`);
          continue;
        }
        const analysis = analyzeMadgeTargetOutput(capture.stdout ?? '', ctx.repoRoot, target);
        if (analysis.output !== 'valid-array') {
          // Non-JSON stdout is a DECLARED failure of this target — never an
          // uncaught parser exception (B1-D03). NO cycles are admitted.
          targetFailures.push(`${target} — ${analysis.reason}`);
          continue;
        }
        if (!analysis.partitionReconciled) partitionsReconciled = false;
        malformedTotal += analysis.malformed;
        unattributableTotal += analysis.unattributable;
        outOfScopeTotal += analysis.outOfScope;
        // MC01: a genuinely clean `[]` target outcome is usable analysis
        // evidence (an established clean completion for that target).
        if (analysis.entries === 0 && analysis.malformed === 0 && analysis.unattributable === 0 && analysis.outOfScope === 0) {
          cleanTargets += 1;
        }
        for (const cycle of analysis.retained) {
          cycles.add(cycle.files.slice().sort().join(' → '));
        }
      }

      const version = await probeMadgeVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('madge');

      /** @type {string[]} */
      const blockers = [];
      if (targetFailures.length > 0) {
        blockers.push(`madge ${targetFailures.length} target invocation(s) failed: ${targetFailures.slice(0, 3).join('; ')}${targetFailures.length > 3 ? `; +${targetFailures.length - 3} more` : ''}`);
      }
      if (malformedTotal > 0) {
        blockers.push(`madge ${malformedTotal} malformed cycle entrie(s) — excluded, never findings`);
      }
      if (unattributableTotal > 0) {
        blockers.push(`madge ${unattributableTotal} cycle entrie(s) could not be attributed to the repository — excluded`);
      }
      if (outOfScopeTotal > 0) {
        blockers.push(`madge ${outOfScopeTotal} cycle entrie(s) with absolute entries outside the target-relative invocation boundary — excluded (B1-F01)`);
      }
      if (!partitionsReconciled) {
        blockers.push('madge cycle populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (missing > 0) {
        limitations.push(`madge ${missing} configured target(s) do not exist — not submitted`);
      }
      if (launcher.path === null) {
        limitations.push('madge identity: launcher not resolved');
      }
      if (version === null) {
        limitations.push('madge identity: version declaration unavailable');
      }

      const fact = await lookupTeardown(TEARDOWN_ID);
      const findings = [...cycles].sort().map((signature) => toFinding(signature, fact));

      // B1-R04/MC01: partial completion requires USABLE analysis evidence
      // (retained cycles OR a genuinely clean target outcome). ALL target
      // invocations unsuccessful implies zero consumption ⇒ zero usable
      // evidence ⇒ failed — covered by the same decision, no separate
      // all-failed guard needed (MT59 retired: subsumed by MC01).
      const usableEvidence = findings.length > 0 || cleanTargets > 0;
      return {
        findings,
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `madge produced no usable analysis evidence: ${blockers[0]}` : undefined,
        limitations: [...new Set(limitations)],
        completeness: 'unknown',
        semanticContext: 'unknown',
        counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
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
export const madgeProvider = createMadgeProvider();

/**
 * Legacy parse contract (provider fixtures): cycle arrays as reported, no
 * membership checks, no graceful non-JSON handling (historical behavior).
 * @param {string} stdout
 * @returns {string[][]} cycles, each an array of module paths (as madge reports them).
 */
export function parseMadgeJson(stdout) {
  const parsed = JSON.parse(stdout);
  const cycles = Array.isArray(parsed) ? parsed : [];
  /** @type {string[][]} */
  const result = [];
  for (const cycle of cycles) {
    if (Array.isArray(cycle) && cycle.length >= 2) {
      result.push(cycle.map((file) => String(file)));
    }
  }
  return result;
}

/**
 * True when a cycle should be dropped — any file under an ignored directory
 * (build output like `dist/`, `build/`) or a vendored path is not the app's
 * own source. Mirrors the semgrep provider's post-scan finding filter, so a
 * "cycle" inside a minified bundle never reaches the report.
 * @param {string[]} repoFiles — repo-relative file paths in the cycle.
 * @returns {boolean}
 */
export function isIgnoredCycle(repoFiles) {
  return repoFiles.some((file) => isIgnoredDir(file) || isVendoredPath(file));
}

/**
 * Build a TD-021 finding from a cycle signature. RC-5 bounds apply to the
 * engine-built title/message (disclosed).
 * @param {string} signature — e.g. "src/a.ts → src/b.ts" (sorted).
 * @param {TeardownFact | undefined} fact — catalog facts, when vendored.
 * @returns {Finding}
 */
function toFinding(signature, fact) {
  const [file] = signature.split(' → ');
  const title = `Circular dependency: ${signature}`;
  const message = `Modules import each other in a cycle: ${signature}.`;
  return {
    id: `madge:${signature}`,
    kind: 'teardown',
    file: file ?? signature,
    line: null,
    column: null,
    severity: fact?.severity ?? DEFAULTS.severity,
    pillar: fact?.pillar ?? DEFAULTS.pillar,
    teardownId: TEARDOWN_ID,
    title: title.length > REPRESENTATION_BOUNDS.title ? title.slice(0, REPRESENTATION_BOUNDS.title) : title,
    message: message.length > REPRESENTATION_BOUNDS.message ? message.slice(0, REPRESENTATION_BOUNDS.message) : message,
    fixSummary: fact?.fixSummary ?? DEFAULTS.fixSummary,
    source: { provider: 'madge', ruleId: 'circular-dependency' },
    dependency: null,
  };
}
