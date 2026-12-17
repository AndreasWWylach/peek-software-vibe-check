// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview ESLint provider — language-native linter (QA-pillar hygiene).
 *
 * WP1-C C2 residual correction round (C2-R01…R06) over the accepted C1
 * contracts. The provider keeps INDEPENDENT propositions for process
 * outcome, diagnostic admission, population accounting, analysis
 * completeness and semantic context:
 *
 *  - Enumeration is separated from ATTRIBUTION (C2-R01): enumerable message
 *    entries in records without a valid file path are still counted — they
 *    land in the intentionally-excluded partition, never manufactured into
 *    attributed findings, and never discard sibling evidence.
 *  - File-level accounting is ORDER-INDEPENDENT (C2-R02): per-file statistics
 *    merge across records; a clean duplicate never erases fatal, malformed,
 *    non-enumerable or tooling evidence.
 *  - `partial` is reserved for POSITIVELY ESTABLISHED incomplete analysis
 *    (C2-R03); execution uncertainty, accounting inconsistency and
 *    attribution anomalies leave completeness UNKNOWN. Semantic context is
 *    never inferred from unrelated execution or accounting uncertainty.
 *  - Target eligibility and scope (C2-R04): failed target inspection stays
 *    unknown; file coverage requires EXACT normalized evidence; out-of-scope
 *    records are never counted as submitted-scope analysis.
 *  - Diagnostic admission (C2-R05): classification happens on the ORIGINAL
 *    validated shape before any presentation bound; structurally valid but
 *    semantically unsupported messages are classified unsupported, never
 *    malformed; unbounded message text is refused, never silently truncated.
 */
import { existsSync, statSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import {
  admissionPartitionReconciled,
  classifyProcessOutcome,
  isSafeNonNegativeInteger,
  retainedExcludedPartitionReconciled,
} from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

/** Absolute path to the shipped flat config (core rules only). */
const ESLINT_CONFIG = fileURLToPath(new URL('../../rules/eslint/eslint.config.mjs', import.meta.url));

/** Repo-level flat-config file names (checked in order, ESLint 9 flat config). */
const REPO_CONFIG_NAMES = ['eslint.config.js', 'eslint.config.mjs', 'eslint.config.cjs'];

/**
 * Field-level admission constants from the captured ESLint 9.39.5 contract:
 *  - rule ids: `no-unused-vars`, scoped `@scope/plugin/rule` (RULE_ID_RE);
 *  - missing-rule diagnostic (captured, complete shape): ruleId present,
 *    severity 2, nodeType null, message EXACTLY
 *    `Definition for rule '<ruleId>' was not found.` — the quoted name must
 *    equal the validated ruleId (classification on the full shape, not a
 *    message-string match alone; C2-R05);
 *  - a non-fatal message without a ruleId has no supported semantic under
 *    this invocation (not reproducible empirically) — it is classified as
 *    SEMANTICALLY UNSUPPORTED tooling, never malformed.
 */
const RULE_ID_RE = /^[A-Za-z0-9@/.-]{1,200}$/;
const SAFE_TOOLING_RULE_ID_RE = /^[A-Za-z0-9/@.-]{1,80}$/;
const VERSION_TOKEN_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?$/;
const VERSION_TOKEN_MAX = 40;
const MESSAGE_TEXT_MAX = 300;

/** @param {string} repoRoot */
export function repoEslintConfig(repoRoot) {
  for (const name of REPO_CONFIG_NAMES) {
    const path = join(repoRoot, name);
    if (existsSync(path)) return path;
  }
  return null;
}

/** @param {import('../types.mjs').ScanConfig} config */
function isJsFamily(config) {
  return (config.languages ?? []).some((language) =>
    ['javascript', 'js', 'typescript'].includes(language.toLowerCase()),
  );
}

/** @param {import('../types.mjs').ScanConfig} config */
function hasTypeScript(config) {
  return (config.languages ?? []).some((language) => language.toLowerCase() === 'typescript');
}

const SEVERITY = /** @type {Record<number, Severity>} */ ({
  2: 'medium',
  1: 'low',
});

/**
 * Does this message have the COMPLETE missing-rule diagnostic shape?
 * (C2-R05: exact equality on the validated ruleId, not a regex heuristic.)
 * @param {string} ruleId — already validated against RULE_ID_RE.
 * @param {string} message
 * @returns {boolean}
 */
function isMissingRuleDiagnostic(ruleId, message) {
  return message === `Definition for rule '${ruleId}' was not found.`;
}

/**
 * One admitted application observation (legacy parse-shape, raw filePath).
 * @typedef {{ file: string; ruleId: string; severity: Severity; line: number | null; column: number | null; message: string }} EslintMessageItem
 */

/**
 * The full C2 admission analysis of `eslint --format json` output.
 * @typedef {Object} EslintAnalysis
 * @property {boolean} parsed
 * @property {string | null} reason
 * @property {EslintMessageItem[]} application — ATTRIBUTED application observations.
 * @property {Array<{ file: string; ruleId: string | null; line: number | null; column: number | null }>} tooling — attributed rule-definition diagnostics.
 * @property {number} rawMessages
 * @property {number} fatalMessages
 * @property {number} toolingMessages
 * @property {number} unsupportedMessages — structurally valid, semantically unsupported.
 * @property {number} malformedMessages — structurally invalid entries.
 * @property {number} malformedFileRecords — non-object records or non-array messages.
 * @property {number} attributionFailures — records with enumerable messages but no valid file path.
 * @property {{ application: number; tooling: number; fatal: number; unsupported: number; malformed: number }} unattributed — counted but never attributed.
 * @property {string[]} duplicateFiles
 * @property {string[]} evidencedFiles
 * @property {string[]} successfullyAnalyzedFiles — in-scope, merged stats clean.
 * @property {string[]} outOfScopeFiles
 * @property {number} submittedCount
 * @property {string[]} missingSubmitted
 * @property {number} directoryTargets
 * @property {number} unknownTargets
 * @property {boolean} enumerable
 * @property {boolean} perRecordReconciled
 * @property {boolean} contradictoryCounters
 * @property {{ errors: number; warnings: number; fatals: number } | null} anchors — available sums (never erased by missing siblings).
 * @property {boolean} allCountersAvailable
 * @property {{ errors: number; warnings: number; fatals: number }} derived
 * @property {{ errors: boolean; warnings: boolean; fatals: boolean } | null} reconciled
 * @property {{ raw: number; validApplication: number; tooling: number; malformed: number; retained: number; excluded: number } | null} partition
 * @property {boolean} partitionReconciled
 */

/**
 * Pure C2 admission analysis (C2-R01…R05). Enumeration and attribution are
 * INDEPENDENT: every record's messages array is enumerated even when the
 * record cannot be attributed to a file; unattributable entries are counted
 * and flow into the intentionally-excluded partition — never manufactured
 * into attributed findings. Per-file statistics MERGE across records, so the
 * accounting is order-independent.
 * @param {string} stdout
 * @param {string} repoRoot
 * @param {Array<{ path: string; directory: boolean; known: boolean }>} submitted
 * @returns {EslintAnalysis}
 */
export function analyzeEslintOutput(stdout, repoRoot, submitted) {
  const text = String(stdout ?? '').trim();
  /** @type {EslintAnalysis} */
  const analysis = {
    parsed: false,
    reason: null,
    application: [],
    tooling: [],
    rawMessages: 0,
    fatalMessages: 0,
    toolingMessages: 0,
    unsupportedMessages: 0,
    malformedMessages: 0,
    malformedFileRecords: 0,
    attributionFailures: 0,
    unattributed: { application: 0, tooling: 0, fatal: 0, unsupported: 0, malformed: 0 },
    duplicateFiles: [],
    evidencedFiles: [],
    successfullyAnalyzedFiles: [],
    outOfScopeFiles: [],
    submittedCount: submitted.length,
    missingSubmitted: [],
    directoryTargets: 0,
    unknownTargets: 0,
    enumerable: true,
    perRecordReconciled: true,
    contradictoryCounters: false,
    anchors: null,
    allCountersAvailable: true,
    derived: { errors: 0, warnings: 0, fatals: 0 },
    reconciled: null,
    partition: null,
    partitionReconciled: false,
  };
  if (!text) {
    analysis.reason = 'eslint produced no output';
    return analysis;
  }

  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.reason = 'eslint output is not JSON';
    return analysis;
  }
  if (!Array.isArray(parsed)) {
    analysis.reason = 'eslint output is not a JSON array';
    return analysis;
  }
  analysis.parsed = true;

  const seen = new Set();
  /** @type {Map<string, { errors: number; warnings: number; fatals: number; malformed: number; fatal: number; tooling: number; enumerable: boolean }>} */
  const merged = new Map();
  let anchorErrors = 0;
  let anchorWarnings = 0;
  let anchorFatals = 0;
  let anyAnchors = false;
  let overflowSeen = false;

  /** @param {string} file */
  const statsFor = (file) => {
    let stats = merged.get(file);
    if (!stats) {
      stats = { errors: 0, warnings: 0, fatals: 0, malformed: 0, fatal: 0, tooling: 0, enumerable: true };
      merged.set(file, stats);
    }
    return stats;
  };

  for (const entry of parsed) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const filePath = typeof record.filePath === 'string' && record.filePath.length > 0 ? record.filePath : null;
    const messages = Array.isArray(record.messages) ? record.messages : null;

    // ATTRIBUTION (C2-R01): independent of enumeration. A record without a
    // valid file path can still carry an enumerable messages array and
    // meaningful counters — they are preserved at their evidentiary strength.
    const file = filePath !== null ? repoRelative(filePath, repoRoot) : null;
    if (file !== null) {
      if (seen.has(file)) analysis.duplicateFiles.push(file);
      else {
        seen.add(file);
        analysis.evidencedFiles.push(file);
      }
    }

    // ENUMERATION: only a genuinely missing/non-array messages population is
    // non-enumerable (C2-R01).
    if (messages === null) {
      if (file !== null) {
        analysis.malformedFileRecords += 1;
        statsFor(file).enumerable = false;
      } else {
        analysis.malformedFileRecords += 1;
      }
      analysis.enumerable = false;
      continue;
    }

    /** @type {{ errors: number; warnings: number; fatals: number; malformed: number; fatal: number; tooling: number }} */
    const recordStats = { errors: 0, warnings: 0, fatals: 0, malformed: 0, fatal: 0, tooling: 0 };

    for (const message of messages) {
      analysis.rawMessages += 1;
      if (message === null || typeof message !== 'object' || Array.isArray(message)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      const m = /** @type {Record<string, unknown>} */ (message);

      // Severity: exactly 1|2.
      const severity = m.severity;
      if (typeof severity !== 'number' || (severity !== 1 && severity !== 2)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }

      // Fatal marker semantics: optional boolean; true requires severity 2
      // AND null ruleId.
      const fatalValue = m.fatal;
      const fatal = fatalValue === true;
      if (fatalValue !== undefined && typeof fatalValue !== 'boolean') {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      if (fatal && (severity !== 2 || m.ruleId !== null)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }

      // Rule identifier: null (fatal) or a bounded identifier.
      const ruleIdRaw = m.ruleId;
      const ruleId = typeof ruleIdRaw === 'string' && ruleIdRaw.length > 0 ? ruleIdRaw : null;
      if (ruleIdRaw !== null && ruleIdRaw !== undefined && ruleId === null) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      if (ruleId !== null && !RULE_ID_RE.test(ruleId)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }

      // Message text: required string, bounded BY CONTRACT. Classification
      // happens on the ORIGINAL text; an over-long message is refused
      // (malformed) — evidence is never silently truncated (C2-R05).
      const messageTextRaw = m.message;
      if (typeof messageTextRaw !== 'string') {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      if (messageTextRaw.length > MESSAGE_TEXT_MAX) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }

      // Optional coordinates: absent/null = unknown; present values must be
      // positive integers.
      const lineRaw = m.line;
      const columnRaw = m.column;
      const lineOk = lineRaw === undefined || lineRaw === null || (typeof lineRaw === 'number' && Number.isSafeInteger(lineRaw) && lineRaw > 0);
      const columnOk = columnRaw === undefined || columnRaw === null || (typeof columnRaw === 'number' && Number.isSafeInteger(columnRaw) && columnRaw > 0);
      if (!lineOk || !columnOk) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }

      // Derived partitions.
      if (severity === 2) {
        analysis.derived.errors += 1;
        recordStats.errors += 1;
      } else {
        analysis.derived.warnings += 1;
        recordStats.warnings += 1;
      }

      if (fatal) {
        analysis.fatalMessages += 1;
        analysis.derived.fatals += 1;
        recordStats.fatals += 1;
        recordStats.fatal += 1;
        if (file === null) analysis.unattributed.fatal += 1;
        continue;
      }
      if (ruleId === null) {
        // Structurally valid, semantically unsupported (C2-R05): not
        // reproducible under the exact invocation, never assumed malformed.
        analysis.unsupportedMessages += 1;
        if (file === null) analysis.unattributed.unsupported += 1;
        continue;
      }
      if (isMissingRuleDiagnostic(ruleId, messageTextRaw)) {
        analysis.toolingMessages += 1;
        recordStats.tooling += 1;
        if (file === null) {
          analysis.unattributed.tooling += 1;
        } else {
          const safeRuleId = SAFE_TOOLING_RULE_ID_RE.test(ruleId) ? ruleId : null;
          analysis.tooling.push({
            file,
            ruleId: safeRuleId,
            line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
            column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
          });
        }
        continue;
      }
      if (file === null) {
        // Valid application observation without attribution: counted into the
        // intentionally-excluded partition (C2-R01), never manufactured.
        analysis.unattributed.application += 1;
        continue;
      }
      analysis.application.push({
        // Raw filePath preserved (parse contract): attribution implies a
        // non-null path — file === null only when filePath === null.
        file: /** @type {string} */ (filePath),
        ruleId,
        severity: SEVERITY[severity],
        line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
        column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
        message: messageTextRaw,
      });
    }

    // Per-record anchors (independent, order-independent): available counters
    // are summed with a safe-integer guard; a missing sibling record never
    // erases the available sums (C2-R03).
    const errorCount = record.errorCount;
    const warningCount = record.warningCount;
    const fatalErrorCount = record.fatalErrorCount;
    if (isSafeNonNegativeInteger(errorCount) && isSafeNonNegativeInteger(warningCount) && isSafeNonNegativeInteger(fatalErrorCount)) {
      anyAnchors = true;
      if (
        !Number.isSafeInteger(anchorErrors + errorCount) ||
        !Number.isSafeInteger(anchorWarnings + warningCount) ||
        !Number.isSafeInteger(anchorFatals + fatalErrorCount)
      ) {
        overflowSeen = true;
      } else {
        anchorErrors += errorCount;
        anchorWarnings += warningCount;
        anchorFatals += fatalErrorCount;
      }
      if (fatalErrorCount > errorCount) analysis.contradictoryCounters = true;
      if (errorCount !== recordStats.errors || warningCount !== recordStats.warnings || fatalErrorCount !== recordStats.fatals) {
        analysis.perRecordReconciled = false;
      }
    } else {
      analysis.allCountersAvailable = false;
    }

    // ORDER-INDEPENDENT per-file accounting (C2-R02): MERGE record stats into
    // the file stats — a clean duplicate never erases prior evidence.
    if (file !== null) {
      const stats = statsFor(file);
      stats.errors += recordStats.errors;
      stats.warnings += recordStats.warnings;
      stats.fatals += recordStats.fatals;
      stats.malformed += recordStats.malformed;
      stats.fatal += recordStats.fatal;
      stats.tooling += recordStats.tooling;
    } else {
      analysis.attributionFailures += 1;
    }
  }

  if (anyAnchors && !overflowSeen) {
    analysis.anchors = { errors: anchorErrors, warnings: anchorWarnings, fatals: anchorFatals };
  }
  const aggregateOk =
    analysis.allCountersAvailable &&
    !overflowSeen &&
    analysis.anchors !== null &&
    analysis.anchors.errors === analysis.derived.errors &&
    analysis.anchors.warnings === analysis.derived.warnings &&
    analysis.anchors.fatals === analysis.derived.fatals;
  if (analysis.allCountersAvailable && !overflowSeen && analysis.anchors !== null) {
    analysis.reconciled = {
      errors: aggregateOk && analysis.perRecordReconciled,
      warnings: aggregateOk && analysis.perRecordReconciled,
      fatals: aggregateOk && analysis.perRecordReconciled && !analysis.contradictoryCounters,
    };
  }

  // C1 partition predicates consumed verbatim. tooling population = fatal +
  // rule-definition + semantically unsupported. Unattributable VALID entries
  // are intentionally EXCLUDED (never retained as findings).
  if (analysis.enumerable) {
    const tooling = analysis.fatalMessages + analysis.toolingMessages + analysis.unsupportedMessages;
    const validApplication = analysis.application.length + analysis.unattributed.application;
    analysis.partition = {
      raw: analysis.rawMessages,
      validApplication,
      tooling,
      malformed: analysis.malformedMessages,
      retained: analysis.application.length,
      excluded: analysis.unattributed.application,
    };
    analysis.partitionReconciled =
      admissionPartitionReconciled({
        raw: analysis.rawMessages,
        validApplication,
        tooling,
        malformed: analysis.malformedMessages,
      }) &&
      retainedExcludedPartitionReconciled({
        validApplication,
        retained: analysis.application.length,
        excluded: analysis.unattributed.application,
      });
  }

  // Scope (C2-R04): in-scope = exact file match or directory prefix. Successfully
  // analyzed = in-scope evidenced files whose MERGED stats are clean (no fatal,
  // no malformed, no tooling failure, enumerable) — order-independent.
  /** @param {string} file */
  const inScope = (file) => {
    for (const entry of submitted) {
      if (!entry.known) continue;
      if (entry.directory) {
        if (file.startsWith(`${entry.path}/`) || file === entry.path) return true;
      } else if (file === entry.path) {
        return true;
      }
    }
    return false;
  };
  analysis.outOfScopeFiles = analysis.evidencedFiles.filter((file) => !inScope(file));
  analysis.successfullyAnalyzedFiles = analysis.evidencedFiles.filter((file) => {
    if (!inScope(file)) return false;
    const stats = merged.get(file);
    return stats !== undefined && stats.enumerable && stats.fatal === 0 && stats.malformed === 0 && stats.tooling === 0;
  });

  analysis.directoryTargets = submitted.filter((entry) => entry.known && entry.directory).length;
  analysis.unknownTargets = submitted.filter((entry) => !entry.known).length;
  analysis.missingSubmitted = submitted
    .filter((entry) => entry.known && !entry.directory && !seen.has(entry.path))
    .map((entry) => entry.path);
  return analysis;
}

/**
 * Normalize an eslint `filePath` to a repo-relative path.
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

/**
 * Legacy parse contract (parsers fixtures): admitted ATTRIBUTED application
 * observations only. Non-JSON / empty input → [].
 * @param {string} stdout
 * @returns {EslintMessageItem[]}
 */
export function parseEslintJson(stdout) {
  const analysis = analyzeEslintOutput(stdout, '/', []);
  return analysis.application;
}

/**
 * Build a QA hygiene finding from an admitted application observation.
 * @param {EslintMessageItem} item
 * @param {string} repoRoot
 * @returns {Finding}
 */
function toFinding(item, repoRoot) {
  const repoFile = repoRelative(item.file, repoRoot);
  return {
    id: `eslint:${repoFile}:${item.line ?? 0}:${item.ruleId}`,
    kind: 'hygiene',
    file: repoFile,
    line: item.line,
    column: item.column,
    severity: item.severity,
    pillar: 'qa',
    teardownId: null,
    title: item.message,
    message: null,
    fixSummary: null,
    source: { provider: 'eslint', ruleId: item.ruleId },
    dependency: null,
  };
}

/**
 * An informational tooling record (D02): non-scoring, distinguishable and
 * safe under the remediation contracts. Bounded metadata only — no message
 * text.
 * @param {{ file: string; ruleId: string | null; line: number | null; column: number | null }} item
 * @returns {Finding}
 */
function toToolingFinding(item) {
  const ruleLabel = item.ruleId ?? 'unnamed';
  return {
    id: `eslint-tooling:${item.file}:${item.line ?? 0}:${ruleLabel}`,
    kind: 'hygiene',
    file: item.file,
    line: item.line,
    column: item.column,
    severity: 'low',
    pillar: 'qa',
    teardownId: null,
    title: 'ESLint tooling diagnostic — rule definition not found',
    message: null,
    fixSummary: null,
    source: { provider: 'eslint', ruleId: 'eslint-tooling' },
    dependency: null,
    advisory: true,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'tooling',
      rationale: 'ESLint rule-definition diagnostic — not an application observation (reported, not scored).',
      evidence: {
        origin: 'application-evidence',
        proposition: 'observation-occurred',
        trustBoundary: 'unknown',
        limitations: [
          'The diagnostic is reproduced from the provider output; it is never interpreted as an application defect.',
        ],
      },
      confirmation: 'observation',
    },
  };
}

/**
 * Probe the analyzer's own declared version in the analysis invocation
 * context. The probe outcome is classified by the shared C1 contract —
 * raw observations pass through unchanged: only a zero-exit conclusion is
 * accepted; missing or contradictory observations never count as a
 * successful declaration. The whole token is bounded.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeEslintVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('eslint', ['--version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const token = String(capture.stdout ?? '').trim();
    if (token.length > VERSION_TOKEN_MAX || !VERSION_TOKEN_RE.test(token)) return null;
    return token;
  } catch {
    return null;
  }
}

/**
 * Classify one submitted target (C2-R04): a failed inspection stays UNKNOWN —
 * it is never collapsed into a file classification.
 * @param {string} abs — absolute target path.
 * @param {string} repoRoot
 * @returns {{ path: string; directory: boolean; known: boolean }}
 */
export function classifySubmittedTarget(abs, repoRoot) {
  try {
    const stat = statSync(abs);
    if (stat.isDirectory()) return { path: repoRelative(abs, repoRoot), directory: true, known: true };
    if (stat.isFile()) return { path: repoRelative(abs, repoRoot), directory: false, known: true };
    // FIFOs, sockets, devices: not analyzable files — unknown for scope purposes.
    return { path: repoRelative(abs, repoRoot), directory: false, known: false };
  } catch {
    return { path: repoRelative(abs, repoRoot), directory: false, known: false };
  }
}

/**
 * Create the ESLint provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners). The
 * default export below is the registry instance.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string; timeoutMs?: number }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createEslintProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'eslint',
    name: 'ESLint (language linter)',
    available: () => commandAvailable('eslint'),
    applicable: (config) => isJsFamily(config),
    async run(config, ctx) {
      const targets = ctx.targets.filter((target) => existsSync(target));
      if (targets.length === 0) {
        ctx.log('  no existing targets — nothing to scan');
        return [];
      }

      const repoConfig = hasTypeScript(config) ? repoEslintConfig(ctx.repoRoot) : null;
      const configArg = repoConfig ?? ESLINT_CONFIG;
      const configProvenance = repoConfig
        ? `repo ${relative(ctx.repoRoot, repoConfig)}`
        : 'shipped core config';

      const capture = await attemptRunner(
        'eslint',
        ['--config', configArg, '--format', 'json', '--no-warn-ignored', ...targets],
        { cwd: ctx.repoRoot },
      );
      // C1 contract: raw observations pass through UNCHANGED.
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const exitStatus = outcome.status;

      // Submitted targets: deduplicated, classified independently; a failed
      // inspection stays UNKNOWN (C2-R04).
      /** @type {Map<string, { path: string; directory: boolean; known: boolean }>} */
      const submittedMap = new Map();
      for (const target of targets) {
        const classified = classifySubmittedTarget(target, ctx.repoRoot);
        if (!submittedMap.has(classified.path)) submittedMap.set(classified.path, classified);
      }
      const submitted = [...submittedMap.values()];

      const analysis = analyzeEslintOutput(capture.stdout ?? '', ctx.repoRoot, submitted);
      const version = await probeEslintVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('eslint');

      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && exitStatus !== null && (exitStatus === 1 || exitStatus === 2));
      const unsupportedExit =
        outcome.conclusion === 'non-zero-exit' && exitStatus !== null && exitStatus !== 1 && exitStatus !== 2;
      const configFailureClass = exitStatus === 2;

      /** @type {string[]} */
      const limitations = [];
      let completeness = /** @type {'complete' | 'partial' | 'unknown'} */ ('unknown');
      let semanticContext = /** @type {'adequate' | 'incomplete' | 'unknown'} */ ('unknown');
      /** @type {'partially-completed' | 'failed' | null} */
      let declaredStatus = null;

      const findings = analysis.application.map((item) => toFinding(item, ctx.repoRoot));
      const toolingFindings = analysis.tooling.map((item) => toToolingFinding(item));
      const allFindings = [...findings, ...toolingFindings];

      if (!analysis.parsed) {
        declaredStatus = 'failed';
        completeness = 'unknown';
        if (configFailureClass) {
          semanticContext = 'incomplete';
          limitations.push('eslint configuration/tooling failure (exit 2) — no lint result produced');
        } else if (unsupportedExit) {
          limitations.push(`eslint unsupported exit status ${exitStatus} — no lint result`);
        } else if (!compatible) {
          limitations.push(`eslint invocation outcome not established (${outcome.reason}) — no lint result`);
        } else {
          limitations.push(`eslint produced no parseable output (${analysis.reason})`);
        }
      } else {
        // INDEPENDENT propositions (C2-R03):
        //  - establishedIncomplete → completeness 'partial', semanticContext 'incomplete';
        //  - everything else unverified → completeness 'unknown' (never partial).
        /** @type {string[]} */
        const establishedIncomplete = [];
        if (analysis.fatalMessages > 0) establishedIncomplete.push(`${analysis.fatalMessages} fatal parse error(s) — files not fully analyzed`);
        if (analysis.toolingMessages > 0) establishedIncomplete.push(`${analysis.toolingMessages} rule-definition diagnostic(s) — those rules did not run`);
        if (analysis.unsupportedMessages > 0) establishedIncomplete.push(`${analysis.unsupportedMessages} semantically unsupported diagnostic(s)`);
        if (analysis.malformedMessages > 0) establishedIncomplete.push(`${analysis.malformedMessages} malformed message entrie(s)`);
        if (analysis.malformedFileRecords > 0) establishedIncomplete.push(`${analysis.malformedFileRecords} malformed file record(s)`);
        if (analysis.missingSubmitted.length > 0) establishedIncomplete.push(`${analysis.missingSubmitted.length} submitted target(s) not evidenced — no skip inference`);

        /** @type {string[]} */
        const uncertainties = [];
        if (!compatible) uncertainties.push(`invocation outcome: ${outcome.reason}`);
        if (unsupportedExit) uncertainties.push(`unsupported exit status ${exitStatus}`);
        if (analysis.contradictoryCounters) uncertainties.push('contradictory reported counters');
        if (analysis.reconciled !== null && (!analysis.reconciled.errors || !analysis.reconciled.warnings || !analysis.reconciled.fatals)) {
          uncertainties.push(analysis.perRecordReconciled ? 'aggregate counters do not reconcile with the admitted message partitions' : 'per-record counters do not reconcile with the admitted message partitions');
        }
        if (analysis.reconciled === null) uncertainties.push('reported counters unavailable or not verifiable');
        if (!analysis.partitionReconciled && analysis.partition !== null) uncertainties.push('admission partitions do not reconcile');
        if (analysis.partition === null) uncertainties.push('diagnostic population not fully enumerable');
        if (analysis.duplicateFiles.length > 0) uncertainties.push(`${analysis.duplicateFiles.length} duplicate file record(s)`);
        if (analysis.attributionFailures > 0) uncertainties.push(`${analysis.attributionFailures} record(s) could not be attributed to a file`);
        if (analysis.outOfScopeFiles.length > 0) uncertainties.push(`${analysis.outOfScopeFiles.length} out-of-scope output record(s)`);
        if (analysis.directoryTargets > 0) uncertainties.push('directory target coverage not independently verifiable');
        if (analysis.unknownTargets > 0) uncertainties.push(`${analysis.unknownTargets} target(s) with unverifiable type`);

        if (establishedIncomplete.length > 0) {
          // Positively established incomplete analysis (C2-R03): partial.
          completeness = 'partial';
          declaredStatus = 'partially-completed';
          semanticContext = 'incomplete';
          for (const note of establishedIncomplete) limitations.push(`eslint ${note}`);
          for (const note of uncertainties) limitations.push(`eslint ${note}`);
        } else if (uncertainties.length > 0) {
          // Unverifiable, NOT established-incomplete: unknown (C2-R03).
          completeness = 'unknown';
          declaredStatus = 'partially-completed';
          for (const note of uncertainties) limitations.push(`eslint ${note}`);
        } else {
          // A03 positive bounded completeness proposition — ALL conditions hold.
          completeness = 'complete';
        }
        limitations.push(`eslint config provenance: ${configProvenance}${semanticContext === 'incomplete' ? ' — analysis incomplete' : ''}`);
      }

      // Identity (C2-F06): launcher resolution and version declaration are
      // distinct evidence layers; failures are disclosed separately.
      if (launcher.path === null) limitations.push('eslint identity: launcher not resolved');
      else if (version === null) limitations.push('eslint identity: version declaration unavailable');

      const effectiveIdentity = {
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      };

      // Target/file population semantics (C2-R04/C2-F05): eligibleFiles is
      // only a reliable numeric proposition when every classified submitted
      // target is a known FILE; anything else makes it unknown.
      const allKnownFiles = submitted.length > 0 && submitted.every((entry) => entry.known && !entry.directory);
      const eligibleFiles = allKnownFiles ? submitted.length : null;

      return {
        findings: allFindings,
        status: declaredStatus ?? undefined,
        limitations: limitations.length > 0 ? limitations : undefined,
        counts: {
          eligibleFiles,
          analyzedFiles: analysis.parsed ? analysis.successfullyAnalyzedFiles.length : null,
          skippedFiles: null,
          executedRules: null,
        },
        completeness,
        semanticContext,
        effectiveIdentity,
      };
    },
  };
  return provider;
}

/** The registry instance (production runners). */
export const eslintProvider = createEslintProvider();
