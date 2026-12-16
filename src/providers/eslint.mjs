// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview ESLint provider — language-native linter (QA-pillar hygiene).
 *
 * WP1-C C2 correction round (C2-F01…F06) over the accepted C1 contracts:
 *  - raw process observations pass through UNCHANGED (missing ≠ null ≠
 *    malformed ≠ valid; C2-F01);
 *  - per-file AND aggregate reconciliation, C1 partition predicates consumed
 *    verbatim (C2-F02);
 *  - duplicate and malformed file records never discard independently
 *    admissible diagnostics; non-enumerable populations stay unknown
 *    (C2-F03);
 *  - field-level admission rules from the captured ESLint 9 JSON contract —
 *    malformed values are classified, never coerced (C2-F04);
 *  - submitted targets, evidenced records and successfully analyzed files are
 *    distinct; skips are never inferred from missing evidence (C2-F05);
 *  - identity and version-probe evidence are classified by the shared C1
 *    outcome contract at actual evidentiary strength (C2-F06).
 *
 * Admission is PARSE-BASED: valid per-file messages are admitted regardless
 * of the exit class; the exit class constrains execution outcome and
 * completeness claims, never admission.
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
 * Captured ESLint 9 JSON contract constants (C2-F04 — field-level admission
 * from the ACTUAL analyzer contract, no speculative requirements):
 * - `ruleId`: null for fatal parse errors, otherwise a non-empty rule
 *   identifier (`no-unused-vars`, scoped `@scope/rule`).
 * - `severity`: 1 (warning) or 2 (error) exactly.
 * - `fatal`: optional boolean, true only with `severity: 2` and `ruleId: null`.
 * - `line`/`column`: optional positive integers.
 * - `message`: required string (fatal messages carry the parse diagnostic).
 */
const RULE_ID_RE = /^[A-Za-z0-9@/.-]{1,200}$/;
const RULE_DEFINITION_MESSAGE_RE = /^Definition for rule '([^']*)' was not found\.?$/;
const SAFE_TOOLING_RULE_ID_RE = /^[A-Za-z0-9/@.-]{1,80}$/;
const VERSION_TOKEN_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?$/;
const VERSION_TOKEN_MAX = 40;
const MESSAGE_TEXT_MAX = 300;

/**
 * The repo's own ESLint flat config, when present.
 * @param {string} repoRoot
 * @returns {string | null} absolute path, or null.
 */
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

/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */

/**
 * One admitted application observation (legacy parse-shape, raw filePath).
 * @typedef {{ file: string; ruleId: string; severity: Severity; line: number | null; column: number | null; message: string }} EslintMessageItem
 */

/**
 * The full C2 admission analysis of `eslint --format json` output.
 * @typedef {Object} EslintAnalysis
 * @property {boolean} parsed
 * @property {string | null} reason
 * @property {EslintMessageItem[]} application
 * @property {Array<{ file: string; ruleId: string | null; line: number | null; column: number | null }>} tooling
 * @property {number} rawMessages
 * @property {number} fatalMessages
 * @property {number} toolingMessages
 * @property {number} malformedMessages
 * @property {number} malformedFileRecords
 * @property {string[]} duplicateFiles
 * @property {string[]} evidencedFiles
 * @property {string[]} successfullyAnalyzedFiles
 * @property {number} submittedCount
 * @property {string[]} missingSubmitted — submitted FILE targets not evidenced by any record.
 * @property {number} directoryTargets — submitted directory targets (coverage prefix-evidenced, never fully verifiable).
 * @property {boolean} enumerable — every file record had an enumerable messages array.
 * @property {boolean} perFileReconciled — per-file anchors reconcile with per-file derived partitions.
 * @property {boolean} contradictoryCounters — a reported fatalErrorCount exceeds its errorCount.
 * @property {{ errors: number; warnings: number; fatals: number } | null} anchors
 * @property {{ errors: number; warnings: number; fatals: number }} derived
 * @property {{ errors: boolean; warnings: boolean; fatals: boolean } | null} reconciled
 * @property {{ raw: number; validApplication: number; tooling: number; malformed: number; retained: number; excluded: number } | null} partition
 * @property {boolean} partitionReconciled
 */

/**
 * Pure C2 admission analysis (C2-F02…F05). Message entries are enumerated
 * from EVERY file record — including duplicate and otherwise imperfect
 * records — so independently admissible diagnostics are never discarded
 * because a sibling record is duplicated or malformed. Populations that
 * cannot be enumerated stay unknown (partition null), never invented.
 * @param {string} stdout
 * @param {string} repoRoot
 * @param {Array<{ path: string; directory: boolean }>} submitted
 * @returns {EslintAnalysis}
 */
export function analyzeEslintOutput(stdout, repoRoot, submitted) {
  const submittedFiles = submitted.map((entry) => entry.path);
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
    malformedMessages: 0,
    malformedFileRecords: 0,
    duplicateFiles: [],
    evidencedFiles: [],
    successfullyAnalyzedFiles: [],
    submittedCount: submittedFiles.length,
    missingSubmitted: [],
    directoryTargets: 0,
    enumerable: true,
    perFileReconciled: true,
    contradictoryCounters: false,
    anchors: null,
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
  const perRecordStats = new Map();
  let anchorErrors = 0;
  let anchorWarnings = 0;
  let anchorFatals = 0;
  let anchorsAvailable = true;

  for (const entry of parsed) {
    // Structural file-record validation (C2-F04): non-object entries and
    // records without a valid filePath are malformed records — their message
    // contribution is unknown, never invented.
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const filePath = typeof record.filePath === 'string' && record.filePath.length > 0 ? record.filePath : null;
    if (filePath === null) {
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      continue;
    }
    const file = repoRelative(filePath, repoRoot);
    if (seen.has(file)) analysis.duplicateFiles.push(file);
    else {
      seen.add(file);
      analysis.evidencedFiles.push(file);
    }

    const messages = Array.isArray(record.messages) ? record.messages : null;
    if (messages === null) {
      // A file record without an enumerable messages array: the population it
      // represents is unknown (C2-F03), never defaulted to zero.
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      continue;
    }

    /** @type {{ errors: number; warnings: number; fatals: number; malformed: number; fatal: number }} */
    const stats = { errors: 0, warnings: 0, fatals: 0, malformed: 0, fatal: 0 };

    for (const message of messages) {
      analysis.rawMessages += 1;
      if (message === null || typeof message !== 'object' || Array.isArray(message)) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }
      const m = /** @type {Record<string, unknown>} */ (message);

      // Severity: exactly 1|2 (C2-F04).
      const severity = m.severity;
      if (typeof severity !== 'number' || (severity !== 1 && severity !== 2)) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }

      // Fatal marker semantics: optional boolean; true requires severity 2
      // AND a null ruleId (captured contract). Violations are classified
      // malformed, never coerced into valid evidence.
      const fatalValue = m.fatal;
      const fatal = fatalValue === true;
      if (fatalValue !== undefined && typeof fatalValue !== 'boolean') {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }
      if (fatal && (severity !== 2 || m.ruleId !== null)) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }

      // Rule identifier: null (fatal) or a bounded identifier (C2-F04).
      const ruleIdRaw = m.ruleId;
      const ruleId = typeof ruleIdRaw === 'string' && ruleIdRaw.length > 0 ? ruleIdRaw : null;
      if (ruleIdRaw !== null && ruleIdRaw !== undefined && ruleId === null) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }
      if (ruleId !== null && !RULE_ID_RE.test(ruleId)) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }

      // Message text: required string, bounded (C2-F04/A06).
      const messageTextRaw = m.message;
      if (typeof messageTextRaw !== 'string') {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }
      const messageText = messageTextRaw.slice(0, MESSAGE_TEXT_MAX);

      // Optional coordinates: absent/null = unknown; present values must be
      // positive integers (fractional values are classified, never coerced).
      const lineRaw = m.line;
      const columnRaw = m.column;
      const lineOk = lineRaw === undefined || lineRaw === null || (typeof lineRaw === 'number' && Number.isSafeInteger(lineRaw) && lineRaw > 0);
      const columnOk = columnRaw === undefined || columnRaw === null || (typeof columnRaw === 'number' && Number.isSafeInteger(columnRaw) && columnRaw > 0);
      if (!lineOk || !columnOk) {
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }

      // Partition into derived error/warning populations.
      if (severity === 2) {
        analysis.derived.errors += 1;
        stats.errors += 1;
      } else {
        analysis.derived.warnings += 1;
        stats.warnings += 1;
      }

      if (fatal) {
        // Fatal parse error: tooling population, a SUBSET of the error count,
        // counted exactly once (C2-F02). Never a finding.
        analysis.fatalMessages += 1;
        analysis.derived.fatals += 1;
        stats.fatals += 1;
        stats.fatal += 1;
        continue;
      }
      if (ruleId === null) {
        // A non-fatal message without a rule id has no supported semantic —
        // classified malformed (unknown diagnostic class), never admitted.
        analysis.malformedMessages += 1;
        stats.malformed += 1;
        continue;
      }
      if (RULE_DEFINITION_MESSAGE_RE.test(messageText)) {
        // Rule-definition diagnostic within a valid JSON population: tooling,
        // not an application observation (A03). Bounded metadata only (A06).
        const safeRuleId = SAFE_TOOLING_RULE_ID_RE.test(ruleId) ? ruleId : null;
        analysis.toolingMessages += 1;
        analysis.tooling.push({
          file,
          ruleId: safeRuleId,
          line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
          column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
        });
        continue;
      }
      // Application observation (raw filePath preserved for the legacy parse
      // contract; the provider normalizes at finding build time).
      analysis.application.push({
        file: filePath,
        ruleId,
        severity: SEVERITY[severity],
        line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
        column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
        message: messageText,
      });
    }

    perRecordStats.set(file, stats);

    // Per-record anchors (C2-F02): reconciled INDEPENDENTLY per file. Missing
    // or invalid counters make the anchors unavailable (unknown), never zero.
    const errorCount = record.errorCount;
    const warningCount = record.warningCount;
    const fatalErrorCount = record.fatalErrorCount;
    if (isSafeNonNegativeInteger(errorCount) && isSafeNonNegativeInteger(warningCount) && isSafeNonNegativeInteger(fatalErrorCount)) {
      anchorErrors += errorCount;
      anchorWarnings += warningCount;
      anchorFatals += fatalErrorCount;
      if (fatalErrorCount > errorCount) analysis.contradictoryCounters = true;
      if (errorCount !== stats.errors || warningCount !== stats.warnings || fatalErrorCount !== stats.fatals) {
        analysis.perFileReconciled = false;
      }
    } else {
      anchorsAvailable = false;
    }
  }

  if (anchorsAvailable) {
    analysis.anchors = { errors: anchorErrors, warnings: anchorWarnings, fatals: anchorFatals };
    // Aggregate AND per-file reconciliation must both hold (C2-F02).
    const aggregateOk = anchorErrors === analysis.derived.errors && anchorWarnings === analysis.derived.warnings && anchorFatals === analysis.derived.fatals;
    analysis.reconciled = {
      errors: aggregateOk && analysis.perFileReconciled,
      warnings: aggregateOk && analysis.perFileReconciled,
      fatals: aggregateOk && analysis.perFileReconciled && !analysis.contradictoryCounters,
    };
  }

  // C1 partition predicates consumed verbatim (C2-F02/C2-F03): raw =
  // validApplication + tooling + malformed over the enumerable population,
  // and validApplication = retained + excluded BEFORE normalization and
  // deduplication. Non-enumerable populations stay unknown.
  if (analysis.enumerable) {
    const validApplication = analysis.application.length;
    const tooling = analysis.fatalMessages + analysis.toolingMessages;
    analysis.partition = {
      raw: analysis.rawMessages,
      validApplication,
      tooling,
      malformed: analysis.malformedMessages,
      retained: validApplication,
      excluded: 0,
    };
    analysis.partitionReconciled =
      admissionPartitionReconciled({
        raw: analysis.rawMessages,
        validApplication,
        tooling,
        malformed: analysis.malformedMessages,
      }) && retainedExcludedPartitionReconciled({ validApplication, retained: validApplication, excluded: 0 });
  }

  // Successfully analyzed files (C2-F05): an evidenced, enumerable record
  // with zero fatal and zero malformed messages. Fatal or malformed records
  // are never proof of successful analysis.
  analysis.successfullyAnalyzedFiles = analysis.evidencedFiles.filter((file) => {
    const stats = perRecordStats.get(file);
    return stats !== undefined && stats.fatal === 0 && stats.malformed === 0;
  });

  // Submitted-target coverage (C2-F05): FILE targets must be evidenced by a
  // record (the captured contract evidences clean files); DIRECTORY targets
  // are prefix-covered by any evidenced file beneath them but their full
  // coverage can never be independently verified from evidence alone.
  analysis.directoryTargets = submitted.filter((entry) => entry.directory).length;
  analysis.missingSubmitted = submitted
    .filter((entry) => {
      if (entry.directory) return false;
      if (seen.has(entry.path)) return false;
      // A directory-covered file is not missing — but only exact file
      // evidence satisfies the completeness proposition.
      return ![...seen].some((file) => file.startsWith(`${entry.path}/`));
    })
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
 * Legacy parse contract (parsers fixtures): admitted APPLICATION
 * observations only, with raw file paths. Fatal and tooling messages are
 * never returned here. Non-JSON / empty input → [].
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
      artifactRole: 'unknown',
      rationale: 'ESLint rule-definition diagnostic — not an application observation (reported, not scored).',
    },
  };
}

/**
 * Probe the analyzer's own declared version in the analysis invocation
 * context. The probe outcome is classified by the shared C1 contract —
 * raw observations pass through unchanged (C2-F01/F06): only a zero-exit
 * conclusion is accepted; missing or contradictory observations never count
 * as a successful declaration. The whole token is bounded.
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
      // C1 contract (C2-F01): raw observations pass through UNCHANGED —
      // missing ≠ null ≠ malformed ≠ valid.
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const exitStatus = outcome.status;

      const submitted = targets.map((target) => {
        let directory = false;
        try {
          directory = statSync(target).isDirectory();
        } catch {
          directory = false;
        }
        return { path: repoRelative(target, ctx.repoRoot), directory };
      });
      const analysis = analyzeEslintOutput(capture.stdout ?? '', ctx.repoRoot, submitted);
      const version = await probeEslintVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('eslint');

      // Invocation-compatible outcomes (A03): the documented ESLint contract
      // is exit 0/1/2 with a null signal observation.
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
        /** @type {string[]} */
        const incompleteness = [];
        if (!compatible) incompleteness.push(`invocation outcome: ${outcome.reason}`);
        if (unsupportedExit) incompleteness.push(`unsupported exit status ${exitStatus}`);
        if (configFailureClass) incompleteness.push('configuration/tooling failure class (exit 2)');
        if (analysis.fatalMessages > 0) incompleteness.push(`${analysis.fatalMessages} fatal parse error(s) — files not fully analyzed`);
        if (analysis.toolingMessages > 0) incompleteness.push(`${analysis.toolingMessages} rule-definition diagnostic(s) — those rules did not run`);
        if (analysis.malformedMessages > 0) incompleteness.push(`${analysis.malformedMessages} malformed message entrie(s)`);
        if (analysis.malformedFileRecords > 0) incompleteness.push(`${analysis.malformedFileRecords} malformed file record(s)`);
        if (analysis.duplicateFiles.length > 0) incompleteness.push(`${analysis.duplicateFiles.length} duplicate file record(s)`);
        if (analysis.missingSubmitted.length > 0) incompleteness.push(`${analysis.missingSubmitted.length} submitted target(s) not evidenced — no skip inference`);
        if (analysis.contradictoryCounters) incompleteness.push('contradictory reported counters');
        if (analysis.reconciled !== null && (!analysis.reconciled.errors || !analysis.reconciled.warnings || !analysis.reconciled.fatals)) {
          incompleteness.push(analysis.perFileReconciled ? 'aggregate counters do not reconcile with the admitted message partitions' : 'per-file counters do not reconcile with the admitted message partitions');
        }
        if (!analysis.partitionReconciled && analysis.partition !== null) incompleteness.push('admission partitions do not reconcile');
        if (analysis.partition === null) incompleteness.push('diagnostic population not fully enumerable');

        const coverageUnverifiable = analysis.directoryTargets > 0;
        if (incompleteness.length === 0 && analysis.reconciled !== null && analysis.partitionReconciled && !coverageUnverifiable) {
          // A03 positive bounded completeness proposition — ALL conditions hold.
          completeness = 'complete';
        } else if (incompleteness.length > 0) {
          // Established incompleteness or contradictory evidence.
          completeness = 'partial';
          declaredStatus = 'partially-completed';
          semanticContext = 'incomplete';
          for (const note of incompleteness) limitations.push(`eslint ${note}`);
        } else if (coverageUnverifiable) {
          // Directory targets: coverage is prefix-evidenced but full coverage
          // can never be independently verified from evidence alone (C2-F05).
          completeness = 'unknown';
          declaredStatus = 'partially-completed';
          limitations.push('eslint directory target coverage not independently verifiable');
        } else {
          // No incompleteness established, but the completeness proposition
          // cannot be VERIFIED (unavailable counters) — unresolved stays
          // unresolved; it is never reported as complete (C2-F02).
          completeness = 'unknown';
          declaredStatus = 'partially-completed';
          limitations.push('eslint reconciliation not verifiable (reported counters unavailable)');
        }
        limitations.push(`eslint config provenance: ${configProvenance}${semanticContext === 'incomplete' ? ' — analysis incomplete' : ''}`);
      }

      // Identity (C2-F06): launcher resolution and version declaration are
      // distinct evidence layers; failures are disclosed separately and no
      // exact executed-identity claim is made.
      if (launcher.path === null) limitations.push('eslint identity: launcher not resolved');
      else if (version === null) limitations.push('eslint identity: version declaration unavailable');

      const effectiveIdentity = {
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      };

      // Target/file population semantics (C2-F05): eligibleFiles is only a
      // reliable numeric proposition when every submitted target is an
      // existing FILE; directory targets make it unknown. Skips are never
      // inferred from missing evidence — skippedFiles stays null.
      let eligibleFiles = /** @type {number | null} */ (null);
      try {
        if (submitted.length > 0 && targets.every((target) => statSync(target).isFile())) {
          eligibleFiles = submitted.length;
        }
      } catch {
        eligibleFiles = null;
      }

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
