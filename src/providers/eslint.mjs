// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview ESLint provider — language-native linter (QA-pillar hygiene).
 *
 * WP1-C C2 consolidated correction round (S01…S09) over the accepted C1
 * contracts. The provider keeps INDEPENDENT propositions for requested
 * scope, submitted scope, analyzer eligibility, output-record evidence,
 * successful analysis, process outcome, diagnostic admission, population
 * accounting, analysis completeness and semantic context — evidence for one
 * proposition never automatically establishes another.
 *
 * Empirical contract (ESLint 9.39.5, production invocation
 * `--config <cfg> --format json --no-warn-ignored <targets>`, probe log
 * `/tmp/vibe-probes`):
 *
 *  - E1/E2: ignored files are ABSENT from the output entirely; a record —
 *    including a clean one — is positive evidence that ESLint linted the
 *    file. A clean record therefore establishes successful analysis of that
 *    file; a submitted file with NO record (ignored or otherwise not linted)
 *    leaves coverage unverifiable.
 *  - E3: an unknown rule fails config validation (exit 2, no JSON). The
 *    `Definition for rule '…' was not found.` diagnostic is NOT producible
 *    under this invocation; its complete shape (severity 2, nodeType
 *    explicitly null, exact message text — `linter/file-report.js`
 *    `createLintingProblem`) is kept as a defensive classification contract.
 *  - E4: fatal parse error = `{ruleId: null, nodeType: null, fatal: true,
 *    severity: 2, message: 'Parsing error: …'}`.
 *  - E5: warnings-only output exits 0; ≥1 severity-2 diagnostic exits 1.
 *  - E6: a non-fatal `ruleId: null` exists only WITHOUT `--no-warn-ignored`
 *    (ignore warnings) — not part of production output; classified
 *    semantically unsupported, never malformed.
 *  - E7: a directory target whose files are ALL ignored exits 2 with no JSON.
 *
 * S01: eligibility and successful analysis are EVIDENCE-based (output
 * records), never derived from regular-file existence.
 * S02: missing-rule classification requires the COMPLETE captured shape.
 * S03: unsupported diagnostics enter merged per-file statistics.
 * S04: one authoritative target plan feeds both the invocation and the
 * submitted-scope accounting; requested-but-unsubmitted scope is disclosed.
 * S05: completeness and semantic context are independent decision tables;
 * 'adequate' is only assigned on positive rule-activation evidence.
 * S06: no analyzable scope returns an explicit non-execution status
 * (`excluded-by-scope`) — never a bare array (REG-006/REG-023).
 * S07: analyzer-specific compatibility is separate from the C1 classifier;
 * exit 2 is a config/tooling failure and never establishes completion;
 * exit 0/1 consistency with the diagnostic population is verified.
 * S08: each reported counter is preserved independently at its evidentiary
 * strength; partial anchor sums are never compared with non-equivalent
 * populations.
 * S09: missing and explicit-null ruleIds are distinct; structural validity
 * is decided on the ORIGINAL shape before presentation bounds apply;
 * over-long text is retained as evidence with a disclosed representation
 * limitation — never classified malformed.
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
 *  - the missing-rule diagnostic is recognized ONLY on its complete captured
 *    shape: validated ruleId, severity 2, `nodeType` EXPLICITLY null, and
 *    message text exactly `Definition for rule '<ruleId>' was not found.`
 *    (S02) — the quoted name must equal the validated ruleId.
 */
const RULE_ID_RE = /^[A-Za-z0-9@/.-]{1,200}$/;
const SAFE_TOOLING_RULE_ID_RE = /^[A-Za-z0-9/@.-]{1,80}$/;
const VERSION_TOKEN_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?$/;
const VERSION_TOKEN_MAX = 40;
/** Presentation bound for finding titles (S09: representation, not validity). */
const MESSAGE_TITLE_MAX = 300;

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
 * S02: does this structurally valid message carry the COMPLETE missing-rule
 * diagnostic shape? All three conditions are required — severity 2, nodeType
 * EXPLICITLY null (missing nodeType is not equivalent), and exact message
 * equality on the validated ruleId. A near-match never acquires tooling
 * authority.
 * @param {Record<string, unknown>} m — structurally validated message.
 * @param {string} ruleId — already validated against RULE_ID_RE.
 * @param {string} message
 * @param {number} severity
 * @returns {boolean}
 */
function isMissingRuleDiagnostic(m, ruleId, message, severity) {
  return severity === 2 && m.nodeType === null && message === `Definition for rule '${ruleId}' was not found.`;
}

/**
 * One admitted application observation (legacy parse-shape, raw filePath).
 * @typedef {Object} EslintMessageItem
 * @property {string} file — raw filePath exactly as ESLint reported it.
 * @property {string} ruleId
 * @property {Severity} severity
 * @property {number | null} line
 * @property {number | null} column
 * @property {string} message — original diagnostic text (presentation bounds
 *   apply at finding construction, never during classification — S09).
 */

/**
 * @typedef {Object} EslintAnchorSet
 * @property {number | null} errors — sum of valid reported errorCounts (null
 *   when no record contributed one).
 * @property {number | null} warnings
 * @property {number | null} fatals
 * @property {boolean} errorsComplete — every object record contributed a
 *   valid errorCount (S08: partial sums are never compared with
 *   non-equivalent populations).
 * @property {boolean} warningsComplete
 * @property {boolean} fatalsComplete
 * @property {boolean} overflow — any safe-integer overflow during summation.
 */

/**
 * The complete analysis of one eslint JSON output population.
 * @typedef {Object} EslintAnalysis
 * @property {boolean} parsed
 * @property {string | null} reason
 * @property {EslintMessageItem[]} application — ATTRIBUTED application observations.
 * @property {{ file: string; ruleId: string | null; line: number | null; column: number | null }[]} tooling
 * @property {number} rawMessages
 * @property {number} fatalMessages
 * @property {number} toolingMessages
 * @property {number} unsupportedMessages — non-fatal EXPLICIT-null ruleId (S09).
 * @property {number} missingRuleIdMessages — non-fatal ABSENT ruleId (S09).
 * @property {number} malformedMessages
 * @property {number} malformedFileRecords
 * @property {number} attributionFailures
 * @property {number} truncatedMessages — admitted diagnostics exceeding the
 *   presentation bound (S09: disclosed, never malformed).
 * @property {{ application: number; tooling: number; fatal: number; unsupported: number; missingRuleId: number; malformed: number }} unattributed
 * @property {string[]} duplicateFiles
 * @property {string[]} evidencedFiles
 * @property {string[]} successfullyAnalyzedFiles
 * @property {string[]} outOfScopeFiles
 * @property {string[]} missingSubmitted — submitted file targets with no record.
 * @property {number} directoryTargets
 * @property {boolean} enumerable
 * @property {boolean} perRecordReconciled
 * @property {boolean} contradictoryCounters
 * @property {EslintAnchorSet} anchors
 * @property {{ errors: number; warnings: number; fatals: number }} derived
 * @property {{ errors: boolean; warnings: boolean; fatals: boolean } | null} reconciled
 * @property {{ raw: number; validApplication: number; tooling: number; malformed: number; retained: number; excluded: number } | null} partition
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one ESLint `--format json` output population. Deterministic,
 * order-independent, evidence-preserving.
 *
 * @param {string} stdout
 * @param {string} repoRoot
 * @param {Array<{ path: string; directory: boolean }>} submitted — the
 *   authoritative submitted-scope plan (S04); entries are repo-relative.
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
    missingRuleIdMessages: 0,
    malformedMessages: 0,
    malformedFileRecords: 0,
    attributionFailures: 0,
    truncatedMessages: 0,
    unattributed: { application: 0, tooling: 0, fatal: 0, unsupported: 0, missingRuleId: 0, malformed: 0 },
    duplicateFiles: [],
    evidencedFiles: [],
    successfullyAnalyzedFiles: [],
    outOfScopeFiles: [],
    missingSubmitted: [],
    directoryTargets: 0,
    enumerable: true,
    perRecordReconciled: true,
    contradictoryCounters: false,
    anchors: {
      errors: null,
      warnings: null,
      fatals: null,
      errorsComplete: true,
      warningsComplete: true,
      fatalsComplete: true,
      overflow: false,
    },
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
  /** @type {Map<string, { errors: number; warnings: number; fatals: number; malformed: number; fatal: number; tooling: number; unsupported: number; missingRuleId: number; application: number; enumerable: boolean }>} */
  const merged = new Map();
  /** @param {string} file */
  const statsFor = (file) => {
    let stats = merged.get(file);
    if (!stats) {
      stats = {
        errors: 0,
        warnings: 0,
        fatals: 0,
        malformed: 0,
        fatal: 0,
        tooling: 0,
        unsupported: 0,
        missingRuleId: 0,
        application: 0,
        enumerable: true,
      };
      merged.set(file, stats);
    }
    return stats;
  };

  /**
   * S08: add one reported counter at its actual evidentiary strength.
   * @param {'errors' | 'warnings' | 'fatals'} kind
   * @param {number} value
   */
  const addAnchor = (kind, value) => {
    const current = /** @type {number | null} */ (analysis.anchors[kind]) ?? 0;
    if (!Number.isSafeInteger(current + value)) {
      analysis.anchors.overflow = true;
      return;
    }
    analysis.anchors[kind] = current + value;
  };

  for (const entry of parsed) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      // No counters, no messages: blocks reconciliation and enumeration.
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      analysis.anchors.errorsComplete = false;
      analysis.anchors.warningsComplete = false;
      analysis.anchors.fatalsComplete = false;
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const filePath = typeof record.filePath === 'string' && record.filePath.length > 0 ? record.filePath : null;
    const messages = Array.isArray(record.messages) ? record.messages : null;

    // ATTRIBUTION (C2-R01): independent of enumeration. A record without a
    // valid file path can still carry an enumerable messages array and
    // meaningful counters — preserved at their evidentiary strength.
    const file = filePath !== null ? repoRelative(filePath, repoRoot) : null;
    if (file !== null) {
      if (seen.has(file)) analysis.duplicateFiles.push(file);
      else {
        seen.add(file);
        analysis.evidencedFiles.push(file);
      }
    }

    // S08: independent counter evidence — every object record contributes its
    // valid counters, even when the messages population is unavailable. An
    // unavailable sibling never erases an independently valid counter.
    const counterValid = {
      errors: isSafeNonNegativeInteger(record.errorCount),
      warnings: isSafeNonNegativeInteger(record.warningCount),
      fatals: isSafeNonNegativeInteger(record.fatalErrorCount),
    };
    if (counterValid.errors) addAnchor('errors', /** @type {number} */ (record.errorCount));
    else analysis.anchors.errorsComplete = false;
    if (counterValid.warnings) addAnchor('warnings', /** @type {number} */ (record.warningCount));
    else analysis.anchors.warningsComplete = false;
    if (counterValid.fatals) addAnchor('fatals', /** @type {number} */ (record.fatalErrorCount));
    else analysis.anchors.fatalsComplete = false;
    if (counterValid.errors && counterValid.fatals && /** @type {number} */ (record.fatalErrorCount) > /** @type {number} */ (record.errorCount)) {
      analysis.contradictoryCounters = true;
    }

    // ENUMERATION: only a genuinely missing/non-array messages population is
    // non-enumerable (C2-R01).
    if (messages === null) {
      analysis.malformedFileRecords += 1;
      analysis.enumerable = false;
      if (file !== null) statsFor(file).enumerable = false;
      continue;
    }

    /** @type {{ errors: number; warnings: number; fatals: number; malformed: number; fatal: number; tooling: number; unsupported: number; missingRuleId: number; application: number }} */
    const recordStats = { errors: 0, warnings: 0, fatals: 0, malformed: 0, fatal: 0, tooling: 0, unsupported: 0, missingRuleId: 0, application: 0 };

    for (const message of messages) {
      analysis.rawMessages += 1;
      if (message === null || typeof message !== 'object' || Array.isArray(message)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      const m = /** @type {Record<string, unknown>} */ (message);

      // Structural validity FIRST (S09), on the original shape.
      const severity = m.severity;
      if (typeof severity !== 'number' || (severity !== 1 && severity !== 2)) {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      const fatalValue = m.fatal;
      if (fatalValue !== undefined && typeof fatalValue !== 'boolean') {
        analysis.malformedMessages += 1;
        recordStats.malformed += 1;
        if (file === null) analysis.unattributed.malformed += 1;
        continue;
      }
      const fatal = fatalValue === true;
      const ruleIdRaw = m.ruleId;

      if (fatal) {
        // Captured contract (E4): fatal requires severity 2 AND an
        // explicit-null ruleId. Coordinates are presentation metadata for
        // fatal diagnostics and are not validated (never retained).
        if (severity !== 2 || ruleIdRaw !== null || typeof m.message !== 'string') {
          analysis.malformedMessages += 1;
          recordStats.malformed += 1;
          if (file === null) analysis.unattributed.malformed += 1;
          continue;
        }
        analysis.fatalMessages += 1;
        analysis.derived.errors += 1;
        analysis.derived.fatals += 1;
        recordStats.errors += 1;
        recordStats.fatals += 1;
        recordStats.fatal += 1;
        if (file === null) analysis.unattributed.fatal += 1;
        continue;
      }

      if (typeof ruleIdRaw === 'string') {
        const ruleId = ruleIdRaw.length > 0 ? ruleIdRaw : null;
        if (ruleId === null || !RULE_ID_RE.test(ruleId)) {
          analysis.malformedMessages += 1;
          recordStats.malformed += 1;
          if (file === null) analysis.unattributed.malformed += 1;
          continue;
        }
        if (typeof m.message !== 'string') {
          analysis.malformedMessages += 1;
          recordStats.malformed += 1;
          if (file === null) analysis.unattributed.malformed += 1;
          continue;
        }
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
        // Population accounting: every structurally valid diagnostic enters
        // the derived populations (reconciliation equivalence — S08).
        if (severity === 2) {
          analysis.derived.errors += 1;
          recordStats.errors += 1;
        } else {
          analysis.derived.warnings += 1;
          recordStats.warnings += 1;
        }
        if (isMissingRuleDiagnostic(m, ruleId, m.message, severity)) {
          // S02 complete-shape recognition: bounded metadata only.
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
        // Application observation: admitted on the ORIGINAL text; the
        // presentation bound applies at finding construction (S09).
        if (m.message.length > MESSAGE_TITLE_MAX) analysis.truncatedMessages += 1;
        recordStats.application += 1;
        if (file === null) {
          analysis.unattributed.application += 1;
        } else {
          analysis.application.push({
            // Raw filePath preserved (parse contract): attribution implies a
            // non-null path — file === null only when filePath === null.
            file: /** @type {string} */ (filePath),
            ruleId,
            severity: SEVERITY[severity],
            line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
            column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
            message: m.message,
          });
        }
        continue;
      }

      if (ruleIdRaw === null) {
        // S09: EXPLICIT null ruleId on a non-fatal message — structurally
        // shaped, semantically unsupported (never malformed, never a finding).
        if (typeof m.message !== 'string') {
          analysis.malformedMessages += 1;
          recordStats.malformed += 1;
          if (file === null) analysis.unattributed.malformed += 1;
          continue;
        }
        if (severity === 2) {
          analysis.derived.errors += 1;
          recordStats.errors += 1;
        } else {
          analysis.derived.warnings += 1;
          recordStats.warnings += 1;
        }
        analysis.unsupportedMessages += 1;
        recordStats.unsupported += 1;
        if (file === null) analysis.unattributed.unsupported += 1;
        continue;
      }

      if (ruleIdRaw === undefined) {
        // S09: ABSENT ruleId on a non-fatal message — distinct from the
        // explicit null above; equally unsupported, never malformed.
        if (typeof m.message !== 'string') {
          analysis.malformedMessages += 1;
          recordStats.malformed += 1;
          if (file === null) analysis.unattributed.malformed += 1;
          continue;
        }
        if (severity === 2) {
          analysis.derived.errors += 1;
          recordStats.errors += 1;
        } else {
          analysis.derived.warnings += 1;
          recordStats.warnings += 1;
        }
        analysis.missingRuleIdMessages += 1;
        recordStats.missingRuleId += 1;
        if (file === null) analysis.unattributed.missingRuleId += 1;
        continue;
      }

      // Invalid ruleId type (number/boolean/object/array): structural violation.
      analysis.malformedMessages += 1;
      recordStats.malformed += 1;
      if (file === null) analysis.unattributed.malformed += 1;
    }

    // Per-record reconciliation (S08): only for records whose counters AND
    // messages populations are comparable.
    if (counterValid.errors && counterValid.warnings && counterValid.fatals) {
      if (
        /** @type {number} */ (record.errorCount) !== recordStats.errors ||
        /** @type {number} */ (record.warningCount) !== recordStats.warnings ||
        /** @type {number} */ (record.fatalErrorCount) !== recordStats.fatals
      ) {
        analysis.perRecordReconciled = false;
      }
    }

    // ORDER-INDEPENDENT per-file accounting (C2-R02/S03): MERGE record stats
    // into file stats — a clean duplicate never erases prior evidence, and
    // unsupported diagnostics are part of the file-level evidence.
    if (file !== null) {
      const stats = statsFor(file);
      stats.errors += recordStats.errors;
      stats.warnings += recordStats.warnings;
      stats.fatals += recordStats.fatals;
      stats.malformed += recordStats.malformed;
      stats.fatal += recordStats.fatal;
      stats.tooling += recordStats.tooling;
      stats.unsupported += recordStats.unsupported;
      stats.missingRuleId += recordStats.missingRuleId;
      stats.application += recordStats.application;
    } else {
      analysis.attributionFailures += 1;
    }
  }

  // Reconciliation (S08): only when the compared populations are EQUIVALENT —
  // every record enumerable AND every counter fully available, no overflow.
  const allCountersComplete =
    analysis.anchors.errorsComplete && analysis.anchors.warningsComplete && analysis.anchors.fatalsComplete;
  if (analysis.enumerable && allCountersComplete && !analysis.anchors.overflow) {
    const aggregateOk =
      analysis.anchors.errors === analysis.derived.errors &&
      analysis.anchors.warnings === analysis.derived.warnings &&
      analysis.anchors.fatals === analysis.derived.fatals;
    analysis.reconciled = {
      errors: aggregateOk && analysis.perRecordReconciled,
      warnings: aggregateOk && analysis.perRecordReconciled,
      fatals: aggregateOk && analysis.perRecordReconciled && !analysis.contradictoryCounters,
    };
  }

  // C1 partition predicates consumed verbatim. tooling population = fatal +
  // rule-definition + semantically unsupported (explicit-null AND absent
  // ruleId kinds). Unattributable VALID entries are intentionally EXCLUDED
  // (never retained as findings).
  if (analysis.enumerable) {
    const tooling = analysis.fatalMessages + analysis.toolingMessages + analysis.unsupportedMessages + analysis.missingRuleIdMessages;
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

  // Scope (C2-R04): in-scope = exact file match or directory containment.
  // Successfully analyzed (S01/S03): in-scope evidenced files whose MERGED
  // stats show a complete, interpretable analysis — no fatal, tooling,
  // unsupported, missing-ruleId or malformed evidence. A CLEAN record is
  // positive analysis evidence (E1/E2); ABSENCE is never evidence.
  /** @param {string} file */
  const inScope = (file) => {
    for (const entry of submitted) {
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
    return (
      stats !== undefined &&
      stats.enumerable &&
      stats.fatal === 0 &&
      stats.tooling === 0 &&
      stats.unsupported === 0 &&
      stats.missingRuleId === 0 &&
      stats.malformed === 0
    );
  });

  analysis.directoryTargets = submitted.filter((entry) => entry.directory).length;
  analysis.missingSubmitted = submitted
    .filter((entry) => !entry.directory && !seen.has(entry.path))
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
 * Presentation bound applied HERE (S09): the original text was classified
 * before any bound; over-long titles are truncated and disclosed.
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
    title: item.message.length > MESSAGE_TITLE_MAX ? item.message.slice(0, MESSAGE_TITLE_MAX) : item.message,
    message: null,
    fixSummary: null,
    source: { provider: 'eslint', ruleId: item.ruleId },
    dependency: null,
  };
}

/**
 * An informational tooling record (D02): non-scoring, distinguishable and
 * safe under the remediation contracts. Bounded metadata only — no message
 * text. Schema-valid assessment (evidence + confirmation) so reports
 * containing rule-definition diagnostics validate.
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
 * Classify one target (C2-R04/S04): a failed inspection stays UNKNOWN — it
 * is never collapsed into a file classification.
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
 * S04: the AUTHORITATIVE target plan — built BEFORE invocation. The actual
 * analyzer arguments AND the submitted-scope accounting derive from this
 * same plan. Existing regular files/directories are submitted (deduplicated
 * by absolute path); missing or unverifiable-type targets are preserved as
 * requested-but-unsubmitted scope (never silently dropped).
 * @param {string[]} requested — absolute target paths (production contract).
 * @param {string} repoRoot
 * @returns {{
 *   submitted: Array<{ abs: string; path: string; directory: boolean }>;
 *   fileCount: number;
 *   directoryCount: number;
 *   notSubmitted: Array<{ target: string; reason: string }>;
 *   deduplicatedCount: number;
 * }}
 */
export function planEslintTargets(requested, repoRoot) {
  /** @type {Array<{ abs: string; path: string; directory: boolean }>} */
  const submitted = [];
  /** @type {Array<{ target: string; reason: string }>} */
  const notSubmitted = [];
  const seen = new Set();
  let fileCount = 0;
  let directoryCount = 0;
  let deduplicatedCount = 0;
  for (const target of requested) {
    if (seen.has(target)) {
      deduplicatedCount += 1;
      continue;
    }
    seen.add(target);
    const classified = classifySubmittedTarget(target, repoRoot);
    if (!classified.known) {
      notSubmitted.push({
        target,
        reason: existsSync(target) ? 'unverifiable target type (not a regular file or directory)' : 'missing from the filesystem',
      });
      continue;
    }
    submitted.push({ abs: target, path: classified.path, directory: classified.directory });
    if (classified.directory) directoryCount += 1;
    else fileCount += 1;
  }
  return { submitted, fileCount, directoryCount, notSubmitted, deduplicatedCount };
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
      const requested = ctx.targets;
      // S04: one authoritative plan BEFORE invocation — invocation arguments
      // and submitted accounting derive from the same plan.
      const plan = planEslintTargets(requested, ctx.repoRoot);

      if (plan.submitted.length === 0) {
        // S06: no analyzable submitted scope — an explicit non-execution
        // status (REG-006/REG-023: never recorded as completed-with-zero).
        const reason =
          requested.length === 0
            ? 'no scan targets existed for the ESLint provider — the analyzer did not execute'
            : 'none of the requested targets are analyzable (missing or unverifiable type) — the analyzer did not execute';
        ctx.log(`  excluded-by-scope: ${reason}`);
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason,
          limitations: plan.notSubmitted.length > 0 ? [notSubmittedNote(plan.notSubmitted)] : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      const repoConfig = hasTypeScript(config) ? repoEslintConfig(ctx.repoRoot) : null;
      const configArg = repoConfig ?? ESLINT_CONFIG;
      const configProvenance = repoConfig
        ? `repo ${relative(ctx.repoRoot, repoConfig)}`
        : 'shipped core config';

      const capture = await attemptRunner(
        'eslint',
        ['--config', configArg, '--format', 'json', '--no-warn-ignored', ...plan.submitted.map((entry) => entry.abs)],
        { cwd: ctx.repoRoot },
      );
      // C1 contract: raw observations pass through UNCHANGED.
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const exitStatus = outcome.status;

      const analysis = analyzeEslintOutput(
        capture.stdout ?? '',
        ctx.repoRoot,
        plan.submitted.map((entry) => ({ path: entry.path, directory: entry.directory })),
      );
      const version = await probeEslintVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('eslint');

      // S07: analyzer-specific compatibility is separate from the C1
      // classifier. Exit 2 is a config/tooling failure and NEVER establishes
      // successful completion; exit 1 (lint problems) and exit 0 are the
      // compatible family.
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && exitStatus !== null && exitStatus === 1);
      const configFailureClass = outcome.conclusion === 'non-zero-exit' && exitStatus === 2;
      const unsupportedExit =
        outcome.conclusion === 'non-zero-exit' && exitStatus !== null && exitStatus !== 1 && exitStatus !== 2;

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
        // No parseable diagnostic population: the only POSITIVELY
        // established incompleteness is the config/tooling failure class.
        // Anything else is unverifiable — never claimed, never failed.
        if (configFailureClass) {
          completeness = 'partial';
          semanticContext = 'incomplete';
          declaredStatus = 'failed';
          limitations.push('eslint configuration/tooling failure (exit 2) — no lint result produced');
        } else {
          completeness = 'unknown';
          declaredStatus = 'partially-completed';
          if (unsupportedExit) {
            limitations.push(`eslint unsupported exit status ${exitStatus} — no lint result`);
          } else if (!compatible) {
            limitations.push(`eslint invocation outcome not established (${outcome.reason}) — no lint result`);
          } else {
            limitations.push(`eslint produced no parseable output (${analysis.reason})`);
          }
        }
      } else {
        // INDEPENDENT propositions (S05): established incompleteness (partial)
        // versus uncertainty (unknown). Established incompleteness wins over
        // unrelated uncertainty; neither manufactures the other.
        /** @type {string[]} */
        const establishedIncomplete = [];
        if (configFailureClass) establishedIncomplete.push('configuration/tooling failure (exit 2)');
        if (analysis.fatalMessages > 0) establishedIncomplete.push(`${analysis.fatalMessages} fatal parse error(s) — affected file(s) not fully analyzed`);
        if (analysis.toolingMessages > 0) establishedIncomplete.push(`${analysis.toolingMessages} rule-definition diagnostic(s) — those rules did not run`);
        if (analysis.unsupportedMessages > 0) establishedIncomplete.push(`${analysis.unsupportedMessages} semantically unsupported diagnostic(s)`);
        if (analysis.missingRuleIdMessages > 0) establishedIncomplete.push(`${analysis.missingRuleIdMessages} diagnostic(s) without a rule identifier`);
        if (analysis.malformedMessages > 0) establishedIncomplete.push(`${analysis.malformedMessages} malformed message entrie(s)`);
        if (analysis.malformedFileRecords > 0) establishedIncomplete.push(`${analysis.malformedFileRecords} malformed file record(s)`);

        /** @type {string[]} */
        const uncertainties = [];
        if (!compatible && !configFailureClass && !unsupportedExit) uncertainties.push(`invocation outcome: ${outcome.reason}`);
        if (unsupportedExit) uncertainties.push(`unsupported exit status ${exitStatus}`);
        // S07: exit/population consistency under the production flags —
        // exit 1 ⇔ ≥1 severity-2 diagnostic (errorCount includes fatals);
        // exit 0 ⇔ none.
        if (outcome.conclusion === 'zero-exit' && exitStatus === 0 && analysis.derived.errors > 0) {
          uncertainties.push(`exit 0 reported with ${analysis.derived.errors} error-severity diagnostic(s) — process outcome and diagnostic population are inconsistent`);
        }
        if (outcome.conclusion === 'non-zero-exit' && exitStatus === 1 && analysis.derived.errors === 0) {
          uncertainties.push('exit 1 reported with no error-severity diagnostics — process outcome and diagnostic population are inconsistent');
        }
        if (analysis.contradictoryCounters) uncertainties.push('contradictory reported counters');
        if (analysis.reconciled !== null && (!analysis.reconciled.errors || !analysis.reconciled.warnings || !analysis.reconciled.fatals)) {
          uncertainties.push(analysis.perRecordReconciled ? 'aggregate counters do not reconcile with the admitted message partitions' : 'per-record counters do not reconcile with the admitted message partitions');
        }
        if (!analysis.enumerable) uncertainties.push('diagnostic population not fully enumerable');
        if (analysis.anchors.overflow) uncertainties.push('reported counter totals exceeded safe-integer bounds — reconciliation unavailable');
        if (!analysis.anchors.errorsComplete || !analysis.anchors.warningsComplete || !analysis.anchors.fatalsComplete) {
          uncertainties.push('reported counters partially unavailable — reconciliation limited');
        }
        if (!analysis.partitionReconciled) uncertainties.push('admission partitions do not reconcile');
        if (analysis.duplicateFiles.length > 0) uncertainties.push(`${analysis.duplicateFiles.length} duplicate file record(s)`);
        if (analysis.attributionFailures > 0) uncertainties.push(`${analysis.attributionFailures} record(s) could not be attributed to a file`);
        if (analysis.outOfScopeFiles.length > 0) uncertainties.push(`${analysis.outOfScopeFiles.length} out-of-scope output record(s)`);
        if (analysis.directoryTargets > 0) uncertainties.push('directory target coverage not independently verifiable');
        if (analysis.missingSubmitted.length > 0) {
          uncertainties.push(`${analysis.missingSubmitted.length} submitted file target(s) not evidenced in output — ignored files produce no records, coverage unverifiable`);
        }
        if (plan.notSubmitted.length > 0) uncertainties.push(notSubmittedNote(plan.notSubmitted));

        if (establishedIncomplete.length > 0) {
          // Positively established incomplete analysis (S05): partial.
          completeness = 'partial';
          declaredStatus = 'partially-completed';
          for (const note of establishedIncomplete) limitations.push(`eslint ${note}`);
          for (const note of uncertainties) limitations.push(`eslint ${note}`);
        } else if (uncertainties.length > 0) {
          // Unverifiable, NOT established-incomplete: unknown (S05).
          completeness = 'unknown';
          declaredStatus = 'partially-completed';
          for (const note of uncertainties) limitations.push(`eslint ${note}`);
        } else {
          completeness = 'complete';
        }

        // Semantic context (S05): INDEPENDENT of completeness. Incomplete only
        // on positively established semantic limitations (config/tooling
        // failure, rule-definition diagnostics). Adequate only on positive
        // rule-activation evidence over a COMPATIBLE execution without
        // semantic gaps — never merely because no failure was reported.
        if (configFailureClass || analysis.toolingMessages > 0) {
          semanticContext = 'incomplete';
        } else if (
          compatible &&
          analysis.unsupportedMessages === 0 &&
          analysis.missingRuleIdMessages === 0 &&
          analysis.application.length + analysis.unattributed.application > 0
        ) {
          semanticContext = 'adequate';
        } else {
          semanticContext = 'unknown';
        }

        if (configFailureClass) declaredStatus = 'failed';
        limitations.push(`eslint config provenance: ${configProvenance}`);
      }

      // S01: counts are evidence-based over the SUBMITTED scope, and null
      // whenever the complete population cannot be established. Eligibility =
      // output-record evidence (never file existence); directory coverage is
      // never independently verifiable.
      const submittedFileSet = new Set(plan.submitted.filter((entry) => !entry.directory).map((entry) => entry.path));
      const allFileTargetsEvidenced =
        submittedFileSet.size > 0 && [...submittedFileSet].every((path) => analysis.evidencedFiles.includes(path));
      const eligibleFiles =
        plan.directoryCount === 0 && allFileTargetsEvidenced && plan.notSubmitted.length === 0 ? submittedFileSet.size : null;
      const analyzedFiles =
        eligibleFiles !== null
          ? analysis.successfullyAnalyzedFiles.filter((file) => submittedFileSet.has(file)).length
          : null;

      // Identity (C2-F06): launcher resolution and version declaration are
      // distinct evidence layers; failures are disclosed separately.
      if (launcher.path === null) limitations.push('eslint identity: launcher not resolved');
      else if (version === null) limitations.push('eslint identity: version declaration unavailable');
      const effectiveIdentity = {
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      };

      // S09 disclosure: admitted diagnostics whose presentation was bounded.
      if (analysis.truncatedMessages > 0) {
        limitations.push(`eslint ${analysis.truncatedMessages} diagnostic title(s) truncated to ${MESSAGE_TITLE_MAX} chars for safe representation`);
      }

      return {
        findings: allFindings,
        status: declaredStatus ?? undefined,
        limitations: limitations.length > 0 ? limitations : undefined,
        counts: {
          eligibleFiles,
          analyzedFiles,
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

/**
 * Bounded disclosure of requested-but-unsubmitted scope (S04/S06): the first
 * few targets with reasons, never unbounded paths.
 * @param {Array<{ target: string; reason: string }>} notSubmitted
 * @returns {string}
 */
function notSubmittedNote(notSubmitted) {
  const shown = notSubmitted
    .slice(0, 3)
    .map((entry) => `${entry.target} (${entry.reason})`)
    .join('; ');
  const extra = notSubmitted.length > 3 ? `; +${notSubmitted.length - 3} more` : '';
  return `${notSubmitted.length} requested target(s) not submitted: ${shown}${extra}`;
}

/** The registry instance (production runners). */
export const eslintProvider = createEslintProvider();
