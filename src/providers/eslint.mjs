// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview ESLint provider — language-native linter (QA-pillar hygiene).
 *
 * WP1-C C2 (Revision 3 §4.1 + amendment A03): execution integrity over the
 * accepted C1 process-outcome and accounting contracts. The provider
 * distinguishes process outcome, diagnostic admission, analysis completeness
 * and semantic context; never equates a zero exit with completeness, never
 * equates valid JSON with complete output, and never lets a configuration or
 * tooling failure masquerade as a clean lint (C1-F06).
 *
 * Admission is PARSE-BASED: valid per-file messages are admitted regardless
 * of the exit class; the exit class constrains execution outcome and
 * completeness claims, never admission (C-R03).
 *
 * TypeScript scope (REG-023): a TypeScript repo with its own flat config
 * (`eslint.config.{js,mjs,cjs}`) is linted with that config; TS repos without
 * one fall back to the shipped core config (JS-family files only). JS-only
 * repos always use the shipped config. The config provenance is persisted.
 */
import { existsSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { classifyProcessOutcome, isSafeNonNegativeInteger } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

/** Absolute path to the shipped flat config (core rules only). */
const ESLINT_CONFIG = fileURLToPath(new URL('../../rules/eslint/eslint.config.mjs', import.meta.url));

/** Repo-level flat-config file names (checked in order, ESLint 9 flat config). */
const REPO_CONFIG_NAMES = ['eslint.config.js', 'eslint.config.mjs', 'eslint.config.cjs'];

/**
 * Tooling rule-definition diagnostic (captured against ESLint 9.39.5):
 * `Definition for rule 'no-such-rule' was not found.` — a severity-2,
 * ruleId-bearing message inside otherwise valid JSON. It counts toward
 * `errorCount` but is NOT an application observation.
 */
const RULE_DEFINITION_MESSAGE_RE = /^Definition for rule '([^']*)' was not found\.?$/;

/** Bounded rule-id echo for tooling limitations (never free-form content). */
const SAFE_RULE_ID_RE = /^[A-Za-z0-9/@.-]{1,80}$/;

/** Bounded ESLint version token (probe evidence, never raw text). */
const VERSION_TOKEN_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?$/;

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

/**
 * Does the config list one of the JS-family languages (case-insensitive)?
 * @param {import('../types.mjs').ScanConfig} config
 * @returns {boolean}
 */
function isJsFamily(config) {
  return (config.languages ?? []).some((language) =>
    ['javascript', 'js', 'typescript'].includes(language.toLowerCase()),
  );
}

/**
 * Has TypeScript been detected (drives the repo-config selection)?
 * @param {import('../types.mjs').ScanConfig} config
 * @returns {boolean}
 */
function hasTypeScript(config) {
  return (config.languages ?? []).some((language) => language.toLowerCase() === 'typescript');
}

/** Map ESLint severity numbers (2 = error, 1 = warning) to our enum. */
const SEVERITY = /** @type {Record<number, Severity>} */ ({
  2: 'medium',
  1: 'low',
});

/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */

/**
 * One admitted application observation (legacy parse-shape, absolute path).
 * @typedef {{ file: string; ruleId: string; severity: Severity; line: number | null; column: number | null; message: string }} EslintMessageItem
 */

/**
 * The full C2 admission analysis of `eslint --format json` output.
 * @typedef {Object} EslintAnalysis
 * @property {boolean} parsed — the top-level structure was a JSON array.
 * @property {string | null} reason — why parsing failed, when it did.
 * @property {EslintMessageItem[]} application — admitted application observations.
 * @property {Array<{ file: string; ruleId: string | null; line: number | null; column: number | null }>} tooling — rule-definition diagnostics (bounded metadata only).
 * @property {number} rawMessages — total message entries seen.
 * @property {number} fatalMessages — fatal parse errors (`fatal:true`, ruleId null).
 * @property {number} malformedMessages — structurally invalid message entries.
 * @property {number} malformedFileRecords — non-object or filePath-less file entries.
 * @property {string[]} duplicateFiles — file records with a repeated filePath.
 * @property {string[]} evidencedFiles — repo-relative files evidenced by a file record.
 * @property {number} submittedCount — submitted target count.
 * @property {string[]} missingSubmitted — submitted targets NOT evidenced by any file record.
 * @property {{ errors: number; warnings: number; fatals: number } | null} anchors — analyzer-reported counters (null when any counter is not a safe nonnegative integer).
 * @property {{ errors: number; warnings: number; fatals: number }} derived — derived message partitions.
 * @property {{ errors: boolean; warnings: boolean; fatals: boolean } | null} reconciled — anchor-vs-derived reconciliation (null when anchors unavailable).
 */

/**
 * Pure C2 admission analysis over `eslint --format json` output (A03):
 * validates top-level, per-file and per-message structures; partitions
 * messages into application / tooling / fatal / malformed; reconciles the
 * analyzer-reported counters against the derived partitions. Fatal messages
 * are a SUBSET of the error population (`fatalErrorCount ⊆ errorCount`), not
 * an additional population (C-R01/A03).
 * @param {string} stdout
 * @param {string} repoRoot
 * @param {string[]} submittedFiles — repo-relative submitted targets.
 * @returns {EslintAnalysis}
 */
export function analyzeEslintOutput(stdout, repoRoot, submittedFiles) {
  const text = String(stdout ?? '').trim();
  /** @type {EslintAnalysis} */
  const analysis = {
    parsed: false,
    reason: null,
    application: [],
    tooling: [],
    rawMessages: 0,
    fatalMessages: 0,
    malformedMessages: 0,
    malformedFileRecords: 0,
    duplicateFiles: [],
    evidencedFiles: [],
    submittedCount: submittedFiles.length,
    missingSubmitted: [],
    anchors: null,
    derived: { errors: 0, warnings: 0, fatals: 0 },
    reconciled: null,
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
  let anchorErrors = 0;
  let anchorWarnings = 0;
  let anchorFatals = 0;
  let anchorsReliable = true;

  for (const entry of parsed) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformedFileRecords += 1;
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const filePath = typeof record.filePath === 'string' ? record.filePath : null;
    if (filePath === null) {
      analysis.malformedFileRecords += 1;
      continue;
    }
    const file = repoRelative(filePath, repoRoot);
    if (seen.has(file)) {
      analysis.duplicateFiles.push(file);
      continue;
    }
    seen.add(file);
    analysis.evidencedFiles.push(file);

    const messages = Array.isArray(record.messages) ? record.messages : null;
    if (messages === null) {
      // A file record without a messages array is structurally invalid.
      analysis.malformedFileRecords += 1;
      continue;
    }

    for (const message of messages) {
      analysis.rawMessages += 1;
      if (message === null || typeof message !== 'object' || Array.isArray(message)) {
        analysis.malformedMessages += 1;
        continue;
      }
      const m = /** @type {Record<string, unknown>} */ (message);
      const severity = m.severity;
      if (typeof severity !== 'number' || (severity !== 1 && severity !== 2)) {
        analysis.malformedMessages += 1;
        continue;
      }
      if (severity === 2) analysis.derived.errors += 1;
      else analysis.derived.warnings += 1;

      const ruleId = typeof m.ruleId === 'string' && m.ruleId.length > 0 ? m.ruleId : null;
      const fatal = m.fatal === true;
      if (fatal) {
        // Fatal parse error: tooling population, subset of the error count.
        analysis.fatalMessages += 1;
        analysis.derived.fatals += 1;
        continue;
      }
      if (ruleId === null) {
        analysis.malformedMessages += 1;
        continue;
      }
      const messageText = typeof m.message === 'string' ? m.message : '';
      if (RULE_DEFINITION_MESSAGE_RE.test(messageText)) {
        // Rule-definition diagnostic within a valid JSON population: tooling,
        // not an application observation. Bounded metadata only (A06) — the
        // rule id is persisted only when it matches the bounded pattern, and
        // the free-form message is never persisted.
        const safeRuleId = SAFE_RULE_ID_RE.test(ruleId) ? ruleId : null;
        analysis.tooling.push({
          file,
          ruleId: safeRuleId,
          line: typeof m.line === 'number' && m.line > 0 ? m.line : null,
          column: typeof m.column === 'number' && m.column > 0 ? m.column : null,
        });
        continue;
      }
      // Application observation (raw filePath preserved for the legacy
      // parse contract; the provider normalizes at finding build time).
      analysis.application.push({
        file: filePath,
        ruleId,
        severity: SEVERITY[severity],
        line: typeof m.line === 'number' && m.line > 0 ? m.line : null,
        column: typeof m.column === 'number' && m.column > 0 ? m.column : null,
        message: messageText,
      });
    }

    // Analyzer-reported counters (independent anchors): validated as safe
    // nonnegative integers — otherwise the anchors are unreliable (unknown).
    const errorCount = record.errorCount;
    const warningCount = record.warningCount;
    const fatalErrorCount = record.fatalErrorCount;
    if (isSafeNonNegativeInteger(errorCount) && isSafeNonNegativeInteger(warningCount) && isSafeNonNegativeInteger(fatalErrorCount)) {
      anchorErrors += errorCount;
      anchorWarnings += warningCount;
      anchorFatals += fatalErrorCount;
      // A fatal count exceeding the error count is a contradictory anchor.
      if (fatalErrorCount > errorCount) anchorsReliable = false;
    } else {
      anchorsReliable = false;
    }
  }

  if (anchorsReliable) {
    analysis.anchors = { errors: anchorErrors, warnings: anchorWarnings, fatals: anchorFatals };
    analysis.reconciled = {
      errors: anchorErrors === analysis.derived.errors,
      warnings: anchorWarnings === analysis.derived.warnings,
      fatals: anchorFatals === analysis.derived.fatals && anchorFatals <= anchorErrors,
    };
  }

  analysis.missingSubmitted = submittedFiles.filter((file) => !seen.has(file));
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
 * observations only, with absolute file paths. Fatal and tooling messages are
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
 * safe under the remediation contracts (advisory ⇒ review-class prompts,
 * never mandatory fixes). Carries bounded metadata only — no message text.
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
 * context (same cwd). Bounded token only; probe failures stay unresolved.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status: number | null; stdout: string }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeEslintVersion(probeRunner, cwd) {
  try {
    const { status, stdout } = await probeRunner('eslint', ['--version'], { cwd });
    if (status !== 0) return null;
    const match = String(stdout).trim().match(VERSION_TOKEN_RE);
    return match ? match[0] : null;
  } catch {
    return null;
  }
}

/**
 * Create the ESLint provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners — the
 * WP1-B orchestration pattern). The default export below is the registry
 * instance; the provider graph shape is unchanged.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string; timeoutMs?: number }) => Promise<{ status: number | null; stdout: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status: number | null; stdout: string }> }} [deps]
 * @returns {Provider}
 */
export function createEslintProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status: number | null; stdout: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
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

      // TypeScript repos use their own flat config (REG-023); everyone else
      // gets the shipped deterministic core config. Provenance is persisted.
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
      // C1 contract: the raw (status, signal) pair is classified by the shared
      // process-outcome classifier — the outcome never asserts findings.
      const outcome = classifyProcessOutcome(capture.status, capture.signal ?? null);
      const exitStatus = outcome.status; // validated safe nonnegative integer or null

      const submitted = targets.map((target) => repoRelative(target, ctx.repoRoot));
      const analysis = analyzeEslintOutput(capture.stdout, ctx.repoRoot, submitted);
      const version = await probeEslintVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('eslint');

      // A03: the invocation-compatible outcome classes are the documented
      // ESLint contract (exit 0/1/2 with a null signal). Any other non-zero
      // exit is UNSUPPORTED and never establishes complete analysis.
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

      // C1/C2 accounting: population partitions reconciled before
      // normalization/deduplication. valid-application = retained (no
      // intentional exclusions in the eslint admission).
      const partitionReconciled =
        analysis.reconciled !== null &&
        analysis.reconciled.errors &&
        analysis.reconciled.warnings &&
        analysis.reconciled.fatals;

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
        // Parse-based admission succeeded. Establish what the evidence shows.
        /** @type {string[]} */
        const incompleteness = [];
        if (!compatible) incompleteness.push(`invocation outcome: ${outcome.reason}`);
        if (unsupportedExit) incompleteness.push(`unsupported exit status ${exitStatus}`);
        if (configFailureClass) incompleteness.push('configuration/tooling failure class (exit 2)');
        if (analysis.fatalMessages > 0) incompleteness.push(`${analysis.fatalMessages} fatal parse error(s) — files not fully analyzed`);
        if (analysis.tooling.length > 0) incompleteness.push(`${analysis.tooling.length} rule-definition diagnostic(s) — those rules did not run`);
        if (analysis.malformedMessages > 0) incompleteness.push(`${analysis.malformedMessages} malformed message entrie(s)`);
        if (analysis.malformedFileRecords > 0) incompleteness.push(`${analysis.malformedFileRecords} malformed file record(s)`);
        if (analysis.duplicateFiles.length > 0) incompleteness.push(`${analysis.duplicateFiles.length} duplicate file record(s)`);
        if (analysis.missingSubmitted.length > 0) incompleteness.push(`${analysis.missingSubmitted.length} submitted target(s) not evidenced in the lint output`);
        if (analysis.reconciled !== null && !partitionReconciled) incompleteness.push('analyzer counters do not reconcile with the admitted message partitions');
        if (analysis.reconciled === null) incompleteness.push('analyzer counters unavailable — reconciliation not verifiable');

        if (incompleteness.length === 0) {
          // A03 positive bounded completeness proposition — ALL conditions:
          // capture ok (by construction), compatible outcome, parsed array,
          // zero malformed/duplicate/fatal/tooling, every submitted target
          // evidenced, counters reconciled.
          completeness = 'complete';
        } else {
          completeness = 'partial';
          declaredStatus = 'partially-completed';
          semanticContext = 'incomplete';
          for (const note of incompleteness) limitations.push(`eslint ${note}`);
        }
        limitations.push(`eslint config provenance: ${configProvenance}${semanticContext === 'incomplete' ? ' — analysis incomplete' : ''}`);
      }

      const effectiveIdentity = {
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      };
      // A05: identity evidence is recorded at its actual strength. The version
      // probe is a separate invocation; no claim of exact executed identity is
      // made, and an unavailable declaration stays honestly disclosed.
      if (version === null) limitations.push('eslint identity: launcher resolved, version declaration unavailable');

      return {
        findings: allFindings,
        status: declaredStatus ?? undefined,
        limitations: limitations.length > 0 ? limitations : undefined,
        counts: {
          eligibleFiles: submitted.length,
          analyzedFiles: analysis.parsed ? analysis.evidencedFiles.length : null,
          skippedFiles: analysis.parsed ? analysis.missingSubmitted.length : null,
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
