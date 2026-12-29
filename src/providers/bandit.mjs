// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Bandit provider — Python security SAST.
 *
 * Bandit gives the dataflow/pattern checks for Python that our Semgrep
 * pattern-mode rules can't fully cover (shell=True subprocess, SQL string
 * concat, pickle/eval, hardcoded passwords). It is **language-gated**: the
 * provider only applies when `python` is in the config's detected languages,
 * so mixed repos (TS/JS + Python helpers) get Bandit only on their Python.
 *
 * Finding mapping: known Bandit ids map to teardowns (B608 → TD-033 SQLi,
 * B60x shell → TD-042 command injection) so they dedup + corroborate with
 * semgrep/gitleaks by teardownId+file:line; everything else is a hygiene
 * advisory. I2-02: B105/B106/B107 password-shaped observations are NOT
 * mapped to TD-016 (credential-shaped syntax cannot establish a hardcoded
 * credential — S3A-F01) and stay advisories with the analyzer's bounded
 * wording.
 *
 * WP1-C5-B1 execution-integrity adoption (empirical contract, bandit 1.9.4):
 * - Findings-bearing exit is 1 with a JSON payload `{errors[], metrics,
 *   results[]}`; a clean run exits 0 with `results: []`.
 * - MISSING TARGETS do not flip the exit code: bandit exits 0 and reports
 *   them IN-BAND under `errors[]` (capture bandit-03-missing). Configured
 *   targets are therefore pre-validated and missing ones are recorded as
 *   discovery failures; in-band errors are recognized independently of
 *   application findings (B1-D02) — an exit-0 run with in-band errors is
 *   NEVER an unqualified clean outcome.
 * - `metrics` is not consumed: analyzer-declared aggregates are never
 *   reconciled against result counts as success evidence (B1-F03).
 * - C1 process-outcome classification applies to every invocation and GATES
 *   EVIDENCE ADMISSION (B1-R01): an incompatible process outcome admits NO
 *   payload — findings are never constructed from retained entries when the
 *   process outcome is outside the accepted contract.
 * - Attribution (B1-F01): repository containment is only the first gate;
 *   SUBMISSION MEMBERSHIP is required for admission. A repo-contained path
 *   outside every submitted target is out-of-scope and excluded.
 * - The `errors[]` container state is preserved exactly (B1-R03): absent =
 *   uncertainty (never a measured zero, never an invented error),
 *   non-array = malformed tooling evidence (blocker), array = enumerated.
 * - Ignore-policy exclusions (B101/B110) happen at ADMISSION, before
 *   population reconciliation (B1-R05); unsupported severities are restricted
 *   to advisory hygiene (never teardown authority through permissive
 *   fallback, B1-R06).
 * - The results and errors populations are reconciled with the shared C1
 *   predicates via `reconcilePopulations` (RC-2, two independent streams);
 *   a failed reconciliation is a blocker (never silent).
 * - Titles/messages derived from analyzer text are bounded to
 *   `REPRESENTATION_BOUNDS` (RC-5), disclosed, never silent.
 *
 * Legacy export `parseBanditJson` preserves the historical loose-attribution
 * parse contract (provider fixtures).
 */
import { existsSync } from 'node:fs';
import { isAbsolute, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { enrichTeardowns } from '../catalog.mjs';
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

/** Map Bandit severity strings to our shared enum. */
const BANDIT_SEVERITY = /** @type {Record<string, Severity>} */ ({
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

/** Bandit test id → teardown id (for dedup + corroboration with semgrep/gitleaks). */
const BANDIT_TD_MAP = /** @type {Record<string, string>} */ ({
  B608: 'TD-033', // SQL injection through string building
  B602: 'TD-042', // subprocess with shell=True
  B603: 'TD-042',
  B604: 'TD-042',
  B605: 'TD-042', // os.system / shell process
  B606: 'TD-042',
  B607: 'TD-042',
  // I2-02: B105 (hardcoded password STRING — a password-NAMED comparison
  // against a literal) and B106 (hardcoded password FUNCARG — a default
  // password-named argument) are deliberately NOT mapped to TD-016.
  // The analyzer's own observation establishes credential-shaped SYNTAX
  // only — it cannot establish that the observed value is a real, active
  // credential (S3A-F01: syntactic shape is not semantic proof; no
  // non-defect inference from naming conventions). Demonstrations: the
  // Zulip replay produced 366 TD-016 findings ALL from B105/B106
  // (overwhelmingly test fixtures), and the I2-05 adversarial control
  // shows an unrelated password-named comparison in a test promoting to
  // a critical hardcoded-credential finding. Both rules stay reported as
  // ADVISORY hygiene with the analyzer's own bounded wording and no
  // unconditional corrective instruction (truthful uncertainty).
  // B107 (hardcoded password funcarg on imported functions) was never
  // mapped and stays advisory.
});

/** Bandit ids that are pure noise (assert usage, try/except-pass) — skipped. */
const BANDIT_IGNORE_IDS = new Set(['B101', 'B110']);

/** Bounded declared-version token from `bandit --version` (first line: "bandit 1.9.4"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^bandit (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * One admitted bandit result (original evidence; presentation bounds apply at
 * finding construction only).
 * @typedef {Object} BanditAdmittedItem
 * @property {string} testId
 * @property {string} severityText
 * @property {string} issueText
 * @property {string} file — repo-relative attributed path.
 * @property {string} confidenceText — the analyzer's declared confidence.
 * @property {number | null} line
 */

/**
 * One bandit `-f json` output population analysis.
 * @typedef {Object} BanditAnalysis
 * @property {'absent' | 'not-json' | 'non-object' | 'valid-object'} output
 * @property {string | null} reason
 * @property {number} entries — raw `results[]` entries.
 * @property {number} malformed — structurally invalid results.
 * @property {'absent' | 'malformed-container' | 'enumerated'} errorsState — the `errors[]` container state (B1-R03).
 * @property {number} errorsEntries — raw `errors[]` entries (in-band tooling).
 * @property {number} errorsValid — typed in-band target errors.
 * @property {number} errorsMalformed — structurally invalid errors entries.
 * @property {number} unattributable — valid results outside the repository.
 * @property {number} outOfScope — repo-contained results outside the submitted targets (B1-F01 membership).
 * @property {number} excludedByPolicy — results excluded by the ignore set at admission (B1-R05).
 * @property {number} severityUnsupported — retained results whose severity is outside the accepted map (authority-restricted).
 * @property {number} truncated — titles bounded (RC-5).
 * @property {number} messagesBounded — advisory messages actually truncated (RC-5).
 * @property {BanditAdmittedItem[]} retained
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one bandit `-f json` output population. Deterministic and
 * order-independent; structural admission on the original shape.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string[]} submitted — absolute submitted targets (membership context).
 * @returns {BanditAnalysis}
 */
export function analyzeBanditOutput(stdout, repoRoot, submitted = []) {
  const text = String(stdout ?? '').trim();
  /** @type {BanditAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    errorsState: 'absent',
    errorsEntries: 0,
    errorsValid: 0,
    errorsMalformed: 0,
    unattributable: 0,
    outOfScope: 0,
    excludedByPolicy: 0,
    severityUnsupported: 0,
    truncated: 0,
    messagesBounded: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'bandit produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'bandit output is not JSON';
    return analysis;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    analysis.output = 'non-object';
    analysis.reason = 'bandit output is not a JSON object';
    return analysis;
  }
  const doc = /** @type {Record<string, unknown>} */ (parsed);
  const results = doc.results;
  if (!Array.isArray(results)) {
    analysis.output = 'non-object';
    analysis.reason = 'bandit output has no results array';
    return analysis;
  }
  analysis.output = 'valid-object';

  // In-band errors population (B1-D02): recognized independently of findings.
  // B1-R03: the container state is preserved exactly — absent = uncertainty,
  // non-array = malformed tooling evidence, array = enumerated. An absent or
  // malformed container NEVER becomes a measured zero.
  if (doc.errors === undefined) {
    analysis.errorsState = 'absent';
  } else if (!Array.isArray(doc.errors)) {
    analysis.errorsState = 'malformed-container';
  } else {
    analysis.errorsState = 'enumerated';
    for (const entry of doc.errors) {
      analysis.errorsEntries += 1;
      if (entry !== null && typeof entry === 'object' && !Array.isArray(entry)) {
        const err = /** @type {Record<string, unknown>} */ (entry);
        if (typeof err.filename === 'string' && err.filename.length > 0) {
          analysis.errorsValid += 1;
          continue;
        }
      }
      analysis.errorsMalformed += 1;
    }
  }

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;

  for (const entry of results) {
    analysis.entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformed += 1;
      continue;
    }
    const r = /** @type {Record<string, unknown>} */ (entry);
    // B1-F02: structural validity FIRST — every consumed field validated.
    if (typeof r.test_id !== 'string' || r.test_id.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    if (typeof r.issue_severity !== 'string' || r.issue_severity.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    if (typeof r.issue_text !== 'string') {
      analysis.malformed += 1;
      continue;
    }
    const confidenceText =
      typeof r.issue_confidence === 'string' && r.issue_confidence.length > 0
        ? r.issue_confidence
        : '?';
    if (typeof r.filename !== 'string' || r.filename.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    const lineRaw = r.line_number;
    const lineOk = lineRaw === undefined || lineRaw === null || (typeof lineRaw === 'number' && Number.isSafeInteger(lineRaw) && lineRaw > 0);
    if (!lineOk) {
      analysis.malformed += 1;
      continue;
    }

    // Attribution: repository containment of the reported absolute path.
    const normalized = isAbsolute(r.filename) ? normalize(r.filename) : null;
    let attributedFile = null;
    if (normalized !== null && (normalized === root || normalized.startsWith(rootBoundary))) {
      attributedFile = relative(root, normalized).replace(/^[/\\]+/, '');
    }
    if (attributedFile === null) {
      analysis.unattributable += 1;
      continue;
    }

    // B1-F01: submission membership is required on top of containment. The
    // file must lie under at least one ACTUAL submitted target boundary.
    const anchoredPath = /** @type {string} */ (normalized); // non-null: containment established above.
    let withinSubmission = false;
    for (const target of submitted) {
      const boundary = normalize(String(target));
      const prefix = boundary.endsWith(sep) ? boundary : boundary + sep;
      if (anchoredPath === boundary || anchoredPath.startsWith(prefix)) {
        withinSubmission = true;
        break;
      }
    }
    if (!withinSubmission) {
      analysis.outOfScope += 1;
      continue;
    }

    // B1-R05: ignore-policy exclusions participate in the admitted/excluded
    // partition BEFORE population reconciliation (never after retention).
    if (BANDIT_IGNORE_IDS.has(r.test_id)) {
      analysis.excludedByPolicy += 1;
      continue;
    }

    // B1-R06: an unsupported severity keeps the observation but NEVER acquires
    // teardown authority through permissive fallback (toFinding mirrors this).
    if (BANDIT_SEVERITY[r.issue_severity.toUpperCase()] === undefined) {
      analysis.severityUnsupported += 1;
    }

    // RC-5 disclosure corresponds to ACTUAL truncation: the title bound and
    // the message bound are computed from the same inputs as toFinding.
    const titleBounded = r.issue_text.length > REPRESENTATION_BOUNDS.title;
    if (titleBounded) analysis.truncated += 1;
    const effectiveTitleLength = Math.min(r.issue_text.length, REPRESENTATION_BOUNDS.title);
    const messageLength = effectiveTitleLength + 14 + confidenceText.length;
    if (messageLength > REPRESENTATION_BOUNDS.message) analysis.messagesBounded += 1;

    analysis.retained.push({
      testId: r.test_id,
      severityText: r.issue_severity,
      issueText: r.issue_text,
      file: attributedFile,
      confidenceText,
      line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
    });
  }

  // C1 population equations over the two independent streams (RC-2): results
  // and in-band errors are separate, measurable populations. Exclusions
  // (attribution, membership, ignore policy) are part of the retained/excluded
  // partition — a failed reconciliation is never silent (B1-R05).
  // MC02: the errors stream participates in reconciliation ONLY when it is
  // actually enumerable — an absent or malformed container is represented as
  // not-applicable, never as a measured-zero stream.
  const validApplication = analysis.retained.length + analysis.unattributable + analysis.outOfScope + analysis.excludedByPolicy;
  const resultsStream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded: analysis.unattributable + analysis.outOfScope + analysis.excludedByPolicy,
    },
  };
  const errorsStream = analysis.errorsState === 'enumerated'
    ? {
        admission: { raw: analysis.errorsEntries, validApplication: 0, tooling: analysis.errorsValid, malformed: analysis.errorsMalformed },
        retention: { validApplication: 0, retained: 0, excluded: 0 },
      }
    : null;
  const reconciliation = reconcilePopulations([resultsStream, errorsStream]);
  analysis.partitionReconciled = reconciliation.reconciled === true;
  return analysis;
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("bandit <version>" as the first output line) under a zero-exit conclusion
 * establishes a declared version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeBanditVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('bandit', ['--version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const firstLine = String(capture.stdout ?? '').split(/\r?\n/)[0]?.trim() ?? '';
    if (firstLine.length > VERSION_OUTPUT_MAX) return null;
    const match = VERSION_RE.exec(firstLine);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * Create the Bandit provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createBanditProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'bandit',
    name: 'Bandit (Python)',
    available: () => commandAvailable('bandit'),
    applicable: (config) => hasLanguage(config, 'python'),
    async run(config, ctx) {
      void config;
      const configured = ctx.targets;
      const existing = configured.filter((target) => existsSync(target));
      const missing = configured.length - existing.length;

      if (existing.length === 0) {
        ctx.log('  no existing targets — the analyzer did not execute');
        // B1-R04: NO execution never establishes partial completion — a
        // configured-but-missing scope is a failed run, an established empty
        // scope is excluded-by-scope.
        return {
          findings: [],
          status: missing > 0 ? 'failed' : 'excluded-by-scope',
          reason:
            missing > 0
              ? 'bandit configured targets do not exist — the analyzer did not execute'
              : 'no bandit targets — the analyzer did not execute',
          limitations: missing > 0 ? [`bandit ${missing} configured target(s) do not exist — not submitted`] : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      const capture = await attemptRunner('bandit', ['-r', ...existing, '-f', 'json', '-q'], { cwd: ctx.repoRoot });
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);
      const launcher = resolveBinary('bandit');
      const version = await probeBanditVersion(probeRunner, ctx.repoRoot);

      const identity = () => ({
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      });
      const identityLimitations = () => {
        const notes = [];
        if (launcher.path === null) notes.push('bandit identity: launcher not resolved');
        if (version === null) notes.push('bandit identity: version declaration unavailable');
        return notes;
      };
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };

      // B1-R01: C1 precedence gates EVIDENCE ADMISSION — an incompatible
      // process outcome admits NO payload, whatever it contains.
      if (!compatible) {
        return {
          findings: [],
          status: 'failed',
          reason: `bandit invocation outcome: ${outcome.reason}`,
          limitations: [`bandit invocation outcome: ${outcome.reason}`, ...identityLimitations()],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
          effectiveIdentity: identity(),
        };
      }

      const analysis = analyzeBanditOutput(capture.stdout ?? '', ctx.repoRoot, existing);

      // B1-R04: a wholly unusable payload never establishes partial completion.
      if (analysis.output !== 'valid-object') {
        return {
          findings: [],
          status: 'failed',
          reason: `bandit produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`,
          limitations: [
            `bandit produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`,
            ...identityLimitations(),
          ],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
          effectiveIdentity: identity(),
        };
      }

      /** @type {string[]} */
      const blockers = [];
      // B1-R03: a malformed errors container is tooling evidence failure —
      // never a measured zero.
      if (analysis.errorsState === 'malformed-container') {
        blockers.push('bandit errors population is not a JSON array — tooling evidence malformed, excluded');
      }
      // B1-D02: in-band target errors are recognized independently — an
      // exit-0 run with in-band errors is NEVER an unqualified clean outcome.
      const inBandErrors = analysis.errorsValid + analysis.errorsMalformed;
      if (inBandErrors > 0) {
        blockers.push(`bandit reported ${inBandErrors} in-band target error(s) — excluded, never findings`);
      }
      if (analysis.malformed > 0) {
        blockers.push(`bandit ${analysis.malformed} malformed result entrie(s) — excluded, never findings`);
      }
      if (analysis.unattributable > 0) {
        blockers.push(`bandit ${analysis.unattributable} result entrie(s) could not be attributed to the repository — excluded`);
      }
      if (analysis.outOfScope > 0) {
        blockers.push(`bandit ${analysis.outOfScope} result entrie(s) outside the submitted targets — excluded (B1-F01 membership)`);
      }
      // B1-R05: a failed population reconciliation participates in the
      // declared integrity outcome.
      if (!analysis.partitionReconciled) {
        blockers.push('bandit populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (analysis.errorsState === 'absent') {
        limitations.push('bandit errors population absent — in-band target errors not measurable (uncertainty preserved)');
      }
      if (analysis.excludedByPolicy > 0) {
        limitations.push(`bandit ${analysis.excludedByPolicy} result entrie(s) excluded by ignore policy (B101/B110)`);
      }
      if (analysis.severityUnsupported > 0) {
        limitations.push(`bandit ${analysis.severityUnsupported} result entrie(s) with unsupported severity — restricted to advisory hygiene, no teardown authority (B1-R06)`);
      }
      if (analysis.truncated > 0) {
        limitations.push(`bandit ${analysis.truncated} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
      }
      if (analysis.messagesBounded > 0) {
        limitations.push(`bandit ${analysis.messagesBounded} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
      }
      if (missing > 0) {
        limitations.push(`bandit ${missing} configured target(s) do not exist — not submitted`);
      }
      limitations.push(...identityLimitations());

      const findings = analysis.retained
        .map((item) => toFinding(item))
        .filter((finding) => finding !== null);
      // MC01: partial completion requires USABLE analysis evidence. Tooling
      // failures with nothing retained are a FAILED run — but zero retained
      // findings alone never implies failure (a clean zero-findings run stays
      // a normal completed-without-findings outcome).
      const usableEvidence = findings.length > 0;
      return {
        findings: await enrichTeardowns(findings),
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `bandit produced no usable analysis evidence: ${blockers[0]}` : undefined,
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

/** The registry instance (production runners). */
export const banditProvider = createBanditProvider();

/**
 * Build a finding from one admitted result. Classification happened on the
 * ORIGINAL text; presentation bounds (RC-5) apply here, disclosed.
 * B1-R06: an unsupported severity restricts the finding to advisory hygiene —
 * teardown authority NEVER arises from permissive severity fallback.
 * @param {BanditAdmittedItem} item
 * @returns {Finding | null}
 */
function toFinding(item) {
  const testId = item.testId;
  if (BANDIT_IGNORE_IDS.has(testId)) return null;
  const upper = item.severityText.toUpperCase();
  const mappedSeverity = /** @type {Severity | undefined} */ (BANDIT_SEVERITY[upper]);
  const severity = mappedSeverity ?? 'low';
  const title =
    item.issueText.length > REPRESENTATION_BOUNDS.title
      ? item.issueText.slice(0, REPRESENTATION_BOUNDS.title)
      : item.issueText;
  const teardownId = mappedSeverity === undefined ? null : (BANDIT_TD_MAP[testId] ?? null);
  const kind = teardownId ? 'teardown' : 'hygiene';
  const rawMessage = `${title} (confidence: ${item.confidenceText})`;
  const message = teardownId
    ? null
    : rawMessage.length > REPRESENTATION_BOUNDS.message
      ? rawMessage.slice(0, REPRESENTATION_BOUNDS.message)
      : rawMessage;
  return {
    id: `bandit:${testId}:${item.file}:${item.line ?? 0}`,
    kind,
    file: item.file,
    line: item.line,
    column: null,
    severity,
    pillar: 'security',
    teardownId,
    title,
    message,
    fixSummary: null,
    source: { provider: 'bandit', ruleId: testId },
    dependency: null,
    // Non-teardown Bandit findings are heuristic quality signals, not defects.
    advisory: !teardownId,
  };
}

/**
 * Legacy parse contract (provider fixtures): attributed observations without
 * submission membership; the historical loose path handling is preserved.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseBanditJson(stdout, repoRoot) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  const results = /** @type {Array<Record<string, any>> | undefined} */ (parsed?.results);
  if (!Array.isArray(results)) return [];
  const findings = [];
  for (const result of results) {
    const finding = legacyToFinding(result, repoRoot);
    if (finding) findings.push(finding);
  }
  return findings;
}

/**
 * Legacy finding construction (historical `toFinding` semantics).
 * @param {Record<string, any>} result
 * @param {string} repoRoot
 * @returns {Finding | null}
 */
function legacyToFinding(result, repoRoot) {
  const testId = String(result.test_id ?? 'bandit');
  if (BANDIT_IGNORE_IDS.has(testId)) return null;
  const severity = /** @type {Severity} */ (
    BANDIT_SEVERITY[String(result.issue_severity ?? '').toUpperCase()] ?? 'low'
  );
  const title = String(result.issue_text ?? testId);
  const line = typeof result.line_number === 'number' ? /** @type {number} */ (result.line_number) : null;

  const absolutePath = String(result.filename ?? '');
  const file = absolutePath.startsWith(repoRoot)
    ? absolutePath.slice(repoRoot.length).replace(/^[/\\]+/, '')
    : absolutePath.replace(/^[/\\]+/, '');

  const teardownId = BANDIT_TD_MAP[testId] ?? null;
  const kind = teardownId ? 'teardown' : 'hygiene';

  return {
    id: `bandit:${testId}:${file}:${line ?? 0}`,
    kind,
    file,
    line,
    column: null,
    severity,
    pillar: 'security',
    teardownId,
    title,
    message: teardownId ? null : `${title} (confidence: ${String(result.issue_confidence ?? '?')})`,
    fixSummary: null,
    source: { provider: 'bandit', ruleId: testId },
    dependency: null,
    advisory: !teardownId,
  };
}

/**
 * Does the config list the given language (case-insensitive)?
 * @param {ScanConfig} config
 * @param {string} language
 * @returns {boolean}
 */
function hasLanguage(config, language) {
  return config.languages.some((lang) => lang.toLowerCase() === language);
}
