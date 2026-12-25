// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview gosec provider — Go security SAST.
 *
 * gosec gives Go the dataflow/taint checks our Semgrep pattern rules lack
 * (command injection via os/exec, SQL injection via database/sql, hardcoded
 * credentials). Language-gated: applies when `go` is in the config's detected
 * languages — or, for a bare config that lists NO languages, when the repo
 * root has a go.mod/go.sum (see `applicable`).
 *
 * Finding mapping: G201/G202/G701 (SQL) → TD-033, G702 (taint-verified
 * command injection) → TD-042. G204 ("subprocess with variable") is too common
 * in legitimate Go code (sendmail, ffmpeg wrappers, syscall passthroughs) to
 * score — it stays an advisory. G101 ("potential hardcoded credentials") is
 * name-pattern based and flags OAuth client IDs, middleware names, and struct
 * literals — it becomes TD-016 only when a nearby line assigns a quoted
 * literal to a secret-named field (`clientSecret = "…"`), otherwise advisory.
 * gitleaks/trivy remain the real secret hunters (TD-016 corroboration).
 *
 * Stage 1D final bounded withdrawal (W01/W02): G402
 * (`TLS InsecureSkipVerify`) observations remain UNRESOLVED — the G402
 * production defect-confirmation mechanism was WITHDRAWN (Outcome
 * C-withholding; the analyzer does not resolve the identity of the
 * predeclared `true` identifier — evidence archived at
 * `stage1-evidence/production-defect-evidence-contract.zip`). What remains
 * is the accepted provider normalization: G402 findings are NOT advisory
 * hygiene (they score at severity high as eligible unresolved-risk
 * observations governed by Stage 1B), the normalized title/message never
 * assert an unestablished Boolean value, and the conditional engineering
 * guidance below is recorded — never rendered as an unconditional Fix
 * instruction. The outstanding genuine production-path positive-confirmation
 * obligation is S1D-POS-01 (Stage 3, mandatory before release acceptance).
 *
 * WP1-C5-B1 execution-integrity adoption (empirical contract, gosec 2.30.0,
 * captures gosec-01/02/03/04 + gosec-d01-*):
 * - Invocation: `gosec -fmt json ./...` (NON-quiet, B1-D01 decision) — log
 *   headers go to STDERR and stdout is pure JSON; `-quiet` suppresses the
 *   JSON on clean runs (empty stdout), so it was removed to restore evidence.
 * - Findings-bearing exit is 1 with `Issues[]` populated; clean is exit 0
 *   with `Issues: []`.
 * - Package TYPE ERRORS exit 1 with `Golang errors` populated — actual
 *   tooling failure, recognized independently of application findings
 *   (B1-D02). EMPTY STDOUT NEVER establishes a successful clean analysis.
 * - `Stats.files` is the analyzer-declared analyzed-file count (B1-F03:
 *   validated as a safe nonnegative integer before persistence; never
 *   eligible-file coverage or complete-analysis evidence).
 * - C1 process-outcome classification applies to every invocation and GATES
 *   EVIDENCE ADMISSION (B1-R01): an incompatible process outcome admits NO
 *   payload — findings are never constructed from retained entries when the
 *   process outcome is outside the accepted contract.
 * - Attribution (B1-F01/MC03): repository containment is only the first gate;
 *   ROOT-MODULE BOUNDARY MEMBERSHIP is established as bounded static evidence
 *   (the nearest enclosing go.mod must be the root module's). Nested-module
 *   files are out-of-scope; when no root go.mod exists (go.sum-only
 *   prerequisite) membership is explicitly UNESTABLISHED and the issue is
 *   excluded with that disclosure. The analyzer's ACTUAL runtime package
 *   membership under `./...` is NOT independently verified — boundary
 *   membership is static evidence, not a membership proof. No package
 *   discovery subprocesses, no dependency retrieval, no scope expansion.
 * - The `Golang errors` container state is preserved exactly (B1-R03):
 *   absent = uncertainty (never a measured zero), non-object = malformed
 *   tooling evidence (blocker), non-array members = malformed members
 *   (blocker), object = enumerated.
 * - Unsupported severities are restricted to advisory hygiene (never
 *   teardown authority through permissive fallback, B1-R06).
 * - C1 process-outcome classification + single-stream population
 *   reconciliation via `reconcilePopulations` (RC-2); a failed
 *   reconciliation is a blocker (never silent, B1-R05); titles/messages
 *   bounded to `REPRESENTATION_BOUNDS` (RC-5), disclosed — and disclosures
 *   correspond to ACTUAL truncation.
 *
 * Legacy export `parseGosecJson` preserves the historical loose-attribution
 * parse contract (provider fixtures).
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize, relative, sep } from 'node:path';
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

/** Map gosec severity strings to our shared enum. */
const GOSEC_SEVERITY = /** @type {Record<string, Severity>} */ ({
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

/** gosec rule id → teardown id (for dedup + corroboration). */
const GOSEC_TD_MAP = /** @type {Record<string, string>} */ ({
  G201: 'TD-033', // SQL injection (string building)
  G202: 'TD-033', // SQL string concatenation
  G701: 'TD-033', // SQL injection via taint analysis
  G702: 'TD-042', // command injection via taint analysis (verified)
  // G204 (subprocess with variable) is deliberately NOT mapped — see the
  // fileoverview. G101 is mapped conditionally in toFinding().
});

/**
 * Go-specific fix summaries for the TDs gosec maps. These are authored for Go
 * (placeholder arguments, argument arrays) — the catalog's fix text is written
 * for other stacks and must NOT be inherited here (REG-019).
 * @type {Record<string, string>}
 */
const GOSEC_FIX_SUMMARIES = Object.freeze({
  'TD-033': 'Pass raw values as placeholder arguments — never concatenate input into the SQL string.',
  'TD-042': 'Use an argument array — no shell, no metacharacter interpretation — and validate inputs against an allowlist.',
  'TD-016': 'Move the secret to a server-side environment variable or secret store and rotate it.',
});

/**
 * Stage 1D final bounded withdrawal (W02) — CONDITIONAL engineering guidance
 * for G402, authored for Go. It establishes the condition first, recommends
 * restoring verification only if the condition is established, covers the
 * legitimate private-CA trust-store case, and ends in an observable negative
 * verification. It never claims the configuration necessarily accepts every
 * certificate and never authorizes an unconditional implementation change
 * from the G402 observation alone (investigate-mode prompts carry the
 * establish-first directive; this text is not rendered as a Fix instruction).
 */
const GOSEC_G402_FIX_SUMMARY =
  'Establish whether normal TLS server-certificate verification is disabled in this configuration. If it is: set InsecureSkipVerify to false (or remove the field) so verification stays enabled — if a private certificate authority is legitimately required, add its CA certificate to the client trust store instead of disabling verification. Verify: after the change, the client must reject a server presenting an untrusted certificate (TLS handshake failure).';

/**
 * A quoted literal assigned to a secret-named field on the same line — the
 * only G101 shape treated as a real hardcoded credential (TD-016). OAuth
 * client IDs, middleware-name constants and field assignments from settings
 * (`ClientSecret: o.clientSecret`) stay advisory.
 */
const HARDCODED_SECRET_LINE_RE =
  /(secret|password|passwd|api[_-]?key|apikey|credential)[^=:]*[:=]{1,2}[^=]*"[^"]/i;

/** Bounded declared-version token from `gosec -version` ("Version: 2.30.0"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^Version: (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/m;

/**
 * One admitted gosec issue (original evidence).
 * @typedef {Object} GosecAdmittedItem
 * @property {string} ruleId
 * @property {string} severityText
 * @property {string} details
 * @property {string} file — repo-relative attributed path.
 * @property {string} absFile — the ORIGINAL absolute path (G101 window evidence).
 * @property {string} confidenceText — the analyzer's declared confidence.
 * @property {number | null} line
 * @property {number | null} column
 */

/**
 * One gosec `-fmt json` output population analysis.
 * @typedef {Object} GosecAnalysis
 * @property {'absent' | 'not-json' | 'non-object' | 'valid-object'} output
 * @property {string | null} reason
 * @property {number} entries — raw `Issues[]` entries.
 * @property {number} malformed — structurally invalid issues.
 * @property {'absent' | 'malformed-container' | 'malformed-members' | 'enumerated'} golangState — the `Golang errors` container state (B1-R03).
 * @property {number} golangErrors — typed package errors from `Golang errors`.
 * @property {number} golangErrorsMalformed — non-array members of the container.
 * @property {number} unattributable — valid issues outside the repository.
 * @property {number} outOfScope — repo-contained issues whose nearest go.mod is NOT the root module's (B1-F01 membership).
 * @property {number} membershipUnestablished — repo-contained issues with no root go.mod to establish membership against.
 * @property {number} severityUnsupported — retained issues whose severity is outside the accepted map (authority-restricted).
 * @property {number} truncated — titles bounded (RC-5).
 * @property {number} messagesBounded — advisory messages actually truncated (RC-5).
 * @property {number} span — retained span-coordinate observations attributed to their span start line (Stage 2B B02; an attribute of admitted observations, never a separate exclusion population).
 * @property {GosecAdmittedItem[]} retained
 * @property {number | null} analyzedFiles — validated `Stats.files`, else null.
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one gosec `-fmt json` output population. Deterministic and
 * order-independent; structural admission on the original shape.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @returns {GosecAnalysis}
 */
export function analyzeGosecOutput(stdout, repoRoot) {
  const text = String(stdout ?? '').trim();
  /** @type {GosecAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    golangState: 'absent',
    golangErrors: 0,
    golangErrorsMalformed: 0,
    unattributable: 0,
    outOfScope: 0,
    membershipUnestablished: 0,
    severityUnsupported: 0,
    truncated: 0,
    messagesBounded: 0,
    span: 0,
    retained: [],
    analyzedFiles: null,
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'gosec produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'gosec output is not JSON';
    return analysis;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    analysis.output = 'non-object';
    analysis.reason = 'gosec output is not a JSON object';
    return analysis;
  }
  const doc = /** @type {Record<string, unknown>} */ (parsed);
  const issues = doc.Issues;
  if (!Array.isArray(issues)) {
    analysis.output = 'non-object';
    analysis.reason = 'gosec output has no Issues array';
    return analysis;
  }
  analysis.output = 'valid-object';

  // Golang errors population (B1-D02): actual tooling failure, recognized
  // independently of application findings. B1-R03: the container state is
  // preserved exactly — absent = uncertainty, non-object = malformed
  // evidence, non-array members = malformed members. NEVER a measured zero.
  const golang = doc['Golang errors'];
  if (golang === undefined) {
    analysis.golangState = 'absent';
  } else if (golang === null || typeof golang !== 'object' || Array.isArray(golang)) {
    analysis.golangState = 'malformed-container';
  } else {
    let membersMalformed = false;
    for (const list of Object.values(/** @type {Record<string, unknown>} */ (golang))) {
      if (Array.isArray(list)) {
        analysis.golangErrors += list.length;
      } else {
        membersMalformed = true;
        analysis.golangErrorsMalformed += 1;
      }
    }
    analysis.golangState = membersMalformed ? 'malformed-members' : 'enumerated';
  }

  // B1-F03: validate the consumed declared count before persistence.
  const stats = doc.Stats;
  if (stats !== null && typeof stats === 'object' && !Array.isArray(stats)) {
    const files = /** @type {Record<string, unknown>} */ (stats).files;
    if (typeof files === 'number' && Number.isSafeInteger(files) && files >= 0) {
      analysis.analyzedFiles = files;
    }
  }

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;

  for (const entry of issues) {
    analysis.entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformed += 1;
      continue;
    }
    const issue = /** @type {Record<string, unknown>} */ (entry);
    // B1-F02: structural validity FIRST — every consumed field validated.
    if (typeof issue.rule_id !== 'string' || issue.rule_id.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    if (typeof issue.severity !== 'string' || issue.severity.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    if (typeof issue.details !== 'string') {
      analysis.malformed += 1;
      continue;
    }
    if (typeof issue.file !== 'string' || issue.file.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    // B1-F02: the consumed confidence field is validated as a string.
    const confidenceText =
      typeof issue.confidence === 'string' && issue.confidence.length > 0
        ? issue.confidence
        : '?';
    const lineRaw = issue.line;
    // Empirical contract (gosec 2.30.0, Stage 2A/2B): `line`/`column` are
    // STRING digits, and a multi-line matched AST node is reported as a
    // SPAN string `start-end` (upstream issue.GetLine — node Pos()→End()).
    // B01 admits the span form for the LINE field only and persists the
    // START line; the scalar string-digit shape and the defensive
    // safe-integer shape stay admitted unchanged. Columns keep scalar
    // admission only — a span-form column is malformed.
    const lineAdmission = admitLineCoordinate(lineRaw);
    const columnNum = coordinateValue(issue.column);
    if (lineAdmission === null || columnNum === null) {
      analysis.malformed += 1;
      continue;
    }

    // B1-F01 attribution: repository containment is only the first gate.
    let attributedFile = null;
    const normalized = isAbsolute(issue.file) ? normalize(issue.file) : null;
    if (normalized !== null && (normalized === root || normalized.startsWith(rootBoundary))) {
      attributedFile = relative(root, normalized).replace(/^[/\\]+/, '');
    }
    if (attributedFile === null) {
      analysis.unattributable += 1;
      continue;
    }

    // B1-F01/MC03: boundary membership is bounded STATIC module-boundary
    // evidence — the nearest enclosing go.mod must be the root module's.
    // It does NOT establish the analyzer's actual runtime package
    // membership under `./...` (which remains unverified). No subprocess
    // discovery; bounded filesystem lookups only.
    const rootHasGoMod = existsSync(join(root, 'go.mod'));
    if (!rootHasGoMod) {
      // go.sum-only prerequisite: membership cannot be established —
      // represented explicitly, never equated to containment.
      analysis.membershipUnestablished += 1;
      continue;
    }
    const nearestModule = nearestGoModAbove(dirname(/** @type {string} */ (normalized)), root);
    if (nearestModule !== null && nearestModule !== root) {
      // Nested module: NOT in the submitted root-module `./...` scope.
      analysis.outOfScope += 1;
      continue;
    }

    // B1-R06: an unsupported severity keeps the observation but NEVER acquires
    // teardown authority through permissive fallback (toFinding mirrors this).
    if (GOSEC_SEVERITY[issue.severity.toUpperCase()] === undefined) {
      analysis.severityUnsupported += 1;
    }

    // RC-5 disclosure corresponds to ACTUAL truncation: the title bound and
    // the message bound are computed from the same inputs as toFinding.
    if (issue.details.length > REPRESENTATION_BOUNDS.title) analysis.truncated += 1;
    const effectiveTitleLength = Math.min(issue.details.length, REPRESENTATION_BOUNDS.title);
    const messageLength = effectiveTitleLength + 14 + confidenceText.length;
    if (messageLength > REPRESENTATION_BOUNDS.message) analysis.messagesBounded += 1;

    // B02: span admission is an attribute of the admitted observation —
    // counted for disclosure, never a malformed entry, never a separate
    // exclusion population. The persisted line is the span START line.
    if (lineAdmission.span) analysis.span += 1;

    analysis.retained.push({
      ruleId: issue.rule_id,
      severityText: issue.severity,
      details: issue.details,
      file: attributedFile,
      absFile: issue.file,
      confidenceText,
      line: lineAdmission.line,
      column: columnNum,
    });
  }

  // C1 population equations (single measurable stream; golangErrors are a
  // separate tooling population, disclosed, never in the finding equations).
  // Exclusions (attribution, membership) are part of the retained/excluded
  // partition — a failed reconciliation is never silent (B1-R05).
  const validApplication = analysis.retained.length + analysis.unattributable + analysis.outOfScope + analysis.membershipUnestablished;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded: analysis.unattributable + analysis.outOfScope + analysis.membershipUnestablished,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled === true;
  return analysis;
}

/**
 * Validate one gosec coordinate (line/column). Observed contract: a string
 * of digits; the defensive safe-integer shape is also admitted. Returns the
 * positive integer, or null when invalid.
 * @param {unknown} value
 * @returns {number | null}
 */
function coordinateValue(value) {
  if (typeof value === 'string' && /^[0-9]{1,10}$/.test(value)) {
    const parsed = Number.parseInt(value, 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
    return null;
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return value;
  return null;
}

/**
 * Admit one gosec LINE coordinate (Stage 2B B01). The scalar predicate
 * above is reused unchanged; additionally, the established analyzer span
 * representation is admitted for the LINE field only: two bounded positive
 * decimal integer tokens separated by exactly one hyphen, both endpoints
 * within the existing coordinate bounds, and the end STRICTLY greater than
 * the start. The START line is what is persisted — end-line precision is
 * never represented. Malformed, reversed, equal-endpoint, zero, negative,
 * excessive-length and ambiguous representations are rejected (null).
 * @param {unknown} value
 * @returns {{ line: number, span: boolean } | null}
 */
function admitLineCoordinate(value) {
  if (typeof value === 'string') {
    const spanMatch = /^([0-9]{1,10})-([0-9]{1,10})$/.exec(value);
    if (spanMatch !== null) {
      const start = Number.parseInt(spanMatch[1], 10);
      const end = Number.parseInt(spanMatch[2], 10);
      if (Number.isSafeInteger(start) && start > 0 && Number.isSafeInteger(end) && end > start) {
        return { line: start, span: true };
      }
      return null;
    }
  }
  const scalar = coordinateValue(value);
  return scalar === null ? null : { line: scalar, span: false };
}

/**
 * Walk from a reported file's directory up to (and including) the repository
 * root, returning the nearest directory containing a `go.mod`, or null when
 * none exists. Bounded filesystem lookups only — no subprocesses, no package
 * loading, no dependency retrieval (B1-F01 membership boundary).
 * @param {string} startDir — the reported file's directory (absolute, inside repoRoot).
 * @param {string} root — normalized absolute repository root.
 * @returns {string | null}
 */
function nearestGoModAbove(startDir, root) {
  let current = startDir;
  for (;;) {
    if (existsSync(join(current, 'go.mod'))) return current;
    if (current === root) return null;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("Version: 2.30.0") under a zero-exit conclusion establishes a declared
 * version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeGosecVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('gosec', ['-version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const token = String(capture.stdout ?? '').trim();
    if (token.length > VERSION_OUTPUT_MAX) return null;
    // Empirical contract (gosec 2.30.0): the stdout is MULTI-LINE
    // ("Version: 2.30.0\nGit tag: …\nBuild date: …"). Only a version
    // declaration on the FIRST line establishes the declared version.
    const match = VERSION_RE.exec(token);
    return match !== null && match.index === 0 ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * Create the gosec provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createGosecProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'gosec',
    name: 'gosec (Go)',
    available: () => commandAvailable('gosec'),
    applicable: (config, ctx) =>
      hasLanguage(config, 'go') ||
      // Bare-config exception: with NO languages listed, semgrep already runs
      // every rule variant, but language-gated tools (gosec, bandit, …) would
      // silently skip. A go.mod/go.sum at the repo root is unambiguous evidence
      // that this is a Go codebase — run gosec for it.
      (config.languages.length === 0 &&
        ctx !== undefined &&
        (existsSync(join(ctx.repoRoot, 'go.mod')) || existsSync(join(ctx.repoRoot, 'go.sum')))),
    async run(_config, ctx) {
      // Prerequisite (typed non-execution): gosec needs a Go module at the
      // repo root (`./...` resolves from the module root; subdir modules are
      // a documented limitation).
      if (!existsSync(join(ctx.repoRoot, 'go.mod')) && !existsSync(join(ctx.repoRoot, 'go.sum'))) {
        ctx.log('  no go.mod/go.sum at repo root — prerequisite unavailable, the analyzer did not execute');
        return {
          findings: [],
          status: 'missing-prerequisite',
          reason: 'no go.mod/go.sum at repo root — the analyzer did not execute',
          limitations: ['gosec requires a Go module at the repository root; modules in subdirectories are not supported (documented limitation)'],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      // B1-D01: `gosec -fmt json ./...` (non-quiet) — log headers on stderr,
      // pure JSON on stdout; clean runs emit a JSON payload (never empty).
      const capture = await attemptRunner('gosec', ['-fmt', 'json', './...'], { cwd: ctx.repoRoot });
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);
      const launcher = resolveBinary('gosec');
      const version = await probeGosecVersion(probeRunner, ctx.repoRoot);

      const identity = () => ({
        binary: launcher.path,
        version,
        provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (launcher.path ? 'path' : 'unknown'),
      });
      const identityLimitations = () => {
        const notes = [];
        if (launcher.path === null) notes.push('gosec identity: launcher not resolved');
        if (version === null) notes.push('gosec identity: version declaration unavailable');
        return notes;
      };
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };

      // B1-R01: C1 precedence gates EVIDENCE ADMISSION — an incompatible
      // process outcome admits NO payload, whatever it contains.
      if (!compatible) {
        return {
          findings: [],
          status: 'failed',
          reason: `gosec invocation outcome: ${outcome.reason}`,
          limitations: [`gosec invocation outcome: ${outcome.reason}`, ...identityLimitations()],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
          effectiveIdentity: identity(),
        };
      }

      const analysis = analyzeGosecOutput(capture.stdout ?? '', ctx.repoRoot);

      // B1-R04: EMPTY STDOUT / unusable payload NEVER establishes a
      // successful clean analysis — and never establishes partial completion.
      if (analysis.output !== 'valid-object') {
        return {
          findings: [],
          status: 'failed',
          reason: `gosec produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`,
          limitations: [
            `gosec produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`,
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
      // B1-R03: malformed tooling-evidence containers are blockers — never
      // silently measured zero.
      if (analysis.golangState === 'malformed-container') {
        blockers.push('gosec Golang errors population is not a JSON object — tooling evidence malformed, excluded');
      }
      if (analysis.golangErrorsMalformed > 0) {
        blockers.push(`gosec ${analysis.golangErrorsMalformed} malformed Golang error entrie(s) — tooling evidence invalid, excluded`);
      }
      // B1-D02: Golang type errors are an actual tooling failure, recognized
      // independently of application findings.
      if (analysis.golangErrors > 0) {
        blockers.push(`gosec ${analysis.golangErrors} Golang type error(s) — package analysis skipped, findings unestablished`);
      }
      if (analysis.malformed > 0) {
        blockers.push(`gosec ${analysis.malformed} malformed issue entrie(s) — excluded, never findings`);
      }
      if (analysis.unattributable > 0) {
        blockers.push(`gosec ${analysis.unattributable} issue entrie(s) could not be attributed to the repository — excluded`);
      }
      if (analysis.outOfScope > 0) {
        blockers.push(`gosec ${analysis.outOfScope} issue entrie(s) outside the root-module package scope — excluded (B1-F01 membership)`);
      }
      if (analysis.membershipUnestablished > 0) {
        blockers.push(`gosec ${analysis.membershipUnestablished} issue entrie(s) with unestablished package-scope membership — excluded (B1-F01)`);
      }
      // B1-R05: a failed population reconciliation participates in the
      // declared integrity outcome.
      if (!analysis.partitionReconciled) {
        blockers.push('gosec issue populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (analysis.golangState === 'absent') {
        limitations.push('gosec Golang errors population absent — type errors not measurable (uncertainty preserved)');
      }
      if (analysis.severityUnsupported > 0) {
        limitations.push(`gosec ${analysis.severityUnsupported} issue entrie(s) with unsupported severity — restricted to advisory hygiene, no teardown authority (B1-R06)`);
      }
      if (analysis.truncated > 0) {
        limitations.push(`gosec ${analysis.truncated} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
      }
      if (analysis.messagesBounded > 0) {
        limitations.push(`gosec ${analysis.messagesBounded} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
      }
      if (analysis.span > 0) {
        limitations.push(`gosec ${analysis.span} span-coordinate issue entrie(s) attributed to the span start line — end-line precision not represented`);
      }
      limitations.push('gosec package scope is a root-level module (./...); nested modules are not analyzed (documented limitation)');
      limitations.push('gosec membership is bounded static module-boundary evidence (nearest go.mod) — the analyzer\'s actual runtime package membership is not independently verified (MC03)');
      if (analysis.analyzedFiles !== null) {
        limitations.push(`gosec declared ${analysis.analyzedFiles} analyzed file(s) — analyzer-declared, never eligible-file coverage or complete-analysis evidence`);
      }
      limitations.push(...identityLimitations());

      const findings = analysis.retained.map((item) => toFinding(item, ctx.repoRoot));
      // MC01: partial completion requires USABLE analysis evidence — tooling
      // failures with nothing retained are a FAILED run; zero retained
      // findings alone never implies failure (a clean zero-findings run stays
      // a normal completed-without-findings outcome).
      const usableEvidence = findings.length > 0;
      return {
        findings: await enrichTeardowns(findings),
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `gosec produced no usable analysis evidence: ${blockers[0]}` : undefined,
        limitations: [...new Set(limitations)],
        completeness: 'unknown',
        semanticContext: 'unknown',
        counts: {
          eligibleFiles: null,
          analyzedFiles: analysis.analyzedFiles,
          skippedFiles: null,
          executedRules: null,
        },
        effectiveIdentity: identity(),
      };
    },
  };
  return provider;
}

/** The registry instance (production runners). */
export const gosecProvider = createGosecProvider();

/**
 * Build a finding from one admitted issue. Classification happened on the
 * ORIGINAL text; presentation bounds (RC-5) apply here, disclosed.
 * B1-R06: an unsupported severity restricts the finding to advisory hygiene —
 * teardown authority NEVER arises from permissive severity fallback.
 * @param {GosecAdmittedItem} item
 * @param {string} repoRoot
 * @returns {Finding}
 */
function toFinding(item, repoRoot) {
  void repoRoot; // retained for signature symmetry with the legacy mapper
  const ruleId = item.ruleId;
  const upper = item.severityText.toUpperCase();
  const mappedSeverity = /** @type {Severity | undefined} */ (GOSEC_SEVERITY[upper]);
  const severity = mappedSeverity ?? 'low';
  // Stage 1D final bounded withdrawal (W01): G402 observations remain
  // UNRESOLVED — no production confirmation producer exists. The accepted
  // normalization stays: G402 is NOT advisory hygiene (scores as an
  // eligible unresolved-risk observation, severity high) and carries the
  // conditional engineering guidance below. Every other unmapped rule
  // stays advisory hygiene.
  const g402 = ruleId === 'G402';
  // S1D-F03 (Stage 1D closure): the normalized G402 title/message never
  // assert an unestablished Boolean value — the analyzer's own wording
  // ("set to true") would misrepresent non-literal observations. The
  // authoritative assessment records what the application evidence
  // establishes; attribution (provider/rule id) is unchanged.
  const title = g402
    ? 'TLS certificate verification potentially disabled (InsecureSkipVerify)'
    : item.details.length > REPRESENTATION_BOUNDS.title
      ? item.details.slice(0, REPRESENTATION_BOUNDS.title)
      : item.details;
  const teardownId =
    mappedSeverity === undefined
      ? null
      : (GOSEC_TD_MAP[ruleId] ?? (ruleId === 'G101' ? g101TeardownFromAbs(item.absFile, item.line ?? 0) : null));
  const kind = teardownId ? 'teardown' : 'hygiene';
  const rawMessage = g402
    ? 'The analyzer observed an InsecureSkipVerify field on a TLS client configuration. Whether certificate verification is disabled is not established from the observation alone — the assessment records what the application evidence establishes.'
    : `${title} (confidence: ${item.confidenceText})`;
  const message = teardownId
    ? null
    : rawMessage.length > REPRESENTATION_BOUNDS.message
      ? rawMessage.slice(0, REPRESENTATION_BOUNDS.message)
      : rawMessage;

  return {
    id: `gosec:${ruleId}:${item.file}:${item.line ?? 0}`,
    kind,
    file: item.file,
    line: item.line,
    column: null, // preserved historical behavior: coordinates are never persisted
    severity,
    pillar: 'security',
    teardownId,
    title,
    message,
    fixSummary: teardownId ? (GOSEC_FIX_SUMMARIES[teardownId] ?? null) : g402 ? GOSEC_G402_FIX_SUMMARY : null,
    source: { provider: 'gosec', ruleId },
    dependency: null,
    advisory: !teardownId && !g402,
  };
}

/**
 * Legacy parse contract (provider fixtures): attributed observations without
 * submission membership; the historical loose path handling is preserved.
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseGosecJson(stdout, repoRoot) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  const issues = /** @type {Array<Record<string, any>> | undefined} */ (parsed?.Issues);
  if (!Array.isArray(issues)) return [];
  return issues.map((issue) => legacyToFinding(issue, repoRoot));
}

/**
 * Legacy finding construction (historical `toFinding` semantics).
 * @param {Record<string, any>} issue
 * @param {string} repoRoot
 * @returns {Finding}
 */
function legacyToFinding(issue, repoRoot) {
  const ruleId = String(issue.rule_id ?? 'gosec');
  const severity = /** @type {Severity} */ (
    GOSEC_SEVERITY[String(issue.severity ?? '').toUpperCase()] ?? 'low'
  );
  const title = String(issue.details ?? ruleId);
  const line = Number.parseInt(String(issue.line ?? ''), 10);
  const lineNumber = Number.isFinite(line) ? line : null;

  const absolutePath = String(issue.file ?? '');
  const file = absolutePath.startsWith(repoRoot)
    ? absolutePath.slice(repoRoot.length).replace(/^[/\\]+/, '')
    : absolutePath.replace(/^[/\\]+/, '');

  const teardownId = GOSEC_TD_MAP[ruleId] ?? (ruleId === 'G101' ? g101Teardown(issue, repoRoot) : null);
  const kind = teardownId ? 'teardown' : 'hygiene';

  return {
    id: `gosec:${ruleId}:${file}:${lineNumber ?? 0}`,
    kind,
    file,
    line: lineNumber,
    column: null,
    severity,
    pillar: 'security',
    teardownId,
    title,
    message: teardownId ? null : `${title} (confidence: ${String(issue.confidence ?? '?')})`,
    fixSummary: teardownId ? (GOSEC_FIX_SUMMARIES[teardownId] ?? null) : null,
    source: { provider: 'gosec', ruleId },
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

/**
 * Decide whether a G101 issue is a real hardcoded secret from the ORIGINAL
 * absolute path (admitted-item path is repo-relative). Window semantics are
 * identical to the legacy `g101Teardown`.
 * @param {string} absFile
 * @param {number} line
 * @returns {string | null}
 */
function g101TeardownFromAbs(absFile, line) {
  if (!absFile || !Number.isFinite(line) || line <= 0) return null;
  let text = '';
  try {
    text = readFileSync(absFile, 'utf8');
  } catch {
    return null;
  }
  const lines = text.split('\n');
  const from = Math.max(0, line - 2); // 0-based: line-1 index minus one more.
  const to = Math.min(lines.length, line + 6);
  for (let i = from; i < to; i += 1) {
    if (HARDCODED_SECRET_LINE_RE.test(lines[i])) return 'TD-016';
  }
  return null;
}

/**
 * Decide whether a G101 "potential hardcoded credentials" issue is a real
 * hardcoded secret. gosec points at the composite-literal opening line, so a
 * small window around the reported line is scanned for a quoted literal
 * assigned to a secret-named field. Legacy delegation to the shared window
 * core (behavior-identical; the historical repoRoot parameter is unused).
 * @param {Record<string, any>} issue
 * @param {string} repoRoot
 * @returns {string | null} TD-016 when the window shows a hardcoded secret.
 */
function g101Teardown(issue, repoRoot) {
  void repoRoot;
  const absolutePath = String(issue.file ?? '');
  const line = Number.parseInt(String(issue.line ?? ''), 10);
  if (!Number.isFinite(line)) return null;
  return g101TeardownFromAbs(absolutePath, line);
}
