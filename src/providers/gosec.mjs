// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview gosec provider — Go security SAST.
 *
 * gosec gives Go the dataflow/taint checks our Semgrep pattern rules lack
 * (command injection via os/exec, SQL injection via database/sql, hardcoded
 * credentials). Language-gated: applies when `go` is in the config's detected
 * languages — or, for a bare config that lists NO languages, when a go.mod
 * exists ANYWHERE in the repository (nested-only modules included; see
 * `applicable` — S2D-F03 reuses the same bounded discovery responsibility).
 *
 * Finding mapping: G201/G202/G701 (SQL) → TD-033, G702 (taint-verified
 * command injection) → TD-042. G204 ("subprocess with variable") is too common
 * in legitimate Go code (sendmail, ffmpeg wrappers, syscall passthroughs) to
 * score — it stays an advisory. G101 ("potential hardcoded credentials") is
 * name-pattern based and flags OAuth client IDs, middleware names, and struct
 * literals — I2-02: it becomes TD-016 only when a quoted literal is assigned
 * to a secret-named field INSIDE the analyzer's own reported line/span
 * (`clientSecret = "…"`); nearby syntax outside the reported span can no
 * longer promote an observation, and every other G101 shape stays advisory
 * with the analyzer's bounded wording. gitleaks/trivy remain the real secret
 * hunters (TD-016 corroboration).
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
 *   MODULE-BOUNDARY MEMBERSHIP is established as bounded static evidence
 *   (the nearest enclosing go.mod must be the invoking module's root).
 *   Observations attributed to a DIFFERENT module are out-of-scope; in a
 *   module-less invocation context (no go.mod at the module root)
 *   membership is explicitly UNESTABLISHED and the issue is excluded with
 *   that disclosure. The analyzer's ACTUAL runtime package membership
 *   under `./...` is NOT independently verified — boundary membership is
 *   static evidence, not a membership proof. No package discovery
 *   subprocesses, no dependency retrieval, no scope expansion.
 * - S2D-F01 (Stage 2D closure): execution SELECTION is target-driven — only
 *   modules relevant to the configured targets are invoked (unrelated
 *   sibling modules are never invoked); the configured-target attribution
 *   gate applies CONSISTENTLY to root and nested module observations (no
 *   root exemption), and output filtering is never presented as execution
 *   isolation.
 * - S2D-F02 (Stage 2D closure): per-invocation `Stats.files` counts are
 *   disclosed as a SUM with possible overlap for multiple invocations and
 *   are never persisted as a distinct aggregate analyzed-file count (null);
 *   a declared count persists ONLY for a single ACTUAL invocation (M01).
 * - S2D-F03 (Stage 2D closure): unreadable directories are recorded as
 *   discovery failures (never silent); incomplete discovery never
 *   manufactures a complete observation basis; the cumulative 120 s budget
 *   covers analysis invocations only (discovery + version probe outside).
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
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize, relative, sep } from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  DEFAULT_TIMEOUT_MS,
  ProviderSpawnError,
  ProviderTimeoutError,
  commandAvailable,
  resolveBinary,
  runCommandCapture,
} from '../proc.mjs';
import { IGNORED_DIRS } from '../ignore.mjs';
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
 * Go-specific fix summaries authored for Go (REG-019) — S3D-A-F02/A06:
 * per-rule contract-qualified, conditional, investigation-first wording.
 * Rule contracts (gosec 2.30.0, pinned):
 *  - G201 = SQL-string construction via a format string (pattern-based);
 *  - G202 = SQL-string construction via concatenation (pattern-based);
 *  - G701 = a database call using a non-constant query string (gosec taint
 *    analysis).
 * None of these establishes that the constructed string reaches database
 * execution as attacker-controlled input; none authorizes unconditional
 * corrective action (S3C-A-F01/F02). Identifiers and values are not
 * distinguished by the observation — guidance is conditional on what the
 * user establishes, never prescribed from the rule identity alone.
 */
const GOSEC_SQL_CONSTRUCTION_GUIDANCE =
  'database execution is not established by the observation. Determine how the constructed statement reaches the database. If the dynamic content is an ordinary value, pass it as a placeholder argument. If it is an identifier, verify constrained selection from a known identifier set or use a database-appropriate identifier-quoting helper. If it is another structural SQL fragment (clause or ordering text), constrain it to application-controlled alternatives or a supported query-construction mechanism before modifying code.';
/** @type {Record<string, string>} */
const GOSEC_FIX_SUMMARIES = Object.freeze({
  'G201': `The observation is SQL-string construction via a format string (gosec G201) — ${GOSEC_SQL_CONSTRUCTION_GUIDANCE}`,
  'G202': `The observation is SQL-string construction via concatenation (gosec G202) — ${GOSEC_SQL_CONSTRUCTION_GUIDANCE}`,
  'G701':
    'The observation is a database call using a non-constant query string (gosec G701 taint analysis) — it does not establish that the string is request-controlled or that injection succeeds. Determine whether the query string can be influenced by untrusted input. Ordinary values must travel as placeholder arguments; identifiers require constrained selection from a known identifier set or a database-appropriate identifier-quoting helper; other structural SQL fragments require application-controlled alternatives or a supported query-construction mechanism.',
  // Teardown-level fallbacks (when no rule-specific wording applies).
  'TD-033':
    'Determine whether the dynamic SQL content is an ordinary value, an identifier, or another structural SQL fragment: values must travel as placeholder arguments; identifiers require constrained selection or database-appropriate identifier quoting; other fragments require application-controlled alternatives or a supported query-construction mechanism.',
  'TD-042': 'Use an argument array — no shell, no metacharacter interpretation — and validate inputs against an allowlist.',
  'TD-016':
    'Establish whether the observed value is a real credential with actual exposure. Only if both are confirmed: move it to a server-side environment variable or secret store and rotate it.',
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
 * A quoted literal assigned to a secret-named field — the only G101 shape
 * treated as a real hardcoded credential (TD-016). Attribution is bounded
 * to the analyzer's reported line/span (I2-02); OAuth client IDs,
 * middleware-name constants and field assignments from settings
 * (`ClientSecret: o.clientSecret`) stay advisory.
 */
const HARDCODED_SECRET_LINE_RE =
  /(secret|password|passwd|api[_-]?key|apikey|credential)[^=:]*[:=]{1,2}[^=]*"[^"]/i;

/** Bounded declared-version token from `gosec -version` ("Version: 2.30.0"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^Version: (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/m;

// --- Stage 2D (nested Go module discovery and execution) ---

/**
 * S2A-Q05: ONE cumulative execution budget per gosec provider run — NOT one
 * per discovered module. Reuses the established per-invocation budget
 * semantics (`DEFAULT_TIMEOUT_MS`) as the cumulative ceiling.
 */
export const GOSEC_MODULE_BUDGET_MS = DEFAULT_TIMEOUT_MS;

/**
 * Minimum remaining budget required to start a further module invocation.
 * A module whose remaining budget is below this threshold is NOT executed
 * and is disclosed as such (never a silent skip).
 */
export const GOSEC_MIN_MODULE_BUDGET_MS = 10_000;

/**
 * Directories never traversed during module discovery. The engine's shared
 * ignored-directory policy (`IGNORED_DIRS` — node_modules, vendor, dist,
 * .git, …) is preserved as-is; the ONE Go-specific addition is `testdata`:
 * the Go tooling convention for non-package fixture/data directories (the
 * go tool ignores them by name) — a go.mod inside `testdata` is fixture
 * data, never an independent application module. Symlinked directories are
 * additionally never traversed (containment and traversal restriction).
 */
const DISCOVERY_SKIP_DIRS = new Set([...IGNORED_DIRS, 'testdata']);

/**
 * One discovered Go module root (Stage 2D D01).
 * @typedef {Object} DiscoveredGoModule
 * @property {string} root — absolute normalized module root (the go.mod directory).
 * @property {string} relative — repo-relative module root path ('.' for the repository root).
 */

/**
 * Discover Go module roots within the repository (D01). Bounded static
 * filesystem walk from the repository root: real directories only (symlinked
 * directories are never traversed — containment and traversal restriction),
 * shared ignored directories + `testdata` skipped, results deduplicated by
 * absolute path and ordered deterministically (repository root first, then
 * lexicographic). go.work presence is RECORDED but never parsed: workspace
 * semantics are not assumed and workspace members outside the repository are
 * never SELECTED for invocation (S2A-Q07 — discovery is not execution).
 * S2D-F03: unreadable directories are recorded as discovery failures — they
 * never disappear from the execution plan without disclosure.
 * @param {string} repoRoot — normalized absolute repository root.
 * @returns {{ modules: DiscoveredGoModule[]; goWork: boolean; failures: Array<{ dir: string; error: string }> }}
 */
export function discoverGoModules(repoRoot) {
  const root = normalize(repoRoot);
  /** @type {Set<string>} */
  const found = new Set();
  let goWork = false;
  /** @type {Array<{ dir: string; error: string }>} */
  const failures = [];
  /** @param {string} dir */
  const visit = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // S2D-F03: an unreadable directory is a DISCOVERY INCOMPLETENESS —
      // disclosed explicitly, never a silent disappearance from the plan.
      failures.push({ dir, error: String(err instanceof Error ? err.message : err) });
      return;
    }
    for (const entry of entries) {
      if (entry.name === 'go.work' && entry.isFile() && dir === root) goWork = true;
      if (entry.name === 'go.mod' && entry.isFile()) found.add(dir);
      if (entry.isDirectory() && !DISCOVERY_SKIP_DIRS.has(entry.name)) {
        visit(join(dir, entry.name));
      }
    }
  };
  visit(root);
  const modules = [...found]
    .sort((a, b) => (a === root ? -1 : b === root ? 1 : a.localeCompare(b)))
    .map((abs) => /** @type {DiscoveredGoModule} */ ({ root: abs, relative: abs === root ? '.' : relative(root, abs).replace(/^[/\\]+/, '') }));
  return { modules, goWork, failures };
}

/**
 * S2D-F01: distinguish DISCOVERED modules from modules RELEVANT to the
 * configured targets. A module is selected for invocation iff at least one
 * configured target
 *  - is the repository root (full-repository scan: every module selected),
 *  - lies inside the module tree and the module is the target's deepest
 *    containing module (a target narrower than a module root — the
 *    containing module is established with the SAME bounded nearest-go.mod
 *    walk used for observation membership), or
 *  - equals the module root, or
 *  - contains the module root (a target spanning multiple module roots).
 * Unrelated sibling modules are never invoked merely because they exist in
 * the repository. Targets are normalized absolute paths (trailing
 * separators stripped).
 * @param {DiscoveredGoModule[]} modules
 * @param {string} repoRoot
 * @param {string[]} targets
 * @returns {DiscoveredGoModule[]}
 */
function selectRelevantModules(modules, repoRoot, targets) {
  const root = normalize(repoRoot);
  /** @type {string[]} */
  const normalizedTargets = targets.map((t) => {
    const n = normalize(t);
    return n.endsWith(sep) ? n.slice(0, -1) : n;
  });
  const hasRepoRootTarget = normalizedTargets.some((t) => t === root);
  return modules.filter((module) => {
    if (hasRepoRootTarget) return true;
    const boundary = module.root.endsWith(sep) ? module.root : module.root + sep;
    return normalizedTargets.some((t) => {
      if (t === module.root) return true;
      if (t.startsWith(boundary)) {
        // Target narrower than this module root: this module is the
        // containing module ONLY if no deeper discovered module contains
        // the target.
        const containing = nearestGoModAbove(t, root);
        return containing === module.root;
      }
      if (module.root.startsWith(t + sep)) return true; // target spans this module
      return false;
    });
  });
}

/**
 * One admitted gosec issue (original evidence).
 * @typedef {Object} GosecAdmittedItem
 * @property {string} ruleId
 * @property {string} severityText
 * @property {string} details
 * @property {string} file — repo-relative attributed path.
 * @property {string} absFile — the ORIGINAL absolute path (G101 attribution evidence).
 * @property {string} confidenceText — the analyzer's declared confidence.
 * @property {number | null} line — the admitted coordinate (span start for span-form observations).
 * @property {number | null} lineEnd — the admitted span END for span-form observations
 *   (equal to `line` for scalar observations). I2-02: G101 attribution is
 *   bounded to the analyzer's own reported line/span — never a surrounding window.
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
 * @property {number} outOfScope — repo-contained issues whose nearest go.mod is NOT the invoking module's (S2A-Q06 invocation-specific membership).
 * @property {number} outOfTarget — repo- and module-contained issues outside every configured target (S2A-Q06 target gate; never execution isolation).
 * @property {number} membershipUnestablished — repo-contained issues with no go.mod to establish membership against.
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
 * @param {{ moduleRoot?: string; targets?: string[] }} [opts] Stage 2D invocation
 *   context: `moduleRoot` = the module root of THIS invocation
 *   (invocation-specific membership, S2A-Q06; defaults to the repository
 *   root for the historical single-module contract), `targets` = the
 *   configured target paths for the out-of-target attribution gate.
 * @returns {GosecAnalysis}
 */
export function analyzeGosecOutput(stdout, repoRoot, opts = {}) {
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
    outOfTarget: 0,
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
  const moduleRoot = normalize(opts.moduleRoot ?? repoRoot);
  const targets = opts.targets ?? null;
  /** @type {string[] | null} */
  const normalizedTargets =
    targets === null || targets.length === 0
      ? null
      : targets.map((t) => {
          const n = normalize(t);
          return n.endsWith(sep) ? n.slice(0, -1) : n;
        });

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

    // B1-F01/MC03 (Stage 2D S2A-Q06): boundary membership is bounded STATIC
    // module-boundary evidence — the nearest enclosing go.mod must be THIS
    // invocation's module root. It does NOT establish the analyzer's actual
    // runtime package membership under `./...` (which remains unverified).
    // No subprocess discovery; bounded filesystem lookups only.
    const rootHasGoMod = existsSync(join(moduleRoot, 'go.mod'));
    if (!rootHasGoMod) {
      // go.sum-only or otherwise module-less invocation context: membership
      // cannot be established — represented explicitly, never equated to
      // containment.
      analysis.membershipUnestablished += 1;
      continue;
    }
    const nearestModule = nearestGoModAbove(dirname(/** @type {string} */ (normalized)), root);
    if (nearestModule !== moduleRoot) {
      // A different module's observation: NOT this invocation's scope.
      analysis.outOfScope += 1;
      continue;
    }

    // S2D-F01/S2A-Q06 target gate: observations outside every configured
    // target are excluded with explicit accounting — the gate applies
    // CONSISTENTLY to root-module and nested-module invocations (no root
    // exemption). Module-level `./...` execution can extend beyond
    // configured targets, and output filtering is NEVER presented as
    // execution isolation. An empty target set means no target restriction
    // was configured for this analysis call.
    const normalizedAbs = /** @type {string} */ (normalized);
    if (normalizedTargets !== null && !normalizedTargets.some((t) => normalizedAbs === t || normalizedAbs.startsWith(t + sep))) {
      analysis.outOfTarget += 1;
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
    // exclusion population. The persisted line is the span START line; the
    // span END is retained for I2-02 attribution-bounded G101 classification.
    if (lineAdmission.span) analysis.span += 1;

    analysis.retained.push({
      ruleId: issue.rule_id,
      severityText: issue.severity,
      details: issue.details,
      file: attributedFile,
      absFile: issue.file,
      confidenceText,
      line: lineAdmission.line,
      lineEnd: lineAdmission.end,
      column: columnNum,
    });
  }

  // C1 population equations (single measurable stream; golangErrors are a
  // separate tooling population, disclosed, never in the finding equations).
  // Exclusions (attribution, membership) are part of the retained/excluded
  // partition — a failed reconciliation is never silent (B1-R05).
  const validApplication = analysis.retained.length + analysis.unattributable + analysis.outOfScope + analysis.outOfTarget + analysis.membershipUnestablished;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded: analysis.unattributable + analysis.outOfScope + analysis.outOfTarget + analysis.membershipUnestablished,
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
 * @returns {{ line: number, end: number, span: boolean } | null}
 */
function admitLineCoordinate(value) {
  if (typeof value === 'string') {
    const spanMatch = /^([0-9]{1,10})-([0-9]{1,10})$/.exec(value);
    if (spanMatch !== null) {
      const start = Number.parseInt(spanMatch[1], 10);
      const end = Number.parseInt(spanMatch[2], 10);
      if (Number.isSafeInteger(start) && start > 0 && Number.isSafeInteger(end) && end > start) {
        return { line: start, end, span: true };
      }
      return null;
    }
  }
  const scalar = coordinateValue(value);
  return scalar === null ? null : { line: scalar, end: scalar, span: false };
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
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string; timeoutMs?: number }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>; now?: () => number }} [deps]
 * @returns {Provider}
 */
export function createGosecProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string; timeoutMs?: number }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;
  // S2D-F02 budget qualification (§5): production cumulative-budget
  // accounting uses a MONOTONIC elapsed-time source (performance.now).
  // Deterministic regression tests inject `deps.now`. The 120 s budget
  // covers ANALYSIS INVOCATIONS only — module discovery and the version
  // probe are outside it (probe precedes budgetStart below).
  const now = deps.now ?? (() => performance.now());

  /** @type {Provider} */
  const provider = {
    id: 'gosec',
    name: 'gosec (Go)',
    available: () => commandAvailable('gosec'),
    applicable: (config, ctx) => {
      if (hasLanguage(config, 'go')) return true;
      // Bare-config exception: with NO languages listed, semgrep already runs
      // every rule variant, but language-gated tools (gosec, bandit, …) would
      // silently skip. A go.mod ANYWHERE in the repository (nested-only
      // modules included) is unambiguous evidence that this is a Go codebase
      // — run gosec for it. S2D-F03: the SAME bounded discovery
      // responsibility as `run` is reused here (no competing walk).
      // S2D-F03-A (M02): INCOMPLETE discovery with no discovered module is
      // UNCERTAINTY, never non-applicability — the provider must run so the
      // discovery-failure outcome surfaces instead of a silent skip.
      if (config.languages.length !== 0 || ctx === undefined) return false;
      const discovery = discoverGoModules(ctx.repoRoot);
      return discovery.modules.length > 0 || discovery.failures.length > 0;
    },
    async run(_config, ctx) {
      // D01 (S2D-F03): bounded module discovery (never execution). Discovery
      // is a static filesystem walk; unreadable directories are recorded as
      // failures and never manufacture a complete observation basis.
      const discovery = discoverGoModules(ctx.repoRoot);
      const modules = discovery.modules;

      /** @type {string[]} */
      const blockers = [];
      /** @type {string[]} */
      const infoLimitations = [];

      for (const failure of discovery.failures) {
        blockers.push(`gosec module discovery incomplete — ${failure.dir} could not be read (${failure.error})`);
      }

      if (modules.length === 0) {
        if (discovery.failures.length > 0) {
          // Established absence is NOT the same as incomplete discovery:
          // without a readable module population, nothing executed and no
          // observation basis exists (S2D-F03).
          ctx.log('  gosec module discovery incomplete — the Go module population could not be established; the analyzer did not execute');
          return {
            findings: [],
            status: 'failed',
            reason: 'gosec module discovery incomplete — the Go module population could not be established; the analyzer did not execute',
            limitations: [...blockers],
            completeness: 'unknown',
            semanticContext: 'unknown',
            counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
          };
        }
        ctx.log('  no Go module (go.mod) discovered within the repository — prerequisite unavailable, the analyzer did not execute');
        return {
          findings: [],
          status: 'missing-prerequisite',
          reason: 'no Go module (go.mod) discovered within the repository — the analyzer did not execute',
          limitations: ['gosec requires at least one Go module (go.mod) within the repository; none was discovered (Stage 2D documented limitation)'],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      // S2D-F01: SELECTION — discovered modules vs modules relevant to the
      // configured targets. Unrelated sibling modules are never invoked
      // merely because they exist in the repository.
      const selected = selectRelevantModules(modules, ctx.repoRoot, ctx.targets);
      if (selected.length === 0) {
        if (discovery.failures.length > 0) {
          // S2D-F03-A (M02): complete scope exclusion cannot be established
          // while relevant module discovery remains incomplete — the outcome
          // is a FAILED run, never excluded-by-scope.
          ctx.log('  gosec module discovery incomplete — relevant-module selection cannot be established; the analyzer did not execute');
          return {
            findings: [],
            status: 'failed',
            reason: 'gosec module discovery incomplete — relevant-module selection cannot be established; the analyzer did not execute',
            limitations: [
              `gosec discovered ${modules.length} Go module(s) with ${discovery.failures.length} unreadable directorie(s) — complete scope exclusion cannot be established; the analyzer did not execute`,
              ...blockers,
            ],
            completeness: 'unknown',
            semanticContext: 'unknown',
            counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
          };
        }
        ctx.log('  gosec: every discovered Go module lies outside the configured targets — the analyzer did not execute');
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason: 'every discovered Go module lies outside the configured targets — the analyzer did not execute',
          limitations: [
            `gosec discovered ${modules.length} Go module(s) — none intersects the configured targets; the analyzer did not execute: ${modules.map((m) => m.relative).join(', ')}`,
            ...blockers,
          ],
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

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

      // D02 (S2A-Q05): ONE cumulative 120 s execution budget per provider
      // run — analysis invocations only (discovery and the version probe
      // above are outside it). Sequential invocations only; each invocation
      // receives the REMAINING budget, never a fresh full budget.
      const budgetStart = now();
      const singleModule = selected.length === 1;
      /** @typedef {{ module: DiscoveredGoModule; state: 'completed' | 'not-executed' | 'timeout' | 'spawn-failed'; capture: { status?: number | null; stdout?: string; signal?: string | null } | null; outcome: ReturnType<typeof classifyProcessOutcome> | null; reason: string | null; remainingAtStart: number }} ModuleRun */
      /** @type {ModuleRun[]} */
      const runs = [];
      let budgetExhausted = false;
      for (const module of selected) {
        const remainingMs = Math.max(0, GOSEC_MODULE_BUDGET_MS - (now() - budgetStart));
        // D02 disclosure: every per-module invocation (or refusal) is
        // logged with its remaining budget — execution evidence, never
        // hidden state. The label is the ACTUAL module root ('.' only for a
        // repository-root module).
        const relLabel = module.relative;
        if (remainingMs < GOSEC_MIN_MODULE_BUDGET_MS) {
          budgetExhausted = true;
          ctx.log(`  gosec: module ${relLabel} not executed — ${remainingMs} ms remaining below the ${GOSEC_MIN_MODULE_BUDGET_MS} ms minimum floor`);
          runs.push({
            module,
            state: 'not-executed',
            capture: null,
            outcome: null,
            reason: `cumulative execution budget exhausted (${remainingMs} ms remaining below the ${GOSEC_MIN_MODULE_BUDGET_MS} ms minimum)`,
            remainingAtStart: remainingMs,
          });
          continue;
        }
        ctx.log(`  gosec: module ${relLabel} invocation — ${remainingMs} ms remaining of the cumulative ${GOSEC_MODULE_BUDGET_MS} ms budget`);
        const moduleStart = now();
        let capture = null;
        /** @type {'completed' | 'timeout' | 'spawn-failed'} */
        let state = 'completed';
        let errorText = null;
        try {
          capture = await attemptRunner('gosec', ['-fmt', 'json', './...'], { cwd: module.root, timeoutMs: remainingMs });
        } catch (err) {
          if (err instanceof ProviderTimeoutError) {
            state = 'timeout';
            errorText = String(/** @type {Error} */ (err).message ?? 'timeout');
          } else if (err instanceof ProviderSpawnError) {
            state = 'spawn-failed';
            errorText = String(/** @type {Error} */ (err).message ?? 'could not spawn');
          } else {
            state = 'spawn-failed';
            errorText = String(err instanceof Error ? err.message : err);
          }
        }
        /** @type {ModuleRun} */
        const record = {
          module,
          state,
          capture: /** @type {ModuleRun['capture']} */ (capture),
          outcome: capture ? classifyProcessOutcome(capture.status, capture.signal) : null,
          reason: errorText,
          remainingAtStart: remainingMs,
        };
        runs.push(record);
        const elapsed = Math.max(0, now() - moduleStart);
        if (record.state === 'completed') {
          ctx.log(`  gosec: module ${relLabel} completed in ${elapsed} ms — ${record.outcome === null ? 'unclassified' : record.outcome.reason}`);
        } else {
          ctx.log(`  gosec: module ${relLabel} ${record.state} after ${elapsed} ms`);
        }
      }

      // D04 (S2A-Q07): discovery is not execution — the per-module results
      // below distinguish not-executed, timeout, spawn-failed, incompatible
      // outcomes and analyzed populations explicitly.
      /** @param {string} rel */
      const modulePrefix = (rel) => (singleModule ? '' : `module ${rel}: `);

      /** @type {Finding[]} */
      const findings = [];
      let validModules = 0;
      let cleanModules = 0;
      let entriesSum = 0;
      let malformedSum = 0;
      let validAppSum = 0;
      let retainedSum = 0;
      let excludedSum = 0;
      let declaredFilesSum = 0;
      let declaredFilesModules = 0;

      for (const run of runs) {
        const p = modulePrefix(run.module.relative);
        if (run.state === 'not-executed') {
          blockers.push(`gosec ${p}not executed — ${run.reason}`);
          continue;
        }
        if (run.state === 'timeout') {
          blockers.push(`gosec ${p}invocation exceeded the remaining cumulative budget — no usable evidence from this invocation`);
          infoLimitations.push(`gosec ${p}invocation timed out under the cumulative budget (${run.remainingAtStart} ms remaining) — usable evidence from other completed modules is preserved`);
          continue;
        }
        if (run.state === 'spawn-failed') {
          blockers.push(`gosec ${p}invocation could not execute — ${String(run.reason).slice(0, 200)}`);
          continue;
        }
        const outcome = run.outcome;
        const compatible =
          outcome !== null &&
          (outcome.conclusion === 'zero-exit' || (outcome.conclusion === 'non-zero-exit' && outcome.status === 1));
        if (!compatible) {
          // B1-R01: C1 precedence gates EVIDENCE ADMISSION per invocation.
          blockers.push(`gosec ${p}invocation outcome: ${outcome === null ? 'unclassified' : outcome.reason}`);
          continue;
        }

        const analysis = analyzeGosecOutput(run.capture?.stdout ?? '', ctx.repoRoot, { moduleRoot: run.module.root, targets: ctx.targets });
        // B1-R04: EMPTY STDOUT / unusable payload NEVER establishes a
        // successful clean analysis — and never establishes partial completion.
        if (analysis.output !== 'valid-object') {
          blockers.push(`gosec ${p}produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`);
          continue;
        }
        validModules += 1;
        entriesSum += analysis.entries;
        malformedSum += analysis.malformed;
        retainedSum += analysis.retained.length;
        validAppSum += analysis.retained.length + analysis.unattributable + analysis.outOfScope + analysis.outOfTarget + analysis.membershipUnestablished;
        excludedSum += analysis.unattributable + analysis.outOfScope + analysis.outOfTarget + analysis.membershipUnestablished;

        const moduleBlockersBefore = blockers.length;
        if (analysis.golangState === 'malformed-container') {
          blockers.push(`gosec ${p}Golang errors population is not a JSON object — tooling evidence malformed, excluded`);
        }
        if (analysis.golangErrorsMalformed > 0) {
          blockers.push(`gosec ${p}${analysis.golangErrorsMalformed} malformed Golang error entrie(s) — tooling evidence invalid, excluded`);
        }
        if (analysis.golangErrors > 0) {
          blockers.push(`gosec ${p}${analysis.golangErrors} Golang type error(s) — package analysis skipped, findings unestablished`);
        }
        if (analysis.malformed > 0) {
          blockers.push(`gosec ${p}${analysis.malformed} malformed issue entrie(s) — excluded, never findings`);
        }
        if (analysis.unattributable > 0) {
          blockers.push(`gosec ${p}${analysis.unattributable} issue entrie(s) could not be attributed to the repository — excluded`);
        }
        if (analysis.outOfScope > 0) {
          blockers.push(`gosec ${p}${analysis.outOfScope} issue entrie(s) outside this invocation's module scope — excluded (S2A-Q06 membership)`);
        }
        if (analysis.outOfTarget > 0) {
          blockers.push(`gosec ${p}${analysis.outOfTarget} issue entrie(s) outside configured targets — excluded (S2A-Q06 target gate, never execution isolation)`);
        }
        if (analysis.membershipUnestablished > 0) {
          blockers.push(`gosec ${p}${analysis.membershipUnestablished} issue entrie(s) with unestablished module membership — excluded`);
        }
        if (!analysis.partitionReconciled) {
          blockers.push(`gosec ${p}issue populations do not reconcile — accounting unestablished`);
        }
        if (analysis.golangState === 'absent') {
          infoLimitations.push(`gosec ${p}Golang errors population absent — type errors not measurable (uncertainty preserved)`);
        }
        if (analysis.severityUnsupported > 0) {
          infoLimitations.push(`gosec ${p}${analysis.severityUnsupported} issue entrie(s) with unsupported severity — restricted to advisory hygiene, no teardown authority (B1-R06)`);
        }
        if (analysis.truncated > 0) {
          infoLimitations.push(`gosec ${p}${analysis.truncated} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
        }
        if (analysis.messagesBounded > 0) {
          infoLimitations.push(`gosec ${p}${analysis.messagesBounded} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
        }
        if (analysis.span > 0) {
          infoLimitations.push(`gosec ${p}${analysis.span} span-coordinate issue entrie(s) attributed to the span start line — end-line precision not represented`);
        }
        if (analysis.analyzedFiles !== null) {
          declaredFilesSum += analysis.analyzedFiles;
          declaredFilesModules += 1;
        }
        for (const item of analysis.retained) {
          findings.push(toFinding(item, ctx.repoRoot));
        }
        if (blockers.length === moduleBlockersBefore && analysis.retained.length === 0) {
          cleanModules += 1;
        }
      }

      // S2D-F02: declared populations are per-invocation analyzer
      // declarations. With ONE valid payload the validated per-invocation
      // count is preserved; with SEVERAL invocations the sum is disclosed
      // only as a sum — distinct-file disjointness is NOT established
      // (invocations can overlap, as the controlled fixture demonstrates)
      // and the aggregate is never persisted as a distinct analyzed-file
      // count.
      if (declaredFilesModules === 1) {
        infoLimitations.push(`gosec declared ${declaredFilesSum} analyzed file(s) — analyzer-declared, never eligible-file coverage or complete-analysis evidence`);
      } else if (declaredFilesModules > 1) {
        infoLimitations.push(`gosec declared ${declaredFilesSum} analyzed file(s) across ${declaredFilesModules} module invocation(s) — the SUM of per-invocation analyzer-declared counts; distinct-file disjointness is NOT established (invocations can overlap) and the sum is not persisted as a distinct analyzed-file count`);
      }
      if (budgetExhausted) {
        const notExecuted = runs.filter((r) => r.state === 'not-executed').length;
        infoLimitations.push(`gosec ${notExecuted} module(s) not executed — cumulative ${GOSEC_MODULE_BUDGET_MS / 1000} s execution budget exhausted (one budget per provider run, S2A-Q05)`);
      }
      if (discovery.goWork) {
        infoLimitations.push('go.work present — the scanner invokes only selected repository-contained module roots; Go workspace resolution, dependency loading and analyzer traversal are governed by the Go toolchain and are distinct from explicit invocation selection. No claim is made that execution or inspection outside the repository is impossible — the existing execution contract bounds what the scanner invokes, not what the analyzer loads');
      }
      const invokedCount = runs.filter((r) => r.state !== 'not-executed').length;
      if (selected.length > 1) {
        infoLimitations.push(`gosec invoked ${invokedCount} of ${selected.length} selected Go module(s) — ${validModules} yielded a valid diagnostic payload (invocation count is not the valid-payload count, S2D-F02)`);
      }
      if (modules.length > selected.length) {
        infoLimitations.push(`gosec discovered ${modules.length} Go module(s); ${selected.length} intersect the configured targets — the remaining module(s) are NOT invoked (outside configured scope): ${modules.filter((m) => !selected.includes(m)).map((m) => m.relative).join(', ')}`);
      }
      infoLimitations.push("gosec membership is bounded static module-boundary evidence (nearest go.mod) — the analyzer's actual runtime package membership is not independently verified (MC03)");
      infoLimitations.push('gosec module-level ./... execution from a selected module root can extend beyond configured targets and into other modules — out-of-target and out-of-module observations are excluded by OUTPUT FILTERING, never presented as execution isolation; files the analyzer actually analyzed beyond the configured scope are not represented');
      infoLimitations.push(...identityLimitations());

      // RC-2: combined population reconciliation across the executed modules.
      if (validModules > 0) {
        const stream = {
          admission: { raw: entriesSum, validApplication: validAppSum, tooling: 0, malformed: malformedSum },
          retention: { validApplication: validAppSum, retained: retainedSum, excluded: excludedSum },
        };
        if (reconcilePopulations([stream]).reconciled !== true) {
          blockers.push('gosec issue populations do not reconcile — accounting unestablished');
        }
      }

      // D05: the overall outcome derives from ACTUAL invocation results.
      // A clean zero-finding module is usable evidence; a failed, timed-out
      // or not-executed module without usable evidence never manufactures a
      // successful or partial observation basis.
      const usableEvidence = findings.length > 0 || cleanModules > 0;
      return {
        findings: await enrichTeardowns(findings),
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `gosec produced no usable analysis evidence: ${blockers[0]}` : undefined,
        limitations: [...new Set([...blockers, ...infoLimitations])],
        completeness: 'unknown',
        semanticContext: 'unknown',
        counts: {
          eligibleFiles: null,
          // S2D-F02-A (M01): a declared count persists ONLY when exactly ONE
          // invocation was actually attempted AND it yielded a valid
          // declared count (single-invocation semantics). Multiple actual
          // invocations never persist an aggregate — null whatever the
          // declared-count count.
          analyzedFiles: invokedCount === 1 && declaredFilesModules === 1 ? declaredFilesSum : null,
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
      : (GOSEC_TD_MAP[ruleId] ?? (ruleId === 'G101' ? g101TeardownFromAbs(item.absFile, item.line ?? 0, item.lineEnd ?? item.line ?? 0) : null));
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
    fixSummary: teardownId ? (GOSEC_FIX_SUMMARIES[ruleId] ?? GOSEC_FIX_SUMMARIES[teardownId] ?? null) : g402 ? GOSEC_G402_FIX_SUMMARY : null,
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
    fixSummary: teardownId ? (GOSEC_FIX_SUMMARIES[ruleId] ?? GOSEC_FIX_SUMMARIES[teardownId] ?? null) : null,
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
 * I2-02 — ATTRIBUTION-BOUNDED G101 classification.
 *
 * Decide whether a G101 "potential hardcoded credentials" observation
 * promotes to TD-016. The promotion predicate may only consult the lines
 * INSIDE the analyzer's own reported line/span — the actual observation.
 * A surrounding window is no longer scanned: nearby credential-shaped
 * syntax (a struct tag `json:"password_hash"`, a sibling field
 * `SecretRef: "ACME_OIDC_SECRET"`, an unrelated assignment) cannot
 * independently establish a hardcoded credential (S3A-F01).
 *
 * Demonstrated Stage 2E window misclassification this corrects (the
 * admitted coordinate was the span START and the window extended beyond
 * the reported span): vergo `password_resets.sql.go:66` (span `66-68`, a
 * parameterized sqlc raw-string constant promoted via the `json:"password_hash"`
 * struct tag at line 72 — OUTSIDE the reported span).
 *
 * NOT corrected (binding: no mandatory demotion of historical findings;
 * Stage 1B lexical-value rejection and Stage 3B producer withdrawal
 * forbid a value-shape classifier): span-attributable and same-line
 * category constants retain TD-016 with the analyzer's own bounded title
 * and the conditional investigation-first guidance — unresolved authority,
 * evaluated in the I2-03 family record. Demonstrated shapes:
 * `ctxAPIKeyAuth = "api_key_auth"` (vergo auth.go:14),
 * `kindAnyCredential authKind = "any_credential"` (platformkit httpx/auth.go:42),
 * `MailSetPassword = "auth.set_password"` (platformkit contracts/auth.go:314),
 * `SecretRef: "ACME_OIDC_SECRET"` inside reported span `70-73`
 * (platformkit conformance.go:70 — the reference line lies WITHIN gosec's
 * own span), generated screen-reference constants
 * (platformkit references_generated.go:189–191, scalar same-line).
 *
 * @param {string} absFile — the ORIGINAL absolute path (attribution evidence).
 * @param {number} line — admitted line (span start for span-form observations).
 * @param {number} lineEnd — admitted span end (equal to `line` for scalar observations).
 * @returns {string | null} TD-016 only when a secret-named quoted-literal
 *   assignment sits INSIDE the analyzer's reported line/span.
 */
function g101TeardownFromAbs(absFile, line, lineEnd) {
  if (!absFile || !Number.isFinite(line) || !Number.isFinite(lineEnd) || line <= 0 || lineEnd < line) return null;
  let text = '';
  try {
    text = readFileSync(absFile, 'utf8');
  } catch {
    return null;
  }
  const lines = text.split('\n');
  const from = line - 1; // 0-based index of the admitted line.
  const to = Math.min(lines.length - 1, lineEnd - 1);
  if (from > to || from >= lines.length) return null;
  for (let i = from; i <= to; i += 1) {
    if (HARDCODED_SECRET_LINE_RE.test(lines[i])) return 'TD-016';
  }
  return null;
}

/**
 * Legacy G101 classification over a raw gosec issue record: the raw `line`
 * string is admitted with the SAME span predicate as the production
 * admission, and attribution is bounded to the reported line/span (I2-02).
 * @param {Record<string, any>} issue
 * @param {string} repoRoot
 * @returns {string | null}
 */
function g101Teardown(issue, repoRoot) {
  void repoRoot;
  const absolutePath = String(issue.file ?? '');
  const admission = admitLineCoordinate(issue.line);
  if (admission === null) return null;
  return g101TeardownFromAbs(absolutePath, admission.line, admission.end);
}
