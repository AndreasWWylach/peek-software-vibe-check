// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Hadolint provider — Dockerfile quality & hygiene lint.
 *
 * WP1-C3-B implementation over the accepted C3-A contract and plan
 * (`docs/chatgpt-reviews/wp1c-c3-a-contract-and-plan.md` REV 3), the binding
 * C01–C04 addendum, the D02 completeness clarification and the accepted D01
 * shared Docker-preservation correction. The provider keeps INDEPENDENT
 * propositions for discovery, submission, process outcome, diagnostic
 * admission, population accounting, completeness, semantic context and
 * effective identity — evidence for one proposition never establishes
 * another.
 *
 * Empirical contract (Hadolint 2.12.0, probe log `/tmp/hadolint-probes`):
 *
 *  - `hadolint --format json <abs paths>` emits ONE flat JSON array of
 *    diagnostics `{code, level, file, line, column, message}`; the reported
 *    `file` is the path AS PASSED. There are NO per-file completion records
 *    (B01): a clean file contributes nothing to the output, so
 *    `eligibleFiles`/`analyzedFiles` are ALWAYS null.
 *  - Exit 0 = clean reported outcome (`[]`); exit 1 = diagnostic-bearing
 *    outcome (ordinary warnings/info AND parser diagnostics) — exit 1 is
 *    never universally an execution failure.
 *  - Missing input erases otherwise valid sibling output (E09c): an empty
 *    stdout must never become a successful empty diagnostic array.
 *  - `.hadolint.yaml` discovery is cwd-dependent → the invocation cwd is
 *    pinned to the repository root (A07, accepted intentional change).
 *
 * C01 status precedence (first-applicable rule wins) with the b1–b8 blocker
 * list; C02 admission (typed-unsupported values are tooling evidence, never
 * malformed); D02 completeness (parser/malformed/unsupported → `partial`,
 * everything else `unknown` — `complete` is unreachable); B05 classification
 * (ordinary DL/SC quality rules, SC1072 + DL1000 message classes as the
 * recognized parser diagnostics, valid-format-but-unknown codes as
 * restricted advisories); B06 attribution (normalized lexical containment +
 * actual submission membership). All findings stay ADVISORY — hadolint
 * diagnostics never acquire scoring or code-modifying remediation authority
 * (D01: the shared `applyDockerContext` preserves `ADD --checksum` controls).
 *
 * WP1-R2 (Hadolint pilot, RC-1/RC-2/RC-5 adoption): the analysis record now
 * conforms to the shared `AnalyzerOutcome` discriminated union
 * (enumerable/unavailable), partition accounting flows through the shared
 * `reconcilePopulations` primitive (single stream — no second stream is
 * manufactured), and the representation bounds come from the shared
 * `REPRESENTATION_BOUNDS` policy. Provider-local population definitions,
 * parser classification, attribution, status precedence, authority
 * decisions and truncation semantics are preserved unchanged.
 */
import { readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { isIgnoredDir } from '../ignore.mjs';
import {
  REPRESENTATION_BOUNDS,
  classifyProcessOutcome,
  reconcilePopulations,
} from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */

/**
 * Supported identifier format (engine-side bound — hadolint codes are a
 * two-letter prefix + four digits, e.g. DL3006, SC1072). C02: a correctly
 * TYPED identifier outside this format is unsupported tooling evidence,
 * never malformed.
 */
const HADOLINT_CODE_RE = /^[A-Z]{2}\d{4}$/;

/** Supported diagnostic levels (C02: correctly typed but outside this set → unsupported severity, no fallback). */
const HADOLINT_LEVELS = new Set(['error', 'warning', 'info', 'style']);

/** Map hadolint's levels to our severity enum (display only — findings advisory). */
const HADOLINT_SEVERITY = /** @type {Record<string, Severity>} */ ({
  error: 'high',
  warning: 'medium',
  info: 'low',
  style: 'low',
});

/**
 * Recognized parser-diagnostic message classes for DL1000 (empirical captures
 * E04–E07d): `invalid flag: …`, `unexpected …`, `missing whitespace`. SC1072
 * is the recognized parser-diagnostic code. The SC/DL prefix alone carries NO
 * parser-classification authority (SC2164 is an ordinary ShellCheck
 * diagnostic).
 */
const DL1000_PARSER_MSG_RE = /^(?:invalid flag:|unexpected\b|missing whitespace)/i;

/**
 * Bounded recognized ordinary quality rules (F02): ONLY codes established by
 * the accepted empirical captures or accepted engine fixtures. This is NOT a
 * comprehensive rule catalog and makes no claim of exhaustive semantic
 * recognition — supported-format codes OUTSIDE this set carry restricted
 * authority (unresolved diagnostic semantics, never promoted by family
 * prefix alone).
 */
const RECOGNIZED_ORDINARY_RULES = new Set([
  'DL3002', // accepted provider fixture (last USER not root)
  'DL3003', // empirical capture (WORKDIR)
  'DL3006', // empirical capture (image tag)
  'DL3008', // empirical capture (apt pinning)
  'DL3009', // golden fixture evidence (delete apt lists)
  'DL3014', // empirical capture (apt upgrade)
  'DL3015', // empirical capture (no-install-recommends)
  'DL3025', // empirical capture (JSON CMD/ENTRYPOINT args)
  'DL3061', // empirical capture (instruction order)
  'DL4006', // empirical capture (pipefail)
  'SC2164', // empirical capture (cd || exit — ordinary ShellCheck)
]);

/** The observed `hadolint --version` shape ("Haskell Dockerfile Linter 2.12.0") — only the exact observed shape establishes a declared version. */
const VERSION_OUTPUT_RE = /^Haskell Dockerfile Linter (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;
const VERSION_OUTPUT_MAX = 80;

/**
 * One admitted hadolint diagnostic (original evidence, classification on the
 * ORIGINAL text — presentation bounds apply at finding construction only).
 * @typedef {Object} HadolintAdmittedItem
 * @property {string} file — repo-relative attributed path.
 * @property {string} code
 * @property {string} level
 * @property {Severity} severity
 * @property {number | null} line
 * @property {number | null} column
 * @property {string} message
 * @property {'ordinary' | 'parser' | 'unresolved'} category
 */

/**
 * The shared outcome contract, instantiated with the hadolint admitted-item
 * type (RC-1).
 * @typedef {import('./execution-outcome.mjs').AnalyzerOutcome<HadolintAdmittedItem>} AnalyzerOutcomeAlias
 */
/**
 * RC-1 adoption (R2-F01 refinement): `HadolintAnalysis` is DERIVED from the
 * shared `AnalyzerOutcome` generic — the canonical field set and variant
 * structure are declared exactly once, in `execution-outcome.mjs`. The only
 * local refinement: hadolint's extension counters, attached to the
 * enumerable variant only (a non-enumerable population carries no
 * counters). Canonical counter vocabulary: `tooling` = typed-unsupported
 * identifier/severity values (C02, one combined counter — the split was
 * never disclosed separately), `unsupported` = valid-format diagnostics
 * with unresolved semantics (B05/F02), `unattributable` = valid entries
 * excluded from retention (B06).
 * @typedef {(
 *   Extract<AnalyzerOutcomeAlias, { enumeration: 'enumerable' }> & {
 *     parserDiagnostics: number;
 *     truncated: number;
 *     messagesBounded: number;
 *   }
 * ) | Exclude<AnalyzerOutcomeAlias, { enumeration: 'enumerable' }>} HadolintAnalysis
 */

/**
 * One discovered Dockerfile candidate.
 * @typedef {Object} HadolintCandidate
 * @property {string} abs — normalized absolute path.
 * @property {string} path — repo-relative path.
 * @property {'target' | 'root'} source
 */

/**
 * One discovery/inspection failure (B04/C03-b5: never asserted as filesystem
 * absence; never swallowed).
 * @typedef {Object} HadolintDiscoveryFailure
 * @property {string} target — the path the failure concerns (bounded disclosure).
 * @property {string} reason
 */

/**
 * The authoritative discovery + submission plan (B04): invocation arguments
 * AND submission-membership accounting derive from this same plan.
 * @typedef {Object} HadolintTargetPlan
 * @property {HadolintCandidate[]} candidates — discovered candidates (deduplicated, pre-inspected).
 * @property {HadolintCandidate[]} submitted — accepted, inspectable regular-file candidates.
 * @property {HadolintDiscoveryFailure[]} failures
 * @property {number} deduplicatedCount
 * @property {number} symlinkSkipped
 */

/**
 * Analyze one hadolint `--format json` output population. Deterministic,
 * order-independent, evidence-preserving. `submitted === null` selects the
 * LEGACY parse contract (attribution without submission membership) used
 * only by `parseHadolintJson`; the production provider always passes the
 * authoritative plan.
 *
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {Array<{ abs: string; path: string }> | null} submitted
 * @returns {HadolintAnalysis}
 */
export function analyzeHadolintOutput(stdout, repoRoot, submitted) {
  const text = String(stdout ?? '').trim();
  if (!text) {
    return /** @type {HadolintAnalysis} */ ({
      output: 'absent',
      reason: 'hadolint produced no output',
      enumeration: 'unavailable',
      retained: [],
      partitionReconciled: 'not-applicable',
    });
  }

  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return /** @type {HadolintAnalysis} */ ({
      output: 'not-json',
      reason: 'hadolint output is not JSON',
      enumeration: 'unavailable',
      retained: [],
      partitionReconciled: 'not-applicable',
    });
  }
  if (!Array.isArray(parsed)) {
    return /** @type {HadolintAnalysis} */ ({
      output: 'non-array',
      reason: 'hadolint output is not a JSON array',
      enumeration: 'unavailable',
      retained: [],
      partitionReconciled: 'not-applicable',
    });
  }

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  /** @type {Set<string> | null} */
  const submittedSet =
    submitted === null ? null : new Set(submitted.map((entry) => normalize(entry.abs)));

  // RC-1: enumeration counters are locals; the canonical enumerable record
  // is constructed ONCE at the end, so invalid intermediate states (e.g. an
  // unavailable outcome carrying counters) are unrepresentable.
  /** @type {HadolintAdmittedItem[]} */
  const retained = [];
  let entries = 0;
  let malformed = 0;
  let tooling = 0;
  let parserDiagnostics = 0;
  let unsupported = 0;
  let unattributable = 0;
  let truncated = 0;
  let messagesBounded = 0;

  for (const entry of parsed) {
    entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      malformed += 1;
      continue;
    }
    const d = /** @type {Record<string, unknown>} */ (entry);

    // C02 #1: structural validity FIRST, on the original shape. Incorrect
    // field TYPE or structurally invalid required field → malformed (never a
    // finding, never echoed).
    if (typeof d.code !== 'string') {
      malformed += 1;
      continue;
    }
    if (typeof d.level !== 'string') {
      malformed += 1;
      continue;
    }
    if (typeof d.file !== 'string' || d.file.length === 0) {
      malformed += 1;
      continue;
    }
    if (typeof d.message !== 'string') {
      malformed += 1;
      continue;
    }
    const lineRaw = d.line;
    const lineOk = lineRaw === undefined || lineRaw === null || (typeof lineRaw === 'number' && Number.isSafeInteger(lineRaw) && lineRaw > 0);
    const columnRaw = d.column;
    const columnOk = columnRaw === undefined || columnRaw === null || (typeof columnRaw === 'number' && Number.isSafeInteger(columnRaw) && columnRaw > 0);
    if (!lineOk || !columnOk) {
      malformed += 1;
      continue;
    }

    // C02 #2/#3: correctly typed but UNSUPPORTED identifier / severity →
    // tooling population (never malformed, never findings, no fallback).
    // RC-1: the canonical contract carries ONE combined tooling counter;
    // the identifier/severity split was never disclosed separately.
    const code = d.code;
    if (!HADOLINT_CODE_RE.test(code)) {
      tooling += 1;
      continue;
    }
    const level = d.level;
    if (!HADOLINT_LEVELS.has(level)) {
      tooling += 1;
      continue;
    }

    // Semantic classification (B05 + F02) on the ORIGINAL evidence. The
    // identifier FAMILY (DL/SC prefix) is format evidence only — it never
    // establishes ordinary quality-rule semantics by itself.
    /** @type {'ordinary' | 'parser' | 'unresolved'} */
    let category;
    if (code === 'SC1072' || (code === 'DL1000' && DL1000_PARSER_MSG_RE.test(d.message))) {
      category = 'parser';
      parserDiagnostics += 1;
    } else if (RECOGNIZED_ORDINARY_RULES.has(code)) {
      category = 'ordinary';
    } else {
      // Includes DL1000 with an UNRECOGNIZED message and unknown DL/SC codes:
      // unresolved parser/diagnostic semantics — restricted authority
      // (RC-1: counted in the canonical `unsupported` counter).
      category = 'unresolved';
      unsupported += 1;
    }

    // B06: attribution = normalized lexical containment + submission
    // membership. The production contract passes absolute paths, so a
    // RELATIVE reported file is not justified by the observed contract.
    const reported = d.file;
    let attributedFile = null;
    if (submittedSet === null) {
      // Legacy parse contract: loose attribution (fixture compatibility).
      attributedFile = repoRelativePath(reported, repoRoot);
    } else if (isAbsolute(reported)) {
      const normalized = normalize(reported);
      const contained = normalized === root || normalized.startsWith(rootBoundary);
      if (contained && submittedSet.has(normalized)) {
        attributedFile = relative(root, normalized).replace(/^[/\\]+/, '');
      }
    }
    if (attributedFile === null) {
      unattributable += 1;
      continue;
    }

    if (d.message.length > REPRESENTATION_BOUNDS.title) truncated += 1;
    if (d.message.length > REPRESENTATION_BOUNDS.message) messagesBounded += 1;
    retained.push({
      file: attributedFile,
      code,
      level,
      severity: HADOLINT_SEVERITY[level] ?? 'low',
      line: typeof lineRaw === 'number' && lineRaw > 0 ? lineRaw : null,
      column: typeof columnRaw === 'number' && columnRaw > 0 ? columnRaw : null,
      message: d.message,
      category,
    });
  }

  // C1 partition invariants via the shared reconciliation primitive (RC-2):
  // the canonical PopulationStream shape replaces the provider-local flat
  // partition record, and the accepted predicates are consumed ONLY through
  // `reconcilePopulations` — a single stream, no second stream manufactured.
  const validApplication = retained.length + unattributable;
  /** @type {import('./execution-outcome.mjs').PopulationStream} */
  const partition = {
    admission: { raw: entries, validApplication, tooling, malformed },
    retention: { validApplication, retained: retained.length, excluded: unattributable },
  };
  const reconciliation = reconcilePopulations([partition]);
  // Exactly one non-null stream: the aggregate is never 'not-applicable'.
  const partitionReconciled = reconciliation.reconciled === true;

  return {
    output: 'valid',
    reason: null,
    enumeration: 'enumerable',
    entries,
    malformed,
    tooling,
    unsupported,
    unattributable,
    retained,
    partitionReconciled,
    parserDiagnostics,
    truncated,
    messagesBounded,
  };
}

/**
 * Legacy parse contract (provider fixtures): admitted ATTRIBUTED observations
 * only, attribution without submission membership. Non-JSON / empty input →
 * [] (fixture compatibility; the production provider NEVER uses this path).
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseHadolintJson(stdout, repoRoot) {
  const analysis = analyzeHadolintOutput(stdout, repoRoot, null);
  return analysis.retained.map((item) => admissionToFinding(item, repoRoot));
}

/**
 * Build a finding from one admitted diagnostic. The ORIGINAL diagnostic text
 * is preserved as `message` (bounded to MESSAGE_MAX_CHARS for safe raw
 * storage — the bound never removes the leading parser-class evidence that
 * downstream assessment reads); `title` is the presentation-bounded
 * representation (S09 precedent). Classification happened on the ORIGINAL
 * text before any bound. NO pre-attached assessment for ordinary/parser
 * diagnostics: the shared pipeline (incl. D01 `applyDockerContext`) remains
 * the only assessment authority.
 * @param {HadolintAdmittedItem} item
 * @param {string} _repoRoot — unused (item.file is already repo-relative).
 * @returns {Finding}
 */
function admissionToFinding(item, _repoRoot) {
  if (item.category === 'unresolved') return unresolvedToFinding(item);
  return {
    id: `hadolint:${item.code}:${item.file}:${item.line ?? 0}`,
    kind: 'hygiene',
    file: item.file,
    line: item.line,
    column: item.column,
    severity: item.severity,
    pillar: 'runtime',
    teardownId: null,
    // Hadolint's message is both the description and the actionable guidance.
    title: item.message.length > REPRESENTATION_BOUNDS.title ? item.message.slice(0, REPRESENTATION_BOUNDS.title) : item.message,
    // Original diagnostic evidence preserved for downstream assessment
    // (D01 grade B reads the message; the parser-class prefix is at the
    // start and always survives the storage bound).
    message: item.message.length > REPRESENTATION_BOUNDS.message ? item.message.slice(0, REPRESENTATION_BOUNDS.message) : item.message,
    fixSummary: null,
    source: { provider: 'hadolint', ruleId: item.code },
    dependency: null,
    // Dockerfile quality is a policy/quality signal, not a proven code defect.
    advisory: true,
  };
}

/**
 * Unresolved diagnostic semantics (B05/F02): valid code format + valid level,
 * but the code is not a recognized quality rule and the message carries no
 * recognized parser evidence (includes DL1000 with an unrecognized message
 * and unknown DL/SC codes). Retained as a RESTRICTED advisory with
 * pre-attached informational/none assessment (ESLint tooling precedent).
 * F07: the already admitted and level-mapped severity is PRESERVED — the
 * restriction is on remediation authority, never on evidence severity.
 * Only the VALIDATED code is disclosed; the message is never echoed.
 * @param {HadolintAdmittedItem} item
 * @returns {Finding}
 */
function unresolvedToFinding(item) {
  return {
    id: `hadolint-unresolved:${item.code}:${item.file}:${item.line ?? 0}`,
    kind: 'hygiene',
    file: item.file,
    line: item.line,
    column: item.column,
    severity: item.severity,
    pillar: 'runtime',
    teardownId: null,
    title: `Hadolint diagnostic with unrecognized or unresolved semantics (${item.code}) — reported without quality-rule authority`,
    message: null,
    fixSummary: null,
    source: { provider: 'hadolint', ruleId: item.code },
    dependency: null,
    advisory: true,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'tooling',
      rationale: 'Hadolint diagnostic with unrecognized or unresolved semantics — structurally valid, but neither ordinary quality-rule semantics nor recognized parser evidence was established; reported without quality-rule authority (never scored, never a remediation instruction).',
      evidence: {
        origin: 'application-evidence',
        proposition: 'observation-occurred',
        trustBoundary: 'unknown',
        limitations: [
          'The diagnostic is reproduced from the provider output; its rule semantics are unrecognized or unresolved and it is never interpreted as an application defect.',
        ],
      },
      confirmation: 'observation',
    },
  };
}

/**
 * Probe the analyzer's own declared version in the analysis invocation
 * context. Only the EXACT observed output shape ("Haskell Dockerfile Linter
 * <version>") under a zero-exit conclusion establishes a declared version —
 * missing/contradictory observations and other shapes never count. This is a
 * DECLARED version, not independently verified executed identity.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeHadolintVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('hadolint', ['--version'], { cwd });
    const outcome = classifyProcessOutcome(capture.status, capture.signal);
    if (outcome.conclusion !== 'zero-exit') return null;
    const token = String(capture.stdout ?? '').trim();
    if (token.length > VERSION_OUTPUT_MAX) return null;
    const match = VERSION_OUTPUT_RE.exec(token);
    if (!match) return null;
    return match[1];
  } catch {
    return null;
  }
}

/**
 * Is this basename a Dockerfile (`Dockerfile` or `Dockerfile.<suffix>`)?
 * @param {string} base
 * @returns {boolean}
 */
function isDockerfileName(base) {
  return base === 'Dockerfile' || base.startsWith('Dockerfile.');
}

/**
 * Normalize an absolute path to a repo-relative one (legacy behavior: other
 * inputs are returned with leading separators stripped).
 * @param {string} location
 * @param {string} repoRoot
 * @returns {string}
 */
function repoRelativePath(location, repoRoot) {
  if (isAbsolute(location)) {
    return relative(repoRoot, location).replace(/^[/\\]+/, '');
  }
  return location.replace(/^[/\\]+/, '');
}

/**
 * B04 discovery: walk the accepted configured scope (targets + root-level
 * `Dockerfile*` candidates). Discovery failures are RECORDED, never
 * swallowed; relevant candidates never disappear without an explainable
 * disposition (F04). Symlink policy (F03, documented — legacy traversal
 * behavior preserved):
 *
 *  - DIRECTORY-ENTRY symlinks (root-level and nested) are SKIPPED as
 *    deliberate policy — counted and disclosed, never blockers, never
 *    followed;
 *  - DIRECT configured targets and candidate inspection use `statSync`,
 *    which FOLLOWS symlinks — a configured symlink target pointing at a
 *    regular Dockerfile is submitted under its own path (accepted legacy
 *    behavior, not altered);
 *  - candidates whose inspection fails or that are not regular files are
 *    recorded failures — never silently omitted.
 *
 * @param {string} repoRoot — absolute repository root.
 * @param {string[]} targets — absolute target paths (production contract).
 * @returns {HadolintTargetPlan}
 */
export function planHadolintTargets(repoRoot, targets) {
  /** @type {Map<string, HadolintCandidate>} */
  const candidates = new Map();
  /** @type {HadolintDiscoveryFailure[]} */
  const failures = [];
  let symlinkSkipped = 0;
  let deduplicatedCount = 0;

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;

  /** @param {string} abs — candidate absolute path. @param {'target' | 'root'} source */
  const inspectCandidate = (abs, source) => {
    const normalized = normalize(abs);
    if (candidates.has(normalized)) {
      deduplicatedCount += 1;
      return;
    }
    let stat;
    try {
      stat = statSync(normalized);
    } catch {
      // Unsuccessful inspection — a failure, never established absence.
      failures.push({ target: normalized, reason: 'not inspectable (filesystem inspection unsuccessful)' });
      return;
    }
    if (!stat.isFile()) {
      failures.push({ target: normalized, reason: 'not a regular file — excluded from submission' });
      return;
    }
    candidates.set(normalized, {
      abs: normalized,
      path: relative(root, normalized).replace(/^[/\\]+/, ''),
      source,
    });
  };

  // Target walk (B04): unreadable targets/directories are discovery failures.
  for (const target of targets) {
    let stat;
    try {
      stat = statSync(target);
    } catch {
      failures.push({ target, reason: 'target not inspectable (filesystem inspection unsuccessful)' });
      continue;
    }
    if (stat.isFile()) {
      if (isDockerfileName(target.split(/[\\/]/).pop() ?? '')) inspectCandidate(target, 'target');
      continue;
    }
    if (!stat.isDirectory()) {
      failures.push({ target, reason: 'target is not a regular file or directory' });
      continue;
    }
    /** @type {Array<{ abs: string; kind: 'dir' | 'file' }>} */
    const pending = [{ abs: target, kind: 'dir' }];
    while (pending.length > 0) {
      const current = /** @type {{ abs: string; kind: 'dir' | 'file' }} */ (pending.pop());
      if (current.kind === 'file') {
        const base = current.abs.split(/[\\/]/).pop() ?? '';
        if (isDockerfileName(base)) inspectCandidate(current.abs, 'target');
        continue;
      }
      let entries;
      try {
        entries = readdirSync(current.abs, { withFileTypes: true });
      } catch {
        failures.push({ target: current.abs, reason: 'directory not readable — subtree not traversed' });
        continue;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          symlinkSkipped += 1;
          continue;
        }
        const abs = join(current.abs, entry.name);
        if (entry.isDirectory()) {
          if (isDockerfileName(entry.name)) {
            // F04: a Dockerfile-named directory is a relevant non-regular
            // candidate — inspected and recorded as a failure, never
            // silently omitted; its subtree is still traversed.
            inspectCandidate(abs, 'target');
          }
          if (isIgnoredDir(entry.name)) continue;
          pending.push({ abs, kind: 'dir' });
        } else if (entry.isFile()) {
          const rel = relative(root, abs).replace(/^[/\\]+/, '');
          if (rel.startsWith(`..${sep}`) || rel === '..' || isAbsolute(rel)) continue; // outside repo — never submitted
          if (isIgnoredDir(rel)) continue;
          if (isDockerfileName(entry.name)) inspectCandidate(abs, 'target');
        } else if (isDockerfileName(entry.name)) {
          // F04: FIFOs, sockets, devices named Dockerfile — inspected and
          // recorded as failures, never silently omitted.
          const rel = relative(root, abs).replace(/^[/\\]+/, '');
          if (rel.startsWith(`..${sep}`) || rel === '..' || isAbsolute(rel)) continue;
          inspectCandidate(abs, 'target');
        }
      }
    }
  }

  // Root-level Dockerfile* candidates (preserved discovery behavior):
  // explicitly verified as REGULAR FILES (B04). A root-level name that is
  // not a regular file is a failure, not a policy exclusion.
  /** @type {Array<import('node:fs').Dirent>} */
  let rootEntries = [];
  try {
    rootEntries = readdirSync(root, { withFileTypes: true });
  } catch {
    failures.push({ target: root, reason: 'repository root not readable — root-level Dockerfiles not inspected' });
  }
  for (const entry of rootEntries) {
    if (!isDockerfileName(entry.name)) continue;
    if (entry.isSymbolicLink()) {
      symlinkSkipped += 1;
      continue;
    }
    inspectCandidate(join(root, entry.name), 'root');
  }

  /** @type {HadolintCandidate[]} */
  const submitted = [];
  for (const candidate of candidates.values()) {
    if (candidate.abs === root) {
      failures.push({ target: candidate.abs, reason: 'repository root itself is never a submitted file' });
      continue;
    }
    if (!candidate.abs.startsWith(rootBoundary)) {
      failures.push({ target: candidate.abs, reason: 'outside repository root — excluded from submission' });
      continue;
    }
    submitted.push(candidate);
  }
  submitted.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  return {
    candidates: [...candidates.values()],
    submitted,
    failures,
    deduplicatedCount,
    symlinkSkipped,
  };
}

/**
 * Legacy discovery contract (provider fixtures): repo-relative Dockerfile
 * paths under targets + repo root, deduplicated. Preserved for
 * compatibility; the production provider uses `planHadolintTargets`.
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {string[]} repo-relative paths (deduplicated).
 */
export function findDockerfiles(repoRoot, targets) {
  const plan = planHadolintTargets(repoRoot, targets);
  return plan.submitted.map((candidate) => candidate.path);
}

/**
 * Bounded disclosure of discovery/inspection failures (C03-b5): first few
 * failures with reasons, never unbounded paths.
 * @param {HadolintDiscoveryFailure[]} failures
 * @returns {string}
 */
function discoveryFailureNote(failures) {
  const shown = failures
    .slice(0, 3)
    .map((entry) => `${entry.target} (${entry.reason})`)
    .join('; ');
  const extra = failures.length > 3 ? `; +${failures.length - 3} more` : '';
  return `${failures.length} discovery/inspection failure(s): ${shown}${extra}`;
}

/**
 * Create the Hadolint provider over injectable runner seams (production uses
 * `runCommandCapture`; deterministic fixtures inject scripted runners).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createHadolintProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'hadolint',
    name: 'Hadolint (Dockerfile)',
    available: () => commandAvailable('hadolint'),
    applicable: () => true,
    async run(_config, ctx) {
      // One authoritative plan BEFORE invocation (B04): invocation arguments
      // and submission-membership accounting derive from the same plan.
      const plan = planHadolintTargets(ctx.repoRoot, ctx.targets);

      if (plan.submitted.length === 0) {
        // Non-execution decisions (B04/C01 rule 1): an established empty
        // applicable scope is `excluded-by-scope`; failed discovery with no
        // usable inputs is `partially-completed`. NEVER a bare findings
        // array, never an implied invocation (REG-006/REG-023, MT22a).
        /** @type {string[]} */
        const notes = [];
        if (plan.symlinkSkipped > 0) notes.push(`hadolint discovery: ${plan.symlinkSkipped} symlink entrie(s) skipped (policy)`);
        if (plan.failures.length > 0) {
          ctx.log('  partially-completed: discovery failed, no usable inputs — the analyzer did not execute');
          return {
            findings: [],
            status: 'partially-completed',
            reason: 'hadolint discovery produced no usable inputs and recorded failures — the analyzer did not execute',
            limitations: [discoveryFailureNote(plan.failures), ...notes],
            completeness: 'unknown',
            semanticContext: 'unknown',
            counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
          };
        }
        const reason = 'no Dockerfiles discovered in the submitted scope — the analyzer did not execute';
        ctx.log(`  excluded-by-scope: ${reason}`);
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason,
          limitations: notes.length > 0 ? notes : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null },
        };
      }

      ctx.log(`  ${plan.submitted.length} Dockerfile(s) — linting (cwd pinned to repository root)`);
      const capture = await attemptRunner(
        'hadolint',
        ['--format', 'json', ...plan.submitted.map((entry) => entry.abs)],
        // A07: cwd pinned to the repository root — `.hadolint.yaml` discovery
        // is cwd-dependent; this is the accepted intentional change.
        { cwd: ctx.repoRoot },
      );
      // C1 contract: raw observations pass through UNCHANGED.
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      // Analyzer-specific compatibility (after C1): only zero-exit and exit 1
      // belong to the accepted Hadolint outcome contract.
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);

      const analysis = analyzeHadolintOutput(capture.stdout ?? '', ctx.repoRoot, plan.submitted);
      // R2-F02: explicit narrowing. The shared contract makes counter access
      // on a non-enumerable population a compile-time error, so the
      // enumerable view is narrowed ONCE; the counter-dependent blockers,
      // completeness and limitations read it directly (no repeated
      // `?? 0`). An unavailable payload never enters those blocks and
      // discloses no counters — exactly as before; a measured-zero
      // population enters them and simply produces no entries (the
      // unavailable-vs-measured-zero distinction is preserved at the
      // `enumeration` level).
      const population = analysis.enumeration === 'enumerable' ? analysis : null;
      const version = await probeHadolintVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('hadolint');

      // C01 status precedence — first-applicable rule wins; blockers b1–b8.
      /** @type {string[]} */
      const blockers = [];
      if (!compatible) {
        // b1: incompatible or invalid process outcome.
        blockers.push(`hadolint invocation outcome: ${outcome.reason}`);
      } else if (analysis.enumeration !== 'enumerable') {
        // b2: unusable diagnostic payload — cause unestablished (B03:
        // NEVER an established input-file failure).
        blockers.push(`hadolint produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`);
      } else if (population !== null && population.entries === 0 && outcome.status === 1) {
        // b8: exit 1 with an empty array — valid payload, unexplained outcome.
        blockers.push('hadolint exited 1 with an empty diagnostic array — outcome unexplained');
      }
      // b3/b4: enumerated-population limitations (narrowed once above — the
      // extension counters exist ONLY on the enumerable variant).
      if (population !== null) {
        // b3: recognized parser diagnostics (proven parser failure).
        if (population.parserDiagnostics > 0) {
          blockers.push(`hadolint ${population.parserDiagnostics} recognized parser diagnostic(s) — the analyzer could not parse at least part of the submitted input`);
        }
        // b4: malformed output entries (evidence-processing limitation).
        if (population.malformed > 0) {
          blockers.push(`hadolint ${population.malformed} malformed diagnostic entrie(s) — excluded, never findings`);
        }
      }
      // b5: discovery or inspection failures anywhere in the intended scope —
      // a clean reported result never erases them.
      if (plan.failures.length > 0) {
        blockers.push(discoveryFailureNote(plan.failures));
      }
      if (population !== null) {
        // b6: unsupported diagnostic values (typed-unsupported identifier or
        // severity) — tooling population, never findings, never a fallback
        // (RC-1: one combined canonical tooling counter).
        if (population.tooling > 0) {
          blockers.push(`hadolint ${population.tooling} unsupported diagnostic value(s) (identifier or severity outside the supported sets) — excluded`);
        }
        // b7: unattributable diagnostic entries.
        if (population.unattributable > 0) {
          blockers.push(`hadolint ${population.unattributable} diagnostic entrie(s) could not be attributed to a submitted file — excluded`);
        }
      }

      // D02 completeness — describes the RETURNED diagnostic population.
      // Recognized parser diagnostics, malformed entries and unsupported
      // values positively establish an incomplete population (`partial`);
      // parser incompleteness always wins. Everything else is `unknown` —
      // `complete` is unreachable under the flat-array contract.
      /** @type {'complete' | 'partial' | 'unknown'} */
      let completeness = 'unknown';
      if (population !== null && (population.parserDiagnostics > 0 || population.malformed > 0 || population.tooling > 0)) {
        completeness = 'partial';
      }

      /** @type {string[]} */
      const limitations = [];
      if (population === null) {
        limitations.push(`hadolint produced no usable diagnostic payload (${analysis.reason}) — analysis extent unestablished`);
      } else {
        if (population.entries === 0 && outcome.conclusion === 'zero-exit') {
          // F01: the clean-outcome note requires the AUTHORITATIVE zero-exit
          // conclusion (valid status 0, no signal) AND a valid empty array —
          // unsupported exits, missing/malformed observations and signal
          // termination never produce clean-outcome language.
          limitations.push('hadolint clean reported outcome — per-file completion is not established under the flat-array contract');
        }
        if (population.parserDiagnostics > 0) {
          limitations.push(`hadolint ${population.parserDiagnostics} recognized parser diagnostic(s) — the analyzer could not parse at least part of the submitted input; applicability is unresolved`);
        }
        if (population.malformed > 0) {
          limitations.push(`hadolint ${population.malformed} malformed diagnostic entrie(s) — excluded, never findings`);
        }
        if (population.tooling > 0) {
          limitations.push(`hadolint ${population.tooling} unsupported diagnostic value(s) (identifier or severity outside the supported sets) — excluded`);
        }
        if (population.unsupported > 0) {
          limitations.push(`hadolint ${population.unsupported} diagnostic(s) with unrecognized or unresolved semantics — reported without quality-rule authority`);
        }
        if (population.unattributable > 0) {
          limitations.push(`hadolint ${population.unattributable} diagnostic entrie(s) could not be attributed to a submitted file — excluded`);
        }
        if (population.truncated > 0) {
          limitations.push(`hadolint ${population.truncated} diagnostic title(s) truncated to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
        }
        if (population.messagesBounded > 0) {
          limitations.push(`hadolint ${population.messagesBounded} diagnostic message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
        }
      }
      if (plan.failures.length > 0) {
        limitations.push(discoveryFailureNote(plan.failures));
      }
      if (plan.symlinkSkipped > 0) {
        limitations.push(`hadolint discovery: ${plan.symlinkSkipped} symlink entrie(s) skipped (policy)`);
      }
      if (plan.deduplicatedCount > 0) {
        limitations.push(`hadolint discovery: ${plan.deduplicatedCount} duplicate candidate(s) deduplicated`);
      }
      limitations.push('hadolint configuration discovery is cwd-dependent — invocation cwd pinned to the repository root');
      // F07: launcher resolution and version declaration are INDEPENDENT
      // evidence layers — both limitations are disclosed when both apply.
      if (launcher.path === null) {
        limitations.push('hadolint identity: launcher not resolved');
      }
      if (version === null) {
        limitations.push('hadolint identity: version declaration unavailable');
      }

      const findings = analysis.retained.map((item) => admissionToFinding(item, ctx.repoRoot));

      return {
        findings,
        status: blockers.length > 0 ? 'partially-completed' : undefined,
        // The blocker disclosures are the primary limitations for
        // non-completed outcomes; informational notes follow. Exact-duplicate
        // strings are collapsed — every distinct limitation is preserved.
        limitations: [...new Set([...blockers, ...limitations])],
        counts: {
          // B01: no per-file completion records exist under the flat-array
          // contract — eligibility and analyzed-file populations stay null.
          eligibleFiles: null,
          analyzedFiles: null,
          skippedFiles: null,
          executedRules: null,
        },
        completeness,
        semanticContext: 'unknown',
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
export const hadolintProvider = createHadolintProvider();

