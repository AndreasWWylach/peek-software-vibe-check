// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Gitleaks provider — hardcoded-secret detection (TD-016).
 *
 * Gitleaks scans files for high-entropy secrets (API keys, tokens, credentials)
 * with far higher precision than a regex — entropy + allowlists. It is the
 * preferred tool for TD-016 over Semgrep's prefix regex (docs §7.4). Offline,
 * deterministic; the secret VALUE is never copied into a finding (the report
 * must not re-expose the secret it just found).
 *
 * WP1-C5-B2 execution-integrity adoption (empirical contract, gitleaks
 * 8.30.1, captures gl-01..05):
 * - Invocation per EXISTING target: `gitleaks detect --no-git --source
 *   <target> --report-format json --report-path -` (cwd repoRoot).
 * - Exit 1 is AMBIGUOUS: findings-bearing (JSON array on stdout) vs missing
 *   source (EMPTY stdout + `FTL stat` on stderr, capture gl-04). Payload
 *   recognition resolves it — empty stdout is a declared failure, never
 *   clean, never findings.
 * - Admission consumes RuleID / File / Description structurally; StartLine /
 *   StartColumn are OPTIONAL positional evidence — a missing/invalid
 *   coordinate never discards an otherwise valid observation (F01).
 *   Secret/Match/Fingerprint are never consumed or persisted (credential
 *   non-persistence, standing rule). The `file:rule:line` fingerprint is NOT
 *   established as a unique occurrence identity — no coordinate-equivalence
 *   adjudication, no occurrence merging (WP1-D unauthorized).
 * - Existing classification semantics are preserved verbatim at ADMISSION
 *   (B1-R05): ignored/vendored/env/non-code, Firebase web config,
 *   public-by-design / inert values → deliberate policy exclusions;
 *   synthetic shapes → informational advisories with the COMPLETE
 *   DEF-CHECKOV-01 assessment contract.
 * - C1 process-outcome classification gates evidence admission; per-target
 *   single-stream reconciliation (RC-2); RC-5 bounds apply to analyzer text
 *   admitted into titles/messages (disclosed, actual truncation).
 *
 * WP1-C5-B2 correctness closure (§3): RC-5 disclosure is computed per
 * ACTUAL persisted representation — scored branch `Hardcoded secret (<id>)`,
 * config-file branch `Committed secret in config (<id>)`, synthetic branch
 * the fixed advisory title (whose analyzer Description is never persisted,
 * so no message bound applies to it).
 */
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { commandAvailable, resolveBinary, runCommandCapture } from '../proc.mjs';
import { lookupTeardown } from '../catalog.mjs';
import { hasNonCodeExt, isEnvFile, isIgnoredDir, isSecretConfigFile, isVendoredPath } from '../ignore.mjs';
import { classifySecretValue, readLine } from '../secretClassify.mjs';
import { REPRESENTATION_BOUNDS, classifyProcessOutcome, reconcilePopulations } from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */
/** @typedef {import('../catalog.mjs').TeardownFact} TeardownFact */

/** The teardown this provider maps to (hardcoded API key / secret). */
const TEARDOWN_ID = 'TD-016';

/**
 * Whether a file is an unmistakable Firebase web SDK config, whose `apiKey` /
 * `appId` / site key are public by design (the real credential is the
 * project's security rules, not the key itself). Gitleaks flags these because
 * they look like API keys, but shipping them to the browser is correct.
 * @param {string} file — absolute path
 * @returns {boolean}
 */
function isFirebaseWebConfig(file) {
  try {
    const lower = readFileSync(file, 'utf8').toLowerCase();
    const has = (/** @type {string} */ needle) => lower.includes(needle.toLowerCase());
    // `authDomain` + `projectId` + an apiKey, inside a Firebase init/config
    // object, is the browser-SDK shape — never a server-side credential.
    // Case-insensitive so `DEFAULT_FIREBASE_CONFIG` / `FirebaseWebConfig` /
    // `firebaseConfig` spellings all match. The first three terms are already
    // Firebase-specific, so the 4th check needs only the `firebase` prefix.
    return has('authDomain') && has('projectId') && has('apiKey') && has('firebase');
  } catch {
    return false;
  }
}

/** Paths that clearly run server-side (never shipped to the browser). */
const SERVER_DIR_RE = /(^|\/)(server|backend|functions|api|config|environments|secrets|infra|deploy)\//;

/** Web-root prefixes whose contents ship to end users. */
const CLIENT_PATH_RE = /(^|\/)(public|frontend|client|www|static|assets|dist)\//;

/** Extensions that are client code (served to the browser). */
const CLIENT_EXTS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.html', '.htm', '.vue', '.svelte',
]);

/**
 * Is this repo-relative path client-exposed (shipped to the browser)? A secret
 * there is the TD-016 flaw — the key reaches end users.
 * @param {string} repoFile
 * @returns {boolean}
 */
function isClientExposed(repoFile) {
  const normalized = repoFile.replace(/\\/g, '/').toLowerCase();
  const dot = normalized.lastIndexOf('.');
  const ext = dot === -1 ? '' : normalized.slice(dot);
  if (SERVER_DIR_RE.test(normalized)) return false;
  return CLIENT_PATH_RE.test(normalized) || CLIENT_EXTS.has(ext);
}

/** Fallbacks when the vendored catalog does not yet carry TD-016. */
const DEFAULTS = {
  pillar: /** @type {Pillar} */ ('security'),
  severity: /** @type {Severity} */ ('critical'),
  fixSummary:
    'Establish whether the matched value is an actual credential. If confirmed, remove it from the exposed location, use an appropriate secret-management mechanism, and revoke or rotate the affected credential as necessary.',
};

/** Bounded declared-version token from `gitleaks version` ("8.30.1"). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?)$/;

/**
 * One admitted gitleaks leak (original evidence, already attributed; the
 * secret value is never present).
 * @typedef {Object} GitleaksAdmittedItem
 * @property {string} ruleId
 * @property {string} description
 * @property {string} file — repo-relative attributed path.
 * @property {string} absFile — the ORIGINAL absolute path (classification window evidence).
 * @property {number | null} line
 * @property {number | null} column — admitted match-start byte column (R01, WP1-D).
 * @property {'scored' | 'synthetic'} classification — post-classifier disposition.
 */

/**
 * One gitleaks `--report-format json` output population analysis for ONE
 * target.
 * @typedef {Object} GitleaksAnalysis
 * @property {'absent' | 'not-json' | 'non-array' | 'valid-array'} output
 * @property {string | null} reason
 * @property {number} entries — raw leak entries.
 * @property {number} malformed — structurally invalid leaks.
 * @property {number} unattributable — valid leaks outside the repository.
 * @property {number} outOfScope — repo-contained leaks outside the submitted target.
 * @property {number} excludedByPolicy — ignored/vendored/env/non-code/Firebase/public-by-design/inert leaks.
 * @property {number} truncated — titles bounded (RC-5).
 * @property {number} messagesBounded — advisory messages actually truncated (RC-5).
 * @property {GitleaksAdmittedItem[]} retained — scored + synthetic observations.
 * @property {boolean} partitionReconciled
 */

/**
 * Analyze one gitleaks `--report-format json` output population for ONE
 * target. Structural admission first; the existing classification semantics
 * run at ADMISSION (before reconciliation): deliberate policy exclusions are
 * partitioned, synthetic observations are retained as advisories, scored
 * observations are retained as findings candidates. The secret value is never
 * read from the payload and never persisted.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {string} target — the ACTUAL absolute invocation target.
 * @returns {GitleaksAnalysis}
 */
export function analyzeGitleaksOutput(stdout, repoRoot, target) {
  const text = String(stdout ?? '').trim();
  /** @type {GitleaksAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    entries: 0,
    malformed: 0,
    unattributable: 0,
    outOfScope: 0,
    excludedByPolicy: 0,
    truncated: 0,
    messagesBounded: 0,
    retained: [],
    partitionReconciled: false,
  };
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'gitleaks produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'gitleaks output is not JSON';
    return analysis;
  }
  if (!Array.isArray(parsed)) {
    analysis.output = 'non-array';
    analysis.reason = 'gitleaks output is not a JSON array';
    return analysis;
  }
  analysis.output = 'valid-array';

  const root = normalize(repoRoot);
  const rootBoundary = root.endsWith(sep) ? root : root + sep;
  const boundary = normalize(target);
  const targetPrefix = boundary.endsWith(sep) ? boundary : boundary + sep;

  for (const entry of parsed) {
    analysis.entries += 1;
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      analysis.malformed += 1;
      continue;
    }
    const leak = /** @type {Record<string, unknown>} */ (entry);
    // B1-F02: structural validity FIRST. Secret/Match/Fingerprint are never
    // consumed (credential non-persistence).
    if (typeof leak.RuleID !== 'string' || leak.RuleID.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    if (typeof leak.File !== 'string' || leak.File.length === 0) {
      analysis.malformed += 1;
      continue;
    }
    const lineRaw = leak.StartLine;
    // F01 (WP1-D final closure): coordinates are optional positional evidence,
    // never a validity gate. A missing/invalid line must NOT discard an
    // otherwise valid observation; the column is admitted only when it is
    // associated with a valid positive safe-integer line. No numeric coercion.
    const line =
      typeof lineRaw === 'number' && Number.isSafeInteger(lineRaw) && lineRaw > 0
        ? lineRaw
        : null;

    const description = typeof leak.Description === 'string' ? leak.Description : '';

    // R01/F01: admit the analyzer-reported match-start byte column as
    // positional evidence only, and only when its line is valid. It does NOT
    // establish a credential boundary or a verified Unicode character position
    // (captured multibyte caveat: an observed case-specific +1 deviation).
    // Malformed/missing coordinates stay null; an unavailable optional
    // coordinate never discards an otherwise valid observation.
    const columnRaw = leak.StartColumn;
    const column =
      line !== null &&
      typeof columnRaw === 'number' &&
      Number.isSafeInteger(columnRaw) &&
      columnRaw > 0
        ? columnRaw
        : null;

    // B1-F01 attribution: containment, then submission membership.
    const normalized = isAbsolute(leak.File) ? normalize(leak.File) : null;
    if (normalized === null || !(normalized === root || normalized.startsWith(rootBoundary))) {
      analysis.unattributable += 1;
      continue;
    }
    if (!(normalized === boundary || normalized.startsWith(targetPrefix))) {
      analysis.outOfScope += 1;
      continue;
    }
    const repoFile = relative(root, normalized).replace(/^[/\\]+/, '');

    // Existing classification semantics preserved verbatim, at ADMISSION.
    if (isIgnoredDir(repoFile) || isVendoredPath(repoFile) || isEnvFile(repoFile) || hasNonCodeExt(repoFile)) {
      analysis.excludedByPolicy += 1;
      continue;
    }
    if (isFirebaseWebConfig(normalized)) {
      analysis.excludedByPolicy += 1;
      continue;
    }
    // Transient file-line consumption by the existing classifier (never the
    // payload's Secret/Match fields; the value itself is never copied out).
    // A missing/invalid line yields no line text — the observation is still
    // classified and retained with null coordinates (F01).
    const flaggedLine = line === null ? '' : readLine(normalized, line);
    const secretClass = classifySecretValue(flaggedLine, normalized);
    if (secretClass === 'public-by-design' || secretClass === 'inert') {
      analysis.excludedByPolicy += 1;
      continue;
    }
    const classification = secretClass === 'synthetic' ? 'synthetic' : 'scored';

    // RC-5 disclosure corresponds to the ACTUAL persisted representation
    // (closure §3): the scored branch persists `Hardcoded secret (<id>)`,
    // the config-file branch persists `Committed secret in config (<id>)`,
    // and the synthetic branch persists the FIXED advisory title (its
    // analyzer Description is never persisted — no message bound applies).
    const titleLength =
      classification === 'synthetic'
        ? 'Synthetic / placeholder secret shape'.length
        : (isSecretConfigFile(repoFile) ? 'Committed secret in config ()'.length : 'Hardcoded secret ()'.length) + leak.RuleID.length;
    if (titleLength > REPRESENTATION_BOUNDS.title) analysis.truncated += 1;
    if (classification !== 'synthetic' && description.length > REPRESENTATION_BOUNDS.message) analysis.messagesBounded += 1;

    analysis.retained.push({
      ruleId: leak.RuleID,
      description,
      file: repoFile,
      absFile: normalized,
      line,
      column,
      classification,
    });
  }

  // C1 population equations (single enumerable stream): retained (scored +
  // synthetic) vs deliberate policy exclusions + attribution failures.
  const validApplication =
    analysis.retained.length + analysis.excludedByPolicy + analysis.unattributable + analysis.outOfScope;
  const stream = {
    admission: { raw: analysis.entries, validApplication, tooling: 0, malformed: analysis.malformed },
    retention: {
      validApplication,
      retained: analysis.retained.length,
      excluded: analysis.excludedByPolicy + analysis.unattributable + analysis.outOfScope,
    },
  };
  const reconciliation = reconcilePopulations([stream]);
  analysis.partitionReconciled = reconciliation.reconciled === true;
  return analysis;
}

/**
 * Probe the analyzer's own declared version. Only the exact observed shape
 * ("8.30.1") under a zero-exit conclusion establishes a declared version.
 * @param {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }>} probeRunner
 * @param {string} cwd
 * @returns {Promise<string | null>}
 */
async function probeGitleaksVersion(probeRunner, cwd) {
  try {
    const capture = await probeRunner('gitleaks', ['version'], { cwd });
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
 * Create the gitleaks provider over injectable runner seams.
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; probeRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; signal?: string | null }> }} [deps]
 * @returns {Provider}
 */
export function createGitleaksProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);
  const probeRunner = deps.probeRunner ?? attemptRunner;

  /** @type {Provider} */
  const provider = {
    id: 'gitleaks',
    name: 'Gitleaks (secrets)',
    available: () => commandAvailable('gitleaks'),
    // Gitleaks scans every file, not just one language — gate on `available`.
    applicable: () => true,
    async run(_config, ctx) {
      const configured = ctx.targets;
      const existing = configured.filter((target) => existsSync(target));
      const missing = configured.length - existing.length;
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };

      if (existing.length === 0) {
        ctx.log('  no existing targets — the analyzer did not execute');
        return {
          findings: [],
          status: missing > 0 ? 'failed' : 'excluded-by-scope',
          reason:
            missing > 0
              ? 'gitleaks configured targets do not exist — the analyzer did not execute'
              : 'no gitleaks targets — the analyzer did not execute',
          limitations: missing > 0 ? [`gitleaks ${missing} configured target(s) do not exist — not submitted`] : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      const fact = await lookupTeardown(TEARDOWN_ID);
      /** @type {GitleaksAdmittedItem[]} */
      const admitted = [];
      /** @type {string[]} */
      const targetFailures = [];
      let malformedTotal = 0;
      let unattributableTotal = 0;
      let outOfScopeTotal = 0;
      let excludedTotal = 0;
      let truncatedTotal = 0;
      let messagesBoundedTotal = 0;
      let cleanTargets = 0;
      let partitionsReconciled = true;

      for (const target of existing) {
        const capture = await attemptRunner(
          'gitleaks',
          ['detect', '--no-git', '--source', target, '--report-format', 'json', '--report-path', '-'],
          { cwd: ctx.repoRoot },
        );
        const outcome = classifyProcessOutcome(capture.status, capture.signal);
        // Exit 1 is AMBIGUOUS (findings vs source failure) — compatibility is
        // exit 0 or exit 1; the PAYLOAD resolves the ambiguity.
        const compatible =
          outcome.conclusion === 'zero-exit' ||
          (outcome.conclusion === 'non-zero-exit' && outcome.status === 1);
        if (!compatible) {
          targetFailures.push(`${target} — ${outcome.reason}`);
          continue;
        }
        const analysis = analyzeGitleaksOutput(capture.stdout ?? '', ctx.repoRoot, target);
        if (analysis.output !== 'valid-array') {
          // EMPTY stdout (missing source, capture gl-04) is a declared
          // failure — never clean, never findings (B1-D01 discipline).
          targetFailures.push(`${target} — ${analysis.reason}`);
          continue;
        }
        if (!analysis.partitionReconciled) partitionsReconciled = false;
        malformedTotal += analysis.malformed;
        unattributableTotal += analysis.unattributable;
        outOfScopeTotal += analysis.outOfScope;
        excludedTotal += analysis.excludedByPolicy;
        truncatedTotal += analysis.truncated;
        messagesBoundedTotal += analysis.messagesBounded;
        if (analysis.entries === 0 && analysis.malformed === 0 && analysis.unattributable === 0 && analysis.outOfScope === 0) {
          cleanTargets += 1;
        }
        admitted.push(...analysis.retained);
      }

      const version = await probeGitleaksVersion(probeRunner, ctx.repoRoot);
      const launcher = resolveBinary('gitleaks');

      /** @type {string[]} */
      const blockers = [];
      if (targetFailures.length > 0) {
        blockers.push(`gitleaks ${targetFailures.length} target invocation(s) failed: ${targetFailures.slice(0, 3).join('; ')}${targetFailures.length > 3 ? `; +${targetFailures.length - 3} more` : ''}`);
      }
      if (malformedTotal > 0) {
        blockers.push(`gitleaks ${malformedTotal} malformed leak entrie(s) — excluded, never findings`);
      }
      if (unattributableTotal > 0) {
        blockers.push(`gitleaks ${unattributableTotal} leak entrie(s) could not be attributed to the repository — excluded`);
      }
      if (outOfScopeTotal > 0) {
        blockers.push(`gitleaks ${outOfScopeTotal} leak entrie(s) outside the submitted targets — excluded (B1-F01 membership)`);
      }
      if (!partitionsReconciled) {
        blockers.push('gitleaks leak populations do not reconcile — accounting unestablished');
      }

      /** @type {string[]} */
      const limitations = [...blockers];
      if (excludedTotal > 0) {
        limitations.push(`gitleaks ${excludedTotal} leak entrie(s) excluded by policy (ignored/vendored/env/non-code/Firebase public-by-design/inert)`);
      }
      if (truncatedTotal > 0) {
        limitations.push(`gitleaks ${truncatedTotal} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
      }
      if (messagesBoundedTotal > 0) {
        limitations.push(`gitleaks ${messagesBoundedTotal} finding message(s) bounded to ${REPRESENTATION_BOUNDS.message} chars for safe storage`);
      }
      if (missing > 0) {
        limitations.push(`gitleaks ${missing} configured target(s) do not exist — not submitted`);
      }
      if (launcher.path === null) {
        limitations.push('gitleaks identity: launcher not resolved');
      }
      if (version === null) {
        limitations.push('gitleaks identity: version declaration unavailable');
      }

      /** @type {Finding[]} */
      const findings = [];
      let publicSkipped = 0;
      let syntheticCount = 0;
      for (const item of admitted) {
        if (item.classification === 'synthetic') {
          syntheticCount += 1;
          findings.push(syntheticFinding(item, ctx.repoRoot));
        } else {
          findings.push(toFinding(item, ctx.repoRoot, fact));
        }
      }
      void publicSkipped; // preserved disclosure surface (policy exclusions are counted in limitations now)
      if (syntheticCount > 0) {
        ctx.log(`  gitleaks: ${syntheticCount} synthetic/placeholder secret shape(s) reported as informational`);
      }

      // MC01/B2: partial completion requires usable analysis evidence —
      // retained observations OR a genuinely clean target outcome.
      const usableEvidence = findings.length > 0 || cleanTargets > 0;
      return {
        findings,
        status: blockers.length > 0 ? (usableEvidence ? 'partially-completed' : 'failed') : undefined,
        reason: blockers.length > 0 && !usableEvidence ? `gitleaks produced no usable analysis evidence: ${blockers[0]}` : undefined,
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
export const gitleaksProvider = createGitleaksProvider();

/**
 * Parse `gitleaks detect --report-format json` output — WITHOUT the secret.
 * @param {string} stdout
 * @returns {Array<{ ruleId: string; description: string; file: string; line: number }>}
 */
export function parseGitleaksJson(stdout) {
  const parsed = JSON.parse(stdout);
  const leaks = Array.isArray(parsed) ? parsed : [];
  return leaks.map((entry) => ({
    // Deliberately ignore `Secret` and `Match` — findings must never carry the
    // secret value (the report is written to disk and shared).
    ruleId: String(entry?.RuleID ?? ''),
    description: String(entry?.Description ?? ''),
    file: String(entry?.File ?? ''),
    line: Number(entry?.StartLine ?? 0),
  }));
}

/**
 * Build a finding from a parsed leak (no secret value). RC-5 bounds apply to
 * the analyzer-derived title/message (disclosed; the admission counters use
 * the same inputs).
 * @param {{ ruleId: string; description: string; file: string; line: number | null; column: number | null }} leak
 * @param {string} repoRoot
 * @param {TeardownFact | undefined} fact — catalog facts, when vendored.
 * @returns {Finding}
 */
function toFinding(leak, repoRoot, fact) {
  const repoFile = repoRelative(leak.file, repoRoot);
  const line = leak.line !== null && leak.line > 0 ? leak.line : null;
  const ruleId = leak.ruleId || 'unknown';
  // R01 (WP1-D): the admitted byte column is positional occurrence evidence
  // only (see admission).
  const column = leak.column;

  // A secret in a conventional config file (parameters.yaml / database.yaml /
  // config/) is the framework's documented placement — flag it as an advisory,
  // never score it as a code defect.
  if (isSecretConfigFile(repoFile)) {
    const title = `Committed secret in config (${ruleId})`;
    const message = leak.description || null;
    return {
      id: `gitleaks:${repoFile}:${line ?? 0}:${ruleId}`,
      kind: 'hygiene',
      file: repoFile,
      line,
      column,
      severity: 'low',
      pillar: 'security',
      teardownId: null,
      advisory: true,
      title: title.length > REPRESENTATION_BOUNDS.title ? title.slice(0, REPRESENTATION_BOUNDS.title) : title,
      message: message !== null && message.length > REPRESENTATION_BOUNDS.message ? message.slice(0, REPRESENTATION_BOUNDS.message) : message,
      fixSummary:
        'Conventional secret placement — ensure the repo stays private (or gitignore this file) and rotate the value if the repo was ever public.',
      source: { provider: 'gitleaks', ruleId: leak.ruleId },
      dependency: null,
    };
  }

  const clientExposed = isClientExposed(repoFile);
  const title = `Hardcoded secret (${ruleId})`;
  const message = leak.description || null;
  return {
    id: `gitleaks:${repoFile}:${line ?? 0}:${ruleId}`,
    kind: 'teardown',
    file: repoFile,
    line,
    column,
    severity: clientExposed ? fact?.severity ?? DEFAULTS.severity : 'high',
    pillar: fact?.pillar ?? DEFAULTS.pillar,
    teardownId: TEARDOWN_ID,
    title: title.length > REPRESENTATION_BOUNDS.title ? title.slice(0, REPRESENTATION_BOUNDS.title) : title,
    message: message !== null && message.length > REPRESENTATION_BOUNDS.message ? message.slice(0, REPRESENTATION_BOUNDS.message) : message,
    fixSummary: clientExposed
      ? fact?.fixSummary ?? DEFAULTS.fixSummary
      : 'Establish whether the matched value is an actual credential. If confirmed, remove it from the exposed location, use an appropriate secret-management mechanism, and revoke or rotate the affected credential as necessary — it is committed to git history.',
    source: { provider: 'gitleaks', ruleId: leak.ruleId },
    dependency: null,
  };
}

/**
 * An informational finding for a deterministic synthetic credential shape
 * (A3): reported for transparency with a recorded rationale — never scored,
 * never silently dropped. The secret value itself is never copied out.
 * @param {{ ruleId: string; description: string; file: string; line: number | null; column: number | null }} leak
 * @param {string} repoRoot
 * @returns {Finding}
 */
function syntheticFinding(leak, repoRoot) {
  const repoFile = repoRelative(leak.file, repoRoot);
  const line = leak.line !== null && leak.line > 0 ? leak.line : null;
  return {
    id: `gitleaks:${repoFile}:${line ?? 0}:${leak.ruleId}:synthetic`,
    kind: 'hygiene',
    file: repoFile,
    line,
    column: leak.column,
    severity: 'low',
    pillar: 'security',
    teardownId: null,
    advisory: true,
    title: 'Synthetic / placeholder secret shape',
    message: 'gitleaks flagged a credential-shaped value that matches a known synthetic/placeholder shape (deterministic fixture data). Reported for transparency, not scored — confirm it is not a real credential before ignoring.',
    fixSummary: 'Confirm the value is test fixture data; if it is a real credential, rotate it immediately.',
    source: { provider: 'gitleaks', ruleId: leak.ruleId },
    dependency: null,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'unknown',
      rationale: 'Deterministic synthetic credential shape (A3 secret classification) — reported, not scored.',
      // DEF-CHECKOV-01 (assessment schema contract violation): `evidence` and
      // `confirmation` are required by peek-report.v2.schema.json. The
      // observation-level confirmation records occurrence only — no defect
      // claim, no promotion, no action prescribed.
      evidence: {
        origin: 'application-evidence',
        proposition: 'observation-occurred',
        trustBoundary: 'unknown',
        limitations: [
          "The reported value matches a known synthetic/placeholder credential shape under the engine's deterministic classifier — the classifier does not verify provenance; confirm the value is not a real credential before ignoring it.",
          'The observation is reproduced from the provider output and is never interpreted as an application defect.',
        ],
      },
      confirmation: 'observation',
    },
  };
}

/**
 * Normalize a gitleaks `File` path to a repo-relative path (handles absolute sources).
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
