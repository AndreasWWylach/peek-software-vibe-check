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
 * Caveat (verified against gosec 2.30.0): the SQL rules (G201/G202/G701) are
 * **taint-driven** — they only fire when the input traces back to a real source
 * (`os.Args`, `http.Request`, …), so a bare function parameter is *not* flagged.
 * G101 hardcoded-credential detection is name-pattern based and misses some
 * secrets — gitleaks/trivy cover TD-016 on Go in that case.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { commandAvailable, runCommandCapture } from '../proc.mjs';
import { enrichTeardowns } from '../catalog.mjs';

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
 * A quoted literal assigned to a secret-named field on the same line — the
 * only G101 shape treated as a real hardcoded credential (TD-016). OAuth
 * client IDs, middleware-name constants and field assignments from settings
 * (`ClientSecret: o.clientSecret`) stay advisory.
 *
 * `[:=]{1,2}` covers all three Go assignment shapes: `x := "…"` (short
 * declaration), `Field: "…"` (struct literal) and `x = "…"` (var/assignment).
 * The Track B baseline caught the `:=` gap: canonical Go secrets were demoted
 * to advisory.
 */
const HARDCODED_SECRET_LINE_RE =
  /(secret|password|passwd|api[_-]?key|apikey|credential)[^=:]*[:=]{1,2}[^=]*"[^"]/i;

/** @type {Provider} */
export const gosecProvider = {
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
    // gosec needs a Go module to analyze (`./...` resolves from the module
    // root). Run from the repo root — Go modules in subdirs are not yet
    // supported (documented limitation).
    if (!existsSync(join(ctx.repoRoot, 'go.mod')) && !existsSync(join(ctx.repoRoot, 'go.sum'))) {
      ctx.log('  no go.mod/go.sum at repo root — skipping');
      return [];
    }
    const { stdout } = await runCommandCapture('gosec', ['-fmt', 'json', '-quiet', './...'], { cwd: ctx.repoRoot });
    const enriched = await enrichTeardowns(parseGosecJson(stdout, ctx.repoRoot));
    // A5: gosec reports the number of analyzed files in its own Stats block.
    let analyzedFiles = /** @type {number | null} */ (null);
    try {
      const stats = /** @type {{ Stats?: { files?: number } }} */ (JSON.parse(stdout));
      analyzedFiles = typeof stats.Stats?.files === 'number' ? stats.Stats.files : null;
    } catch {
      analyzedFiles = null;
    }
    return /** @type {any} */ ({ findings: enriched, counts: { analyzedFiles } });
  },
};

/**
 * Parse `gosec -fmt json` into findings.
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
  return issues.map((issue) => toFinding(issue, repoRoot));
}

/**
 * Convert one gosec issue into a finding.
 * @param {Record<string, any>} issue
 * @param {string} repoRoot
 * @returns {Finding}
 */
function toFinding(issue, repoRoot) {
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
 * Decide whether a G101 "potential hardcoded credentials" issue is a real
 * hardcoded secret. gosec points at the composite-literal opening line, so a
 * small window around the reported line is scanned for a quoted literal
 * assigned to a secret-named field.
 * @param {Record<string, any>} issue
 * @param {string} repoRoot
 * @returns {string | null} TD-016 when the window shows a hardcoded secret.
 */
function g101Teardown(issue, repoRoot) {
  const absolutePath = String(issue.file ?? '');
  const line = Number.parseInt(String(issue.line ?? ''), 10);
  if (!absolutePath || !Number.isFinite(line)) return null;
  let text = '';
  try {
    text = readFileSync(absolutePath, 'utf8');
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
