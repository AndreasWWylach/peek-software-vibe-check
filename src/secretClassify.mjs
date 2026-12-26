// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Shared secret-value classification.
 *
 * Decides whether a flagged secret line should be SKIPPED (not reported)
 * because its value is public-by-design or intentionally inert:
 *
 *   - Firebase web `apiKey` (AIzaSy…) used with the Firebase Auth REST API.
 *   - reCAPTCHA / App Check SITE keys (6L…) labelled as such in source.
 *   - Placeholder secrets (`sk_test_placeholder`, `changeme`, …).
 *   - Character-set / alphabet constants (Crockford Base32, Base64, …).
 *
 * Used by gitleaks (the scoring secret engine) and trivy (its advisory
 * confirm), so the two agree on what is and isn't a real secret. The secret
 * VALUE is inspected only for a boolean decision and never copied out.
 */
import { readFileSync } from 'node:fs';

/**
 * Read one 1-based line from a file. Returns '' on any error.
 * @param {string} file — absolute path
 * @param {number} lineNumber — 1-based
 * @returns {string}
 */
export function readLine(file, lineNumber) {
  try {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    return lines[Math.max(0, lineNumber - 1)] ?? '';
  } catch {
    return '';
  }
}

/**
 * Whether the file drives the Firebase Auth REST API
 * (`identitytoolkit.googleapis.com`), whose `key` query parameter is the public
 * Firebase web apiKey by construction. Pilot/CLI scripts that exercise Identity
 * Toolkit directly carry the same key the browser bundle ships.
 * @param {string} file — absolute path
 * @returns {boolean}
 */
function fileUsesFirebaseAuthRest(file) {
  try {
    return readFileSync(file, 'utf8').includes('identitytoolkit.googleapis.com');
  } catch {
    return false;
  }
}

/**
 * Classify a leak by the VALUE on its flagged line as public-by-design. The
 * line text is discarded after the check — nothing sensitive is retained.
 * @param {string} lineText — the flagged source line (never stored)
 * @param {string} file — absolute path (for the Firebase Auth REST usage test)
 * @returns {boolean}
 */
export function isPublicByDesignValue(lineText, file) {
  // Firebase web apiKey (AIzaSy…) used with the Firebase Auth REST endpoint —
  // the `key` query param IS the public browser key, never a server credential.
  if (/AIzaSy[A-Za-z0-9_-]{20,}/.test(lineText) && fileUsesFirebaseAuthRest(file)) {
    return true;
  }
  // reCAPTCHA / App Check SITE key (6L…) labelled as such in source. The secret
  // counterpart is server-only and is never labelled "site".
  if (/6L[A-Za-z0-9_-]{30,}/.test(lineText) && /site[_ -]?key|app[_ -]?check/i.test(lineText)) {
    return true;
  }
  return false;
}

/**
 * Whether a flagged line carries an intentionally-inert value rather than a
 * real secret: a placeholder (`sk_test_placeholder`, `changeme`, …) or a
 * character-set / alphabet constant (Crockford Base32, Base64, …). Gitleaks'
 * generic-api-key rule fires on both, but neither is a defect.
 * @param {string} lineText — the flagged source line (never stored)
 * @returns {boolean}
 */
export function isInertSecret(lineText) {
  // Placeholder secret: the VALUE is a literal placeholder marker (no word
  // boundaries — `sk_test_placeholder` has an underscore before the marker).
  if (/placeholder|changeme|your[-_ ]?(key|secret|token)/i.test(lineText)) {
    return true;
  }
  // Alphabet constant: a named character set is not a credential.
  if (
    /alphabet|base32|base64|charset|char[-_ ]?set|alphanum/i.test(lineText) &&
    /['"`][A-Za-z0-9+/_-]{20,}['"`]/.test(lineText)
  ) {
    return true;
  }
  return false;
}

/**
 * Whether the flagged line carries a deterministic SYNTHETIC credential shape
 * (A3 classification): sequential hex, repeated characters, word-list
 * fixtures. These are reported as informational advisories — never scored,
 * never silently dropped — because a real credential could in principle
 * resemble one (PlatformKit post-triage).
 *
 * Only QUOTED literals are judged, and the shapes are deliberately
 * low-entropy: a genuine secret will not match them.
 * @param {string} lineText — the flagged source line (never stored)
 * @returns {boolean}
 */
export function isSyntheticCredential(lineText) {
  const candidates = [...lineText.matchAll(/['"]([A-Za-z0-9_.\/+=-]{6,})['"]/g)].map((match) => match[1] ?? '');
  if (candidates.length === 0) return false;
  return candidates.some((value) => {
    if (/(.)\1{7,}/.test(value)) return true; // aaaaaaaa
    if (/^(?:0123456789abcdef|abcdef0123456789|1234567890|fedcba9876543210|9876543210)+$/i.test(value)) return true; // sequential hex (forward/reverse)
    if (/^(?:foobar|foobarbaz|foobaz|barbaz|fizz|buzz|lorem|ipsum|dummy|fake|example|changeme|qwerty|asdfgh|zxcvbn)[0-9._-]*$/i.test(value)) return true; // word-list fixtures
    if (/^Zm9vYmFyYmF6/.test(value)) return true; // base64("foobarbaz") fixture marker
    if (/^(?:[a-z]{2,6}[-_]?)?test[-_]?(?:api)?[-_]?(?:key|secret|token|password|credential)[0-9._-]*$/i.test(value)) return true; // lsk_testapikey…
    if (/^(?:abcd){2,}$/i.test(value)) return true;
    if (/^(?:test|dev|local|staging|example|fake|dummy)[._-]?(?:key|secret|token|value|pass)$/i.test(value)) return true;
    return false;
  });
}

/**
 * Classify a flagged secret line into one of four dispositions.
 * @param {string} lineText — the flagged source line (never stored)
 * @param {string} file — absolute path (for the Firebase Auth REST usage test)
 * @returns {'public-by-design' | 'inert' | 'synthetic' | 'scored'}
 */
export function classifySecretValue(lineText, file) {
  if (isPublicByDesignValue(lineText, file)) return 'public-by-design';
  if (isInertSecret(lineText)) return 'inert';
  if (isSyntheticCredential(lineText)) return 'synthetic';
  return 'scored';
}

/**
 * Should this flagged secret line be skipped outright (public-by-design or
 * inert), rather than reported as a finding? Synthetic shapes are NOT skipped
 * — they are reported as informational advisories instead.
 * @param {string} lineText — the flagged source line (never stored)
 * @param {string} file — absolute path
 * @returns {boolean}
 */
export function shouldSkipSecret(lineText, file) {
  const classification = classifySecretValue(lineText, file);
  return classification === 'public-by-design' || classification === 'inert';
}
/**
 * Stage 3B (S3A-F01) — bounded contextual acquisition for gosec G101
 * observations in Go: whether the ADMITTED observation line opens a
 * parameterized UPDATE query constant declared with a sqlc-style annotation.
 *
 * The evidence contract is POSITIVELY RESTRICTED (S3B-F01 closure), never a
 * negative blacklist of SQL shapes:
 *
 *  - S3B-F02 complete acquisition: the declaration's closing backtick MUST
 *    be encountered within a hard acquisition bound — an unterminated
 *    declaration, a delimiter beyond the bound, incomplete source or an
 *    ambiguous declaration establishes nothing;
 *  - attribution: the admitted line itself must open the `const` declaration
 *    (`^\s*const NAME = \``), it must not sit inside a block comment or
 *    another raw string (bounded delimiter scan — Go raw strings cannot
 *    contain backticks), and the sqlc-style annotation
 *    (`-- name: … :exec`) must be on the declaration's own line;
 *  - the supported query grammar is a deliberately restricted subset —
 *    exactly ONE `UPDATE <table> SET <col> = $N (, <col> = $N)*
 *    (WHERE <col> = $N (AND <col> = $N)*)?` statement, case-insensitive,
 *    after stripping SQL `--` line comments;
 *  - NO quoted literal (`'…'` or `"…"`) may occur anywhere in the
 *    comment-stripped declaration body.
 *
 * INSERT/SELECT/expressions/concat/multiple statements and every other SQL
 * shape are NOT recognized — they preserve unresolved authority. The
 * annotation is NOT independently established generated provenance, and no
 * artifact role is assigned here (the assessment records the existing role
 * evidence or `unknown`).
 *
 * Raw source text is inspected only for this boolean decision and never
 * copied out. Reading forward to the closing backtick is value-content
 * acquisition, NOT coordinate inference: no precise source coordinates are
 * invented and no span is inferred from the persisted start line.
 *
 * @param {string} absFile — absolute Go source file.
 * @param {number} line — the ADMITTED observation line (1-based; for
 *   span-coordinate observations this is the admitted span start).
 * @returns {boolean}
 */
export function isSqlcGeneratedQueryConstant(absFile, line) {
  try {
    const lines = readFileSync(absFile, 'utf8').split(/\r?\n/);
    const decl = lines[Math.max(0, line - 1)] ?? '';
    // Attribution: the admitted line opens the const declaration itself.
    const open = /^\s*const\s+[A-Za-z_]\w*\s*=\s*`([^`]*)$/.exec(decl);
    if (!open) return false;
    // Restricted signature: :exec UPDATEs only (no wider sqlc family claim).
    if (!/--\s*name:\s*[A-Za-z_][\w.]*\s*:exec\b/.test(open[1] ?? '')) return false;
    // The declaration line must not sit inside a block comment or another
    // raw string (bounded delimiter scan over the preceding source).
    if (insideCommentOrRawString(lines, line - 2)) return false;
    // S3B-F02 complete acquisition: the closing backtick MUST be found
    // within the bound. Anything else establishes nothing.
    let body = open[1] ?? '';
    let closed = false;
    const limit = Math.min(lines.length, line + 40);
    for (let i = line; i < limit; i += 1) {
      const rest = lines[i] ?? '';
      const close = rest.indexOf('`');
      body += '\n' + (close === -1 ? rest : rest.slice(0, close));
      if (close !== -1) {
        closed = true;
        break;
      }
    }
    if (!closed) return false;
    // Positive restricted grammar over the comment-stripped body.
    const stripped = body
      .split('\n')
      .map((l) => l.replace(/--.*$/, ''))
      .join('\n');
    // No quoted literal may occur anywhere in the observed value.
    if (/'[^']*'|"[^"]*"/.test(stripped)) return false;
    return SQLC_UPDATE_EXEC_RE.test(stripped);
  } catch {
    return false;
  }
}

/**
 * The deliberately restricted positive query grammar (S3B-F01 closure):
 * exactly one UPDATE statement binding data only through positional
 * placeholders. Everything else is unsupported — unresolved authority.
 */
const SQLC_UPDATE_EXEC_RE =
  /^\s*UPDATE\s+[A-Za-z_][\w$.]*\s+SET\s+[A-Za-z_][\w$.]*\s*=\s*\$\d+(?:\s*,\s*[A-Za-z_][\w$.]*\s*=\s*\$\d+)*(?:\s+WHERE\s+[A-Za-z_][\w$.]*\s*=\s*\$\d+(?:\s+AND\s+[A-Za-z_][\w$.]*\s*=\s*\$\d+)*)?\s*$/i;

/**
 * Bounded delimiter scan over the source lines BEFORE the declaration line:
 * tracks block comments, raw strings (backticks — Go raw strings cannot
 * contain backticks, so toggling is exact) and double-quoted strings
 * (escaping honored). Returns whether the declaration line sits inside a
 * block comment or an unterminated raw/interpreted string.
 * @param {string[]} lines — all source lines.
 * @param {number} upToIndex — last 0-based line index to include.
 * @returns {boolean}
 */
function insideCommentOrRawString(lines, upToIndex) {
  let inBlock = false;
  let inRaw = false;
  let inDq = false;
  for (let i = 0; i <= upToIndex; i += 1) {
    const text = lines[i] ?? '';
    for (let j = 0; j < text.length; j += 1) {
      const ch = text[j];
      const next = text[j + 1];
      if (inBlock) {
        if (ch === '*' && next === '/') {
          inBlock = false;
          j += 1;
        }
        continue;
      }
      if (inRaw) {
        if (ch === '`') inRaw = false;
        continue;
      }
      if (inDq) {
        if (ch === '\\') {
          j += 1;
          continue;
        }
        if (ch === '"') inDq = false;
        continue;
      }
      if (ch === '/' && next === '/') break; // line comment — rest of line
      if (ch === '/' && next === '*') {
        inBlock = true;
        j += 1;
        continue;
      }
      if (ch === '`') inRaw = true;
      else if (ch === '"') inDq = true;
    }
  }
  return inBlock || inRaw || inDq;
}