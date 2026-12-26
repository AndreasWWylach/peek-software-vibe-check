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
 * sqlc-generated PARAMETERIZED query constant whose observed value is SQL
 * statement text.
 *
 * This is NOT a credential shape test and NOT a naming-convention inference.
 * It establishes the bounded SEMANTIC ROLE of the observed value from the
 * sqlc code-generation contract, with strict attribution:
 *
 *  - the admitted line itself must open a Go `const` declaration whose raw
 *    string starts with the sqlc signature (`-- name: …` with a recognized
 *    sqlc command annotation) — a nearby unrelated assignment or struct tag
 *    never establishes this observation's meaning;
 *  - the statement must bind data exclusively through `$N` placeholders
 *    (the query text is parameterized — the observed value is not a
 *    credential literal);
 *  - the declaration body must contain NO quoted literal assigned to a
 *    secret-named column or field (a credential literal embedded in or near
 *    the query keeps TD-016 authority).
 *
 * Bounded and conservative: reads only the admitted line and the declaration
 * it opens (hard-capped at 40 lines, ending at the closing backtick). Any
 * ambiguity, missing file or non-matching shape returns false — uncertainty
 * is preserved by the caller, never resolved here. The raw source text is
 * inspected only for this boolean decision and never copied out.
 *
 * Reading forward to the declaration's closing backtick is value-content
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
    // sqlc code-generation signature on the declaration's own line.
    if (!/--\s*name:\s*[A-Za-z_][\w.]*\s*:(?:exec|execrows|one|many|batchone|batchexec|copyfrom)\b/.test(open[1] ?? '')) {
      return false;
    }
    // Collect the declaration body (bounded; ends at the closing backtick).
    let body = open[1] ?? '';
    for (let i = line; i < Math.min(lines.length, line + 40); i += 1) {
      const rest = lines[i] ?? '';
      const close = rest.indexOf('`');
      body += '\n' + (close === -1 ? rest : rest.slice(0, close));
      if (close !== -1) break;
    }
    // Parameterized statement: all data flows through placeholders.
    if (!/\$\d+/.test(body)) return false;
    // Adversarial guard: a quoted literal assigned to a secret-named column
    // or field anywhere in the observed value keeps credential authority.
    if (/(secret|password|passwd|api[_-]?key|apikey|credential)[^'"`=:]*[:=]\s*['"][^'"]+['"]/i.test(body)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}