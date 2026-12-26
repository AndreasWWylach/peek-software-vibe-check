// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3B — bounded credential contextual discrimination for
 * gosec G101 observations (S3A-F01: syntactic shape is not semantic proof).
 *
 * B01: the seven Stage 2E observation families as specimen-independent
 * fixtures — each family establishes whether available evidence supports
 * non-defect authority or requires unresolved authority, with the exact
 * reason recorded. NOT a mandatory nine-demotion target.
 *
 * B02: adversarial controls — typed credential vs category, weak credential,
 * var-name reference vs direct literal, generated code, test code, literal
 * in/near query, unrelated nearby assignments, misleading comments,
 * incomplete context. Uncertain controls stay unresolved, never suppressed.
 *
 * B03: downstream authority — non-defect ⇒ persisted proposition + rationale,
 * no-action mode, zero score/readiness contribution; unresolved ⇒ preserved
 * investigation authority and existing score/readiness behavior.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { applySourceContext, assessFindings, authorityOf } from '../src/assessment.mjs';
import { selectScoredCodeFindings } from '../src/run.mjs';
import { computeScores } from '../src/scoring.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';
import { isSqlcGeneratedQueryConstant } from '../src/secretClassify.mjs';

/**
 * Write one Go fixture file and return { root, file } where `file` is the
 * repo-relative path and `lineOf(marker)` is the 1-based line of a marker.
 * @param {string} name — repo-relative file name.
 * @param {string} content
 * @returns {{ root: string; file: string; lineOf: (marker: string) => number }}
 */
function fixture(name, content) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s3b-'));
  const abs = join(root, name);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, 'utf8');
  return {
    root,
    file: name,
    lineOf: (marker) => content.split('\n').findIndex((line) => line.includes(marker)) + 1,
  };
}

/**
 * A normalized gosec G101 → TD-016 finding (post-enrichment shape).
 * @param {string} file — repo-relative path.
 * @param {number} line
 * @returns {import('../src/types.mjs').Finding}
 */
function g101(file, line) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: `gosec:G101:${file}:${line}`,
    kind: 'teardown',
    file,
    line,
    column: null,
    severity: 'critical',
    pillar: 'security',
    teardownId: 'TD-016',
    title: 'Potential hardcoded credentials',
    message: null,
    fixSummary: 'Move the secret to a server-side environment variable or secret store and rotate it.',
    source: { provider: 'gosec', ruleId: 'G101' },
    dependency: null,
    advisory: false,
  });
}

/** Run the real assessment path for one finding.
 * @param {import('../src/types.mjs').Finding} finding
 * @param {string} root
 */
function assess(finding, root) {
  applySourceContext(finding, root);
  assessFindings([finding]);
  return finding;
}

const SQLC_QUERY = `package repo

const updateUserPassword = \`-- name: UpdateUserPassword :exec
UPDATE users SET password_hash = $2 WHERE id = $1
\`
`;

// ---------------------------------------------------------------------------
// B01 — historical observation families (exact reasons, not forced demotions)
// ---------------------------------------------------------------------------

test('S3B-B01-1: middleware context key — unresolved (no attributable semantic evidence)', () => {
  const f = fixture('auth.go', 'package auth\n\nconst ctxPasswordKey = "ctx.password"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('ctxPasswordKey')), f.root);
    assert.equal(finding.teardownId, 'TD-016');
    assert.equal(authorityOf(finding), 'unresolved', 'naming/shape does not establish non-credential');
    assert.equal(finding.assessment?.mode, 'investigate');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-2: sqlc-generated parameterized SQL query — non-defect (value role established)', () => {
  const f = fixture('password_resets.sql.go', SQLC_QUERY);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(authorityOf(finding), 'non-defect', 'the observed value is SQL statement text, not a credential');
    assert.equal(finding.assessment?.mode, 'none');
    assert.equal(finding.assessment?.evidence?.proposition, 'non-credential-constant');
    assert.match(finding.assessment?.rationale ?? '', /parameterized UPDATE statement declared with a sqlc-style annotation/);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-3: typed authentication category — unresolved (typed constants are not semantic proof)', () => {
  const f = fixture('auth.go', 'package auth\n\ntype AuthKind string\n\nconst (\n\tKindAnyCredential AuthKind = "any_credential"\n)\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('KindAnyCredential')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'S3A-F01: a typed constant does not independently establish non-credential');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-4: generated reference identifiers — unresolved', () => {
  const f = fixture('references_generated.go', 'package screen\n\nconst AnchorRef = "app/user/account/set-password#field.password"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('AnchorRef')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'reference-identifier shape does not establish the value role');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-5: mail-type identifier — unresolved', () => {
  const f = fixture('contracts.go', 'package contracts\n\nconst MailSetPassword = "auth.set_password"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('MailSetPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-6: environment-variable reference in a struct literal — unresolved', () => {
  const f = fixture('conformance.go', 'package tenanttest\n\nfunc people() OIDCSettings {\n\treturn OIDCSettings{\n\t\tSecretRef: "ACME_OIDC_SECRET",\n\t}\n}\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('return OIDCSettings')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'an env-var-shaped string is not independent semantic proof');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B01-7: token-category enum — unresolved', () => {
  const f = fixture('tokens.go', 'package models\n\ntype TokenType string\n\nconst (\n\tTokenTypePasswordReset TokenType = "password_reset"\n)\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('TokenTypePasswordReset')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// B02 — adversarial controls
// ---------------------------------------------------------------------------

test('S3B-B02-1: a typed hardcoded credential is never demoted (typed-ness is not protection)', () => {
  const f = fixture('config.go', 'package config\n\ntype Secret string\n\nconst (\n\tDBPassword Secret = "xK9!mQ2#vL7$pW4z"\n)\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('DBPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'a typed hardcoded credential keeps investigation authority');
    assert.equal(finding.assessment?.mode, 'investigate');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-2: a genuine weak credential (low-entropy literal) is never demoted', () => {
  const f = fixture('main.go', 'package main\n\nconst apiKey = "password"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('apiKey')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'S1B-F01 lexical demotion stays removed');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-3: a variable-name reference vs a literal used directly — neither demotes', () => {
  const f = fixture('settings.go', 'package settings\n\nvar Cfg = Settings{SecretRef: "ACME_OIDC_SECRET"}\nvar Bad = Settings{Password: "ACME_OIDC_SECRET"}\n');
  try {
    const byName = assess(g101(f.file, f.lineOf('SecretRef')), f.root);
    const directly = assess(g101(f.file, f.lineOf('Bad')), f.root);
    assert.equal(authorityOf(byName), 'unresolved');
    assert.equal(authorityOf(directly), 'unresolved', 'a literal used directly as a credential never demotes');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-4: a credential embedded in generated code is never demoted', () => {
  const f = fixture('references_generated.go', 'package screen\n\nconst GeneratedPassword = "S3cret-V4lue!"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('GeneratedPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'no blanket generated-code demotion');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-5: a credential in test code is never demoted', () => {
  const f = fixture('config_test.go', 'package config\n\nconst testPassword = "rEal-S3cret"\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('testPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'no blanket test-artifact demotion');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-6: a credential literal inside a query keeps TD-016 authority (guard)', () => {
  const content = 'package repo\n\nconst seedAdmin = `-- name: SeedAdmin :exec\nUPDATE users SET password = \'secret123\' WHERE id = $1\n`\n';
  const f = fixture('seed.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const seedAdmin')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'a literal on a secret-named column inside the query never demotes');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-7: an unrelated nearby credential-shaped assignment neither blocks nor causes demotion', () => {
  const content = 'package repo\n\n' + SQLC_QUERY + '\nconst otherThing = "s3cret-value"\n';
  const f = fixture('query.sql.go', content);
  try {
    const observed = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(authorityOf(observed), 'non-defect', 'the observed value is established by ITS OWN declaration');
    const other = assess(g101(f.file, f.lineOf('const otherThing')), f.root);
    assert.equal(authorityOf(other), 'unresolved', 'the nearby unrelated assignment establishes nothing for other observations');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-8: the Stage 2E vergo shape — an unrelated json struct tag never blocks demotion of the observed query constant', () => {
  const content = SQLC_QUERY + '\ntype UpdateUserPasswordParams struct {\n\tID           string `json:"id"`\n\tPasswordHash string `json:"password_hash"`\n}\n';
  const f = fixture('password_resets.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(authorityOf(finding), 'non-defect', 'the nearby struct tag belongs to a different declaration — the observed query value is still established');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-9: misleading comments are never evidence (neither cause nor block)', () => {
  const decoy = 'package repo\n\n// -- name: NotSqlc :exec\nconst someName = "not-a-query"\n';
  const f1 = fixture('decoy.go', decoy);
  try {
    const finding = assess(g101(f1.file, f1.lineOf('const someName')), f1.root);
    assert.equal(authorityOf(finding), 'unresolved', 'a comment cannot make a non-query constant a sqlc declaration');
  } finally {
    rmSync(f1.root, { recursive: true, force: true });
  }
  const withComment = 'package repo\n\n// definitely not a secret\n' + SQLC_QUERY;
  const f2 = fixture('real.go', withComment);
  try {
    const finding = assess(g101(f2.file, f2.lineOf('const updateUserPassword')), f2.root);
    assert.equal(authorityOf(finding), 'non-defect', 'comments cannot block the established role either');
  } finally {
    rmSync(f2.root, { recursive: true, force: true });
  }
});

test('S3B-B02-10: incomplete source context preserves unresolved authority', () => {
  const f = fixture('present.go', SQLC_QUERY);
  try {
    const missingFile = assess(g101('absent.go', 3), f.root);
    assert.equal(authorityOf(missingFile), 'unresolved', 'a missing file never establishes anything');
    const outOfRange = assess(g101(f.file, 9999), f.root);
    assert.equal(authorityOf(outOfRange), 'unresolved', 'an out-of-range line never establishes anything');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B02-11: a sqlc query whose data is not placeholder-bound never demotes', () => {
  const content = 'package repo\n\nconst rawQuery = `-- name: RawQuery :exec\nSELECT * FROM users\n`\n';
  const f = fixture('raw.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const rawQuery')), f.root);
    assert.equal(authorityOf(finding), 'unresolved', 'no $N placeholders — the parameterized role is not established');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// B03 — existing downstream authority
// ---------------------------------------------------------------------------

test('S3B-B03-1: evidence-supported non-defect ⇒ persisted proposition, no action, zero score, zero readiness', () => {
  const f = fixture('password_resets.sql.go', SQLC_QUERY);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(finding.assessment?.evidence?.proposition, 'non-credential-constant');
    assert.match(finding.assessment?.rationale ?? '', /non-credential-constant/);
    assert.equal(finding.assessment?.mode, 'none');
    assert.deepEqual(selectScoredCodeFindings([finding]), [], 'no score contribution');
    const scores = computeScores(selectScoredCodeFindings([finding]));
    assert.equal(scores.total, 0, 'non-defect never contributes score (scoring consumes the selected population)');
    const readiness = countCodeReadiness([finding]);
    assert.equal(readiness.criticalUnresolved, 0);
    assert.equal(readiness.criticalDefects, 0);
    const roundTrip = JSON.parse(JSON.stringify({ assessment: finding.assessment }));
    assert.equal(roundTrip.assessment.evidence.proposition, 'non-credential-constant', 'proposition persists through serialization');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-B03-2: unresolved controls preserve investigation authority, score and readiness behavior', () => {
  const f = fixture('config.go', 'package config\n\ntype Secret string\n\nconst (\n\tDBPassword Secret = "xK9!mQ2#vL7$pW4z"\n)\n');
  try {
    const finding = assess(g101(f.file, f.lineOf('DBPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
    assert.equal(finding.assessment?.mode, 'investigate');
    assert.deepEqual(selectScoredCodeFindings([finding]), [finding], 'unresolved stays score-eligible');
    assert.equal(computeScores([finding]).total, 20, 'critical unresolved observation keeps its score');
    const readiness = countCodeReadiness([finding]);
    assert.equal(readiness.criticalUnresolved, 1, 'readiness investigation condition preserved');
    assert.equal(readiness.criticalDefects, 0, 'never a verified defect');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S3B-F01/F02 closure — principal counterexamples and acquisition controls
// ---------------------------------------------------------------------------

/** Recognizer-only outcome (acquisition contract) without downstream noise.
 * @param {string} content
 * @param {string} marker
 */
function recognizes(content, marker) {
  const f = fixture('q.sql.go', content);
  try {
    return isSqlcGeneratedQueryConstant(join(f.root, f.file), f.lineOf(marker));
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
}

test('S3B-F01-A: principal Control A — intended parameterized UPDATE is recognized', () => {
  const content = 'package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users SET password_hash = $2 WHERE id = $1\n`\n';
  const f = fixture('q.sql.go', content);
  try {
    assert.equal(isSqlcGeneratedQueryConstant(join(f.root, f.file), f.lineOf('const updatePassword')), true);
    const finding = assess(g101(f.file, f.lineOf('const updatePassword')), f.root);
    assert.equal(authorityOf(finding), 'non-defect');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F01-B: principal Control B — positional INSERT containing a credential literal is rejected', () => {
  const content = "package repo\n\nconst insertPassword = `-- name: InsertPassword :exec\nINSERT INTO users (id, password)\nVALUES ($1, 'synthetic-test-password')\n`\n";
  assert.equal(recognizes(content, 'const insertPassword'), false, 'INSERT is outside the restricted grammar');
  const f = fixture('q.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const insertPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
    assert.notEqual(finding.assessment?.evidence?.proposition, 'non-credential-constant');
    assert.equal(finding.assessment?.mode, 'investigate');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F01-C: principal Control C — credential expression (concat) is rejected', () => {
  const content = "package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users\nSET password = concat('synthetic-', 'password')\nWHERE id = $1\n`\n";
  assert.equal(recognizes(content, 'const updatePassword'), false, 'expressions and quoted literals are outside the restricted grammar');
  const f = fixture('q.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updatePassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
    assert.equal(finding.assessment?.mode, 'investigate');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F01-D: principal Control D — a placeholder appearing only in a comment is not parameterization', () => {
  const content = 'package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec\n-- Example parameter: $1\nUPDATE users SET password = DEFAULT\n`\n';
  assert.equal(recognizes(content, 'const updatePassword'), false, 'placeholder-shaped text in comments establishes nothing');
  const f = fixture('q.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updatePassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F02-E: an unterminated declaration is rejected (no closing backtick)', () => {
  const content = 'package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users SET password = $1\n';
  assert.equal(recognizes(content, 'const updatePassword'), false);
});

test('S3B-F02-F: a closing delimiter beyond the acquisition bound is rejected', () => {
  const lines = ['package repo', '', 'const updatePassword = `-- name: UpdatePassword :exec'];
  for (let i = 0; i < 45; i += 1) lines.push(`UPDATE users SET password_hash = $${i + 1} WHERE id = $1`);
  lines.push('`');
  const f = fixture('q.sql.go', lines.join('\n'));
  try {
    assert.equal(isSqlcGeneratedQueryConstant(join(f.root, f.file), 3), false, 'acquisition bound exceeded before termination');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F02-G: credential-bearing content beyond the acquisition bound is rejected', () => {
  const lines = ['package repo', '', 'const updatePassword = `-- name: UpdatePassword :exec'];
  for (let i = 0; i < 44; i += 1) lines.push(`UPDATE users SET password_hash = $${i + 1} WHERE id = $1`);
  lines.push('UPDATE users SET password = "secret123"');
  lines.push('`');
  const f = fixture('q.sql.go', lines.join('\n'));
  try {
    assert.equal(isSqlcGeneratedQueryConstant(join(f.root, f.file), 3), false, 'content beyond the bound never demotes');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F02-H: declaration-shaped text inside a block comment is rejected', () => {
  const content = 'package repo\n\n/*\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users SET password_hash = $2 WHERE id = $1\n`\n*/\n';
  assert.equal(recognizes(content, 'const updatePassword'), false, 'comment-internal text is not a declaration');
});

test('S3B-F02-I: declaration-shaped text inside another raw string is rejected', () => {
  const content = 'package repo\n\nconst outer = `\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users SET password_hash = $2 WHERE id = $1\n`\n`\n';
  assert.equal(recognizes(content, 'const updatePassword'), false, 'a nested raw-string body is not an attributable declaration');
});

test('S3B-F02-J: ambiguous declaration attribution (single-line const) is rejected', () => {
  const content = 'package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec UPDATE users SET password = $1`\n';
  assert.equal(recognizes(content, 'const updatePassword'), false, 'only a declaration opened on the admitted line and completed below is supported');
});

test('S3B-F02-K: rejected/ambiguous controls never carry a non-credential proposition (downstream)', () => {
  const content = 'package repo\n\nconst updatePassword = `-- name: UpdatePassword :exec\nUPDATE users SET password = DEFAULT\n`\n';
  const f = fixture('q.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updatePassword')), f.root);
    assert.equal(finding.assessment?.evidence?.proposition, 'pattern-matched');
    assert.notEqual(finding.assessment?.evidence?.proposition, 'non-credential-constant');
    assert.equal(authorityOf(finding), 'unresolved', 'existing investigation authority preserved');
    assert.deepEqual(selectScoredCodeFindings([finding]), [finding], 'score eligibility preserved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-F02-L: the assessment assigns no production role from query-structure recognition (role unknown; test role preserved)', () => {
  const f = fixture('password_resets.sql.go', SQLC_QUERY);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(finding.assessment?.artifactRole, 'unknown', 'production relevance is unestablished — role stays unknown');
    const inTest = { ...g101(f.file, f.lineOf('const updateUserPassword')), inTests: true };
    applySourceContext(inTest, f.root);
    assert.equal(inTest.assessment?.artifactRole, 'test', 'established test-artifact evidence is preserved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Recognizer-level attribution tests (acquisition contract)
// ---------------------------------------------------------------------------

test('S3B-R01: the recognizer requires the admitted line to open the const declaration itself', () => {
  const content = SQLC_QUERY + '\ntype Params struct {\n\tPasswordHash string `json:"password_hash"`\n}\n';
  const f = fixture('query.sql.go', content);
  try {
    const declLine = f.lineOf('const updateUserPassword');
    const tagLine = f.lineOf('PasswordHash');
    assert.equal(isSqlcGeneratedQueryConstant(join(f.root, f.file), declLine), true);
    assert.equal(isSqlcGeneratedQueryConstant(join(f.root, f.file), tagLine), false, 'the struct-tag line never establishes the role');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});
