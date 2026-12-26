// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3B — producer WITHDRAWN (Outcome C, principal decision).
 *
 * The contextual non-defect producer for gosec G101 (`isSqlcGeneratedQueryConstant`
 * and its Stage 3B application-evidence branch) has been REMOVED. Production is
 * restored byte-identically to the exact Stage 3B baseline
 * (`92bccd8511b29813cb59bebbe625c6b0904bb491`).
 *
 * This suite verifies the RESTORED conservative production behavior:
 *
 * - the withdrawn helper no longer exists anywhere in production modules;
 * - every G101/TD-016 observation — including the previously demoted
 *   parameterized UPDATE constant and the principal's original and residual
 *   counterexample shapes — keeps baseline pattern-match authority
 *   (investigate; never a contextual demotion);
 * - the `non-credential-constant` proposition vocabulary is PRESERVED
 *   (no producer may exist, but the proposition stays available to future
 *   authorized producers);
 * - downstream authority contracts (score, readiness, advisories) are
 *   unchanged.
 *
 * The principal's mandatory controls for any future equivalent producer are
 * exercised behaviorally here: original Controls A–D (Stage 3B closure) and
 * residual Controls A/B/C (S3B-F01-R) all remain UNRESOLVED under
 * conservative authority.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  applySourceContext,
  assessFindings,
  authorityOf,
  NON_DEFECT_PROPOSITIONS,
} from '../src/assessment.mjs';
import { selectScoredCodeFindings } from '../src/run.mjs';
import { computeScores } from '../src/scoring.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';

/**
 * Write one Go fixture file and return { root, file } where `file` is the
 * repo-relative path and `lineOf(marker)` is the 1-based line of a marker.
 * @param {string} name — repo-relative file name.
 * @param {string} content
 * @returns {{ root: string; file: string; lineOf: (marker: string) => number }}
 */
function fixture(name, content) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s3b-w-'));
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

// Mandatory control shapes — principal original Controls A–D and residual
// S3B-F01-R Controls A/B/C. With the producer withdrawn, EVERY one of these
// keeps baseline pattern-match authority. A future equivalent producer must
// be tested against all of them before any non-defect authority is granted.
const CONTROL_A = `package repo

const updateUserPassword = \`-- name: UpdateUserPassword :exec
UPDATE users SET password_hash = $2 WHERE id = $1
\`
`;

const CONTROL_B = `package repo

const insertPassword = \`-- name: InsertPassword :exec
INSERT INTO users (id, password)
VALUES ($1, 'synthetic-test-password')
\`
`;

const CONTROL_C = `package repo

const updatePassword = \`-- name: UpdatePassword :exec
UPDATE users
SET password = concat('synthetic-', 'password')
WHERE id = $1
\`
`;

const CONTROL_D = `package repo

const updatePassword = \`-- name: UpdatePassword :exec
-- Example parameter: $1
UPDATE users SET password = DEFAULT
\`
`;

const RESIDUAL_B = `package repo

const q = \`-- name: Q :exec
-- password: synthetic-secret
UPDATE users SET password = $1
\`
`;

const RESIDUAL_C = `package repo

const q = \`-- name: Q :exec
UPDATE users SET password = $1
\` + "synthetic-secret"
`;

const TYPED_CREDENTIAL = `package config

type Secret string

const (
	DBPassword Secret = "xK9!mQ2#vL7$pW4z"
)
`;

// ---------------------------------------------------------------------------
// W01 — producer withdrawal
// ---------------------------------------------------------------------------

test('S3B-W01: the contextual non-defect producer has been withdrawn (no helper export)', async () => {
  const ns = await import('../src/secretClassify.mjs');
  assert.equal(
    'isSqlcGeneratedQueryConstant' in ns,
    false,
    'the withdrawn helper must not exist in the shared classifier module',
  );
  assert.equal(
    'insideCommentOrRawString' in ns,
    false,
    'the withdrawn delimiter scanner must not exist',
  );
});

// ---------------------------------------------------------------------------
// W02 — restored baseline authority (the previously demoted observation)
// ---------------------------------------------------------------------------

test('S3B-W02: the previously demoted parameterized UPDATE returns to baseline pattern-match authority', () => {
  const f = fixture('password_resets.sql.go', CONTROL_A);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(finding.teardownId, 'TD-016');
    assert.equal(authorityOf(finding), 'unresolved', 'baseline authority restored — no demotion');
    assert.equal(finding.assessment?.mode, 'investigate');
    assert.equal(finding.assessment?.disposition, 'confirmed');
    assert.equal(finding.assessment?.evidence?.proposition, 'pattern-matched');
    assert.notEqual(finding.assessment?.evidence?.proposition, 'non-credential-constant');
    assert.equal(finding.assessment?.evidence?.origin, 'pattern-match');
    assert.equal(finding.assessment?.artifactRole, 'production');
    assert.equal(finding.assessment?.confirmation, 'transitional');
    assert.deepEqual(selectScoredCodeFindings([finding]), [finding], 'score eligibility restored');
    assert.equal(computeScores([finding]).total, 20, 'critical TD-016 contribution restored');
    const readiness = countCodeReadiness([finding]);
    assert.equal(readiness.criticalUnresolved, 1, 'readiness investigation condition restored');
    assert.equal(readiness.criticalDefects, 0, 'never a verified defect');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// W03 — principal counterexamples remain unresolved under conservative authority
// ---------------------------------------------------------------------------

/** Assert one control-shaped fixture stays fully unresolved.
 * @param {string} name
 * @param {string} content
 * @param {string} marker
 */
function assertUnresolvedControl(name, content, marker) {
  const f = fixture('control.sql.go', content);
  try {
    const finding = assess(g101(f.file, f.lineOf(marker)), f.root);
    assert.equal(authorityOf(finding), 'unresolved', `${name}: conservative authority retained`);
    assert.equal(finding.assessment?.mode, 'investigate', `${name}: investigation-only`);
    assert.equal(finding.assessment?.evidence?.proposition, 'pattern-matched', `${name}: bounded proposition`);
    assert.equal(finding.assessment?.disposition, 'confirmed');
    assert.deepEqual(selectScoredCodeFindings([finding]), [finding]);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
}

test('S3B-W03: principal original Controls A–D all remain unresolved (mandatory future-producer controls)', () => {
  assertUnresolvedControl('Control A (ordinary parameterized UPDATE)', CONTROL_A, 'const updateUserPassword');
  assertUnresolvedControl('Control B (positional INSERT with literal)', CONTROL_B, 'const insertPassword');
  assertUnresolvedControl('Control C (concatenated credential expression)', CONTROL_C, 'const updatePassword');
  assertUnresolvedControl('Control D (placeholder only in a comment)', CONTROL_D, 'const updatePassword');
});

test('S3B-W04: principal residual S3B-F01-R Controls B/C remain unresolved', () => {
  assertUnresolvedControl('Residual B (credential-bearing SQL comment)', RESIDUAL_B, 'const q = `-- name: Q :exec');
  assertUnresolvedControl('Residual C (concatenated constant expression)', RESIDUAL_C, 'const q = `-- name: Q :exec');
});

test('S3B-W05: typed credential remains unresolved and investigation-only (unchanged)', () => {
  const f = fixture('config.go', TYPED_CREDENTIAL);
  try {
    const finding = assess(g101(f.file, f.lineOf('DBPassword')), f.root);
    assert.equal(authorityOf(finding), 'unresolved');
    assert.equal(finding.assessment?.mode, 'investigate');
    assert.equal(finding.assessment?.disposition, 'confirmed');
    assert.equal(finding.assessment?.artifactRole, 'production');
    assert.equal(finding.assessment?.evidence?.proposition, 'pattern-matched');
    assert.deepEqual(selectScoredCodeFindings([finding]), [finding]);
    assert.equal(computeScores([finding]).total, 20);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// W06 — preserved proposition vocabulary + advisory behavior + remediation
// ---------------------------------------------------------------------------

test('S3B-W06: the non-credential-constant proposition is PRESERVED for future authorized producers', () => {
  assert.equal(
    NON_DEFECT_PROPOSITIONS.has('non-credential-constant'),
    true,
    'withdrawal must not remove the existing proposition vocabulary',
  );
});

test('S3B-W07: the G101 advisory path (e.g. INSERT shape, unmapped) is unchanged', () => {
  const advisoryFinding = /** @type {import('../src/types.mjs').Finding} */ ({
    ...g101('repo/query.sql.go', 12),
    teardownId: null,
    advisory: true,
  });
  assessFindings([advisoryFinding]);
  assert.equal(advisoryFinding.assessment?.disposition, 'informational');
  assert.equal(advisoryFinding.assessment?.mode, 'none');
  assert.equal(advisoryFinding.assessment?.evidence?.proposition, 'pattern-matched');
  assert.deepEqual(selectScoredCodeFindings([advisoryFinding]), [], 'advisories are never scored');
});

test('S3B-W08: remediation selection is unchanged — investigate findings keep their fixSummary', () => {
  const f = fixture('password_resets.sql.go', CONTROL_A);
  try {
    const finding = assess(g101(f.file, f.lineOf('const updateUserPassword')), f.root);
    assert.equal(finding.assessment?.mode, 'investigate');
    assert.equal(
      finding.fixSummary,
      'Move the secret to a server-side environment variable or secret store and rotate it.',
      'remediation wording preserved (downstream product work, not this withdrawal)',
    );
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test('S3B-W09: incomplete source context keeps unresolved authority (no producer, no coordinates invented)', () => {
  const f = fixture('present.sql.go', CONTROL_A);
  try {
    const missingFile = assess(g101('absent.go', 3), f.root);
    assert.equal(authorityOf(missingFile), 'unresolved');
    const outOfRange = assess(g101(f.file, 9999), f.root);
    assert.equal(authorityOf(outOfRange), 'unresolved');
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});
