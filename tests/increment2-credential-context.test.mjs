// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Increment 2 credential-context contract (I2-02/I2-03/I2-04).
 *
 * - G101 attribution is bounded to the analyzer's own reported line/span
 *   (I2-02): nearby credential-shaped syntax OUTSIDE the reported span can
 *   no longer promote an observation to TD-016. Span-attributable and
 *   same-line category constants retain TD-016 as unresolved authority
 *   (binding: no mandatory demotion of historical findings; the Stage 1B
 *   lexical-value rejection and the Stage 3B producer withdrawal forbid a
 *   value-shape classifier).
 * - Bandit B105/B106/B107 password-shaped observations are NOT promoted to
 *   TD-016 (S3A-F01): they stay advisories with the analyzer's bounded
 *   wording and no unconditional corrective instruction.
 * - TD-016 semgrep rules carry bounded propositions: the matched pattern
 *   does not establish an actual credential or exposure, and the
 *   remediation guidance is investigation-first (I2-04).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseGosecJson } from '../src/providers/gosec.mjs';
import { parseBanditJson } from '../src/providers/bandit.mjs';

/** @param {string} rel — repo-relative path. @returns {string} */
function read(rel) {
  return readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), 'utf8');
}

/** Build a minimal gosec JSON payload for one G101 issue.
 * @param {string} file
 * @param {string} line
 */
function gosecDoc(file, line) {
  return JSON.stringify({
    Issues: [
      { rule_id: 'G101', severity: 'HIGH', confidence: 'HIGH', details: 'Potential hardcoded credentials', file, line, column: '1' },
    ],
  });
}

/** Write a fixture file and classify one G101 issue against it.
 * @param {string} root
 * @param {string} name
 * @param {string} content
 * @param {string} line — the raw gosec `line` field (scalar or span).
 */
function classify(root, name, content, line) {
  const file = join(root, name);
  writeFileSync(file, content, 'utf8');
  const findings = parseGosecJson(gosecDoc(file, line), root);
  return findings.find((f) => f.file.endsWith(name)) ?? null;
}

test('I2-02: G101 window-only promotion is gone — nearby credential-shaped syntax outside the reported span stays advisory', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    // gosec reports line 4 (an unrelated credential-looking assignment with
    // no secret-named field); the secret-named line 6 sits OUTSIDE the
    // reported scalar span. The former ±2/+6 window would promote line 6.
    const f = classify(
      root,
      'near.go',
      'package near\n\nfunc f() {\n\tx := "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"\n\t_ = x\n\tapiKey := "not-the-flagged-value"\n\t_ = apiKey\n}\n',
      '4',
    );
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, null, 'nearby syntax cannot promote the observation');
    assert.equal(f.advisory, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-02: G101 promotion inside the reported span is retained (span-attributable)', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    // gosec reports the multi-line composite-literal span 9-11; the quoted
    // secret-named field sits INSIDE the reported span.
    const f = classify(
      root,
      'span.go',
      'package span\n\ntype Config struct {\n\tClientSecret string\n}\n\nfunc New() Config {\n\treturn Config{\n\t\tClientSecret: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",\n\t}\n}\n',
      '9-11',
    );
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, 'TD-016', 'span-attributable promotion retained');
    assert.equal(f.kind, 'teardown');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-02: demonstrated vergo sqlc shape — raw-string span with a struct tag outside the span stays advisory', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    // Replicates password_resets.sql.go:66 (span 66-68): a parameterized SQL
    // raw-string constant, with the credential-shaped struct tag three lines
    // BELOW the reported span. The former window (through line 72) promoted
    // the tag; the span check does not.
    const f = classify(
      root,
      'password_resets.sql.go',
      'package repo\n\nconst updateUserPassword = `-- name: UpdateUserPassword :exec\nUPDATE users SET password_hash = $2 WHERE id = $1\n`\n\ntype UpdateUserPasswordParams struct {\n\tID           string `json:"id"`\n\tPasswordHash string `json:"password_hash"`\n}\n',
      '3-5',
    );
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, null, 'struct tag outside the reported span cannot promote');
    assert.equal(f.advisory, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-03: same-line category constants retain TD-016 — unresolved authority, no mandatory demotion', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    const f = classify(
      root,
      'category.go',
      'package cat\n\nconst ctxAPIKeyAuth = "api_key_auth"\n',
      '3',
    );
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, 'TD-016', 'same-line category constant retains unresolved TD-016 authority');
    assert.equal(f.title, 'Potential hardcoded credentials', "the analyzer's own bounded title is preserved");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-02: a malformed gosec span never manufactures attribution', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    const f = classify(root, 'bad.go', 'package bad\n\nvar apiKey = "AKIAIOSFODNN7EXAMPLE"\n', '9-3');
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, null, 'malformed span → no attribution');
    assert.equal(f.advisory, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-02: scalar same-line G101 keeps TD-016 (legitimate detection preserved)', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-g101-'));
  try {
    const f = classify(root, 'hard.go', 'package main\n\nvar apiKey = "AKIAIOSFODNN7EXAMPLE"\n', '3');
    assert.ok(f, 'finding present');
    assert.equal(f.teardownId, 'TD-016');
    assert.equal(f.fixSummary, 'Establish whether the observed value is a real credential with actual exposure. Only if both are confirmed: move it to a server-side environment variable or secret store and rotate it.');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-02: bandit B105/B106/B107 observations stay advisory — no unsupported TD-016 promotion', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-i2-bandit-'));
  try {
    const stdout = JSON.stringify({
      generated_at: 'x',
      metrics: {},
      results: [
        { test_id: 'B105', issue_severity: 'HIGH', issue_text: 'Possible hardcoded password', filename: join(root, 'a.py'), line_number: 1, issue_confidence: 'HIGH' },
        { test_id: 'B106', issue_severity: 'HIGH', issue_text: 'Possible hardcoded password', filename: join(root, 'b.py'), line_number: 2, issue_confidence: 'HIGH' },
        { test_id: 'B107', issue_severity: 'LOW', issue_text: 'Possible hardcoded password', filename: join(root, 'c.py'), line_number: 3, issue_confidence: 'LOW' },
      ],
    });
    const findings = parseBanditJson(stdout, root);
    assert.equal(findings.length, 3);
    for (const f of findings) {
      assert.equal(f.teardownId, null, `${f.source.ruleId} must not map to TD-016`);
      assert.equal(f.advisory, true, `${f.source.ruleId} stays advisory hygiene`);
      assert.equal(f.fixSummary, null, 'no unconditional corrective instruction');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('I2-04: TD-016 semgrep rules carry bounded propositions and investigation-first remediation', () => {
  for (const [rel, title] of [
    ['rules/peek/TD-016/python.yaml', 'Credential-shaped literal without established role'],
    ['rules/peek/TD-016/php.yaml', 'Credential-shaped literal without established role'],
    ['rules/peek/TD-016/typescript.yaml', 'Credential-shaped literal without established role'],
  ]) {
    const src = read(rel);
    assert.ok(src.includes('does not establish that the value is a real, active credential'), `${rel}: bounded message`);
    assert.ok(src.includes(`title: ${title}`), `${rel}: bounded title`);
    assert.ok(src.includes("Establish whether the matched value is a real, active credential"), `${rel}: investigation-first fixSummary`);
    assert.ok(!src.includes('Hardcoded API key / secret'), `${rel}: no unsupported hardcoded-secret assertion`);
    assert.ok(!src.includes('ship it to the browser'), `${rel}: no unsupported exposure claim`);
  }
  const ts = read('rules/peek/TD-016/typescript.yaml');
  assert.ok(ts.includes('title: Fallback literal for a secret-named variable'), 'TS fallback: bounded title');
  assert.ok(ts.includes('the observation does not establish that the fallback value is a real credential'), 'TS fallback: bounded message');
  assert.ok(ts.includes("Establish whether the fallback value is a real, active credential"), 'TS fallback: investigation-first fixSummary');
  assert.ok(!ts.includes('ships a dev secret into production'), 'TS fallback: no unsupported production-exposure claim');
});
