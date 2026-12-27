// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3D-B discriminating regression controls:
 *
 * - S3D-A-F01/A01..A04: recommendation-content correctness — neutral
 *   investigation directives for unrelated groups, no fabricated location
 *   bullets, credential-class guidance only where established, no
 *   unconditional credential rotation, no cross-teardown remediation leakage.
 * - S3D-A-F02/A05/A06: gosec G201/G202/G701 rule-contract-qualified,
 *   conditional, investigation-first SQL guidance (construction ≠ execution;
 *   identifiers never prescribed ordinary-value placeholders).
 * - S3D-A-F04/F05: bounded factual migration-artifact comparison
 *   (content matches, inventory differences, strict subsets) with neutral
 *   scope descriptions and complete-inventory gating.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { renderFixPrompts } from '../src/fix-prompts.mjs';
import { parseGosecJson } from '../src/providers/gosec.mjs';
import { migrationInventoryDisclosures } from '../src/providers/rls.mjs';
import { vendoredFixSummaryForRule } from '../src/providers/semgrep.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */
/** @typedef {import('../src/assessment.mjs').Assessment} Assessment */

/**
 * @param {Partial<Finding> & Pick<Finding, 'kind' | 'title'>} input
 * @returns {Finding}
 */
function finding(input) {
  return {
    id: input.id ?? `id-${Math.random()}`,
    file: input.file ?? 'src/x.ts',
    line: input.line ?? null,
    column: null,
    severity: input.severity ?? 'medium',
    pillar: input.pillar ?? 'security',
    teardownId: input.teardownId ?? null,
    message: input.message ?? null,
    fixSummary: input.fixSummary ?? null,
    source: input.source ?? { provider: 'semgrep', ruleId: 'rule-x' },
    dependency: input.dependency ?? null,
    ...input,
  };
}

/** A finding with the standard confirmed/transitional investigate assessment.
 * @param {Partial<Finding> & Pick<Finding, 'kind' | 'title'>} input
 * @returns {Finding}
 */
function investigate(input) {
  const base = finding(input);
  return {
    ...base,
    assessment: /** @type {Assessment} */ ({
      disposition: 'confirmed',
      mode: 'investigate',
      confidence: 'high',
      artifactRole: 'production',
      rationale: 'Curated teardown rule matched the pattern at the reported location.',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'transitional',
    }),
  };
}

/** @param {Finding[]} findings */
function prompts(findings) {
  return renderFixPrompts(
    /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
      engine: { name: 'vibe-check', version: 'test', commit: null },
      generatedAt: '2026-12-26T00:00:00.000Z',
      findings,
      dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      skippedProviders: [],
      disabledChecks: [],
      notStaticallyVerifiable: [],
    })),
  ).markdown;
}

// ---------------------------------------------------------------------------
// S3D-A-F01 / A01 — investigation directives and location bullets
// ---------------------------------------------------------------------------

test('S3D-A01-1: unrelated no-tests group renders NEUTRAL guidance — no credential example', () => {
  const md = prompts([
    investigate({
      kind: 'hygiene',
      title: 'No unit tests detected',
      file: '',
      line: null,
      pillar: 'qa',
      source: { provider: 'tests', ruleId: 'no-tests' },
    }),
  ]);
  assert.match(md, /\*\*Investigate:\*\*/);
  assert.doesNotMatch(md, /credential-like/);
  assert.doesNotMatch(md, /placeholder fixture/);
  assert.match(md, /Establish whether the finding exists at each location BEFORE changing/);
});

test('S3D-A01-2: unrelated no-lockfile group renders NEUTRAL guidance — no credential example', () => {
  const md = prompts([
    investigate({
      kind: 'hygiene',
      title: 'No lockfile pins dependencies',
      file: 'go.mod',
      line: null,
      pillar: 'security',
      source: { provider: 'deps', ruleId: 'no-lockfile' },
    }),
  ]);
  assert.doesNotMatch(md, /credential-like/);
  assert.match(md, /If you confirm a genuine defect, remediate it and record the/);
});

test('S3D-A01-3: credential-class TD-016 group KEEPS the credential-specific example', () => {
  const md = prompts([
    investigate({
      kind: 'teardown',
      title: 'Potential hardcoded credentials',
      teardownId: 'TD-016',
      file: 'config/config.go',
      line: 6,
      source: { provider: 'gosec', ruleId: 'G101' },
    }),
  ]);
  assert.match(md, /credential-like value is a real secret/);
});

test('S3D-A01-4: line-less findings produce NO location bullet and NO empty Locations section', () => {
  const md = prompts([
    investigate({
      kind: 'hygiene',
      title: 'No unit tests detected',
      file: '',
      line: null,
      pillar: 'qa',
      source: { provider: 'tests', ruleId: 'no-tests' },
    }),
  ]);
  assert.doesNotMatch(md, /\*\*Locations:\*\*/);
  assert.doesNotMatch(md, /^- ``$/m);
});

test('S3D-A01-5: mixed located/line-less groups render only the established locations', () => {
  const md = prompts([
    investigate({
      kind: 'hygiene',
      title: 'Group title',
      file: 'src/a.go',
      line: 12,
      pillar: 'qa',
      source: { provider: 'tests', ruleId: 'mix' },
    }),
    investigate({
      kind: 'hygiene',
      title: 'Group title',
      file: '',
      line: null,
      pillar: 'qa',
      source: { provider: 'tests', ruleId: 'mix' },
    }),
  ]);
  assert.match(md, /- `src\/a\.go:12`/);
  assert.doesNotMatch(md, /^- ``$/m);
});

// ---------------------------------------------------------------------------
// S3D-A-F02 / A05 / A06 — gosec SQL rule contracts (legacy mapper path)
// ---------------------------------------------------------------------------

const GOSEC_JSON = JSON.stringify({
  Issues: [
    { rule_id: 'G201', severity: 'HIGH', confidence: 'HIGH', details: 'SQL string formatting', file: '/repo/app.go', line: '9', column: '5' },
    { rule_id: 'G202', severity: 'HIGH', confidence: 'HIGH', details: 'SQL string concatenation', file: '/repo/app.go', line: '10', column: '5' },
    { rule_id: 'G701', severity: 'HIGH', confidence: 'HIGH', details: 'Potential SQL injection', file: '/repo/app.go', line: '11', column: '5' },
    { rule_id: 'G101', severity: 'HIGH', confidence: 'HIGH', details: 'Potential hardcoded credentials', file: '/repo/config.go', line: '6', column: '2' },
  ],
});

test('S3D-A05-1: G201 carries the format-string construction contract, not concatenation', () => {
  const findings = parseGosecJson(GOSEC_JSON, '/repo');
  const g201 = findings.find((f) => f.source.ruleId === 'G201');
  assert.match(g201?.fixSummary ?? '', /SQL-string construction via a format string \(gosec G201\)/);
  assert.match(g201?.fixSummary ?? '', /database execution is not established/);
});

test('S3D-A05-2: G202 carries the concatenation construction contract', () => {
  const findings = parseGosecJson(GOSEC_JSON, '/repo');
  const g202 = findings.find((f) => f.source.ruleId === 'G202');
  assert.match(g202?.fixSummary ?? '', /SQL-string construction via concatenation \(gosec G202\)/);
});

test('S3D-A05-3: G701 carries the taint-analysis DB-call contract without injection claims', () => {
  const findings = parseGosecJson(GOSEC_JSON, '/repo');
  const g701 = findings.find((f) => f.source.ruleId === 'G701');
  assert.match(g701?.fixSummary ?? '', /database call using a non-constant query string \(gosec G701 taint analysis\)/);
  assert.match(g701?.fixSummary ?? '', /does not establish that the string is request-controlled or that injection succeeds/);
});

test('S3D-A06-1: SQL guidance is CONDITIONAL — identifiers never receive unconditional placeholder instructions', () => {
  const findings = parseGosecJson(GOSEC_JSON, '/repo');
  for (const rule of ['G201', 'G202', 'G701']) {
    const text = findings.find((f) => f.source.ruleId === rule)?.fixSummary ?? '';
    assert.match(text, /identifier/, `identifier guidance present for ${rule}`);
    assert.doesNotMatch(text, /^Pass raw values as placeholder arguments/, `no unconditional placeholder prescription for ${rule}`);
  }
});

test('S3D-A02-1: unresolved G101 carries NO unconditional credential removal or rotation instruction', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-3db-'));
  try {
    writeFileSync(join(root, 'secret.go'), 'package config\n\ntype Secret string\n\nconst (\n\tDBPassword Secret = "xK9!mQ2#vL7$pW4z"\n)\n', 'utf8');
    const stdout = JSON.stringify({
      Issues: [{ rule_id: 'G101', severity: 'HIGH', confidence: 'HIGH', details: 'Potential hardcoded credentials', file: join(root, 'secret.go'), line: '6', column: '2' }],
    });
    const findings = parseGosecJson(stdout, root);
    const g101 = findings.find((f) => f.source.ruleId === 'G101');
    assert.equal(g101?.teardownId, 'TD-016');
    const text = g101?.fixSummary ?? '';
    assert.match(text, /^Establish whether the observed value is a real credential with actual exposure\./);
    assert.doesNotMatch(text, /^Move the secret/);
    assert.match(text, /Only if both are confirmed/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// S3D-A-F01 / A07 — qualified vendored semgrep rule contract only
// ---------------------------------------------------------------------------

test('S3D-A07-1: the qualified tainted-sql-string rule carries construction-level wording', () => {
  const text = vendoredFixSummaryForRule('tainted-sql-string');
  assert.ok(text, 'qualified rule has provider-authored summary');
  assert.match(text ?? '', /modeled taint flow into SQL-shaped string construction/);
  assert.match(text ?? '', /database execution and injection are NOT established/);
  assert.doesNotMatch(text ?? '', /database execution and injection ARE established/i);
});

test('S3D-A07-2: NO transfer to tainted-exec or tainted-url-host (unqualified contracts)', () => {
  assert.equal(vendoredFixSummaryForRule('tainted-exec'), null);
  assert.equal(vendoredFixSummaryForRule('tainted-url-host'), null);
});

test('S3D-A07-3: NO transfer to other TD-033-mapped vendored rules', () => {
  assert.equal(vendoredFixSummaryForRule('laravel-sql-injection'), null);
  assert.equal(vendoredFixSummaryForRule('laravel-api-route-sql-injection'), null);
});

// ---------------------------------------------------------------------------
// S3D-A-F03 / A03 — recommendation applicability
// ---------------------------------------------------------------------------

test('S3D-A03-1: the catalog TD-016 fact carries no Stripe-specific remediation (regression class)', async () => {
  const catalog = JSON.parse(await (await import('node:fs/promises')).readFile(new URL('../catalog/teardowns.json', import.meta.url), 'utf8'));
  /** @type {Array<{ id?: string; fixSummary?: string }>} */
  const list = Array.isArray(catalog) ? catalog : catalog.teardowns;
  const td16 = list.find((entry) => entry.id === 'TD-016');
  assert.ok(td16, 'TD-016 catalog fact exists');
  assert.doesNotMatch(String(td16.fixSummary ?? ''), /Stripe/i, 'no Stripe-specific wording on TD-016');
  const webhook = list.find((entry) => String(entry.fixSummary ?? '').includes('Stripe'));
  assert.equal(webhook?.id, 'TD-050', 'Stripe-specific wording lives on the webhook-verification teardown only');
});

// ---------------------------------------------------------------------------
// S3D-A-F04 / F05 — bounded migration-artifact comparison
// ---------------------------------------------------------------------------

/**
 * @param {{ name: string; content: string | null; dialect?: 'pg' | 'clickhouse' | 'mysql' | 'unknown'; orderIndex?: number | null; scope?: string }} input
 * @returns {import('../src/providers/rls.mjs').RlsFile}
 */
function rlsFile({ name, content, dialect = 'pg', orderIndex = null, scope = 'db/migrations' }) {
  return { name, content, dialect, orderIndex, scope };
}

const MIG_3 = 'CREATE TABLE users (id bigserial PRIMARY KEY, name text);';

test('S3D-B-M1: identical content + same prefix in DIFFERENT scopes produces a factual content-match disclosure', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'db/migrations/0003_users.up.sql', content: MIG_3, orderIndex: 3, scope: 'db/migrations' }),
    rlsFile({ name: 'internal/pkg/db/migrations/0003_users.up.sql', content: MIG_3, orderIndex: 3, scope: 'internal/pkg/db/migrations' }),
  ]);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /carry the same supported numeric prefix 3 and have identical content/);
  assert.doesNotMatch(lines[0], /canonical|embedded|stale|copied|duplicate location/i, 'neutral scope descriptions only');
  assert.match(lines[0], /verify whether the duplicated migration content is intentional/);
});

test('S3D-B-M2: complete comparable inventories with different prefixes produce a factual inventory-difference disclosure', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_a.up.sql', content: 'CREATE TABLE a (id bigint);', orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0002_b.up.sql', content: 'CREATE TABLE b (id bigint);', orderIndex: 2, scope: 'b' }),
  ]);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /contain different supported prefix populations/);
  assert.doesNotMatch(lines[0], /strict subset/);
});

test('S3D-B-M3: a strict subset inventory carries the investigation recommendation', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'full/0001_a.up.sql', content: 'CREATE TABLE a (id bigint);', orderIndex: 1, scope: 'full' }),
    rlsFile({ name: 'full/0002_b.up.sql', content: 'CREATE TABLE b (id bigint);', orderIndex: 2, scope: 'full' }),
    rlsFile({ name: 'subset/0001_a.up.sql', content: 'CREATE TABLE a (id bigint);', orderIndex: 1, scope: 'subset' }),
  ]);
  assert.match(lines.join('\n'), /strict subset/);
  assert.match(lines.join('\n'), /investigate whether the differing inventories are intentional/);
  assert.doesNotMatch(lines.join('\n'), /stale|embedded|canonical/i);
});

test('S3D-B-M4: same prefix with DIFFERENT content produces no content-equality disclosure', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_a.up.sql', content: 'CREATE TABLE a (id bigint);', orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0001_b.up.sql', content: 'CREATE TABLE b (id bigint);', orderIndex: 1, scope: 'b' }),
  ]);
  assert.equal(lines.length, 0);
});

test('S3D-B-M5: identical content with DIFFERENT prefixes does not establish a matching migration identity', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_x.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0002_x.up.sql', content: MIG_3, orderIndex: 2, scope: 'b' }),
  ]);
  assert.equal(lines.length, 1, 'only the factual inventory difference is disclosed');
  assert.match(lines[0], /different supported prefix populations/);
  assert.doesNotMatch(lines[0], /identical content/, 'no content-equality disclosure across different prefixes');
});

test('S3D-B-M6: unreadable artifacts withhold the inventory comparison for that scope', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'b' }),
    rlsFile({ name: 'b/0002_unreadable.up.sql', content: null, dialect: 'unknown', scope: 'b' }),
  ]);
  assert.equal(lines.length, 1, 'positive content equality remains; the inventory comparison is withheld');
  assert.match(lines[0], /identical content/);
  assert.doesNotMatch(lines[0], /strict subset|different supported prefix populations/, 'no definitive subset/missing conclusion under incomplete discovery');
});

test('S3D-B-M7: duplicate prefixes within a scope withhold the inventory comparison', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'b' }),
    rlsFile({ name: 'b/0001_other.up.sql', content: 'CREATE TABLE other (id bigint);', orderIndex: 1, scope: 'b' }),
  ]);
  // Content match between a and b (same prefix + identical content) still
  // holds; the inventory comparison for scope b is withheld.
  assert.equal(lines.length, 1);
  assert.match(lines[0], /identical content/);
});

test('S3D-B-M8: unknown-dialect artifacts withhold the inventory comparison for that scope', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'b/0001_a.up.sql', content: MIG_3, orderIndex: 1, scope: 'b' }),
    rlsFile({ name: 'b/0002_dialect_unknown.up.sql', content: 'some opaque SQL', dialect: 'unknown', orderIndex: 2, scope: 'b' }),
  ]);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /identical content/);
});

test('S3D-B-M9: disclosure is bounded — many matches produce a cap summary, deterministically', () => {
  const files = [];
  for (let i = 1; i <= 14; i += 1) {
    files.push(rlsFile({ name: `a/00${String(i).padStart(2, '0')}_x.up.sql`, content: 'CREATE TABLE x (id bigint);', orderIndex: i, scope: 'a' }));
    files.push(rlsFile({ name: `b/00${String(i).padStart(2, '0')}_x.up.sql`, content: 'CREATE TABLE x (id bigint);', orderIndex: i, scope: 'b' }));
  }
  const lines = migrationInventoryDisclosures(files);
  assert.ok(lines.length <= 13, 'bounded disclosure');
  assert.match(lines.join('\n'), /additional migration-artifact comparison observations omitted/);
});

test('S3D-B-M10: same-scope duplicate prefixes do NOT produce a cross-scope content-match disclosure', () => {
  const lines = migrationInventoryDisclosures([
    rlsFile({ name: 'a/0001_one.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
    rlsFile({ name: 'a/0001_two.up.sql', content: MIG_3, orderIndex: 1, scope: 'a' }),
  ]);
  assert.deepEqual(lines, [], 'same-scope duplicates are ordering disclosures, not content matches');
});
