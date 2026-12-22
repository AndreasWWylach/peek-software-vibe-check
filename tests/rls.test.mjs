// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Tests for the PostgreSQL/Supabase row-level-security provider
 * (WP1-C6-B contract): artifact-level dialect classification, schema-qualified
 * table identity, numeric migration ordering, typed execution records.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeRls, classifySqlDialect, numericOrderIndex, rlsProvider } from '../src/providers/rls.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */
/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * @param {string} content
 * @param {string} [name]
 * @param {number | null} [order]
 * @returns {import('../src/providers/rls.mjs').RlsFile}
 */
function file(content, name = '001_init.sql', order = 1) {
  const slash = name.lastIndexOf('/');
  return { name, content, dialect: 'pg', orderIndex: order, scope: slash === -1 ? '.' : name.slice(0, slash) };
}

test('analyzeRls flags tables without RLS and clears those with ENABLE', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE clients (id BIGINT PRIMARY KEY);
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
CREATE TABLE orders (id BIGINT PRIMARY KEY);
`),
  ]);
  const byName = Object.fromEntries(analysis.tables.map((t) => [t.identity, t]));
  assert.equal(byName.clients.rlsOn, true);
  assert.equal(byName.orders.rlsOn, false);
  assert.equal(byName.orders.policies, 0);
  assert.equal(byName.orders.line, 4);
  assert.equal(analysis.unestablishedOrderScopes.size, 0);
  assert.equal(analysis.ambiguousTables.size, 0);
});

test('analyzeRls: last state change wins (DISABLE after ENABLE)', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE clients (id BIGINT PRIMARY KEY);
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE clients DISABLE ROW LEVEL SECURITY;
`),
  ]);
  assert.equal(analysis.tables[0].rlsOn, false);
});

test('analyzeRls: FORCE counts as enabled', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE clients (id BIGINT PRIMARY KEY);
ALTER TABLE clients FORCE ROW LEVEL SECURITY;
`),
  ]);
  assert.equal(analysis.tables[0].rlsOn, true);
});

test('analyzeRls: schema-qualified CREATE TABLE and ALTER TABLE keep qualified identity', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE public.orders (id BIGINT PRIMARY KEY);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE TABLE public.audit (id BIGINT PRIMARY KEY);
`),
  ]);
  const byName = Object.fromEntries(analysis.tables.map((t) => [t.identity, t]));
  assert.equal(byName['public.orders'].rlsOn, true);
  assert.equal(byName['public.audit'].rlsOn, false);
  assert.equal(byName['public.orders'].schema, 'public');
});

test('analyzeRls: counts policies and ignores them without ENABLE', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE posts (id BIGINT PRIMARY KEY);
CREATE POLICY "tenant read access" ON posts USING (tenant_id = 1);
CREATE POLICY "admin full access" ON posts USING (role = 'admin');
`),
  ]);
  assert.equal(analysis.tables[0].rlsOn, false);
  assert.equal(analysis.tables[0].policies, 2);
});

test('analyzeRls: commented-out statements are ignored', () => {
  const analysis = analyzeRls([
    file(`
CREATE TABLE clients (id BIGINT PRIMARY KEY);
-- ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
/* CREATE POLICY x ON clients USING (true); */
`),
  ]);
  assert.equal(analysis.tables[0].rlsOn, false);
  assert.equal(analysis.tables[0].policies, 0);
});

test('classifySqlDialect: PostgreSQL-only signals', () => {
  for (const ddl of [
    'CREATE EXTENSION IF NOT EXISTS "uuid-ossp";',
    'CREATE POLICY p ON t USING (true);',
    'ALTER TABLE t ENABLE ROW LEVEL SECURITY;',
    "CREATE TYPE status AS ENUM ('new', 'done');",
    'SELECT data::jsonb FROM t;',
  ]) {
    assert.equal(classifySqlDialect(ddl), 'pg', `expected Postgres signal: ${ddl}`);
  }
});

test('classifySqlDialect: ClickHouse/MySQL-only signals and unknown', () => {
  assert.equal(classifySqlDialect('CREATE TABLE t (x UInt64) ENGINE = MergeTree ORDER BY x;'), 'clickhouse');
  assert.equal(classifySqlDialect('CREATE TABLE t (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;'), 'mysql');
  assert.equal(classifySqlDialect('CREATE TABLE t (id BIGINT PRIMARY KEY);'), 'unknown');
  // Contradictory signals never fabricate certainty.
  assert.equal(classifySqlDialect('CREATE TABLE t (id BIGSERIAL PRIMARY KEY) ENGINE = MergeTree ORDER BY id;'), 'unknown');
});

test('numericOrderIndex: leading digits only, 9 sorts before 10 numerically', () => {
  assert.equal(numericOrderIndex('0009_foo.sql'), 9);
  assert.equal(numericOrderIndex('10_bar.sql'), 10);
  assert.equal(numericOrderIndex('migration.sql'), null);
  const nine = numericOrderIndex('9_x.sql');
  const ten = numericOrderIndex('10_x.sql');
  assert.ok(nine !== null && ten !== null && nine < ten);
});

/** Build a temp repo with migrations and run the provider against it.
 * @param {Record<string, string>} files — repo-relative path → content.
 * @param {Record<string, boolean>} [stack]
 * @returns {Promise<{ findings: Finding[]; result: ProviderResult | Finding[] }>}
 */
async function runProvider(files, stack = { sql: true }) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-check-rls-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(dir, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, content, 'utf8');
    }
    const result = await rlsProvider.run(
      /** @type {any} */ ({}),
      /** @type {any} */ ({ repoRoot: dir, targets: [dir], stack, log: () => {} }),
    );
    const findings = Array.isArray(result) ? result : (result.findings ?? []);
    return { findings, result };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** @param {string} ddl */
const PG_MARKED = (ddl) => `${ddl}\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n`;

test('rlsProvider: unprotected table in a Supabase app is a critical finding', async () => {
  const { findings } = await runProvider(
    {
      // C6B-MC02: promotion requires the canonical Supabase project layout.
      'supabase/migrations/001_init.sql': PG_MARKED(`
CREATE TABLE clients (id BIGINT PRIMARY KEY);
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
CREATE TABLE orders (id BIGINT PRIMARY KEY);
`),
    },
    { sql: true, supabase: true },
  );
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.file, 'supabase/migrations/001_init.sql');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.teardownId, 'TD-008');
  assert.equal(finding.pillar, 'security');
  assert.match(finding.title, /orders/);
  assert.match(finding.fixSummary ?? '', /ENABLE ROW LEVEL SECURITY/);
  assert.equal(finding.line, 4);
});

test('rlsProvider: policies without ENABLE is critical even without the client SDK', async () => {
  const { findings } = await runProvider({
    '001_init.sql': PG_MARKED(`
CREATE TABLE posts (id BIGINT PRIMARY KEY);
CREATE POLICY "tenant read access" ON posts USING (true);
`),
  });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.match(findings[0].message ?? '', /never runs/);
});

test('REG-004: missing RLS without a demonstrated path is a hardening signal, not high', async () => {
  const { findings } = await runProvider(
    {
      '001_init.sql': PG_MARKED(`
CREATE TABLE logs (id BIGINT PRIMARY KEY);
`),
    },
    { sql: true, postgres: true },
  );
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.assessment?.disposition, 'hardening');
  assert.equal(finding.assessment?.mode, 'harden');
  // DEF-CHECKOV-01: the assessment must satisfy the complete report-schema
  // contract (evidence + confirmation) — occurrence-level confirmation only,
  // never promoted to a confirmed vulnerability.
  assert.equal(finding.assessment?.confirmation, 'observation');
  assert.equal(finding.assessment?.evidence?.origin, 'application-evidence');
  assert.equal(finding.assessment?.evidence?.proposition, 'observation-occurred');
  assert.equal(finding.assessment?.evidence?.trustBoundary, 'unknown');
  assert.ok((finding.assessment?.evidence?.limitations ?? []).length >= 1, 'limitations disclosed');
  assert.match(finding.assessment?.rationale ?? '', /defense-in-depth/i);
  assert.match(finding.message ?? '', /depends on how the application accesses/i);
});

test('REG-001/014: remediation never invents an ownership column', async () => {
  const { findings } = await runProvider(
    {
      '001_init.sql': PG_MARKED(`
CREATE TABLE logs (id BIGINT PRIMARY KEY);
`),
    },
    { sql: true, postgres: true },
  );
  const [finding] = findings;
  const fix = finding.fixSummary ?? '';
  assert.match(fix, /ENABLE ROW LEVEL SECURITY/);
  assert.match(fix, /investigate|Investigate/, 'investigation-first wording');
  assert.match(fix, /actual ownership column/i, 'column must come from the schema');
  assert.doesNotMatch(fix, /tenant_id/, 'no invented tenant column');
});

test('rlsProvider: a MySQL-only repo is a typed non-applicability', async () => {
  const { findings, result } = await runProvider({
    '001_init.sql': 'CREATE TABLE clients (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;\n',
  });
  assert.deepEqual(findings, []);
  const record = /** @type {any} */ (result);
  assert.equal(record.status, 'not-applicable');
  assert.match(record.reason ?? '', /no RLS concept/);
});

test('rlsProvider: no SQL marker is a typed non-applicability', async () => {
  const { result } = await runProvider({}, { supabase: true });
  const record = /** @type {any} */ (result);
  assert.equal(record.status, 'not-applicable');
  assert.equal(record.findings.length, 0);
});

test('analyzeRls: component scope is part of the identity — same schema/table in two scopes never merges', () => {
  const analysis = analyzeRls([
    file(
      `CREATE TABLE public.orders (id BIGINT PRIMARY KEY);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;`,
      'svc-a/001_init.sql',
      1,
    ),
    file('CREATE TABLE public.orders (id BIGINT PRIMARY KEY);', 'svc-b/001_init.sql', 1),
  ]);
  assert.equal(analysis.tables.length, 2);
  const byKey = Object.fromEntries(analysis.tables.map((t) => [t.key, t]));
  const a = byKey['svc-a\u0000public.orders'];
  const b = byKey['svc-b\u0000public.orders'];
  assert.equal(a.rlsOn, true);
  assert.equal(a.scope, 'svc-a');
  assert.equal(b.rlsOn, false);
  assert.equal(b.scope, 'svc-b');
  assert.equal(a.policies, 0);
  assert.equal(b.policies, 0);
});

test('analyzeRls: cross-scope references are recorded and restricted, never merged (MC01)', () => {
  const analysis = analyzeRls([
    file('CREATE TABLE orders (id BIGINT PRIMARY KEY);', 'migrations/schema/001_create.sql', 1),
    file('ALTER TABLE orders ENABLE ROW LEVEL SECURITY;', 'migrations/security/002_enable.sql', 2),
  ]);
  const orders = analysis.tables.find((t) => t.identity === 'orders');
  assert.ok(orders, 'orders table collected');
  assert.equal(orders.rlsOn, false, 'never merged across scopes');
  assert.equal(orders.stateFiles.size, 1, 'cross-scope file never joins stateFiles');
  assert.ok(analysis.crossScopeRelated.has(orders.key), 'potentially related table recorded');
  assert.equal(analysis.crossScopeRefs, 1);
});

