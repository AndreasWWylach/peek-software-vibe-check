// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3E discriminating regression controls — SQL
 * artifact-role transparency and RLS recommendation accuracy:
 *
 * - S3E-F01: admission (dialect signal + readability) is NOT an established
 *   operational artifact role; naming, directory conventions and numeric
 *   prefixes never establish seed/query/test/generated/rollback/production
 *   or migration roles.
 * - S3E-F02: the pre-attached `artifactRole: 'production'` on plain
 *   missing-RLS hardening findings is unsupported — corrected to the
 *   existing unknown role, verified in the FINAL normalized assessment.
 * - S3E-F03: exposure wording corrected — established PostgreSQL semantics
 *   preserved, actual row exposure and SDK access never claimed.
 * - Objective A: bounded display-only admission-transparency disclosures
 *   that never influence provider completion status (S3D-B-F01 discipline).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { admissionTransparencyDisclosures, rlsProvider } from '../src/providers/rls.mjs';
import { assessFindings } from '../src/assessment.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */

/**
 * @param {Partial<import('../src/providers/rls.mjs').RlsFile> & { name: string }} input
 * @returns {import('../src/providers/rls.mjs').RlsFile}
 */
function rlsFile(input) {
  const slash = input.name.lastIndexOf('/');
  return {
    content: null,
    dialect: 'pg',
    orderIndex: null,
    scope: slash === -1 ? '.' : input.name.slice(0, slash),
    ...input,
  };
}

/** Build a temp repo with SQL files and run the RLS provider.
 * @param {Record<string, string>} files — repo-relative path → content.
 * @param {Array<{ rel: string; mode: number }>} [dirs]
 * @param {Record<string, boolean>} [stack]
 * @returns {Promise<import('../src/types.mjs').ProviderResult>}
 */
async function runRlsProvider(files, dirs = [], stack = { sql: true }) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-3e-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(dir, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, content, 'utf8');
    }
    for (const { rel, mode } of dirs) {
      const abs = join(dir, rel);
      mkdirSync(abs, { recursive: true });
      chmodSync(abs, mode);
    }
    return /** @type {import('../src/types.mjs').ProviderResult} */ (
      await rlsProvider.run(
        /** @type {any} */ ({}),
        /** @type {any} */ ({ repoRoot: dir, targets: [dir], stack, log: () => {} }),
      )
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** @param {string} ddl */
const PG_MARKED = (ddl) => `${ddl}\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n`;

const TABLE_NO_RLS = 'CREATE TABLE users (id bigserial PRIMARY KEY, name text);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
const TABLE_WITH_RLS =
  'CREATE TABLE users (id bigserial PRIMARY KEY, name text);\nALTER TABLE users ENABLE ROW LEVEL SECURITY;\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';

// ---------------------------------------------------------------------------
// Objective A — factual artifact-role transparency
// ---------------------------------------------------------------------------

test('S3E-A1: admission disclosure lists admitted artifacts and disclaims operational role', () => {
  const lines = admissionTransparencyDisclosures([
    rlsFile({ name: 'db/migrations/0001_users.up.sql', content: TABLE_NO_RLS, orderIndex: 1 }),
    rlsFile({ name: 'db/queries/recent-orders.sql', content: 'SELECT data::jsonb FROM t;\n', orderIndex: null }),
  ]);
  assert.equal(lines.length, 2, 'admitted population disclosure only — no Supabase scope line');
  assert.match(lines[0], /RLS inspection admitted 2 PostgreSQL-dialect SQL artifact\(s\)/);
  assert.match(lines[0], /admission follows dialect signal and readability only/);
  // S3E-R02: the essential qualification precedes the optional path examples.
  assert.ok(
    lines[0].indexOf('NOT established by admission') < lines[0].indexOf('admitted artifacts:'),
    'essential qualification precedes optional path examples',
  );
  assert.match(lines[0], /\(admitted artifacts: db\/migrations\/0001_users\.up\.sql, db\/queries\/recent-orders\.sql\)/);
  assert.doesNotMatch(lines[0], /established migration|deployment participation is established/);
  assert.match(lines[1], /1 carry the supported numeric filename prefix and 1 do not/);
  assert.match(lines[1], /the numeric filename convention neither establishes nor excludes a migration execution role/);
  assert.match(lines[1], /\(no numeric prefix: db\/queries\/recent-orders\.sql\)/);
});

test('S3E-A2: recognized Supabase layout scope is disclosed without access claims', () => {
  const lines = admissionTransparencyDisclosures([
    rlsFile({ name: 'supabase/migrations/001_init.sql', content: TABLE_NO_RLS, orderIndex: 1 }),
  ]);
  assert.equal(lines.length, 3);
  assert.ok(
    lines[2].indexOf('not demonstrated SDK access') < lines[2].indexOf('scope(s):'),
    'essential qualification precedes the optional scope examples',
  );
  assert.match(lines[2], /recognized Supabase project-layout scope\(s\)/);
  assert.match(lines[2], /\(scope\(s\): supabase\/migrations\)/);
  assert.doesNotMatch(lines[2], /SDK access is demonstrated|client access is demonstrated|demonstrated client/);
});

test('S3E-A3: no admission disclosure when no artifact is admitted', () => {
  assert.deepEqual(admissionTransparencyDisclosures([]), []);
});

test('S3E-A7: essential qualifications survive the 600-character cap — only path examples truncate', () => {
  const longName = `svc-${'a'.repeat(80)}/migrations/${'0'.repeat(80)}_${'very-long-table-name-'.repeat(15)}.up.sql`;
  const lines = admissionTransparencyDisclosures([
    rlsFile({ name: longName, content: TABLE_NO_RLS, orderIndex: 1 }),
  ]);
  assert.equal(lines.length, 2);
  assert.ok(lines[0].length >= 586, 'line 1 hits the character cap');
  assert.match(lines[0], /RLS inspection admitted 1 PostgreSQL-dialect SQL artifact\(s\)/);
  assert.match(lines[0], /NOT established by admission/, 'essential qualification survives truncation');
  assert.match(lines[0], /\(truncated\)/, 'truncation disclosed');
  const longScope = `supabase/${'d'.repeat(700)}`;
  const scopeLines = admissionTransparencyDisclosures([
    rlsFile({ name: `${longScope}/001_init.sql`, content: TABLE_NO_RLS, orderIndex: 1 }),
  ]);
  assert.equal(scopeLines.length, 3);
  assert.match(scopeLines[2], /not demonstrated SDK access/, 'essential Supabase qualification survives truncation');
  assert.match(scopeLines[2], /\(truncated\)/, 'scope truncation disclosed');
});

test('S3E-A4: seed/query/test naming never establishes an artifact role', () => {
  const lines = admissionTransparencyDisclosures([
    rlsFile({ name: 'db/seed/seed.sql', content: TABLE_NO_RLS, orderIndex: null }),
    rlsFile({ name: 'db/queries/live-query.sql', content: 'SELECT data::jsonb FROM t;\n', orderIndex: null }),
    rlsFile({ name: 'tests/fixtures/99_schema.sql', content: TABLE_NO_RLS, orderIndex: 99 }),
  ]);
  const text = lines.join('\n');
  assert.match(text, /RLS inspection admitted 3 PostgreSQL-dialect SQL artifact\(s\)/);
  assert.doesNotMatch(text, /seed role|query role|test role|generated role|rollback role|production role|tooling role|established migration role/);
});

test('S3E-A5: admission disclosures are display-only — a completed inspection stays completed', async () => {
  const result = await runRlsProvider({
    'db/migrations/0001_users.up.sql': TABLE_WITH_RLS,
    'db/migrations/0002_projects.up.sql': TABLE_WITH_RLS.replace(/users/g, 'projects'),
  });
  assert.equal((result.findings ?? []).length, 0);
  assert.equal(result.status, undefined, 'admission disclosures never downgrade a completed inspection (S3D-B-F01)');
  assert.match((result.limitations ?? []).join('\n'), /RLS inspection admitted 2 PostgreSQL-dialect SQL artifact/);
});

test('S3E-A6: eligible/analyzed/skipped counts keep their C6B-R04 FILES semantics', async () => {
  const result = await runRlsProvider({
    'db/migrations/0001_users.up.sql': TABLE_NO_RLS,
    'db/queries/recent.sql': 'SELECT data::jsonb FROM t;\n',
    'db/001_clients.sql': 'CREATE TABLE clients (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;\n',
    'db/opaque.sql': 'some opaque SQL',
  });
  assert.equal(result.counts?.eligibleFiles, 4, 'eligible = all collected SQL artifacts');
  assert.equal(result.counts?.analyzedFiles, 2, 'analyzed = PostgreSQL-dialect artifacts judged (migration + query)');
  assert.equal(result.counts?.skippedFiles, 2, 'skipped = non-PG + dialect-unknown');
});

// ---------------------------------------------------------------------------
// Objective B — assessment artifact-role consistency (S3E-F02)
// ---------------------------------------------------------------------------

test('S3E-B1: plain missing-RLS keeps artifactRole unknown in the FINAL normalized assessment', async () => {
  const result = await runRlsProvider({ 'db/migrations/0001_users.up.sql': TABLE_NO_RLS });
  const findings = result.findings ?? [];
  assert.equal(findings.length, 1);
  assert.equal(findings[0].assessment?.artifactRole, 'unknown', 'provider no longer pre-attaches production');
  assert.equal(findings[0].assessment?.disposition, 'hardening');
  assert.equal(findings[0].assessment?.mode, 'harden');
  assert.equal(findings[0].assessment?.confirmation, 'observation');
  // FINAL normalized assessment — the downstream reconciliation must not
  // repopulate an unsupported production role.
  const normalized = assessFindings([structuredClone(findings[0])]);
  assert.equal(normalized[0].assessment?.artifactRole, 'unknown', 'final normalized role stays unknown');
  assert.equal(normalized[0].assessment?.disposition, 'hardening');
});

test('S3E-B2: inert-policy and client-direct findings keep the shared assessment inference (unchanged boundary)', async () => {
  const inert = await runRlsProvider({
    '001_posts.sql': PG_MARKED('CREATE TABLE posts (id BIGINT PRIMARY KEY);\nCREATE POLICY "read" ON posts USING (true);\n'),
  });
  const inertFinding = (inert.findings ?? [])[0];
  assert.equal(inertFinding.assessment, undefined, 'no pre-attached assessment — shared inference applies');
  const normalizedInert = assessFindings([structuredClone(inertFinding)]);
  assert.equal(normalizedInert[0].assessment?.artifactRole, 'production', 'shared assessFinding inference untouched by this stage');
});

// ---------------------------------------------------------------------------
// Objective C — RLS recommendation and observation accuracy (S3E-F03)
// ---------------------------------------------------------------------------

test('S3E-C1: inert-policy message keeps established PostgreSQL semantics, never claims every-row exposure', async () => {
  const result = await runRlsProvider({
    '001_posts.sql': PG_MARKED('CREATE TABLE posts (id BIGINT PRIMARY KEY);\nCREATE POLICY "read" ON posts USING (true);\n'),
  });
  const [finding] = result.findings ?? [];
  assert.equal(finding.severity, 'critical', 'REG-004 inert-policy severity preserved');
  assert.match(finding.message ?? '', /never runs/);
  assert.match(finding.message ?? '', /in the inspected SQL artifacts/);
  assert.match(finding.message ?? '', /Postgres does not enforce row-level security policies/);
  assert.match(finding.message ?? '', /no row-level protection/);
  assert.doesNotMatch(finding.message ?? '', /readable and writable|every row is readable/);
  assert.match(finding.message ?? '', /Actual row exposure is not established/);
});

test('S3E-C2: client-direct message distinguishes observed dependency/layout from demonstrated access', async () => {
  const result = await runRlsProvider(
    {
      'supabase/migrations/001_init.sql': PG_MARKED('CREATE TABLE orders (id BIGINT PRIMARY KEY);\n'),
    },
    [],
    { sql: true, supabase: true },
  );
  const [finding] = result.findings ?? [];
  assert.equal(finding.severity, 'critical', 'REG-004 client-direct severity preserved (MC02 scope attribution unchanged)');
  assert.match(finding.message ?? '', /Supabase JS client is a dependency/);
  assert.match(finding.message ?? '', /in the inspected SQL artifacts/);
  assert.doesNotMatch(finding.message ?? '', /can read and write every row/);
  assert.match(finding.message ?? '', /not established by this observation/);
});

test('S3E-C3: missing-RLS message qualifies the inspected scope and requires verification prerequisites', async () => {
  const result = await runRlsProvider({ 'db/migrations/0001_users.up.sql': TABLE_NO_RLS });
  const [finding] = result.findings ?? [];
  assert.equal(finding.severity, 'medium', 'REG-004 hardening severity preserved');
  assert.match(finding.message ?? '', /in the inspected SQL artifacts/);
  assert.match(finding.message ?? '', /depends on how the application accesses/);
  assert.match(finding.message ?? '', /deployed database state is not independently established/);
  const fix = finding.fixSummary ?? '';
  assert.match(fix, /Investigate/);
  assert.match(fix, /participates in the deployed schema/);
  assert.match(fix, /access paths and relevant privileges/);
  assert.match(fix, /only if the investigation establishes that the hardening is appropriate/, 'S3E-R03: corrective change conditional on the investigation');
  assert.match(fix, /ACTUAL ownership column/);
  assert.match(fix, /ENABLE ROW LEVEL SECURITY/);
  assert.doesNotMatch(fix, /tenant_id/, 'no invented tenant column');
});

test('S3E-C4: inert-policy fixSummary preserves ENABLE semantics with conditional verification prerequisites', async () => {
  const result = await runRlsProvider({
    '001_posts.sql': PG_MARKED('CREATE TABLE posts (id BIGINT PRIMARY KEY);\nCREATE POLICY "read" ON posts USING (true);\n'),
  });
  const [finding] = result.findings ?? [];
  const fix = finding.fixSummary ?? '';
  assert.match(fix, /ENABLE ROW LEVEL SECURITY/);
  assert.match(fix, /policies take effect/);
  assert.match(fix, /intended deployed schema/, 'S3E-R03: artifact participation verification');
  assert.match(fix, /intended access model/, 'S3E-R03: policy-intent verification');
  assert.match(fix, /without breaking legitimate access/, 'S3E-R03: legitimate access preserved');
  assert.match(fix, /relevant privileges and application access paths/, 'S3E-R03: privileges and access paths verified');
});

// ---------------------------------------------------------------------------
// F04-R replay — discovery-completeness distinctions preserved
// ---------------------------------------------------------------------------

test('S3E-R-A: readable RLS-enabled artifacts + unlistable directory → partially-completed, no complete conclusion', async () => {
  const result = await runRlsProvider(
    {
      'db/migrations/0001_users.up.sql': TABLE_WITH_RLS,
      'db/migrations/0002_projects.up.sql': TABLE_WITH_RLS.replace(/users/g, 'projects'),
    },
    [{ rel: 'hidden-migrations', mode: 0 }],
  );
  assert.equal((result.findings ?? []).length, 0);
  assert.equal(result.status, 'partially-completed');
  const limitations = (result.limitations ?? []).join('\n');
  assert.match(limitations, /discovery incomplete/);
  assert.match(limitations, /RLS inspection admitted/, 'admission transparency still disclosed');
  assert.doesNotMatch(limitations, /strict subset|different supported prefix populations|identical content/, 'no definitive inventory comparison');
});

test('S3E-R-B: no collected eligible artifacts + unlistable directory → failed, never positive non-applicability', async () => {
  const result = await runRlsProvider({}, [{ rel: 'only-migrations', mode: 0 }]);
  assert.equal((result.findings ?? []).length, 0);
  assert.equal(result.status, 'failed');
  assert.match((result.limitations ?? []).join('\n'), /discovery incomplete/);
  assert.doesNotMatch((result.limitations ?? []).join('\n'), /RLS inspection admitted/, 'nothing admitted — no admission disclosure');
});

test('S3E-R-C: zero collected artifacts with COMPLETE discovery stays positively not-applicable', async () => {
  const result = await runRlsProvider({});
  assert.equal((result.findings ?? []).length, 0);
  assert.equal(result.status, 'not-applicable');
});
