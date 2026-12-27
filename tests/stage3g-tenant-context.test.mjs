// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3G discriminating controls — bounded tenant-relationship
 * context in RLS recommendations (S3G-F01..F05):
 *
 * - F01: the aggregate-root candidate is STRUCTURAL only — never promoted to
 *   tenant identity, ownership or isolation enforcement; non-tenant lookup
 *   tables receive the same candidate wording (control D).
 * - F02: no per-table column attribution is transferred (independent
 *   scopeColumns/scopedEntities arrays); per-finding recommendations keep
 *   their generic investigation-first wording.
 * - F03: schema/component attribution is not established by the aggregating
 *   parser; same-named tables across schemas/components never merge claims.
 * - F04: reuse of the admitted PostgreSQL population only; withheld under
 *   incomplete discovery; no Prisma precedence.
 * - F05: historical ALTER/DROP effects are not reconstructed — inspected
 *   declarations are not effective deployed schema state.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rlsProvider, tenantRelationshipDisclosures } from '../src/providers/rls.mjs';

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
  const dir = mkdtempSync(join(tmpdir(), 'vibe-3g-'));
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

const TENANTS = 'CREATE TABLE tenants (id bigserial PRIMARY KEY);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
const TENANTS_RLS = 'CREATE TABLE tenants (id bigserial PRIMARY KEY);\nALTER TABLE tenants ENABLE ROW LEVEL SECURITY;\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
const USERS_TENANT = 'CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
const ORDERS_TENANT = 'CREATE TABLE orders (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
const USERS_RLS =
  'CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nALTER TABLE users ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "tenant" ON users USING (tenant_id = 1);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';

// ---------------------------------------------------------------------------
// F01 — structural candidate, never tenant identity
// ---------------------------------------------------------------------------

test('S3G-A: supported tenant-shaped graph yields a STRUCTURAL candidate disclosure with non-claims', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/migrations/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'db/migrations/0002_users.sql', content: USERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'db/migrations/0003_orders.sql', content: ORDERS_TENANT, orderIndex: 3 }),
    ],
    false,
  );
  assert.equal(lines.length, 3);
  assert.match(lines[0], /structural aggregate-root candidate `tenants`/);
  assert.match(lines[0], /referenced by 2 table\(s\) \(orders, users\)/);
  assert.match(lines[0], /NOT established tenant identity, ownership or isolation enforcement/);
  assert.match(lines[1], /tenant scope-column candidate\(s\): tenant_id/);
  assert.match(lines[1], /per-table attribution is NOT preserved by the parser/);
  assert.match(lines[2], /historical ALTER\/DROP effects are not reconstructed/);
});

test('S3G-D: a non-tenant lookup table satisfying the same predicate receives the same candidate wording', () => {
  const COUNTRIES = 'CREATE TABLE countries (id bigserial PRIMARY KEY, iso text);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001_countries.sql', content: COUNTRIES, orderIndex: 1 }),
      rlsFile({ name: 'db/0002_users.sql', content: 'CREATE TABLE users (id bigserial PRIMARY KEY, country_id bigint REFERENCES countries(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 2 }),
      rlsFile({ name: 'db/0003_orders.sql', content: 'CREATE TABLE orders (id bigserial PRIMARY KEY, country_id bigint REFERENCES countries(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 3 }),
    ],
    false,
  );
  assert.match(lines[0], /structural aggregate-root candidate `countries`/);
  assert.match(lines[0], /STRUCTURAL foreign-key candidate only/);
  assert.doesNotMatch(lines[0], /(?<!NOT )established tenant identity/, 'lookup table never promoted to tenant identity');
  assert.match(lines[0], /NOT established tenant identity/);
});

test('S3G-C: tied aggregate-root candidates refuse to guess — no disclosure', () => {
  const ROOT_A = 'CREATE TABLE root_a (id bigserial PRIMARY KEY);\n';
  const ROOT_B = 'CREATE TABLE root_b (id bigserial PRIMARY KEY);\n';
  const T1 = 'CREATE TABLE t1 (id bigserial PRIMARY KEY, a bigint REFERENCES root_a(id), b bigint REFERENCES root_b(id));\n';
  const T2 = 'CREATE TABLE t2 (id bigserial PRIMARY KEY, a bigint REFERENCES root_a(id), b bigint REFERENCES root_b(id));\n';
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: `${ROOT_A}${ROOT_B}${T1}${T2}` }),
    ],
    false,
  );
  assert.deepEqual(lines, [], 'ambiguous candidates withhold the relationship claim');
});

// ---------------------------------------------------------------------------
// F02/F03 — no per-table attribution, no schema/component transfer
// ---------------------------------------------------------------------------

test('S3G-F: different referencing tables with different scope columns never attach columns to tables', () => {
  const U = 'CREATE TABLE users (id bigserial PRIMARY KEY, account_id bigint REFERENCES tenants(id));\n';
  const O = 'CREATE TABLE orders (id bigserial PRIMARY KEY, org_id bigint REFERENCES tenants(id));\n';
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: `${TENANTS}${U}${O}` }),
    ],
    false,
  );
  const text = lines.join('\n');
  assert.match(text, /account_id, org_id/);
  assert.doesNotMatch(text, /users.*account_id|account_id.*users|orders.*org_id|org_id.*orders/, 'no table-to-column association claimed');
  assert.match(text, /per-table attribution is NOT preserved/);
});

test('S3G-G: same-named tables in separate schemas never merge relationship claims', () => {
  const A_TENANTS = 'CREATE TABLE a.tenants (id bigserial PRIMARY KEY);\n';
  const A_USERS = 'CREATE TABLE a.users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const B_USERS = 'CREATE TABLE b.users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: `${A_TENANTS}${A_USERS}${B_USERS}` })],
    false,
  );
  assert.deepEqual(lines, [], 'aggregated same-name tables establish no unambiguous candidate — claim withheld');
});

test('S3G-H: same-named tables in separate migration components never merge relationship claims', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'svc-a/0001.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'svc-a/0002.sql', content: USERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'svc-b/0001.sql', content: 'CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 1 }),
    ],
    false,
  );
  assert.deepEqual(lines, [], 'cross-component aggregation establishes no unambiguous candidate — claim withheld');
});

test('S3G-M: a tenant-named column without attributable relationship evidence is never claimed', () => {
  const NO_FK = 'CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id bigint);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: `${NO_FK}` })],
    false,
  );
  assert.deepEqual(lines, [], 'name alone establishes nothing');
});

// ---------------------------------------------------------------------------
// F04 — admitted population reuse, completeness gating, no Prisma precedence
// ---------------------------------------------------------------------------

test('S3G-I: mixed PostgreSQL/non-PostgreSQL artifacts — only the admitted population feeds the parser', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: TENANTS }),
      rlsFile({ name: 'db/0002.sql', content: USERS_TENANT }),
      rlsFile({ name: 'db/0003.sql', content: ORDERS_TENANT }),
      // Non-PG artifacts are simply not passed in (the provider passes pgFiles).
    ],
    false,
  );
  assert.match(lines[0], /referenced by 2 table\(s\)/);
});

test('S3G-J: incomplete discovery withholds the relationship disclosure', async () => {
  const result = await runRlsProvider(
    {
      'db/0001.sql': TENANTS,
      'db/0002.sql': USERS_TENANT,
      'db/0003.sql': ORDERS_TENANT,
    },
    [{ rel: 'hidden-migrations', mode: 0 }],
  );
  const limitations = (result.limitations ?? []).join('\n');
  assert.match(limitations, /discovery incomplete/);
  assert.doesNotMatch(limitations, /aggregate-root candidate/, 'candidate claim withheld under incomplete discovery');
});

test('S3G-L: mixed Prisma/SQL stack transfers no Prisma descriptor into RLS context', async () => {
  const sqlOnly = await runRlsProvider(
    {
      'db/0001.sql': TENANTS,
      'db/0002.sql': USERS_TENANT,
      'db/0003.sql': ORDERS_TENANT,
    },
    [],
    { sql: true },
  );
  const mixed = await runRlsProvider(
    {
      'db/0001.sql': TENANTS,
      'db/0002.sql': USERS_TENANT,
      'db/0003.sql': ORDERS_TENANT,
    },
    [],
    { sql: true, prisma: true },
  );
  assert.deepEqual(mixed.limitations, sqlOnly.limitations, 'no Prisma precedence or descriptor transfer in the RLS provider');
});

// ---------------------------------------------------------------------------
// F05 — historical declarations are not effective schema state
// ---------------------------------------------------------------------------

test('S3G-K: a relationship subsequently removed still yields only the non-reconstruction disclosure', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'db/0002.sql', content: USERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'db/0003.sql', content: ORDERS_TENANT, orderIndex: 3 }),
      rlsFile({ name: 'db/0004_drop.sql', content: 'ALTER TABLE orders DROP CONSTRAINT orders_tenant_id_fkey;\n', orderIndex: 4 }),
    ],
    false,
  );
  assert.match(lines[0], /structural aggregate-root candidate/);
  assert.match(lines[2], /historical ALTER\/DROP effects are not reconstructed/);
  assert.match(lines[2], /not effective deployed schema state/);
  assert.doesNotMatch(lines.join('\n'), /effective deployed schema state is established|deployed schema state is established/, 'no effective-state claim');
});

// ---------------------------------------------------------------------------
// B — existing RLS outcomes preserved; no isolation-verification claim
// ---------------------------------------------------------------------------

test('S3G-B: RLS-enabled/policy-present control keeps outcomes; findings keep generic wording', async () => {
  const result = await runRlsProvider({
    'db/0001.sql': TENANTS_RLS,
    'db/0002.sql': USERS_RLS,
    'db/0003.sql': ORDERS_TENANT,
  });
  const findings = result.findings ?? [];
  assert.equal(findings.length, 1, 'only the unprotected orders table is flagged');
  assert.equal(findings[0].file, 'db/0003.sql');
  assert.equal(findings[0].severity, 'medium');
  assert.match(findings[0].fixSummary ?? '', /Investigate whether/, 'generic investigation-first wording preserved');
  assert.doesNotMatch(findings[0].fixSummary ?? '', /tenant_id|scope column/, 'no per-finding column transfer (S3G-F02)');
  const limitations = (result.limitations ?? []).join('\n');
  assert.match(limitations, /structural aggregate-root candidate `tenants`/);
  assert.doesNotMatch(limitations, /isolation enforcement is established|verified tenant|enforced/, 'no isolation-verification claim');
});

test('S3G-E: an unrelated table without the candidate relationship is not listed among the scoped entities', () => {
  const UNRELATED = 'CREATE TABLE audit_log (id bigserial PRIMARY KEY, note text);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: TENANTS }),
      rlsFile({ name: 'db/0002.sql', content: USERS_TENANT }),
      rlsFile({ name: 'db/0003.sql', content: ORDERS_TENANT }),
      rlsFile({ name: 'db/0004.sql', content: UNRELATED }),
    ],
    false,
  );
  assert.match(lines[0], /referenced by 2 table\(s\) \(orders, users\)/);
  assert.doesNotMatch(lines[0], /audit_log/, 'unrelated tables never listed as scoped entities');
});
