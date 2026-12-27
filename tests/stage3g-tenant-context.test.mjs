// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3G discriminating controls — bounded tenant-relationship
 * context in RLS recommendations (S3G-F01..F05, S3G-R01..R04,
 * S3G-R01-R):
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
 * - R01-R: every displayed fact derives from the SINGLE producing migration
 *   scope's own descriptor — a cross-component aggregate never leaks into
 *   the displayed evidence population; distinct referencing-table names
 *   across schemas withhold (foreign-key target resolution unestablished).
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

/** Minimal RLS-analysis table records for direct disclosure calls.
 * @param {string[]} identities — `${schema}.${table}` or `table`.
 * @returns {Array<{ identity: string; schema: string | null }>}
 */
function tablesFor(identities) {
  return identities.map((identity) => ({
    identity,
    schema: identity.includes('.') ? identity.split('.')[0] : null,
  }));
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

test('S3G-A: supported tenant-shaped graph yields structural candidate lines with fixed non-claims', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/migrations/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'db/migrations/0002_users.sql', content: USERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'db/migrations/0003_orders.sql', content: ORDERS_TENANT, orderIndex: 3 }),
    ],
    false,
    false,
    tablesFor(['tenants', 'users', 'orders']),
  );
  assert.equal(lines.length, 5);
  assert.match(lines[0], /structural aggregate-root candidate `tenants`/);
  assert.match(lines[0], /migration scope\(s\): db\/migrations/);
  assert.match(lines[0], /referenced by 2 table\(s\) \(orders, users\)/);
  assert.equal(lines[1], 'the candidate is a STRUCTURAL foreign-key inference only — tenant identity, ownership and isolation enforcement are NOT established');
  assert.equal(lines[2], 'effective ownership columns are NOT established and per-table attribution is NOT preserved by the parser — verify the actual ownership column per table');
  assert.equal(lines[3], 'a migration-directory scope does NOT establish an independently deployed database or application component and schema attribution is NOT established; foreign-key target resolution across schemas is NOT established; historical ALTER/DROP effects are not reconstructed — inspected declarations are not effective deployed schema state');
  assert.match(lines[4], /whether these relationships represent tenant ownership is NOT established/);
  assert.match(lines[4], /foreign-key columns referencing the aggregate-root candidate: tenant_id/);
});

test('S3G-D: a non-tenant lookup table satisfying the same predicate receives the same structural, neutral wording', () => {
  const COUNTRIES = 'CREATE TABLE countries (id bigserial PRIMARY KEY, iso text);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001_countries.sql', content: COUNTRIES, orderIndex: 1 }),
      rlsFile({ name: 'db/0002_users.sql', content: 'CREATE TABLE users (id bigserial PRIMARY KEY, country_id bigint REFERENCES countries(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 2 }),
      rlsFile({ name: 'db/0003_orders.sql', content: 'CREATE TABLE orders (id bigserial PRIMARY KEY, country_id bigint REFERENCES countries(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 3 }),
    ],
    false,
    false,
    tablesFor(['countries', 'users', 'orders']),
  );
  assert.match(lines[0], /structural aggregate-root candidate `countries`/);
  assert.doesNotMatch(lines[1], /(?<!NOT )established tenant identity/, 'lookup table never promoted to tenant identity');
  assert.match(lines[4], /whether these relationships represent tenant ownership is NOT established/);
  assert.doesNotMatch(lines[4], /tenant scope-column/, 'neutral terminology — no tenant-column naming');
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
    false,
    tablesFor(['root_a', 'root_b', 't1', 't2']),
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
    false,
    tablesFor(['tenants', 'users', 'orders']),
  );
  const text = lines.join('\n');
  assert.match(text, /account_id, org_id/);
  assert.doesNotMatch(text, /users.*account_id|account_id.*users|orders.*org_id|org_id.*orders/, 'no table-to-column association claimed');
  assert.equal(lines[2], 'effective ownership columns are NOT established and per-table attribution is NOT preserved by the parser — verify the actual ownership column per table');
});

test('S3G-G: same-named tables in separate schemas never merge relationship claims', () => {
  const A_TENANTS = 'CREATE TABLE a.tenants (id bigserial PRIMARY KEY);\n';
  const A_USERS = 'CREATE TABLE a.users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const B_USERS = 'CREATE TABLE b.users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: `${A_TENANTS}${A_USERS}${B_USERS}` })],
    false,
    false,
    tablesFor(['a.tenants', 'a.users', 'b.users']),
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
    false,
    tablesFor(['tenants', 'users']),
  );
  assert.deepEqual(lines, [], 'cross-component aggregation establishes no unambiguous candidate — claim withheld');
});

test('S3G-M: a tenant-named column without attributable relationship evidence is never claimed', () => {
  const NO_FK = 'CREATE TABLE users (id bigserial PRIMARY KEY, tenant_id bigint);\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: `${NO_FK}` })],
    false,
    false,
    tablesFor(['users']),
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
    false,
    tablesFor(['tenants', 'users', 'orders']),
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
    false,
    tablesFor(['tenants', 'users', 'orders']),
  );
  assert.match(lines[0], /structural aggregate-root candidate/);
  assert.equal(lines[3], 'a migration-directory scope does NOT establish an independently deployed database or application component and schema attribution is NOT established; foreign-key target resolution across schemas is NOT established; historical ALTER/DROP effects are not reconstructed — inspected declarations are not effective deployed schema state');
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
    false,
    tablesFor(['tenants', 'users', 'orders', 'audit_log']),
  );
  assert.match(lines[0], /referenced by 2 table\(s\) \(orders, users\)/);
  assert.doesNotMatch(lines[0], /audit_log/, 'unrelated tables never listed as scoped entities');
});

// ---------------------------------------------------------------------------
// R01 — cross-component and schema attribution gates
// ---------------------------------------------------------------------------

test('S3G-R01-A: cross-component aggregation of sub-threshold graphs manufactures no candidate', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'svc-a/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'svc-a/0002_orders.sql', content: ORDERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'svc-b/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'svc-b/0002_invoices.sql', content: 'CREATE TABLE invoices (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 2 }),
    ],
    false,
    false,
    tablesFor(['tenants', 'orders', 'invoices']),
  );
  assert.deepEqual(lines, [], 'no single component produces the candidate — withheld');
});

test('S3G-R01-B: same-named tables under separate schemas withhold the disclosure', () => {
  const A_TENANTS = 'CREATE TABLE a.tenants (id bigserial PRIMARY KEY);\n';
  const A_ORDERS = 'CREATE TABLE a.orders (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const B_TENANTS = 'CREATE TABLE b.tenants (id bigserial PRIMARY KEY);\n';
  const B_INVOICES = 'CREATE TABLE b.invoices (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: `${A_TENANTS}${A_ORDERS}${B_TENANTS}${B_INVOICES}` })],
    false,
    false,
    tablesFor(['a.tenants', 'a.orders', 'b.tenants', 'b.invoices']),
  );
  assert.deepEqual(lines, [], 'schema attribution ambiguous — withheld');
});

test('S3G-R01-C: a candidate invisible to the RLS provider scoped analysis is withheld', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'db/0001.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'db/0002.sql', content: USERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'db/0003.sql', content: ORDERS_TENANT, orderIndex: 3 }),
    ],
    false,
    false,
    tablesFor(['users', 'orders']), // candidate table missing from the scoped analysis
  );
  assert.deepEqual(lines, [], 'parser-only evidence never authorizes the disclosure');
});

// S3G-R01-R — every displayed fact derives from the single producing scope's
// evidence population (the aggregate of all admitted artifacts is never
// displayed); foreign-key target resolution across schemas unestablished.

test('S3G-R01R-A: cross-component aggregate never leaks into the displayed evidence population', () => {
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: 'svc-a/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'svc-a/0002_orders.sql', content: ORDERS_TENANT, orderIndex: 2 }),
      rlsFile({ name: 'svc-a/0003_users.sql', content: USERS_TENANT, orderIndex: 3 }),
      rlsFile({ name: 'svc-b/0001_tenants.sql', content: TENANTS, orderIndex: 1 }),
      rlsFile({ name: 'svc-b/0002_invoices.sql', content: 'CREATE TABLE invoices (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\nCREATE EXTENSION IF NOT EXISTS "uuid-ossp";\n', orderIndex: 2 }),
    ],
    false,
    false,
    tablesFor(['tenants', 'orders', 'users', 'invoices']),
  );
  assert.equal(lines.length, 5);
  assert.match(lines[0], /migration scope\(s\): svc-a/);
  assert.match(lines[0], /referenced by 2 table\(s\) \(orders, users\)/);
  assert.doesNotMatch(lines[0], /invoices/, 'component B references never enter the displayed evidence population');
});

test('S3G-R01R-B: distinct referencing-table names across schemas withhold — foreign-key target resolution unestablished', () => {
  const SQL =
    'CREATE TABLE a.tenants (id bigserial PRIMARY KEY);\n' +
    'CREATE TABLE a.orders (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n' +
    'CREATE TABLE a.users (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n' +
    'CREATE TABLE b.invoices (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n';
  const lines = tenantRelationshipDisclosures(
    [rlsFile({ name: 'db/0001.sql', content: SQL })],
    false,
    false,
    tablesFor(['a.tenants', 'a.orders', 'a.users', 'b.invoices']),
  );
  assert.deepEqual(lines, [], 'referencing tables spanning schemas establish no attributable candidate — withheld');
});

// ---------------------------------------------------------------------------
// R02 — essential qualifications survive bounds
// ---------------------------------------------------------------------------

test('S3G-R02-A: fixed non-claims survive long identifiers, paths and list saturation', () => {
  const LONG_ENTITY = `tenant_${'x'.repeat(700)}`;
  const LONG_REF_1 = `users_${'u'.repeat(400)}`;
  const LONG_REF_2 = `orders_${'o'.repeat(400)}`;
  const ROOT = `CREATE TABLE ${LONG_ENTITY} (id bigserial PRIMARY KEY);\n`;
  const R1 = `CREATE TABLE ${LONG_REF_1} (id bigserial PRIMARY KEY, c bigint REFERENCES ${LONG_ENTITY}(id));\n`;
  const R2 = `CREATE TABLE ${LONG_REF_2} (id bigserial PRIMARY KEY, c bigint REFERENCES ${LONG_ENTITY}(id));\n`;
  const scope = `${'deep/'.repeat(30)}migrations`;
  const lines = tenantRelationshipDisclosures(
    [
      rlsFile({ name: `${scope}/0001.sql`, content: ROOT, orderIndex: 1 }),
      rlsFile({ name: `${scope}/0002.sql`, content: R1, orderIndex: 2 }),
      rlsFile({ name: `${scope}/0003.sql`, content: R2, orderIndex: 3 }),
    ],
    false,
    false,
    tablesFor([LONG_ENTITY, LONG_REF_1, LONG_REF_2]),
  );
  assert.match(lines[0], /\(truncated\)/, 'variable fact line truncated under the bound');
  assert.equal(lines[1], 'the candidate is a STRUCTURAL foreign-key inference only — tenant identity, ownership and isolation enforcement are NOT established');
  assert.equal(lines[2], 'effective ownership columns are NOT established and per-table attribution is NOT preserved by the parser — verify the actual ownership column per table');
  assert.equal(lines[3], 'a migration-directory scope does NOT establish an independently deployed database or application component and schema attribution is NOT established; foreign-key target resolution across schemas is NOT established; historical ALTER/DROP effects are not reconstructed — inspected declarations are not effective deployed schema state');
  assert.match(lines[4], /^whether these relationships represent tenant ownership is NOT established/, 'tenancy non-claim precedes the variable column list');
});

// ---------------------------------------------------------------------------
// R04 — unreadable artifact boundary
// ---------------------------------------------------------------------------

test('S3G-R04-A: an unreadable SQL artifact withholds the relationship disclosure', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-3g-r04-'));
  try {
    for (const [rel, content] of Object.entries({
      'db/0001.sql': TENANTS,
      'db/0002.sql': USERS_TENANT,
      'db/0003.sql': ORDERS_TENANT,
      'db/0004_unreadable.sql': 'CREATE TABLE secret_links (id bigserial PRIMARY KEY, tenant_id bigint REFERENCES tenants(id));\n',
    })) {
      const abs = join(dir, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, content, 'utf8');
    }
    chmodSync(join(dir, 'db/0004_unreadable.sql'), 0);
    const result = /** @type {import('../src/types.mjs').ProviderResult} */ (
      await rlsProvider.run(
        /** @type {any} */ ({}),
        /** @type {any} */ ({ repoRoot: dir, targets: [dir], stack: { sql: true }, log: () => {} }),
      )
    );
    const limitations = (result.limitations ?? []).join('\n');
    assert.match(limitations, /could not be read/, 'existing unreadable-artifact limitation present');
    assert.doesNotMatch(limitations, /aggregate-root candidate/, 'population completeness not established — candidate withheld');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
