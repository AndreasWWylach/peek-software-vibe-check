// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C6-B contract fixtures — bounded RLS correctness and
 * dialect applicability (C6B-R01..R05) plus the consolidated closure findings
 * (C6B-F01..F04): component-scoped table identity, Supabase promotion
 * attribution, duplicate-index ordering, and withheld absence assertions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rlsProvider } from '../src/providers/rls.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */

/**
 * @param {Record<string, string>} files — repo-relative path → content.
 * @param {Record<string, boolean>} [stack]
 * @returns {Promise<{ record: ProviderResult & { findings: import('../src/types.mjs').Finding[] } }>}
 */
async function run(files, stack = { sql: true }) {
  const dir = mkdtempSync(join(tmpdir(), 'vibe-c6b-'));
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
    const record = /** @type {ProviderResult & { findings: import('../src/types.mjs').Finding[] }} */ (
      Array.isArray(result) ? { findings: result } : result
    );
    return { record };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** PG-dialect marker line so fixtures classify as PostgreSQL artifacts. */
const PG = 'CREATE EXTENSION IF NOT EXISTS "uuid-ossp";';

// ---------------------------------------------------------------------------
// C6B-R01 — artifact-level dialect applicability
// ---------------------------------------------------------------------------

test('R01 PostgreSQL-only artifact keeps the legitimate RLS finding (control)', async () => {
  const { record } = await run({
    '001_init.sql': `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`,
  });
  assert.equal(record.findings.length, 1);
  assert.equal(record.findings[0].source.ruleId, 'missing-rls');
  assert.equal(record.status, undefined, 'plain completed path');
  assert.deepEqual(record.counts, { eligibleFiles: 1, analyzedFiles: 1, skippedFiles: 0 });
});

test('R01 ClickHouse-only artifact is a typed non-applicability', async () => {
  const { record } = await run({
    '001_init.sql': 'CREATE TABLE events (x UInt64, ts DateTime) ENGINE = MergeTree ORDER BY ts;\n',
  });
  assert.equal(record.findings.length, 0);
  assert.equal(record.status, 'not-applicable');
  assert.match(record.reason ?? '', /no RLS concept/);
  assert.match((record.limitations ?? []).join(' '), /clickhouse/i);
  assert.deepEqual(record.counts, { eligibleFiles: 1, analyzedFiles: 0, skippedFiles: 1 });
});

test('R01 mixed-dialect repo: ClickHouse artifact is never judged by PostgreSQL RLS', async () => {
  const { record } = await run({
    '001_init.sql': `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`,
    '002_events.sql': 'CREATE TABLE events (x UInt64) ENGINE = MergeTree ORDER BY x;\n',
  });
  // Only the PostgreSQL artifact is judged — the ClickHouse table must NOT
  // produce an RLS finding, and its exclusion must be disclosed.
  assert.equal(record.findings.length, 1);
  assert.match(record.findings[0].title, /orders/);
  assert.ok((record.limitations ?? []).some((l) => /clickhouse/i));
  assert.deepEqual(record.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1 });
});

test('R01 unknown dialect in a Postgres-marked repo is excluded and disclosed, never judged', async () => {
  const { record } = await run(
    {
      '001_init.sql': `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`,
      '002_plain.sql': 'CREATE TABLE legacy (id BIGINT PRIMARY KEY);\n',
    },
    { sql: true, supabase: true },
  );
  // The repository-wide supabase marker must NOT authorize RLS conclusions for
  // the dialect-unknown artifact — only `orders` is judged.
  assert.equal(record.findings.length, 1);
  assert.match(record.findings[0].title, /orders/);
  assert.ok((record.limitations ?? []).some((l) => /unestablished dialect/.test(l)));
  assert.deepEqual(record.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1 });
});

test('R01 repository-wide marker does not create findings in a wholly unknown-dialect repo', async () => {
  const { record } = await run(
    { '001_plain.sql': 'CREATE TABLE legacy (id BIGINT PRIMARY KEY);\n' },
    { sql: true, supabase: true },
  );
  assert.equal(record.findings.length, 0);
  assert.equal(record.status, 'partially-completed', 'dialect applicability unestablished');
  assert.match((record.limitations ?? []).join(' '), /unestablished dialect/);
});

// ---------------------------------------------------------------------------
// C6B-R02 — table and component identity
// ---------------------------------------------------------------------------

test('R02 identically named tables in different schemas are never merged', async () => {
  const { record } = await run({
    '001_init.sql': `${PG}
CREATE TABLE a.users (id BIGINT PRIMARY KEY);
ALTER TABLE a.users ENABLE ROW LEVEL SECURITY;
CREATE TABLE b.users (id BIGINT PRIMARY KEY);
`,
  });
  // schema a.users is protected; schema b.users is not — the qualified
  // identity keeps them apart.
  assert.equal(record.findings.length, 1);
  assert.match(record.findings[0].title, /b\.users/);
  assert.doesNotMatch(record.findings[0].title ?? '', /a\.users/);
});

test('R02 unqualified reference with ambiguous same-named tables is left unresolved, disclosed', async () => {
  const { record } = await run({
    '001_init.sql': `${PG}
CREATE TABLE a.users (id BIGINT PRIMARY KEY);
CREATE TABLE b.users (id BIGINT PRIMARY KEY);
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
`,
  });
  // The unqualified ALTER cannot be attributed — C6B-F04: absence assertions
  // for the ambiguous candidates are withheld, never invented away.
  assert.equal(record.findings.length, 0, 'no definitive absence assertion under ambiguity');
  assert.equal(record.status, 'partially-completed');
  assert.ok((record.limitations ?? []).some((l) => /could not be attributed/.test(l)));
  assert.ok((record.limitations ?? []).some((l) => /assertions withheld for 2 table\(s\) \(a\.users, b\.users\)/.test(l)));
});

test('R02 identically named tables in independent migration components are never merged (C6B-F01)', async () => {
  const { record } = await run({
    'svc-a/001_init.sql': `${PG}
CREATE TABLE public.orders (id BIGINT PRIMARY KEY);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
`,
    'svc-b/001_init.sql': `${PG}
CREATE TABLE public.orders (id BIGINT PRIMARY KEY);
`,
  });
  // Each component's table keeps its own state — svc-a stays protected,
  // svc-b's unprotected table is the only finding.
  assert.equal(record.findings.length, 1);
  assert.equal(record.findings[0].file, 'svc-b/001_init.sql');
  assert.match(record.findings[0].title, /public\.orders/);
});

// ---------------------------------------------------------------------------
// C6B-R03 — migration ordering
// ---------------------------------------------------------------------------

test('R03 numeric ordering: migration 9 sorts before migration 10 (state transitions respected)', async () => {
  const { record } = await run({
    '9_init.sql': `${PG}\nCREATE TABLE clients (id BIGINT PRIMARY KEY);\n`,
    '10_guard.sql': 'ALTER TABLE clients ENABLE ROW LEVEL SECURITY;\n',
  });
  // Numeric order (9 < 10) means the ENABLE in file 10 lands last → protected.
  assert.equal(record.findings.length, 0);
});

test('R03 unestablished ordering with conflicting cross-file transitions makes no definitive assertion', async () => {
  const { record } = await run({
    'create.sql': `${PG}\nCREATE TABLE clients (id BIGINT PRIMARY KEY);\n`,
    'enable.sql': 'ALTER TABLE clients ENABLE ROW LEVEL SECURITY;\n',
  });
  // Neither file carries the numeric convention → ordering unestablished → the
  // final state cannot be asserted and no definitive finding is emitted.
  assert.equal(record.findings.length, 0);
  assert.ok((record.limitations ?? []).some((l) => /execution order unestablished/.test(l)));
  assert.ok((record.limitations ?? []).some((l) => /state for 1 table\(s\) \(clients\) is uncertain/.test(l)));
});

test('R03 single-file state transitions stay definitive even without numeric naming', async () => {
  const { record } = await run({
    'create.sql': `${PG}
CREATE TABLE clients (id BIGINT PRIMARY KEY);
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
`,
  });
  assert.equal(record.findings.length, 0, 'intra-file last-statement-wins remains authoritative');
});

test('F03 duplicate numeric prefixes within a scope: conflicting cross-file transitions are not asserted', async () => {
  const { record } = await run({
    '001_create.sql': `${PG}
CREATE TABLE clients (id BIGINT PRIMARY KEY);
`,
    '001_enable.sql': 'ALTER TABLE clients ENABLE ROW LEVEL SECURITY;\n',
  });
  // Equal numeric indexes do not establish execution order → no definitive
  // final-state assertion, disclosed with the duplicate-prefix reason.
  assert.equal(record.findings.length, 0);
  assert.equal(record.status, 'partially-completed');
  assert.ok((record.limitations ?? []).some((l) => /duplicate numeric prefix/.test(l)));
  assert.ok((record.limitations ?? []).some((l) => /state for 1 table\(s\) \(clients\) is uncertain/.test(l)));
});

// ---------------------------------------------------------------------------
// C6B-R04 — inspection integrity
// ---------------------------------------------------------------------------

test('R04 unreadable artifact in the SAME scope withholds absence assertions — never a clean completion', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), 'vibe-c6b-'));
  try {
    writeFileSync(join(dir, '001_init.sql'), `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`);
    writeFileSync(join(dir, '002_secret.sql'), `${PG}\nCREATE TABLE secret (id BIGINT PRIMARY KEY);\n`);
    chmodSync(join(dir, '002_secret.sql'), 0o000);
    const result = await rlsProvider.run(
      /** @type {any} */ ({}),
      /** @type {any} */ ({ repoRoot: dir, targets: [dir], stack: { sql: true }, log: () => {} }),
    );
    const record = /** @type {ProviderResult & { findings: import('../src/types.mjs').Finding[] }} */ (result);
    assert.equal(record.status, 'partially-completed', 'incomplete usable inspection');
    assert.equal(record.findings.length, 0, 'absence assertion withheld under same-scope unreadable artifact');
    assert.ok((record.limitations ?? []).some((l) => /could not be read/.test(l)));
    assert.ok((record.limitations ?? []).some((l) => /assertions withheld for 1 table\(s\) in migration scope '\.'/.test(l)));
    assert.deepEqual(record.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1 });
  } finally {
    chmodSync(join(dir, '002_secret.sql'), 0o644);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('R04 unreadable artifact in a DIFFERENT scope never suppresses findings (control)', async (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('root bypasses chmod-based unreadability');
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), 'vibe-c6b-'));
  try {
    writeFileSync(join(dir, '001_init.sql'), `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`);
    mkdirSync(join(dir, 'misc'));
    writeFileSync(join(dir, 'misc', '002_secret.sql'), `${PG}\nCREATE TABLE secret (id BIGINT PRIMARY KEY);\n`);
    chmodSync(join(dir, 'misc', '002_secret.sql'), 0o000);
    const result = await rlsProvider.run(
      /** @type {any} */ ({}),
      /** @type {any} */ ({ repoRoot: dir, targets: [dir], stack: { sql: true }, log: () => {} }),
    );
    const record = /** @type {ProviderResult & { findings: import('../src/types.mjs').Finding[] }} */ (result);
    assert.equal(record.findings.length, 1, 'unrelated component does not withhold the legitimate finding');
    assert.match(record.findings[0].title, /orders/);
    assert.ok((record.limitations ?? []).some((l) => /could not be read/.test(l)));
    assert.deepEqual(record.counts, { eligibleFiles: 2, analyzedFiles: 1, skippedFiles: 1 });
  } finally {
    chmodSync(join(dir, 'misc', '002_secret.sql'), 0o644);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('F02 mixed-component Supabase repo: client-direct severity promotion is withheld and disclosed', async () => {
  const { record } = await run(
    {
      'svc-a/001_init.sql': `${PG}\nCREATE TABLE accounts (id BIGINT PRIMARY KEY);\nALTER TABLE accounts ENABLE ROW LEVEL SECURITY;\n`,
      'svc-b/001_init.sql': `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`,
    },
    { sql: true, supabase: true },
  );
  // The repo-wide SDK dependency cannot be attributed to a specific component
  // across two migration scopes → severity stays bounded (medium), disclosed.
  assert.equal(record.findings.length, 1);
  assert.match(record.findings[0].title, /orders/);
  assert.equal(record.findings[0].severity, 'medium');
  assert.ok((record.limitations ?? []).some((l) => /promotion withheld/.test(l)));
  assert.equal(record.status, 'partially-completed');
});

test('F02 single-scope Supabase repo keeps the critical promotion (control)', async () => {
  const { record } = await run(
    {
      '001_init.sql': `${PG}\nCREATE TABLE orders (id BIGINT PRIMARY KEY);\n`,
    },
    { sql: true, supabase: true },
  );
  assert.equal(record.findings.length, 1);
  assert.equal(record.findings[0].severity, 'critical');
  assert.ok(!(record.limitations ?? []).some((l) => /promotion withheld/.test(l)));
});

// ---------------------------------------------------------------------------
// C6B-R05 — preserved REG-004 assessment contract (control)
// ---------------------------------------------------------------------------

test('R05 REG-004 assessment contract preserved through the C6-B revision', async () => {
  const { record } = await run(
    {
      '001_init.sql': `${PG}\nCREATE TABLE logs (id BIGINT PRIMARY KEY);\n`,
    },
    { sql: true, postgres: true },
  );
  assert.equal(record.findings.length, 1);
  const finding = record.findings[0];
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.assessment?.disposition, 'hardening');
  assert.equal(finding.assessment?.mode, 'harden');
  assert.equal(finding.assessment?.confirmation, 'observation');
  assert.match(finding.assessment?.rationale ?? '', /defense-in-depth/i);
});
