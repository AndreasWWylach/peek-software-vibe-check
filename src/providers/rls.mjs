// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview PostgreSQL/Supabase row-level-security provider (TD-008, SQL
 * flavor).
 *
 * In a Postgres/Supabase app the table-level tenant/access boundary is RLS —
 * not an ORM `where` clause. This provider (pure Node, no binary) checks that
 * boundary in the SQL migrations:
 *
 *   1. Every `CREATE TABLE` must be followed by
 *      `ALTER TABLE … ENABLE ROW LEVEL SECURITY` (`FORCE` also counts).
 *   2. A table with `CREATE POLICY` statements but RLS never enabled is the
 *      silent killer: the policies read like protection but Postgres ignores
 *      them, so the table is fully open.
 *
 * Precision first: the check only fires on SQL artifacts whose OWN dialect
 * signals establish PostgreSQL (C6B-R01). A repository-wide PostgreSQL marker
 * never authorizes RLS conclusions for unrelated or dialect-unknown artifacts;
 * ClickHouse/MySQL artifacts are excluded with typed disclosure.
 *
 * Component identity (C6B-F01/F02/F03/F04 + MC01/MC02): table identity is
 * scoped to the migration component (repo-relative directory) — independent
 * components are never merged, and a cross-directory reference that cannot be
 * attributed is disclosed and restricts the affected absence assertion
 * (directory separation is not established database identity); the Supabase
 * client-direct promotion is only attributable to a single migration scope
 * inside the canonical `supabase/` project tree, withheld and disclosed
 * otherwise; equal numeric prefixes do not establish execution order; absence
 * assertions are withheld where the same scope holds unreadable artifacts or
 * ambiguous references.
 */
import { readFileSync } from 'node:fs';
import { relative } from 'node:path';
import { collectFiles } from '../tenant/discover.mjs';
import { CREATE_TABLE_RE, parseSqlMigrations, stripComments, unquote } from '../tenant/parsers/sql.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').Finding} Finding */

/** The teardown this provider maps to (tenant/access boundary). */
const TEARDOWN_ID = 'TD-008';

/**
 * `ALTER TABLE [IF EXISTS] [ONLY] [schema.]table (ENABLE|DISABLE|FORCE|NO FORCE) ROW LEVEL SECURITY`
 * — captures schema (group 2, optional), table (group 2 or 1) and action (group 3).
 */
const ALTER_RLS_RE =
  /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)(?:\s*\.\s*("?[A-Za-z_][A-Za-z0-9_]*"?))?\s+(ENABLE|DISABLE|FORCE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY/gi;

/**
 * `CREATE POLICY [quoted name] ON [schema.]table` — captures schema (1, optional)
 * and table (2). The policy name is matched but not captured: Supabase's own
 * generated names are double-quoted and contain spaces (`"Enable read access"`).
 */
const CREATE_POLICY_RE =
  /\bCREATE\s+POLICY\s+(?:"(?:[^"]|"")*"|"?[A-Za-z_][A-Za-z0-9_]*"?)\s+ON\s+(?:"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\.\s*)?("?[A-Za-z_][A-Za-z0-9_]*"?)\b/gi;

/**
 * Postgres-only DDL/token signals. Deliberately conservative — nothing here is
 * valid MySQL (MySQL has no `CREATE TYPE`, `CREATE EXTENSION`, policies, RLS,
 * `::jsonb` casts, or `SERIAL`/`TIMESTAMPTZ` types), so a MySQL migration can
 * never be misread as Postgres.
 */
const PG_ONLY_RE =
  /\bCREATE\s+EXTENSION\b|\bCREATE\s+TYPE\b|\bALTER\s+TYPE\b|\b(?:BIGSERIAL|SMALLSERIAL|TIMESTAMPTZ|TIMETZ)\b|::(?:jsonb|uuid)\b|\b(?:gen_random_uuid|uuid_generate_v4)\s*\(|\bCREATE\s+POLICY\b|\bROW\s+LEVEL\s+SECURITY\b/i;

/**
 * ClickHouse-only signals (C6B-R01): `ENGINE = …` families that are not valid
 * PostgreSQL. Conservative bounded set.
 */
const CLICKHOUSE_RE =
  /\bENGINE\s*=\s*(MergeTree|ReplacingMergeTree|SummingMergeTree|AggregatingMergeTree|CollapsingMergeTree|VersionedCollapsingMergeTree|Replicated\w+|Distributed|Memory|Log|TinyLog|StripeLog|Kafka|Buffer|Null|View|MaterializedView|Dictionary)\b/i;

/**
 * MySQL-only signals (C6B-R01): InnoDB/MyISAM engine clauses, AUTO_INCREMENT
 * and the MySQL boolean shorthand. None of these are valid PostgreSQL DDL.
 */
const MYSQL_RE = /\bENGINE\s*=\s*(InnoDB|MyISAM)\b|\bAUTO_INCREMENT\b|\bTINYINT\s*\(\s*1\s*\)/i;

/** Numeric migration-prefix convention (C6B-R03): leading digits of the filename. */
const NUMERIC_PREFIX_RE = /^(\d+)(?:\D|$)/;

/**
 * SQL dialect classification (C6B-R01). A file with contradictory signals is
 * never assigned a dialect — certainty is not fabricated.
 * @typedef {'pg' | 'clickhouse' | 'mysql' | 'unknown'} SqlDialect
 */

/**
 * Classify one SQL artifact by its OWN dialect signals.
 * @param {string} content
 * @returns {SqlDialect}
 */
export function classifySqlDialect(content) {
  const sql = stripComments(content);
  const pg = PG_ONLY_RE.test(sql);
  const ch = CLICKHOUSE_RE.test(sql);
  const my = MYSQL_RE.test(sql);
  if (pg && (ch || my)) return 'unknown'; // contradictory — never fabricate certainty
  if (pg) return 'pg';
  if (ch) return 'clickhouse';
  if (my) return 'mysql';
  return 'unknown';
}

/**
 * Does a filename carry the supported numeric migration-prefix convention?
 * @param {string} name — basename.
 * @returns {number | null} the numeric order index, or null when absent.
 */
export function numericOrderIndex(name) {
  const match = NUMERIC_PREFIX_RE.exec(name);
  return match ? Number.parseInt(match[1], 10) : null;
}

/**
 * One collected SQL artifact (C6B-R01/R04).
 * @typedef {Object} RlsFile
 * @property {string} name — repo-relative path.
 * @property {string | null} content — file text, or null when unreadable.
 * @property {SqlDialect} dialect — own-dialect classification.
 * @property {number | null} orderIndex — numeric migration-prefix, or null.
 * @property {string} scope — migration component scope (repo-relative directory, '.' for root).
 */

/**
 * RLS state of one migrated table (C6B-R02: schema-qualified identity).
 * @typedef {Object} RlsTable
 * @property {string} table — table name (identifier-safe, from the DDL regex).
 * @property {string | null} schema — qualifying schema, or null.
 * @property {string} identity — `${schema}.${table}` when qualified, else `table`.
 * @property {string} scope — migration component scope (repo-relative directory, '.' for root).
 * @property {string} key — `${scope}\u0000${identity}` — the merge-prevention identity.
 * @property {string} file — repo-relative path of the migration with its `CREATE TABLE`.
 * @property {number | null} line — 1-based line of that `CREATE TABLE`.
 * @property {boolean} rlsOn — is RLS enabled after the last state change?
 * @property {number} policies — `CREATE POLICY` statements referencing the table.
 * @property {Set<string>} stateFiles — files where this table was created or altered (ordering evidence).
 */

/**
 * Analysis outcome for a set of PostgreSQL-dialect migration files.
 * @typedef {Object} RlsAnalysis
 * @property {RlsTable[]} tables
 * @property {string[]} filesWithoutOrder — repo-relative files lacking the numeric convention.
 * @property {string[]} duplicateIndexFiles — repo-relative files whose numeric index duplicates another in the same scope (C6B-F03).
 * @property {Set<string>} unestablishedOrderScopes — scopes whose migration order cannot be established.
 * @property {number} ambiguousRefs — unqualified references that could not be attributed to exactly one table (C6B-R02).
 * @property {Set<string>} ambiguousTables — table keys whose state could be affected by an ambiguous reference (C6B-F04).
 * @property {number} crossScopeRefs — references unresolvable in their own scope that potentially target same-named tables in another migration scope (C6B-MC01).
 * @property {Set<string>} crossScopeRelated — table keys with a potentially related cross-scope state transition (C6B-MC01).
 */

/**
 * Resolve a table reference (ALTER/POLICY) within one migration component
 * scope, without inventing identity (C6B-R02/F01):
 *  - qualified `schema.table` → the exact qualified identity in the same scope;
 *  - unqualified `table` → the single same-scoped table with that bare name,
 *    or ambiguity when several candidates exist.
 * References NEVER merge across component scopes — independent migration
 * components containing the same schema-qualified identity stay independent.
 * When NO same-scope candidate exists, `related` carries the keys of
 * same-named tables in OTHER scopes (C6B-MC01): directory separation is not
 * established database identity, so those tables' absence assertions get
 * restricted by the caller instead of being merged or silently ignored.
 * @param {Map<string, RlsTable>} tables — keyed by `${scope}\u0000${identity}`.
 * @param {string} scope — the referencing file's component scope.
 * @param {string | null} schema
 * @param {string} table
 * @returns {{ table: RlsTable | null; ambiguous: boolean; candidates: string[]; related: string[] }}
 */
function resolveReference(tables, scope, schema, table) {
  const scoped = [...tables.values()].filter((entry) => entry.scope === scope);
  if (schema !== null) {
    const qualified = `${unquote(schema)}.${unquote(table)}`;
    const entry = scoped.find((candidate) => candidate.identity === qualified) ?? null;
    if (entry) return { table: entry, ambiguous: false, candidates: [entry.key], related: [] };
    const related = [...tables.values()]
      .filter((candidate) => candidate.scope !== scope && candidate.identity === qualified)
      .map((candidate) => candidate.key);
    return { table: null, ambiguous: false, candidates: [], related };
  }
  const name = unquote(table);
  const candidates = scoped.filter((entry) => entry.table === name);
  if (candidates.length === 1) return { table: candidates[0], ambiguous: false, candidates: [candidates[0].key], related: [] };
  if (candidates.length > 1) return { table: null, ambiguous: true, candidates: candidates.map((entry) => entry.key), related: [] };
  const related = [...tables.values()]
    .filter((candidate) => candidate.scope !== scope && candidate.table === name)
    .map((candidate) => candidate.key);
  return { table: null, ambiguous: false, candidates: [], related };
}

/**
 * The migration component scope of a repo-relative SQL path: its directory
 * ('.' for the repo root). Attributed component evidence — files in the same
 * directory are one migration sequence; independent directories are never
 * merged (C6B-F01). This is NOT a database-topology claim.
 * @param {string} repoRelativePath
 * @returns {string}
 */
export function migrationScope(repoRelativePath) {
  const idx = repoRelativePath.lastIndexOf('/');
  const dir = idx === -1 ? '.' : repoRelativePath.slice(0, idx);
  return dir === '' ? '.' : dir;
}

/**
 * Analyze PostgreSQL-dialect migration files into per-table RLS state.
 * Statement order WITHIN a file is preserved (last statement wins); cross-file
 * order is only authoritative when every file of a scope carries a UNIQUE
 * numeric prefix (C6B-R03/F03) — duplicates and missing prefixes make the
 * scope's order unestablished.
 *
 * @param {RlsFile[]} files — PostgreSQL-dialect files only.
 * @returns {RlsAnalysis}
 */
export function analyzeRls(files) {
  /** @type {Map<string, RlsTable>} */
  const tables = new Map();
  /** @type {string[]} */
  const filesWithoutOrder = [];
  /** @type {string[]} */
  const duplicateIndexFiles = [];
  /** @type {Map<string, Set<number>>} */
  const scopeIndexes = new Map();
  /** @type {Set<string>} */
  const unestablishedOrderScopes = new Set();
  let ambiguousRefs = 0;
  /** @type {Set<string>} */
  const ambiguousTables = new Set();
  // C6B-MC01: references that cannot be resolved within their own migration
  // scope may still target a same-named table in ANOTHER scope (directory
  // separation is not established database identity). They are never merged —
  // the potentially related tables get their absence assertions restricted.
  let crossScopeRefs = 0;
  /** @type {Set<string>} */
  const crossScopeRelated = new Set();
  /** Record a cross-scope relation without merging anything (C6B-MC01).
   * @param {string[]} related — keys of same-named tables in other scopes. */
  const registerCrossScope = (related) => {
    if (related.length > 0) {
      crossScopeRefs += 1;
      for (const key of related) crossScopeRelated.add(key);
    }
  };

  for (const file of files) {
    const scope = file.scope;
    if (file.orderIndex === null) {
      filesWithoutOrder.push(file.name);
      unestablishedOrderScopes.add(scope);
    } else {
      let indexes = scopeIndexes.get(scope);
      if (!indexes) {
        indexes = new Set();
        scopeIndexes.set(scope, indexes);
      }
      if (indexes.has(file.orderIndex)) {
        // C6B-F03: equal numeric prefixes do not establish order.
        duplicateIndexFiles.push(file.name);
        unestablishedOrderScopes.add(scope);
      }
      indexes.add(file.orderIndex);
    }

    const sql = stripComments(file.content ?? '');

    const createRe = new RegExp(CREATE_TABLE_RE.source, 'gi');
    let match;
    while ((match = createRe.exec(sql))) {
      // C6B-R02: group 1 is the schema when group 2 (the table) is present;
      // group 1 alone is the unqualified table name.
      const qualified = match[2] !== undefined;
      const schema = qualified ? unquote(match[1] ?? '') : null;
      const table = unquote(match[2] ?? match[1]);
      const identity = qualified ? `${schema}.${table}` : table;
      // C6B-F01: the component scope is part of the identity — independent
      // migration components with the same schema-qualified table name never
      // merge or overwrite one another.
      const key = `${scope}\u0000${identity}`;
      if (!tables.has(key)) {
        tables.set(key, {
          table,
          schema,
          identity,
          scope,
          key,
          file: file.name,
          line: lineAt(sql, match.index),
          rlsOn: false,
          policies: 0,
          stateFiles: new Set([file.name]),
        });
      }
    }

    const alterRe = new RegExp(ALTER_RLS_RE.source, 'gi');
    while ((match = alterRe.exec(sql))) {
      const qualified = match[2] !== undefined;
      const schema = qualified ? unquote(match[1] ?? '') : null;
      const table = unquote(match[2] ?? match[1]);
      const resolved = resolveReference(tables, scope, qualified ? schema : null, table);
      if (resolved.ambiguous) {
        ambiguousRefs += 1;
        for (const key of resolved.candidates) ambiguousTables.add(key);
        continue; // never invent an identity
      }
      const entry = resolved.table;
      if (!entry) {
        // C6B-MC01: no same-scope table — a same-named table in another
        // migration scope is a potentially related state transition that
        // cannot be attributed reliably. Never merge; restrict instead.
        registerCrossScope(resolved.related);
        continue;
      }
      const action = (match[3] ?? '').toUpperCase().replace(/\s+/g, ' ');
      if (action === 'DISABLE') entry.rlsOn = false;
      else if (action !== 'NO FORCE') entry.rlsOn = true; // ENABLE or FORCE
      entry.stateFiles.add(file.name);
    }

    const policyRe = new RegExp(CREATE_POLICY_RE.source, 'gi');
    while ((match = policyRe.exec(sql))) {
      // CREATE_POLICY_RE group 1 is the optional schema (with its dot), group 2
      // is ALWAYS the table — unlike the CREATE/ALTER shapes.
      const qualified = match[1] !== undefined;
      const schema = qualified ? unquote(match[1]) : null;
      const table = unquote(match[2]);
      const resolved = resolveReference(tables, scope, qualified ? schema : null, table);
      if (resolved.ambiguous) {
        ambiguousRefs += 1;
        for (const key of resolved.candidates) ambiguousTables.add(key);
        continue;
      }
      const entry = resolved.table;
      if (!entry) {
        // C6B-MC01: a policy in another scope referencing this table name is a
        // potentially related state transition — restrict, never merge.
        registerCrossScope(resolved.related);
        continue;
      }
      entry.policies += 1;
    }
  }

  return { tables: [...tables.values()], filesWithoutOrder, duplicateIndexFiles, unestablishedOrderScopes, ambiguousRefs, ambiguousTables, crossScopeRefs, crossScopeRelated };
}

/** @type {Provider} */
export const rlsProvider = {
  id: 'rls',
  name: 'PostgreSQL/Supabase (row-level security)',
  available: () => Promise.resolve(true),
  applicable: () => true,
  async run(_config, ctx) {
    const stack = ctx.stack ?? {};

    // S3D-B-F04-R: collect BEFORE any status decision — the discovery walk
    // accounts unlistable directories, so a missing SQL stack marker over an
    // unlisted inventory is never a positive non-applicability.
    /** @type {RlsFile[]} */
    const files = [];
    /** @type {string[]} */
    const discoveryFailures = [];
    let unreadable = 0;
    for (const abs of collectFiles(ctx, (name) => name.toLowerCase().endsWith('.sql'), discoveryFailures)) {
      let content = null;
      try {
        content = readFileSync(abs, 'utf8');
      } catch {
        unreadable += 1;
      }
      const name = relative(ctx.repoRoot, abs).replace(/\\/g, '/');
      files.push({
        name,
        content,
        dialect: content === null ? 'unknown' : classifySqlDialect(content),
        orderIndex: numericOrderIndex(name.split('/').pop() ?? name),
        scope: migrationScope(name),
      });
    }

    const discoveryIncomplete = discoveryFailures.length > 0;

    if (files.length === 0) {
      if (discoveryIncomplete) {
        // S3D-B-F04-R: zero collected artifacts + listing failures = no
        // usable evidence — never a positive non-applicability.
        return {
          findings: [],
          status: 'failed',
          reason: 'no SQL artifacts collected and migration-artifact discovery incomplete — no usable evidence',
          limitations: [discoveryLimitation(discoveryFailures)],
          counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
        };
      }
      if (!stack.sql) {
        // C6B-R04: positively established absence of eligible inputs — the
        // stack marker AND the collected inventory agree there is nothing
        // to check, and discovery is complete.
        return {
          findings: [],
          status: 'not-applicable',
          reason: 'no SQL migrations detected — nothing to check',
          counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
        };
      }
      return {
        findings: [],
        status: 'not-applicable',
        reason: 'no SQL files found under the scan targets — nothing to check',
        counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
      };
    }

    const pgFiles = files.filter((file) => file.dialect === 'pg' && file.content !== null);
    const nonPg = files.filter((file) => file.dialect === 'clickhouse' || file.dialect === 'mysql');
    const unknown = files.filter((file) => file.dialect === 'unknown');
    const counts = {
      // C6B-R04: file-count fields hold FILES. eligible = all collected SQL
      // artifacts; analyzed = PostgreSQL-dialect artifacts actually judged;
      // skipped = everything not judged (unreadable, non-PG, dialect-unknown).
      eligibleFiles: files.length,
      analyzedFiles: pgFiles.length,
      skippedFiles: files.length - pgFiles.length,
    };

    if (unreadable === files.length && pgFiles.length === 0) {
      // C6B-R04: applicable inspection attempted but entirely unsuccessful.
      return {
        findings: [],
        status: 'failed',
        reason: `all ${files.length} SQL file(s) could not be read — no usable evidence`,
        limitations: [`${unreadable} SQL file(s) could not be read`],
        counts,
      };
    }

    if (pgFiles.length === 0) {
      if (unknown.length === 0 && nonPg.length > 0) {
        // C6B-R01: positively established non-applicability — every readable
        // artifact is ClickHouse/MySQL, which have no RLS concept.
        const labels = nonPg.map((file) => `${file.name} (${file.dialect})`).join(', ');
        if (discoveryIncomplete) {
          // S3D-B-F04-R: positive non-applicability is not established while
          // unlisted directories could hold PostgreSQL migrations.
          return {
            findings: [],
            status: 'partially-completed',
            reason: 'non-PostgreSQL SQL artifacts excluded, but migration-artifact discovery incomplete — positive non-applicability not established',
            limitations: [`non-PostgreSQL SQL artifact(s) excluded: ${labels}`, discoveryLimitation(discoveryFailures)],
            counts,
          };
        }
        return {
          findings: [],
          status: 'not-applicable',
          reason: 'no PostgreSQL-dialect SQL artifacts established — ClickHouse/MySQL have no RLS concept',
          limitations: [`non-PostgreSQL SQL artifact(s) excluded: ${labels}`],
          counts,
        };
      }
      // C6B-R01: dialect applicability unestablished — never a clean
      // non-applicability while files remain unclassified.
      const notes = [];
      if (unknown.length > 0) notes.push(`${unknown.length} SQL file(s) with unestablished dialect excluded from RLS analysis (${unknown.map((f) => f.name).join(', ')})`);
      if (nonPg.length > 0) notes.push(`${nonPg.length} non-PostgreSQL SQL file(s) excluded (${nonPg.map((f) => f.name).join(', ')})`);
      if (discoveryIncomplete) notes.push(discoveryLimitation(discoveryFailures));
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'dialect applicability unestablished — no PostgreSQL-dialect artifacts identified and not all artifacts were classified',
        limitations: notes,
        counts,
      };
    }

    /** @type {string[]} */
    const limitations = [];
    for (const file of unknown) {
      limitations.push(`SQL artifact ${file.name} has unestablished dialect (no PostgreSQL/ClickHouse/MySQL signals${file.content === null ? ' and could not be read' : ''}) — excluded from RLS analysis`);
    }
    for (const file of nonPg) {
      limitations.push(`SQL artifact ${file.name} is ${file.dialect} — excluded from PostgreSQL RLS analysis`);
    }
    if (unreadable > 0) {
      limitations.push(`${unreadable} SQL file(s) could not be read — their tables were not inspected`);
    }

    // C6B-R03: order files only by the supported numeric-prefix convention;
    // files without a prefix are kept in collection order and flagged.
    const ordered = [...pgFiles].sort((a, b) => {
      if (a.orderIndex !== null && b.orderIndex !== null) return a.orderIndex - b.orderIndex;
      return a.name.localeCompare(b.name);
    });
    const analysis = analyzeRls(ordered);
    if (analysis.unestablishedOrderScopes.size > 0) {
      if (analysis.filesWithoutOrder.length > 0) {
        limitations.push(
          `migration execution order unestablished for component scope(s) (${[...analysis.unestablishedOrderScopes].join(', ')}) — ${analysis.filesWithoutOrder.length} file(s) without numeric naming (${analysis.filesWithoutOrder.join(', ')})`,
        );
      }
      if (analysis.duplicateIndexFiles.length > 0) {
        limitations.push(
          `migration execution order unestablished — ${analysis.duplicateIndexFiles.length} file(s) with a duplicate numeric prefix within a migration scope (${analysis.duplicateIndexFiles.join(', ')}) — cross-file RLS state transitions cannot be ordered definitively`,
        );
      }
    }
    if (analysis.ambiguousRefs > 0) {
      limitations.push(
        `${analysis.ambiguousRefs} unqualified RLS/policy reference(s) could not be attributed to exactly one table — left unresolved, never merged`,
      );
    }

    // `supabase` marker = the browser SDK is a dependency, so a direct client
    // path to the database exists — an RLS-less table is then fully reachable.
    // Attributable evidence (the SDK dependency itself), kept from the
    // accepted REG-004 severity ladder. C6B-MC02: the dependency is repo-wide
    // evidence — it is only attributable to a PostgreSQL component whose
    // migrations live inside the canonical Supabase project tree (`supabase/…`)
    // as a single scope. Several scopes, or a single scope outside the
    // canonical layout, withhold the promotion and disclose it.
    const pgScopes = new Set(pgFiles.map((file) => file.scope));
    const singleMigrationScope = pgScopes.size <= 1;
    const canonicalSupabaseScope = [...pgScopes].some((scope) => scope === 'supabase' || scope.startsWith('supabase/'));
    const clientDirect = stack.supabase === true && singleMigrationScope && canonicalSupabaseScope;
    if (stack.supabase === true && !clientDirect) {
      limitations.push(
        `Supabase client-direct severity promotion withheld — the SDK dependency cannot be attributed to the PostgreSQL migration component (scope(s): ${[...pgScopes].join(', ')}); findings keep the bounded hardening authority`,
      );
    }

    // C6B-F04: unreadable artifacts leave their own migration scope
    // unverifiable — assertions for tables in that scope are withheld, but
    // findings in every OTHER scope are unaffected.
    const unreadableScopes = new Set(files.filter((file) => file.content === null).map((file) => file.scope));

    /** @type {Set<string>} */
    const suppressed = new Set();
    /** @type {string[]} */
    const uncertain = [];
    const findings = analysis.tables
      .filter((table) => {
        // C6B-R03/F03: where a scope's migration order is unestablished and a
        // table's state depends on multiple files, no definitive final-state
        // assertion is made.
        if (analysis.unestablishedOrderScopes.has(table.scope) && table.stateFiles.size > 1) {
          suppressed.add(table.key);
          uncertain.push(table.identity);
          return false;
        }
        if (unreadableScopes.has(table.scope)) {
          suppressed.add(table.key);
          return false;
        }
        if (analysis.ambiguousTables.has(table.key)) {
          suppressed.add(table.key);
          return false;
        }
        if (analysis.crossScopeRelated.has(table.key)) {
          suppressed.add(table.key);
          return false;
        }
        return !table.rlsOn;
      })
      .map((table) => unprotectedTableFinding(table, clientDirect));
    if (uncertain.length > 0) {
      limitations.push(
        `RLS state for ${uncertain.length} table(s) (${uncertain.join(', ')}) is uncertain — state transitions span multiple files whose execution order could not be established; no definitive assertion made`,
      );
    }
    const unreadableSuppressed = analysis.tables.filter((table) => unreadableScopes.has(table.scope) && suppressed.has(table.key));
    if (unreadableSuppressed.length > 0) {
      const byScope = new Map();
      for (const table of unreadableSuppressed) {
        const list = byScope.get(table.scope) ?? [];
        list.push(table.identity);
        byScope.set(table.scope, list);
      }
      limitations.push(
        [...byScope]
          .map(([scope, names]) => `RLS assertions withheld for ${names.length} table(s) in migration scope '${scope}' (${names.join(', ')}) — unreadable SQL artifact(s) in the same scope could contain related state transitions`)
          .join('; '),
      );
    }
    const ambiguousSuppressed = analysis.tables.filter((table) => analysis.ambiguousTables.has(table.key) && suppressed.has(table.key));
    if (ambiguousSuppressed.length > 0) {
      limitations.push(
        `RLS assertions withheld for ${ambiguousSuppressed.length} table(s) (${ambiguousSuppressed.map((table) => table.identity).join(', ')}) — ambiguous unqualified RLS reference(s) could not be attributed to exactly one table`,
      );
    }
    const crossScopeSuppressed = analysis.tables.filter((table) => analysis.crossScopeRelated.has(table.key) && suppressed.has(table.key));
    if (crossScopeSuppressed.length > 0) {
      limitations.push(
        `RLS assertions withheld for ${crossScopeSuppressed.length} table(s) (${crossScopeSuppressed.map((table) => table.identity).join(', ')}) — potentially related state transition(s) in other migration scope(s) cannot be attributed reliably (directory separation is not established database identity)`,
      );
    }

    // S3D-B-F01: factual comparison disclosures are SEPARATE from inspection
    // incompleteness — they never influence completion status.
    // S3D-B-F04/F04-R: definitive inventory comparisons require established
    // discovery completeness (directory-level listing failures are accounted
    // by the shared discovery walk); content matches survive incomplete
    // discovery because they are independently established byte facts.
    if (discoveryIncomplete) {
      limitations.push(discoveryLimitation(discoveryFailures));
    }
    // S3E Objective A: admission-transparency lines are display-only factual
    // disclosures — they join the S3D-B-F01 disclosure channel and never
    // influence provider completion status. S3E-R02: the helper reuses the
    // already admitted pgFiles population — the admission predicate is not
    // reconstructed independently.
    const disclosures = [
      ...migrationInventoryDisclosures(files, { discoveryIncomplete }),
      ...admissionTransparencyDisclosures(pgFiles),
      ...tenantRelationshipDisclosures(pgFiles, discoveryIncomplete, unreadable > 0, analysis.tables),
    ];

    if (findings.length > 0) {
      return limitations.length > 0
        ? { findings, status: 'partially-completed', reason: 'RLS findings retained; inspection incomplete or partially disclosed', limitations: [...limitations, ...disclosures], counts }
        : { findings, limitations: disclosures.length > 0 ? disclosures : undefined, counts };
    }
    if (suppressed.size > 0) {
      // C6B-F03/F04: zero findings only because assertions were withheld.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'RLS assertions withheld — migration order, unreadable artifacts, or ambiguous references make final states unverifiable',
        limitations: [...limitations, ...disclosures],
        counts,
      };
    }
    if (unreadable > 0) {
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'clean PostgreSQL RLS inspection over readable artifacts only — unreadable artifacts disclosed',
        limitations: [...limitations, ...disclosures],
        counts,
      };
    }
    const combined = [...limitations, ...disclosures];
    if (discoveryIncomplete) {
      // S3D-B-F04-R: zero findings does NOT license a successful
      // complete-inspection conclusion while unlisted directories could
      // hold unjudged migrations.
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'RLS inspection complete over collected artifacts — migration-artifact discovery incomplete; successful inspection conclusion withheld',
        limitations: combined,
        counts,
      };
    }
    return { findings: [], limitations: combined.length > 0 ? combined : undefined, counts };
  },
};

/**
 * S3D-B-F04-R: one shared discovery-incompleteness limitation text.
 * @param {string[]} failures — absolute paths of unlistable directories.
 * @returns {string}
 */
function discoveryLimitation(failures) {
  return `migration-artifact discovery incomplete — ${failures.length} director${failures.length === 1 ? 'y' : 'ies'} could not be listed (${failures.slice(0, 4).join(', ')}${failures.length > 4 ? ', …' : ''}); definitive inventory comparisons withheld`;
}

/**
 * S3D-A-F04/F05 — bounded factual migration-artifact comparison.
 * Computes ONLY the observations the qualified contract authorizes:
 *   1. Two admitted pg-dialect artifacts share the supported numeric prefix
 *      AND have identical content → factual content-match disclosure.
 *   2. Two migration inventories (component scopes where EVERY collected
 *      artifact is readable, PostgreSQL-dialect and carries a unique
 *      supported numeric prefix) contain different prefix populations →
 *      factual inventory-difference disclosure; a strict subset additionally
 *      carries the investigation recommendation.
 * Neutral scope descriptions only: NO canonical/embedded/stale/copied/
 * deployment-authoritative wording and NO lineage/ownership/deployment
 * inference. Comparisons are withheld where discovery is incomplete
 * (S3D-B-F04: unlisted-directory failures OR unreadable/unknown-dialect
 * artifacts), dialects differ, or prefixes are ambiguous or duplicated —
 * positive content equality alone is never a definitive subset claim.
 * Deterministic and PROPORTIONATELY bounded (S3D-B-F03): fixed disclosure
 * cap, fixed inventory-pair work budget, truncated path and prefix
 * populations, per-line length cap — omission is always disclosed and never
 * implied to be exhaustive.
 * @param {RlsFile[]} files — ALL collected artifacts (any dialect/readability).
 * @param {{ discoveryIncomplete: boolean }} options — discovery completeness
 *   (directory-level listing failures accounted by the shared discovery walk).
 * @returns {string[]} bounded disclosure lines (surfaced via provider limitations).
 */
export function migrationInventoryDisclosures(files, options = { discoveryIncomplete: false }) {
  /** @type {string[]} */
  const lines = [];
  const MAX_LINES = 12;
  const MAX_LISTED_PATHS = 8;
  const MAX_LISTED_PREFIXES = 10;
  const MAX_LINE_CHARS = 600;

  /** Cap a path/prefix population listing; truncated lists are disclosed.
   * @param {string[]} items
   * @param {number} cap
   * @returns {string}
   */
  const listItems = (items, cap) =>
    items.length > cap ? `${items.slice(0, cap).join(', ')}, … +${items.length - cap} more` : items.join(', ');

  /** Cap one disclosure line; truncation is disclosed.
   * @param {string} text
   */
  const pushLine = (text) => {
    const truncated = text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text;
    lines.push(truncated);
  };

  // 1) Content matches — same supported prefix AND identical content, in
  //    DIFFERENT migration scopes (same-scope duplicate prefixes are
  //    already disclosed as an ordering problem).
  /** @type {Map<number, Map<string, RlsFile[]>>} */
  const byPrefix = new Map();
  for (const file of files) {
    if (file.dialect !== 'pg' || file.content === null || file.orderIndex === null) continue;
    let byHash = byPrefix.get(file.orderIndex);
    if (!byHash) {
      byHash = new Map();
      byPrefix.set(file.orderIndex, byHash);
    }
    const group = byHash.get(file.content) ?? [];
    group.push(file);
    byHash.set(file.content, group);
  }
  const contentPrefixes = [...byPrefix.keys()].sort((a, b) => a - b);
  for (const prefix of contentPrefixes) {
    const byHash = /** @type {Map<string, RlsFile[]>} */ (byPrefix.get(prefix));
    const entries = [...byHash.entries()].sort((a, b) => a[1][0].name.localeCompare(b[1][0].name));
    for (const [, group] of entries) {
      if (group.length < 2) continue;
      const scopes = new Set(group.map((file) => file.scope));
      if (scopes.size < 2) continue; // same-scope duplicates are an ordering disclosure, not a content match
      if (lines.length >= MAX_LINES) {
        lines.push('additional migration-artifact comparison observations omitted (bounded disclosure)');
        return lines;
      }
      const names = group.map((file) => file.name).sort();
      pushLine(
        `migration artifacts ${listItems(names, MAX_LISTED_PATHS)} carry the same supported numeric prefix ${prefix} and have identical content — a factual content match only (no schema-lineage or deployment conclusion established); verify whether the duplicated migration content is intentional`,
      );
    }
  }

  // 2) Inventory comparisons — complete, comparable inventories only, and
  //    only when discovery itself is complete (S3D-B-F04): unlisted
  //    directories could hold migrations that change the populations.
  if (options.discoveryIncomplete) {
    return lines; // content matches survive; inventory conclusions withheld
  }
  /** @type {Map<string, { prefixes: number[]; complete: boolean }>} */
  const inventories = new Map();
  for (const file of files) {
    let inv = inventories.get(file.scope);
    if (!inv) {
      inv = { prefixes: [], complete: true };
      inventories.set(file.scope, inv);
    }
    // A complete inventory requires every file in the scope to be readable,
    // PostgreSQL-dialect and uniquely prefixed — anything else withholds
    // definitive comparisons for that scope (S3D-A-F05).
    if (file.content === null || file.dialect !== 'pg' || file.orderIndex === null) {
      inv.complete = false;
      continue;
    }
    inv.prefixes.push(file.orderIndex);
  }
  /** @type {Array<[string, { prefixes: number[]; complete: boolean }]>} */
  const completeScopes = [];
  for (const [scope, inv] of inventories) {
    if (!inv.complete || inv.prefixes.length === 0) continue;
    const unique = new Set(inv.prefixes);
    if (unique.size !== inv.prefixes.length) continue; // duplicate prefix → not a valid sequence comparison
    inv.prefixes = [...unique].sort((a, b) => a - b);
    completeScopes.push([scope, inv]);
  }
  completeScopes.sort((a, b) => a[0].localeCompare(b[0]));
  // S3D-B-F03: fixed pairwise WORK budget — many identical inventories must
  // not cost unbounded comparisons; the omission is disclosed and never
  // implied to be exhaustive.
  const MAX_INVENTORY_PAIRS = 40;
  let pairsExamined = 0;
  for (let i = 0; i < completeScopes.length; i += 1) {
    for (let j = i + 1; j < completeScopes.length; j += 1) {
      if (pairsExamined >= MAX_INVENTORY_PAIRS) {
        lines.push('additional migration-inventory comparisons omitted (bounded comparison work)');
        return lines;
      }
      pairsExamined += 1;
      const [scopeA, invA] = completeScopes[i];
      const [scopeB, invB] = completeScopes[j];
      const setA = new Set(invA.prefixes);
      const setB = new Set(invB.prefixes);
      if (setA.size === setB.size && invA.prefixes.every((prefix) => setB.has(prefix))) continue; // identical populations
      const aSubsetB = invA.prefixes.every((prefix) => setB.has(prefix));
      const bSubsetA = invB.prefixes.every((prefix) => setA.has(prefix));
      if (lines.length >= MAX_LINES) {
        lines.push('additional migration-artifact comparison observations omitted (bounded disclosure)');
        return lines;
      }
      if (aSubsetB || bSubsetA) {
        const [subScope, subInv, superScope, superInv] = aSubsetB
          ? [scopeA, invA, scopeB, invB]
          : [scopeB, invB, scopeA, invA];
        pushLine(
          `migration inventory in scope '${subScope}' (supported prefixes ${listItems(subInv.prefixes.map(String), MAX_LISTED_PREFIXES)}) is a strict subset of the inventory in scope '${superScope}' (${listItems(superInv.prefixes.map(String), MAX_LISTED_PREFIXES)}) — a factual inventory comparison only (no schema-lineage or deployment conclusion established); investigate whether the differing inventories are intentional and whether actual execution paths apply different schema versions`,
        );
      } else {
        pushLine(
          `migration inventories in scope '${scopeA}' (supported prefixes ${listItems(invA.prefixes.map(String), MAX_LISTED_PREFIXES)}) and scope '${scopeB}' (${listItems(invB.prefixes.map(String), MAX_LISTED_PREFIXES)}) contain different supported prefix populations — a factual inventory comparison only (no schema-lineage or deployment conclusion established); investigate whether the differing inventories are intentional`,
        );
      }
    }
  }
  return lines;
}

/**
 * S3E Objective A — factual artifact-role transparency.
 * Bounded display-only disclosure of the ADMITTED PostgreSQL population.
 * S3E-R02: the helper receives the ALREADY admitted population (the
 * provider's `pgFiles`) — the admission predicate is not reconstructed
 * independently, so the disclosed population reconciles with the admitted
 * population by construction. No new classifier, no per-file
 * representation:
 *
 *   1. The admitted population count plus the essential qualification —
 *      admission follows dialect signal + readability only; operational
 *      artifact role and deployment participation are NOT established.
 *   2. Presence or absence of the supported numeric filename convention.
 *   3. Recognized Supabase project-layout scopes, where present.
 *
 * S3E-R02 truncation contract: every line states the ESSENTIAL population
 * fact and qualification FIRST; optional path/scope EXAMPLES come last, so
 * the 600-character cap can only truncate examples — and truncation is
 * always disclosed. Deterministic and bounded.
 * @param {RlsFile[]} admitted — the already admitted PostgreSQL-dialect
 *   artifacts (readable, own-dialect signals) from the provider run.
 * @returns {string[]} bounded disclosure lines (display-only, never
 *   completion-status inputs).
 */
export function admissionTransparencyDisclosures(admitted) {
  const MAX_LISTED_PATHS = 8;
  const MAX_LINE_CHARS = 600;
  if (admitted.length === 0) return [];
  /** Cap a path listing; truncated listings are disclosed.
   * @param {string[]} items
   * @returns {string}
   */
  const listItems = (items) =>
    items.length > MAX_LISTED_PATHS ? `${items.slice(0, MAX_LISTED_PATHS).join(', ')}, … +${items.length - MAX_LISTED_PATHS} more` : items.join(', ');
  /** Cap one disclosure line; truncation is disclosed.
   * @param {string} text
   * @returns {string}
   */
  const pushLine = (text) => {
    const truncated = text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text;
    return truncated;
  };
  /** @type {string[]} */
  const lines = [];
  lines.push(
    pushLine(
      `RLS inspection admitted ${admitted.length} PostgreSQL-dialect SQL artifact(s) — admission follows dialect signal and readability only; operational artifact role and deployment participation are NOT established by admission (admitted artifacts: ${listItems(admitted.map((file) => file.name))})`,
    ),
  );
  const withPrefix = admitted.filter((file) => file.orderIndex !== null);
  const withoutPrefix = admitted.filter((file) => file.orderIndex === null);
  lines.push(
    pushLine(
      `of the admitted artifacts, ${withPrefix.length} carry the supported numeric filename prefix and ${withoutPrefix.length} do not — the numeric filename convention neither establishes nor excludes a migration execution role${withoutPrefix.length > 0 ? ` (no numeric prefix: ${listItems(withoutPrefix.map((file) => file.name))})` : ''}`,
    ),
  );
  const supabaseScopes = [...new Set(admitted.map((file) => file.scope))].filter((scope) => scope === 'supabase' || scope.startsWith('supabase/')).sort();
  if (supabaseScopes.length > 0) {
    lines.push(
      pushLine(
        `recognized Supabase project-layout scope(s) — path-layout recognition is not demonstrated SDK access, deployment evidence or client configuration (scope(s): ${listItems(supabaseScopes)})`,
      ),
    );
  }
  return lines;
}

/**
 * S3G — bounded structural tenant-relationship disclosures
 * (S3G-F01..F05, S3G-R01..R04, S3G-R01-R). Reuses `parseSqlMigrations` over
 * the ALREADY ADMITTED PostgreSQL artifacts (no new traversal, no re-read,
 * no Prisma precedence). Eligibility (S3G-R01, S3G-R01-R): exactly ONE
 * migration scope must independently produce the candidate, and EVERY
 * displayed fact comes from that same scope's descriptor — the aggregate
 * of all admitted artifacts is never displayed (an aggregate parse can
 * include referencing tables from other scopes while the disclosure names
 * only the producing scope). The RLS provider's own scoped, schema-aware
 * analysis (`analysisTables`) must see an unambiguous schema population:
 * the candidate and every displayed referencing table map to at most one
 * schema each and to exactly one schema collectively (foreign-key target
 * resolution across schemas is not established by the aggregating parser).
 * A migration-directory scope is never claimed to be a deployed database
 * or application component. Eligibility also requires complete discovery
 * and no unreadable admitted artifact (S3G-R04). Facts-first output
 * (S3G-R02): the candidate fact line carries the variable lists; the
 * essential non-claims are INDEPENDENT fixed lines that cannot truncate.
 * Neutral terminology (S3G-R03): foreign-key columns are never called
 * tenant columns; tenancy remains explicitly unestablished. Display-only,
 * never a completion-status input.
 * @param {RlsFile[]} admitted — the admitted PostgreSQL-dialect artifacts.
 * @param {boolean} discoveryIncomplete — directory-failure accounting from
 *   the shared discovery walk.
 * @param {boolean} unreadableArtifacts — any admitted SQL artifact could
 *   not be read (population completeness not established).
 * @param {Array<{ identity: string; schema: string | null }>} analysisTables —
 *   the RLS provider's own scoped, schema-aware table analysis.
 * @returns {string[]} bounded disclosure lines (display-only).
 */
export function tenantRelationshipDisclosures(admitted, discoveryIncomplete, unreadableArtifacts, analysisTables) {
  if (discoveryIncomplete || unreadableArtifacts || admitted.length === 0) return [];
  // S3G-R01/S3G-R01-R: exactly ONE migration scope must independently
  // produce the candidate. Cross-component aggregation of sub-threshold
  // graphs manufactures candidates and is withheld. The descriptor of that
  // ONE producing scope is the SINGLE evidence population for all
  // displayed facts — no aggregate/reconciliation parse exists anymore.
  /** @type {Map<string, RlsFile[]>} */
  const byScope = new Map();
  for (const file of admitted) {
    const list = byScope.get(file.scope) ?? [];
    list.push(file);
    byScope.set(file.scope, list);
  }
  /** @type {string[]} */
  const producingScopes = [];
  /** @type {ReturnType<typeof parseSqlMigrations>} */
  let singleScopeDescriptor = null;
  for (const [scope, files] of byScope) {
    const descriptor = parseSqlMigrations(files.map((file) => ({ name: file.name, content: /** @type {string} */ (file.content) })));
    if (descriptor) {
      producingScopes.push(scope);
      singleScopeDescriptor = descriptor;
    }
  }
  if (producingScopes.length !== 1 || !singleScopeDescriptor) return [];
  // S3G-R01 schema attribution (existing RLS analysis evidence only):
  // the parser aggregates unqualified names and resolves no foreign-key
  // targets — if the RLS provider's scoped, schema-aware analysis sees the
  // candidate or any DISPLAYED referencing table under MULTIPLE schemas
  // (or qualified AND unqualified), or the displayed population spans more
  // than one schema, attribution is ambiguous and the claim is withheld.
  const names = new Set([singleScopeDescriptor.tenantEntity, ...(singleScopeDescriptor.scopedEntities ?? [])]);
  /** @type {Map<string, Set<string>>} */
  const schemasFor = new Map();
  for (const table of analysisTables) {
    const unqualified = table.identity.split('.').pop() ?? '';
    if (!names.has(unqualified)) continue;
    const set = schemasFor.get(unqualified) ?? new Set();
    set.add(table.schema ?? '');
    schemasFor.set(unqualified, set);
  }
  // The candidate must be visible to the RLS provider's own scoped analysis
  // (same admitted population) — an invisible candidate is withheld rather
  // than attributed on parser-only evidence.
  if (!schemasFor.has(singleScopeDescriptor.tenantEntity)) return [];
  const schemaUnion = new Set();
  for (const [name, set] of schemasFor) {
    if (set.size > 1) return [];
    for (const schema of set) schemaUnion.add(schema);
  }
  if (schemaUnion.size > 1) return [];

  const MAX_LISTED = 8;
  const MAX_LINE_CHARS = 600;
  /** Cap a listing; truncated listings are disclosed.
   * @param {string[]} items
   * @returns {string}
   */
  const listOf = (items) =>
    items.length > MAX_LISTED ? `${items.slice(0, MAX_LISTED).join(', ')}, … +${items.length - MAX_LISTED} more` : items.join(', ');
  /** @param {string} text */
  const push = (text) => {
    lines.push(text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS - 14)} … (truncated)` : text);
  };
  /** @type {string[]} */
  const lines = [];
  const scopedEntities = [...(singleScopeDescriptor.scopedEntities ?? [])].sort();
  // S3G-R02 facts-first: the candidate fact line carries the variable
  // lists; the essential non-claims are independent FIXED lines.
  push(
    `structural aggregate-root candidate \`${singleScopeDescriptor.tenantEntity}\` observed in the admitted PostgreSQL artifacts (migration scope(s): ${listOf(producingScopes)}) — referenced by ${scopedEntities.length} table(s) (${listOf(scopedEntities)}) with no outgoing references in the inspected artifacts`,
  );
  push('the candidate is a STRUCTURAL foreign-key inference only — tenant identity, ownership and isolation enforcement are NOT established');
  push('effective ownership columns are NOT established and per-table attribution is NOT preserved by the parser — verify the actual ownership column per table');
  push('a migration-directory scope does NOT establish an independently deployed database or application component and schema attribution is NOT established; foreign-key target resolution across schemas is NOT established; historical ALTER/DROP effects are not reconstructed — inspected declarations are not effective deployed schema state');
  push(
    `whether these relationships represent tenant ownership is NOT established (foreign-key columns referencing the aggregate-root candidate: ${listOf(singleScopeDescriptor.scopeColumns)} — verify the actual ownership column per table)`,
  );
  return lines;
}

/**
 * Build the finding for a table whose RLS is off.
 * C6B-R05: REG-004 severity ladder and the observation-level assessment are
 * preserved verbatim — no semantic changes.
 * @param {RlsTable} table
 * @param {boolean} clientDirect — the Supabase JS SDK is in use (browser access).
 * @returns {Finding}
 */
function unprotectedTableFinding(table, clientDirect) {
  const hasPolicies = table.policies > 0;
  const displayName = table.schema !== null ? `${table.schema}.${table.table}` : table.table;
  // REG-004 severity ladder:
  //  - inert policies or a browser SDK pointed at the table = the exposure is
  //    DEMONSTRATED (critical).
  //  - plain missing RLS without a demonstrated client-direct path = a
  //    defense-in-depth OPPORTUNITY, not a proven tenant vulnerability —
  //    medium, disposition 'hardening'.
  const severity = hasPolicies || clientDirect ? 'critical' : 'medium';
  const policyWord = `${table.policies} \`CREATE POLICY\` statement${table.policies === 1 ? '' : 's'}`;

  const title = hasPolicies
    ? `RLS is never enabled on ${displayName} — ${policyWord} ${table.policies === 1 ? 'is' : 'are'} inert`
    : `No row-level security on ${displayName}`;

  // S3E-F03: messages state ONLY what the observation establishes. While RLS
  // is disabled, Postgres does not enforce row-level security policies — that
  // is established PostgreSQL semantics and is preserved. Actual row exposure
  // (readable/writable by whom) depends on database privileges, client
  // configuration and application access paths, which this provider does not
  // observe — it is never claimed.
  const message = hasPolicies
    ? `${policyWord} ${table.policies === 1 ? 'references' : 'reference'} \`${displayName}\`, but \`ALTER TABLE ${displayName} ENABLE ROW LEVEL SECURITY\` never runs in the inspected SQL artifacts — while row-level security is disabled, Postgres does not enforce row-level security policies, so the declared policies provide no row-level protection. Actual row exposure is not established: it depends on database privileges, client configuration and application access paths.`
    : clientDirect
      ? `The Supabase JS client is a dependency and the component sits in the recognized Supabase project layout, but \`${displayName}\` has row-level security disabled in the inspected SQL artifacts — with RLS off, the table has no row-level policy protection on any access path. Actual row exposure depends on database privileges, client configuration and application access paths, which are not established by this observation.`
      : `\`${displayName}\` never has row-level security enabled in the inspected SQL artifacts. Whether that matters depends on how the application accesses the table — a server-only query path with an ownership filter can be equivalent protection. The deployed database state is not independently established — verify that the inspected artifact participates in the deployed schema. Treat this as a defense-in-depth gap: verify the access paths, actual table ownership and relevant privileges, and enable RLS if the table is tenant-scoped.`;

  const fixSummary = hasPolicies
    // S3E-R03: enabling the existing policies is CONDITIONAL — verification
    // prerequisites come first; enabling RLS is never universally appropriate.
    ? `Verify that the inspected SQL artifact participates in the intended deployed schema, that the existing policies express the intended access model, and that relevant privileges and application access paths allow enabling RLS without breaking legitimate access; then add a migration that runs \`ALTER TABLE ${displayName} ENABLE ROW LEVEL SECURITY;\` so the existing policies take effect.`
    // REG-001/REG-014: investigation-first — the engine does not know this
    // table's ownership column (or whether it is tenant-scoped at all), so it
    // must never generate a policy with an invented `tenant_id` column.
    // S3E-F03/S3E-R03: artifact participation, access paths and privileges
    // are verification prerequisites; the corrective change is conditional
    // on the investigation establishing that hardening is appropriate.
    : `Investigate whether \`${displayName}\` is tenant-scoped (or deliberately global / single-tenant), verify that the inspected SQL artifact participates in the deployed schema, and confirm the actual access paths and relevant privileges before any corrective change; only if the investigation establishes that the hardening is appropriate, add a migration that runs \`ALTER TABLE ${displayName} ENABLE ROW LEVEL SECURITY;\` and a policy on the table's ACTUAL ownership column from this schema — never apply a copy-paste policy with an unverified column name.`;

  return {
    id: `rls:${table.file}:${table.identity}`,
    kind: 'teardown',
    file: table.file,
    line: table.line,
    column: null,
    severity,
    pillar: 'security',
    teardownId: TEARDOWN_ID,
    title,
    message,
    fixSummary,
    source: { provider: 'rls', ruleId: hasPolicies ? 'policies-not-enabled' : 'missing-rls' },
    dependency: null,
    // REG-004: plain missing RLS is a hardening signal, not a confirmed defect.
    ...(hasPolicies || clientDirect
      ? {}
      : {
          assessment: {
            disposition: 'hardening',
            mode: 'harden',
            confidence: 'medium',
            // S3E-F02: admission is not an established artifact role — the
            // operational role (production/test/build/tooling) is NOT
            // established by dialect signal, readability or any naming or
            // directory convention, so the existing unknown role is used.
            artifactRole: 'unknown',
            rationale: 'RLS missing on a table without a demonstrated client-direct access path (REG-004) — defense-in-depth opportunity, not a demonstrated tenant vulnerability; artifact role (production/test/build/tooling) is not established by the observation — recorded as unknown.',
            // DEF-CHECKOV-01 (assessment schema contract violation): `evidence`
            // and `confirmation` are required by peek-report.v2.schema.json.
            // Observation-level confirmation records occurrence only — the
            // hardening recommendation is never promoted to a confirmed
            // vulnerability.
            evidence: {
              origin: 'application-evidence',
              proposition: 'observation-occurred',
              trustBoundary: 'unknown',
              limitations: [
                'Row-level-security absence is observed in the submitted schema; tenant scope, client-direct access and exposure are not established.',
                'The finding is a defense-in-depth opportunity — never a demonstrated tenant vulnerability.',
              ],
            },
            confirmation: 'observation',
          },
        }),
  };
}

/**
 * 1-based line number of a character index.
 * @param {string} sql
 * @param {number} index
 * @returns {number}
 */
function lineAt(sql, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (sql[i] === '\n') line += 1;
  }
  return line;
}
