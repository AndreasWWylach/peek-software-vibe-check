// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Tenant discovery dispatch.
 *
 * Picks the right data-layer parser from the app's detected stack markers and
 * returns a normalized tenant descriptor — or an honest "not verifiable" reason
 * when no parser applies or no tenant can be identified. Language/ORM-agnostic:
 * adding a data layer = adding a parser behind the marker, never a rewrite.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { isIgnoredDir } from '../ignore.mjs';
import { parsePrismaSchema } from './parsers/prisma.mjs';
import { parseSqlMigrations } from './parsers/sql.mjs';

/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('./descriptor.mjs').TenantDescriptor} TenantDescriptor */

/**
 * Discover the app's tenant identity (aggregate root + scope columns).
 *
 * @param {RunContext} ctx
 * @returns {{ descriptor?: TenantDescriptor, dataLayer?: string, notVerifiable?: string }}
 */
export function discoverTenant(ctx) {
  const stack = ctx.stack ?? {};
  if (stack.prisma) {
    const schema = findFile(ctx, 'schema.prisma');
    if (!schema) return { notVerifiable: 'prisma-schema-not-found' };
    const descriptor = parsePrismaSchema(readFileSync(schema, 'utf8'));
    return descriptor ? { descriptor, dataLayer: 'prisma' } : { notVerifiable: 'no-tenant-entity' };
  }
  if (stack.sql) {
    const files = collectFiles(ctx, (name) => name.toLowerCase().endsWith('.sql'));
    if (files.length === 0) return { notVerifiable: 'sql-migrations-not-found' };
    const descriptor = parseSqlMigrations(
      files.map((file) => ({ name: file, content: readFileSync(file, 'utf8') })),
    );
    return descriptor ? { descriptor, dataLayer: 'sql' } : { notVerifiable: 'sql-no-tenant-entity' };
  }
  // Firestore apps: the access boundary is the security rules, checked by the
  // Firebase provider (rule/query cross-check when both halves are in-repo).
  if (stack.firestore) {
    return { notVerifiable: 'firestore-rule-query-cross-check' };
  }
  // No parseable data layer yet (TypeORM, Mongoose, … land here as more parsers
  // ship). Be honest rather than silent.
  return { notVerifiable: 'no-parseable-data-layer' };
}

/**
 * Human guidance for a discovery reason code (surfaced in the report).
 *
 * @param {string} reason
 * @param {string} [tenantName] - the discovered tenant entity/table, when known.
 * @returns {string}
 */
export function guidanceFor(reason, tenantName) {
  switch (reason) {
    case 'prisma-schema-not-found':
      return 'A Prisma app was detected but schema.prisma was not found in the scan targets, so tenant isolation could not be checked. Set ruleParams.tenantColumn to check a specific column.';
    case 'no-tenant-entity':
      return 'Tenant data may be present but no tenant entity could be identified (no model referenced by two or more others). Review data-access paths manually, or set ruleParams.tenantColumn to check a specific column.';
    case 'sql-migrations-not-found':
      return 'SQL migrations were detected but no .sql files were found in the scan targets, so tenant isolation could not be checked. Set ruleParams.tenantColumn to check a specific column.';
    case 'sql-no-tenant-entity':
      return 'Tenant data may be present in the SQL schema but no tenant table could be identified (no table referenced by two or more others). Review data-access paths manually, or set ruleParams.tenantColumn to check a specific column.';
    case 'tenant-premise-unestablished':
      return `A structural tenant candidate${tenantName ? ` (${tenantName})` : ''} was discovered in the data layer, but schema structure alone does not establish tenant identity or ownership. The tenant-specific TD-008 rule was withheld — tenant isolation was not automatically verified. Review data-access paths manually, or set ruleParams.tenantColumn to declare the tenant scope column explicitly.`;
    case 'tenant-discovery-failed':
      return 'Tenant discovery could not be completed (recorded as a provider failure), so the tenant-specific TD-008 rule was withheld — no generic tenant-scope rule was substituted. Resolve the recorded failure and re-run, or set ruleParams.tenantColumn to declare the tenant scope column explicitly.';
    case 'tenant-materialization-failed':
      return 'The tenant-specific TD-008 rule could not be materialized (recorded as a provider failure), so tenant analysis was withheld — no generic tenant-scope rule was substituted. Resolve the recorded failure and re-run, or review data-access paths manually.';
    case 'firestore-rule-query-cross-check':
      return 'Firestore access control is checked by the Firebase rules provider: open rules, missing auth, and a rule/query scope cross-check when `firestore.rules` and the client SDK live in the same repo. Tenant isolation across a shared Firebase project (rules maintained in a sibling repo) is not statically verifiable - review the fenced per-product rules sections manually.';
    case 'no-parseable-data-layer':
      return "Tenant isolation could not be verified automatically: the app's data-access layer is not yet parseable by the scanner (e.g. TypeORM, Mongoose, or an auth service). Review data-access paths manually, or set ruleParams.tenantColumn.";
    default:
      return 'Tenant isolation could not be verified.';
  }
}

/**
 * Find the first file with a given basename under the scan targets.
 * @param {RunContext} ctx
 * @param {string} basename
 * @returns {string | null} absolute path, or null.
 */
function findFile(ctx, basename) {
  for (const target of ctx.targets) {
    const found = walkFor(target, basename);
    if (found) return found;
  }
  return null;
}

/**
 * Collect every file matching a predicate under the scan targets.
 * S3D-B-F04: directory-level listing failures are ACCOUNTED (never silently
 * omitted from discovery completeness) via the optional `failures` out-array —
 * the existing walk, not a new discovery mechanism.
 * @param {RunContext} ctx
 * @param {(name: string) => boolean} matches
 * @param {string[]} [failures] absolute paths of directories that could not be listed.
 * @returns {string[]} absolute paths.
 */
export function collectFiles(ctx, matches, failures) {
  /** @type {string[]} */
  const found = [];
  for (const target of ctx.targets) {
    walkCollect(target, matches, found, failures);
  }
  return found;
}

/**
 * @param {string} dir
 * @param {(name: string) => boolean} matches
 * @param {string[]} found
 * @param {string[] | undefined} failures
 */
function walkCollect(dir, matches, found, failures) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    if (failures !== undefined) failures.push(dir);
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      walkCollect(abs, matches, found, failures);
    } else if (matches(entry.name)) {
      found.push(abs);
    }
  }
}

/** @param {string} dir @param {string} basename @returns {string | null} */
function walkFor(dir, basename) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (isIgnoredDir(entry.name)) continue;
      const found = walkFor(abs, basename);
      if (found) return found;
    } else if (entry.name === basename) {
      return abs;
    }
  }
  return null;
}
