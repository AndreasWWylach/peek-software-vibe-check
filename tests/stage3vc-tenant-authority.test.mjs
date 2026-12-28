// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 3V-C controls — tenant discovery evidence authority.
 *
 * The aggregate-root heuristic (structural relation graph) must never
 * authorize tenant-specific TD-008 rule materialization (C02-B). Only
 * explicit evidence — the config's `ruleParams.tenantColumn`, or a
 * descriptor with `premiseAuthority: 'explicit'` — may do so. Structural
 * candidates withhold the premise visibly (C02-C/D) without a silent
 * conventional-vocabulary fallback (C02-E). All controls exercise the REAL
 * `planSemgrepInvocation` production path (C03).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { planSemgrepInvocation, createSemgrepProvider } from '../src/providers/semgrep.mjs';

const MATERIALIZE_SENTINEL = 'V3C-materialize-must-not-run';

/** @param {Record<string, unknown>} [overrides] */
function makeConfig(overrides = {}) {
  return /** @type {import('../src/types.mjs').ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages: [],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
    ...overrides,
  });
}

/**
 * @param {string} root
 * @param {{ targets?: string[]; stack?: Record<string, boolean>; noteNotVerifiable?: (teardownId: string, title: string, guidance: string) => void }} [options]
 * @returns {import('../src/types.mjs').RunContext}
 */
function makeCtx(root, options = {}) {
  const targets = options.targets ?? ['src'];
  return /** @type {import('../src/types.mjs').RunContext} */ ({
    repoRoot: root,
    targets: targets.map((t) => (isAbsolute(t) ? t : join(root, t))),
    stack: options.stack ?? {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: options.noteNotVerifiable ?? (() => {}),
  });
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {import('../src/tenant/descriptor.mjs').TenantDescriptor}
 */
function structuralDescriptor(overrides = {}) {
  return {
    mechanism: 'column',
    premiseAuthority: 'structural-candidate',
    tenantEntity: 'Client',
    scopeColumns: ['clientId'],
    scopedEntities: ['ApiKey'],
    globalEntities: null,
    ...overrides,
  };
}

/** Materializer that fails loudly — a withhold control must never call it. */
const sentinelMaterializer = () => {
  throw new Error(MATERIALIZE_SENTINEL);
};

/** @param {import('../src/providers/semgrep.mjs').SemgrepInvocationPlan} plan */
function assertWithheld(plan) {
  assert.equal(plan.discovered.tenant.length, 0, 'no materialized tenant rule');
  assert.ok(
    !plan.discovered.peek.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
    'generic TS variant removed (no silent conventional-vocabulary fallback)',
  );
  assert.ok(
    !plan.configFiles.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
    'generic TS variant not submitted',
  );
}

/**
 * @param {ReturnType<typeof planSemgrepInvocation>} plan
 * @param {string} entity
 */
function assertRuleFilesPreserved(plan, entity) {
  void entity;
  assert.ok(
    plan.discovered.peek.some((file) => file.abs.endsWith(join('TD-016', 'typescript.yaml'))),
    'unrelated teardown rules preserved',
  );
  assert.ok(
    plan.configFiles.some((file) => file.abs.endsWith(join('TD-016', 'typescript.yaml'))),
    'unrelated teardown rules submitted',
  );
}

// --- C03-1: shared artifact table referenced by multiple models (Documenso topology) ---

test('C03-1: shared artifact table (avatarImageId topology) is withheld — real plan path', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-1-'));
  try {
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const ctx = makeCtx(root, {
      noteNotVerifiable: (teardownId, _title, guidance) => notes.push({ teardownId, guidance }),
    });
    const plan = planSemgrepInvocation(
      makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'] }),
      ctx,
      {
        materializeTenant: sentinelMaterializer,
        discoverTenant: () => ({
          descriptor: structuralDescriptor({
            tenantEntity: 'AvatarImage',
            scopeColumns: ['avatarImageId'],
            scopedEntities: ['User', 'Team', 'Organisation'],
          }),
          dataLayer: 'prisma',
        }),
      },
    );
    assertWithheld(plan);
    assert.equal(notes.length, 1, 'withholding recorded exactly once');
    assert.equal(notes[0].teardownId, 'TD-008');
    assert.ok(notes[0].guidance.includes('AvatarImage'), 'candidate named in the guidance');
    assert.ok(/withheld/.test(notes[0].guidance), 'withholding stated, never clean');
    assertRuleFilesPreserved(plan, 'AvatarImage');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-2: ordinary lookup/reference table with the same topology ---

test('C03-2: ordinary lookup table (Country/countryId) is withheld identically', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-2-'));
  try {
    /** @type {string[]} */
    const guidance = [];
    const ctx = makeCtx(root, { noteNotVerifiable: (_a, _b, g) => guidance.push(g) });
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), ctx, {
      materializeTenant: sentinelMaterializer,
      discoverTenant: () => ({
        descriptor: structuralDescriptor({
          tenantEntity: 'Country',
          scopeColumns: ['countryId'],
          scopedEntities: ['User', 'Organisation'],
        }),
        dataLayer: 'prisma',
      }),
    });
    assertWithheld(plan);
    assert.equal(guidance.length, 1);
    assert.ok(guidance[0].includes('Country'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-3: structurally identical graphs with different semantic purposes ---

test('C03-3: identical topology — tenant-shaped vs artifact-shaped names behave identically', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-3-'));
  try {
    for (const { entity, scopeColumns } of [
      { entity: 'Organisation', scopeColumns: ['organizationId'] },
      { entity: 'AvatarImage', scopeColumns: ['avatarImageId'] },
    ]) {
      /** @type {string[]} */
      const guidance = [];
      const ctx = makeCtx(root, { noteNotVerifiable: (_a, _b, g) => guidance.push(g) });
      const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), ctx, {
        materializeTenant: sentinelMaterializer,
        discoverTenant: () => ({
          descriptor: structuralDescriptor({ tenantEntity: entity, scopeColumns, scopedEntities: ['User', 'Team'] }),
          dataLayer: 'prisma',
        }),
      });
      assertWithheld(plan);
      assert.equal(guidance.length, 1);
      assert.ok(guidance[0].includes(entity));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-4 + C03-7: plausible tenant root / conventional names without ownership evidence ---

test('C03-4/7: conventional tenant-shaped graph with no ownership evidence is withheld', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-4-'));
  try {
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), makeCtx(root), {
      materializeTenant: sentinelMaterializer,
      discoverTenant: () => ({
        descriptor: structuralDescriptor({
          tenantEntity: 'Organization',
          scopeColumns: ['organizationId', 'ownerUserId'],
          scopedEntities: ['User', 'Project'],
        }),
        dataLayer: 'prisma',
      }),
    });
    assertWithheld(plan);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-6: different FK columns referencing the same candidate ---

test('C03-6: multiple FK columns toward one candidate never reach materialization', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-6-'));
  try {
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), makeCtx(root), {
      materializeTenant: sentinelMaterializer,
      discoverTenant: () => ({
        descriptor: structuralDescriptor({
          tenantEntity: 'File',
          scopeColumns: ['avatarFileId', 'bannerFileId'],
          scopedEntities: ['User', 'Organisation'],
        }),
        dataLayer: 'prisma',
      }),
    });
    assertWithheld(plan);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-9: SQL discovery path (Go app) shares the corrected gate ---

test('C03-9: SQL structural candidate (Go) no longer materializes the Go TD-008 variant', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-9-'));
  try {
    /** @type {string[]} */
    const guidance = [];
    const ctx = makeCtx(root, { noteNotVerifiable: (_a, _b, g) => guidance.push(g) });
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['go'] }), ctx, {
      materializeTenant: sentinelMaterializer,
      discoverTenant: () => ({
        descriptor: structuralDescriptor({
          tenantEntity: 'clients',
          scopeColumns: ['client_id'],
          scopedEntities: ['orders'],
        }),
        dataLayer: 'sql',
      }),
    });
    assertWithheld(plan);
    assert.equal(guidance.length, 1);
    assert.ok(/withheld/.test(guidance[0]));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-5/8: ambiguous or incomplete discovery evidence (existing not-verifiable path) ---

test('C03-5/8: ambiguous and unavailable discovery evidence keeps the established withholding', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-5-'));
  try {
    for (const notVerifiable of ['no-tenant-entity', 'prisma-schema-not-found']) {
      /** @type {Array<{ teardownId: string; guidance: string }>} */
      const notes = [];
      const ctx = makeCtx(root, { noteNotVerifiable: (teardownId, _t, guidance) => notes.push({ teardownId, guidance }) });
      const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), ctx, {
        materializeTenant: sentinelMaterializer,
        discoverTenant: () => ({ notVerifiable }),
      });
      assertWithheld(plan);
      assert.equal(notes.length, 1);
      assert.equal(notes[0].teardownId, 'TD-008');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03-10/12: positive materialization cases (explicit evidence only) ---

test('C03-10/12: explicit config tenantColumn still materializes (positive case)', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-10a-'));
  try {
    /** @type {Array<{ cols: unknown; scoped: unknown }>} */
    const calls = [];
    const materialized = join(root, 'td-008-tenant-organizationId.yaml');
    const plan = planSemgrepInvocation(
      makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'], ruleParams: { tenantColumn: 'organizationId' } }),
      makeCtx(root),
      {
        materializeTenant: (cols, scoped) => {
          calls.push({ cols, scoped });
          return materialized;
        },
      },
    );
    assert.equal(plan.discovered.tenant.length, 1, 'materialized rule planned');
    assert.deepEqual(calls, [{ cols: ['organizationId'], scoped: null }]);
    assert.ok(
      !plan.discovered.peek.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
      'materialized rule replaces the generic variant',
    );
    assert.ok(
      plan.configFiles.some((file) => file.abs === materialized),
      'materialized rule submitted',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('C03-10/12: explicit-evidence descriptor materializes (gate exercises the explicit branch)', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-10b-'));
  try {
    /** @type {Array<{ cols: unknown; scoped: unknown }>} */
    const calls = [];
    const materialized = join(root, 'td-008-tenant-clientId.yaml');
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] }), makeCtx(root), {
      materializeTenant: (cols, scoped) => {
        calls.push({ cols, scoped });
        return materialized;
      },
      discoverTenant: () => ({
        descriptor: structuralDescriptor({ premiseAuthority: 'explicit', tenantEntity: 'Client', scopeColumns: ['clientId'], scopedEntities: ['ApiKey'] }),
        dataLayer: 'prisma',
      }),
    });
    assert.equal(plan.discovered.tenant.length, 1);
    assert.deepEqual(calls, [{ cols: ['clientId'], scoped: ['ApiKey'] }]);
    assert.ok(
      !plan.discovered.peek.some((file) => file.abs.endsWith(join('TD-008', 'typescript.yaml'))),
      'generic variant replaced',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- MC01: exception-path authority consistency (3V-C closure) ---

test('MC01-A: discovery exception → failure accounting + visible withholding, no generic fallback', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-mc1a-'));
  try {
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const ctx = makeCtx(root, { noteNotVerifiable: (teardownId, _t, guidance) => notes.push({ teardownId, guidance }) });
    const plan = planSemgrepInvocation(
      makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'] }),
      ctx,
      {
        materializeTenant: sentinelMaterializer,
        discoverTenant: () => {
          throw new Error('injected discovery failure');
        },
      },
    );
    assert.ok(plan.failed.some((f) => /tenant discovery unsuccessful/.test(f.reason)), 'failure accounting preserved');
    assertWithheld(plan);
    assert.equal(notes.length, 1, 'visible withholding recorded');
    assert.equal(notes[0].teardownId, 'TD-008');
    assert.ok(/withheld/.test(notes[0].guidance));
    assertRuleFilesPreserved(plan, 'none');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('MC01-B: explicit-column materialization exception → failure + withholding, no generic fallback', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-mc1b-'));
  try {
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const ctx = makeCtx(root, { noteNotVerifiable: (teardownId, _t, guidance) => notes.push({ teardownId, guidance }) });
    const plan = planSemgrepInvocation(
      makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'], ruleParams: { tenantColumn: 'organizationId' } }),
      ctx,
      {
        materializeTenant: () => {
          throw new Error('injected materialization failure');
        },
      },
    );
    assert.ok(
      plan.failed.some((f) => /materialization failed — TD-008 tenant analysis withheld/.test(f.reason)),
      'failure accounting preserved with the withholding diagnostic',
    );
    assertWithheld(plan);
    assert.equal(notes.length, 1, 'visible withholding recorded');
    assert.ok(/withheld/.test(notes[0].guidance));
    assertRuleFilesPreserved(plan, 'none');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('MC01-C: explicit-descriptor materialization exception → failure + withholding, no generic fallback', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-mc1c-'));
  try {
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const ctx = makeCtx(root, { noteNotVerifiable: (teardownId, _t, guidance) => notes.push({ teardownId, guidance }) });
    const plan = planSemgrepInvocation(
      makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'] }),
      ctx,
      {
        materializeTenant: () => {
          throw new Error('injected materialization failure');
        },
        discoverTenant: () => ({
          descriptor: structuralDescriptor({ premiseAuthority: 'explicit' }),
          dataLayer: 'prisma',
        }),
      },
    );
    assert.ok(
      plan.failed.some((f) => /materialization failed — TD-008 tenant analysis withheld/.test(f.reason)),
      'failure accounting preserved with the withholding diagnostic',
    );
    assertWithheld(plan);
    assert.equal(notes.length, 1, 'visible withholding recorded');
    assert.ok(/withheld/.test(notes[0].guidance));
    assertRuleFilesPreserved(plan, 'none');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03: real parser + real discovery + real plan (production responsibilities) ---

test('C03: real Prisma parser through real discovery — artifact topology withholds end-to-end', () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-real-'));
  try {
    mkdirSync(join(root, 'src', 'prisma'), { recursive: true });
    writeFileSync(
      join(root, 'src', 'prisma', 'schema.prisma'),
      `model AvatarImage {
  id String @id
  users User[]
  teams Team[]
  organisations Organisation[]
}
model User {
  id String @id
  avatarImageId String?
  avatarImage AvatarImage? @relation(fields: [avatarImageId], references: [id], onDelete: SetNull)
}
model Team {
  id String @id
  avatarImageId String?
  avatarImage AvatarImage? @relation(fields: [avatarImageId], references: [id], onDelete: SetNull)
}
model Organisation {
  id String @id
  avatarImageId String?
  avatarImage AvatarImage? @relation(fields: [avatarImageId], references: [id], onDelete: SetNull)
}
`,
      'utf8',
    );
    writeFileSync(join(root, 'src', 'app.ts'), 'export const x = 1;\n', 'utf8');
    /** @type {Array<{ teardownId: string; guidance: string }>} */
    const notes = [];
    const ctx = makeCtx(root, {
      stack: { prisma: true },
      noteNotVerifiable: (teardownId, _t, guidance) => notes.push({ teardownId, guidance }),
    });
    const plan = planSemgrepInvocation(makeConfig({ enabledRules: ['TD-008', 'TD-016'], languages: ['typescript'] }), ctx, {
      materializeTenant: sentinelMaterializer,
    });
    assertWithheld(plan);
    assert.equal(notes.length, 1);
    assert.ok(notes[0].guidance.includes('AvatarImage'));
    assertRuleFilesPreserved(plan, 'AvatarImage');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// --- C03: withheld analysis is never presented as clean verification ---

test('C03-D: withheld tenant analysis is visible in the provider path, never clean', async () => {
  const root = mkdtempSync(join(tmpdir(), 'v3c-prov-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.ts'), 'export const x = 1;\n', 'utf8');
    /** @type {Array<{ teardownId: string; title: string; guidance: string }>} */
    const notes = [];
    /** @type {string[][]} */
    const submitted = [];
    const provider = createSemgrepProvider({
      available: () => true,
      attemptRunner: async (_c, args) => {
        submitted.push([...args]);
        return { status: 0, signal: null, stdout: JSON.stringify({ version: '1.189.0', results: [], errors: [], paths: { scanned: [] } }) };
      },
      planDeps: {
        materializeTenant: sentinelMaterializer,
        discoverTenant: () => ({
          descriptor: structuralDescriptor({
            tenantEntity: 'AvatarImage',
            scopeColumns: ['avatarImageId'],
            scopedEntities: ['User', 'Team', 'Organisation'],
          }),
          dataLayer: 'prisma',
        }),
      },
    });
    const ctx = makeCtx(root, {
      stack: { prisma: true },
      noteNotVerifiable: (teardownId, title, guidance) => notes.push({ teardownId, title, guidance }),
    });
    const config = makeConfig({ enabledRules: ['TD-008'], languages: ['typescript'] });
    const result = /** @type {unknown} */ (await provider.run(config, ctx));
    assert.equal(submitted.length, 1, 'scan proceeds with the remaining rule set');
    assert.ok(!submitted[0].some((arg) => arg.endsWith(join('TD-008', 'typescript.yaml'))), 'generic variant not submitted');
    assert.ok(!submitted[0].some((arg) => /td-008-tenant-/.test(arg)), 'no materialized tenant rule submitted');
    assert.equal(notes.length, 1, 'withholding surfaced through the real note channel');
    assert.equal(notes[0].teardownId, 'TD-008');
    assert.ok(/withheld/.test(notes[0].guidance), 'withheld — not a clean tenant verification');
    const rec = /** @type {{ status?: string; limitations?: string[] }} */ (result);
    assert.equal(rec.status, undefined, 'clean plan run — no blockers; tenancy is a typed not-verifiable outcome');
    assert.ok(
      (rec.limitations ?? []).some((l) => /rule configuration file\(s\) .* 0 tenant\)/.test(l)),
      'accounting discloses zero tenant configurations',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
