// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Increment 1 rule-authority contract (Stage 3V-E2 corrections).
 *
 * Source-consistency assertions over the affected rule content and the
 * synchronized catalog facts. These assertions are the detection targets for
 * the Increment 1 rule mutations (M1–M4): restoring an unsupported pattern or
 * an unsupported proposition fails the corresponding test.
 *
 * The assertions describe the CONTRACT, not matching behavior — the golden
 * harness (`golden.test.mjs`) owns firing/silence behavior.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** @param {string} rel — repo-relative path. @returns {string} */
function read(rel) {
  return readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), 'utf8');
}

/** @param {string} rel — repo-relative path. @returns {string[]} */
function ruleMessages(rel) {
  return [...read(rel).matchAll(/^\s*message:\s*(.+)$/gm)].map((m) => m[1].trim());
}

/** @param {string} rel — repo-relative path. @returns {string[]} */
function ruleTitles(rel) {
  return [...read(rel).matchAll(/^\s*title:\s*(.+)$/gm)].map((m) => m[1].trim());
}

const BOUNDED_PROPOSITION = 'does not establish the calling authorization boundary';

test('I1: TD-008 python rule has no unconstrained get alternative', () => {
  const src = read('rules/peek/TD-008/python.yaml');
  assert.ok(!src.includes("pattern: '$SESSION.get($MODEL, $ID)'"), 'unconstrained $SESSION.get pattern must be removed (the header comment may reference it)');
  assert.ok(src.includes("$QUERY.filter_by(id=$ID)"), 'filter_by alternative preserved');
  assert.ok(src.includes("$MODEL.objects.get(id=$ID)"), 'objects.get alternative preserved');
});

test('I1-F01: TD-008 python coverage limitation is recorded explicitly', () => {
  const src = read('rules/peek/TD-008/python.yaml');
  assert.ok(src.includes('COVERAGE LIMITATION'), 'the SQLAlchemy session.get coverage limitation must be stated explicitly');
  assert.ok(src.includes('session.get(Model, id)'), 'the limitation must name the uncovered accessor shape');
});

test('I1-F01: TD-008 typescript proposition covers the supported query population', () => {
  const src = read('rules/peek/TD-008/typescript.yaml');
  const msgs = ruleMessages('rules/peek/TD-008/typescript.yaml');
  for (const m of msgs) {
    assert.ok(m.startsWith('Database lookup —'), `TS message describes the general lookup population: ${m}`);
    assert.ok(!m.includes('Single-id'), 'TS message must not characterize every match as a single-id lookup');
  }
  const titles = ruleTitles('rules/peek/TD-008/typescript.yaml');
  for (const t of titles) {
    assert.equal(t, 'Database lookup without established authorization');
  }
  assert.ok(src.includes('findUnique'), 'findUnique predicate preserved');
  assert.ok(src.includes('findMany'), 'findMany predicate preserved');
  assert.ok(src.includes('where: { tenant_id: $ANY'), 'tenant-column visibility bound preserved');
});

test('I1: TD-008 variants use bounded investigative wording', () => {
  for (const rel of ['rules/peek/TD-008/python.yaml', 'rules/peek/TD-008/php.yaml', 'rules/peek/TD-008/typescript.yaml']) {
    const msgs = ruleMessages(rel);
    assert.ok(msgs.length > 0, `${rel} has messages`);
    for (const m of msgs) {
      assert.ok(m.includes(BOUNDED_PROPOSITION), `${rel} message carries the bounded proposition: ${m}`);
      assert.ok(!m.includes('IDOR'), `${rel} message must not assert IDOR: ${m}`);
      assert.ok(!m.includes('no tenant/user scope'), `${rel} message must not assert missing tenant scope: ${m}`);
    }
    const titles = ruleTitles(rel);
    for (const t of titles) {
      assert.ok(!t.includes('Lookup by raw id without tenant scope'), `${rel} old title removed`);
      assert.ok(!t.includes('Query without tenant scope'), `${rel} old title removed`);
    }
  }
});

test('I1: TD-050 variants use bounded investigative wording', () => {
  for (const rel of ['rules/peek/TD-050/go.yaml', 'rules/peek/TD-050/php.yaml', 'rules/peek/TD-050/python.yaml', 'rules/peek/TD-050/typescript.yaml']) {
    const msgs = ruleMessages(rel);
    assert.ok(msgs.length > 0, `${rel} has messages`);
    for (const m of msgs) {
      assert.ok(m.includes('not visible in this handler'), `${rel} message carries the visibility proposition: ${m}`);
      assert.ok(!m.includes('anyone can forge'), `${rel} message must not assert forgery: ${m}`);
      assert.ok(!m.includes('flip billing state'), `${rel} message must not assert billing-state flip: ${m}`);
    }
    const titles = ruleTitles(rel);
    for (const t of titles) {
      assert.ok(!t.includes('Unverified payment webhook'), `${rel} old title removed`);
    }
  }
});

test('I1: TD-002 variants use bounded investigative wording', () => {
  for (const rel of ['rules/peek/TD-002/go.yaml', 'rules/peek/TD-002/php.yaml', 'rules/peek/TD-002/python.yaml', 'rules/peek/TD-002/typescript.yaml']) {
    const msgs = ruleMessages(rel);
    assert.ok(msgs.length > 0, `${rel} has messages`);
    for (const m of msgs) {
      assert.ok(!m.includes('output is unbounded and spend is unconstrained'), `${rel} message must not assert unbounded output: ${m}`);
      assert.ok(m.includes('does not establish'), `${rel} message carries the bounded proposition: ${m}`);
    }
    const titles = ruleTitles(rel);
    for (const t of titles) {
      assert.ok(!t.includes('LLM call without a token cap'), `${rel} old title removed`);
    }
  }
});

test('I1: TD-002 python rule mirrors the modern completion-token cap', () => {
  const src = read('rules/peek/TD-002/python.yaml');
  assert.ok(src.includes('max_completion_tokens=$CAP'), 'python rule excludes max_completion_tokens-capped calls');
});

test('I1: catalog fixSummaries are synchronized with the bounded guidance', () => {
  const catalog = JSON.parse(read('catalog/teardowns.json'));
  const tds = Array.isArray(catalog) ? catalog : (catalog.teardowns ?? []);
  const byId = new Map(tds.map(/** @param {{ id: string }} t */ (t) => [t.id, t]));
  const td008 = byId.get('TD-008');
  const td050 = byId.get('TD-050');
  const td002 = byId.get('TD-002');
  assert.ok(td008, 'TD-008 catalog entry present');
  assert.ok(td008.fixSummary.startsWith("Establish the identifier's provenance"), `TD-008 catalog fixSummary bounded: ${td008.fixSummary}`);
  assert.ok(!td008.fixSummary.startsWith('Scope every query to the authenticated tenant via a compound'), 'TD-008 old imperative catalog fixSummary removed');
  assert.ok(td050, 'TD-050 catalog entry present');
  assert.ok(td050.fixSummary.startsWith('Establish the webhook verification path'), `TD-050 catalog fixSummary bounded: ${td050.fixSummary}`);
  assert.ok(td002, 'TD-002 catalog entry present');
  assert.ok(td002.fixSummary.startsWith('Establish applicable provider-side limits'), `TD-002 catalog fixSummary bounded: ${td002.fixSummary}`);
});
