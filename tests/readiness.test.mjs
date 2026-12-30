// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for the go-live readiness verdict.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { computeReadiness } from '../src/readiness.mjs';
import { detectAppCheckOff } from '../src/stack.mjs';

const CLEAN_CI = { noPipeline: false, noTests: false, noCoverage: false };

/** @param {Partial<Parameters<typeof computeReadiness>[0]>} overrides */
function readiness(overrides) {
  return computeReadiness({
    deps: { critical: 0, high: 0 },
    // Stage 1B: code input is authority-scoped — only DEFECT-confirmed
    // findings carry correction authority; unresolved observations are
    // reported separately (investigate, not fix).
    code: { criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 },
    ci: CLEAN_CI,
    appCheckOff: null,
    disabledCount: 0,
    ...overrides,
  });
}

test('computeReadiness: clean app → go', () => {
  const r = readiness({});
  assert.equal(r.status, 'go');
  assert.deepEqual(r.conditions, []);
});

test('computeReadiness: high CVEs + no coverage → conditional', () => {
  const r = readiness({ deps: { critical: 0, high: 3 }, ci: { ...CLEAN_CI, noCoverage: true } });
  assert.equal(r.status, 'conditional');
  assert.ok(r.conditions.some((c) => c.includes('3 high')));
  assert.ok(r.conditions.some((c) => c.includes('coverage')));
});

test('computeReadiness: critical CVE → no-go', () => {
  const r = readiness({ deps: { critical: 2, high: 0 } });
  assert.equal(r.status, 'no-go');
  assert.ok(r.conditions.some((c) => c.includes('2 critical')));
});

test('REG-013: confirmed critical code findings → no-go', () => {
  const r = readiness({ code: { criticalDefects: 1, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 } });
  assert.equal(r.status, 'no-go');
  assert.ok(r.conditions.some((c) => c.includes('1 confirmed critical code defect')));
});

test('REG-013: confirmed high code findings → conditional review', () => {
  const r = readiness({ code: { criticalDefects: 0, highDefects: 4, criticalUnresolved: 0, highUnresolved: 0 } });
  assert.equal(r.status, 'conditional');
  assert.ok(r.conditions.some((c) => c.includes('4 confirmed high code defect')));
});

test('computeReadiness: App Check off is a condition; opt-in disabled checks are notes, not blockers', () => {
  const r = readiness({ appCheckOff: true, disabledCount: 1 });
  assert.equal(r.status, 'conditional');
  assert.ok(r.conditions.some((c) => c.includes('App Check')));
  assert.ok(!r.conditions.some((c) => c.includes('disabled')), 'opt-in checks never condition go-live');
  assert.ok((r.notes ?? []).some((n) => n.includes('1 opt-in check')));

  // With ONLY an opt-in check disabled, the assessment is complete → go.
  const clean = readiness({ disabledCount: 1 });
  assert.equal(clean.status, 'go');
  assert.deepEqual(clean.conditions, []);
});

test('computeReadiness: CI precedence — noPipeline beats noTests beats noCoverage', () => {
  const r = readiness({ ci: { noPipeline: true, noTests: true, noCoverage: true } });
  assert.deepEqual(r.conditions, ['No CI pipeline — no CI configuration was found in the inspected repository; automated enforcement of tests and checks on every change is not established.']);
});

test('detectAppCheckOff: null off-app, off when unwired, on when enforceAppCheck: true', () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-appcheck-'));
  try {
    assert.equal(detectAppCheckOff(root, {}), null);
    assert.equal(detectAppCheckOff(root, { cloudFunctions: true }), true); // no functions dir → off
    mkdirSync(join(root, 'functions'), { recursive: true });
    writeFileSync(join(root, 'functions', 'index.js'), 'exports.x = 1;\n');
    assert.equal(detectAppCheckOff(root, { cloudFunctions: true }), true); // no App Check wiring
    writeFileSync(join(root, 'functions', 'index.js'), "const APP_CHECK_ENFORCE = /^(1|true)$/i.test(process.env.APP_CHECK_ENFORCE || '');\n");
    assert.equal(detectAppCheckOff(root, { cloudFunctions: true }), true); // env flag, default off
    writeFileSync(join(root, 'functions', 'index.js'), 'enforceAppCheck: true\n');
    assert.equal(detectAppCheckOff(root, { cloudFunctions: true }), false); // literal true → enforced
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Stage 1C — readiness consistency (GO §8 T-C07).
// ---------------------------------------------------------------------------

test('S1C T-C07: coverage conditions make a favorable verdict conditional, never no-go', () => {
  const r = readiness({ coverageConditions: ['gosec failed — verify this analysis separately before launch.'] });
  assert.equal(r.status, 'conditional');
  assert.ok(r.conditions.includes('gosec failed — verify this analysis separately before launch.'));
});

test('S1C T-C07: coverage conditions cannot erase or weaken existing gates', () => {
  // no-go precedence preserved — coverage conditions ride along, never win.
  const noGo = readiness({
    deps: { critical: 1, high: 0 },
    coverageConditions: ['checkov failed — verify this analysis separately before launch.'],
  });
  assert.equal(noGo.status, 'no-go');
  assert.ok(noGo.conditions.some((c) => c.includes('1 critical')), 'critical CVE gate preserved');
  assert.ok(noGo.conditions.some((c) => c.includes('checkov failed')), 'coverage condition still present');

  // existing conditional stays conditional and keeps its conditions.
  const conditional = readiness({
    ci: { ...CLEAN_CI, noPipeline: true },
    coverageConditions: ['gosec missing prerequisite — verify this analysis separately before launch.'],
  });
  assert.equal(conditional.status, 'conditional');
  assert.ok(conditional.conditions.some((c) => c.includes('No CI pipeline')), 'CI gate preserved');
  assert.ok(conditional.conditions.some((c) => c.includes('gosec missing prerequisite')));

  // no-go with complete coverage → no coverage conditions at all.
  const complete = readiness({ deps: { critical: 1, high: 0 } });
  assert.equal(complete.status, 'no-go');
  assert.ok(!complete.conditions.some((c) => c.includes('verify this analysis separately')));

  // positive non-applicability (no conditions) without other blockers → go.
  const clean = readiness({});
  assert.equal(clean.status, 'go');
  assert.deepEqual(clean.conditions, []);
});

test('S1C T-C07: unestablished coverage → conditional, disabled checks stay notes', () => {
  const unestablished = readiness({
    coverageConditions: ['Analysis coverage is unestablished — verify that the intended checks actually ran before launch.'],
  });
  assert.equal(unestablished.status, 'conditional');
  assert.ok(unestablished.conditions.includes('Analysis coverage is unestablished — verify that the intended checks actually ran before launch.'));

  // Disabled checks remain a note (never a condition) — T-C05 semantics.
  const disabled = readiness({ disabledCount: 1 });
  assert.equal(disabled.status, 'go');
  assert.ok((disabled.notes ?? []).some((n) => n.includes('1 opt-in check')));
});
