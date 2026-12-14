// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for cross-tool corroboration (gitleaks ↔ trivy
 * secrets; osv-scanner ↔ trivy dependency CVEs).
 *
 * WP0-F03 (occurrence-level equivalence): a cross-provider secret merge
 * requires start-position evidence — same file, line AND column plus the
 * same credential class. Missing coordinates never establish equivalence.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { corroborateFindings, dedupeFindings } from '../src/findings.mjs';

/** @type {(p: string, r: string, f: string, l: number | null, kind?: 'teardown'|'hygiene'|'dependency', col?: number | null) => import('../src/types.mjs').Finding} */
function make(provider, ruleId, file, line, kind = 'hygiene', column = null) {
  return {
    id: `${provider}:${ruleId}:${file}:${line}:${column}`,
    kind,
    file,
    line,
    column,
    severity: kind === 'teardown' ? 'critical' : 'medium',
    pillar: 'security',
    teardownId: kind === 'teardown' ? 'TD-016' : null,
    // Production shapes carry the credential class in the title
    // (gitleaks: `Hardcoded secret (${ruleId})`) — the class is the
    // distinguishing proposition at the same location.
    title: `${provider} secret (${ruleId}) at ${file}:${line}`,
    message: null,
    fixSummary: null,
    source: { provider, ruleId },
    dependency: null,
    advisory: kind === 'hygiene',
  };
}

test('WP0-F03: production observations (no column coordinates) are conservatively kept separate — no occurrence equivalence', () => {
  // Current providers emit no column: class + line are INSUFFICIENT
  // occurrence-level evidence, so the observations stay separate findings.
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const trivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene');

  const corroborated = corroborateFindings([gitleaks, trivy]);
  assert.equal(corroborated.length, 2, 'no destructive pre-dedupe merge without start-position evidence');

  const pipeline = dedupeFindings(corroborated);
  assert.equal(pipeline.length, 2, 'both provider observations survive the full normalization path');
  assert.ok(pipeline.every((f) => (f.corroboratedBy ?? []).length === 0), 'no unsupported corroboration is recorded');
});

test('WP0-F03: occurrence-level equivalence (file+line+column+class) merges cross-provider observations with provenance', () => {
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown', 5);
  const trivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene', 5);

  const pipeline = dedupeFindings(corroborateFindings([gitleaks, trivy]));
  assert.equal(pipeline.length, 1, 'start-position equivalence justifies the merge');
  assert.equal(pipeline[0].source.provider, 'gitleaks', 'canonical primary: curated teardown outranks advisory hygiene');
  assert.deepEqual(pipeline[0].corroboratedBy, ['trivy']);
  assert.equal(pipeline[0].observationIds?.length, 2, 'contributing observations preserved');
  assert.equal(pipeline[0].severity, 'critical', 'highest severity wins');
});

test('WP0-F03: distinct same-class credentials on the same line stay separate', () => {
  const first = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown', 5);
  const second = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene', 29);
  const result = corroborateFindings([first, second]);
  assert.equal(result.length, 2, 'different start columns are different occurrences');
  assert.ok(result.every((f) => (f.corroboratedBy ?? []).length === 0));
});

test('WP0-F03: missing coordinates never establish equivalence', () => {
  // One side has a column, the other does not — no equivalence.
  const withColumn = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown', 5);
  const withoutColumn = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene');
  assert.equal(corroborateFindings([withColumn, withoutColumn]).length, 2);

  // Both sides lack a line — no equivalence.
  const noLineA = make('gitleaks', 'aws-access-token', 'src/config.js', null, 'teardown', 5);
  const noLineB = make('trivy', 'aws-access-token', 'src/config.js', null, 'hygiene', 5);
  assert.equal(corroborateFindings([noLineA, noLineB]).length, 2);

  // Missing credential class — no equivalence.
  const noClass = make('trivy', '', 'src/config.js', 11, 'hygiene', 5);
  assert.equal(corroborateFindings([withColumn, noClass]).length, 2);
});

test('WP0-F03: multiple observations sharing a candidate occurrence resolve deterministically without data loss', () => {
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown', 5);
  const trivyA = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene', 5);
  const trivyB = { ...make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene', 5), message: 'second trivy match detail' };

  const pipeline = dedupeFindings(corroborateFindings([gitleaks, trivyA, trivyB]));
  assert.equal(pipeline.length, 1, 'all observations share one occurrence → one normalized finding');
  const g = pipeline.find((f) => f.kind === 'teardown');
  assert.ok(g, 'canonical primary: curated teardown survives');
  assert.equal(g?.observationIds?.length, 3, 'three distinct observations preserved, none silently lost');
  assert.deepEqual(g?.corroboratedBy, ['trivy']);

  // Permutation invariance with multiple observations on the candidate key.
  const reversed = dedupeFindings(corroborateFindings([trivyB, trivyA, gitleaks]));
  assert.equal(reversed.length, 1);
  assert.deepEqual(
    reversed[0]?.observationIds?.sort(),
    g?.observationIds?.sort(),
    'provenance is permutation-invariant',
  );
  assert.equal(reversed[0]?.findingIdentity, g?.findingIdentity, 'authoritative identity is permutation-invariant');
});

test('WP0-F03 pipeline: permutation invariance of authoritative identities and provenance', () => {
  const awsGitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown', 5);
  const awsTrivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene', 5);
  const patTrivy = make('trivy', 'github-pat', 'src/config.js', 11, 'hygiene', 29);
  const patGitleaks = make('gitleaks', 'github-pat', 'src/config.js', 11, 'teardown', 29);

  const forward = dedupeFindings(corroborateFindings([awsGitleaks, awsTrivy, patTrivy, patGitleaks]));
  const reverse = dedupeFindings(corroborateFindings([patGitleaks, patTrivy, awsTrivy, awsGitleaks]));
  assert.deepEqual(
    forward.map((f) => f.findingIdentity).sort(),
    reverse.map((f) => f.findingIdentity).sort(),
    'authoritative finding identities are permutation-invariant',
  );
  assert.deepEqual(
    forward.map((f) => (f.observationIds ?? []).sort()).sort(),
    reverse.map((f) => (f.observationIds ?? []).sort()).sort(),
    'observation provenance is permutation-invariant',
  );
});

test('corroborateFindings keeps different-line secrets separate', () => {
  const a = make('gitleaks', 'generic-api-key', 'src/config.js', 11, 'teardown', 3);
  const b = make('trivy', 'generic-api-key', 'src/config.js', 22, 'hygiene', 3);
  assert.equal(corroborateFindings([a, b]).length, 2);
});

test('dedupeFindings merges osv + trivy dependency findings, unioning CVE ids + corroboration', () => {
  /** @type {import('../src/types.mjs').Finding} */
  const osv = {
    id: 'osv:vite',
    kind: 'dependency',
    file: 'package-lock.json',
    line: null,
    column: null,
    severity: 'high',
    pillar: 'security',
    teardownId: null,
    title: 'vite',
    message: null,
    fixSummary: null,
    source: { provider: 'osv', ruleId: 'osv' },
    dependency: { package: 'vite', version: '8.0.14', ecosystem: 'npm', cveIds: ['CVE-2026-112942'] },
  };
  /** @type {import('../src/types.mjs').Finding} */
  const trivy = {
    id: 'trivy:vite',
    kind: 'dependency',
    file: 'package-lock.json',
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'security',
    teardownId: null,
    title: 'vite',
    message: null,
    fixSummary: null,
    source: { provider: 'trivy', ruleId: 'CVE-2026-112943' },
    dependency: { package: 'vite', version: '8.0.14', ecosystem: 'npm', cveIds: ['CVE-2026-112943'] },
  };

  const merged = dedupeFindings([osv, trivy]);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].dependency?.cveIds, ['CVE-2026-112942', 'CVE-2026-112943']);
  assert.deepEqual(merged[0].corroboratedBy, ['trivy']);
});
