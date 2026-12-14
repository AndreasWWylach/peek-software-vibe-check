// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Unit tests for cross-tool corroboration (gitleaks ↔ trivy
 * secrets; osv-scanner ↔ trivy dependency CVEs).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { corroborateFindings, dedupeFindings } from '../src/findings.mjs';

/** @type {(p: string, r: string, f: string, l: number, kind?: 'teardown'|'hygiene'|'dependency') => import('../src/types.mjs').Finding} */
function make(provider, ruleId, file, line, kind = 'hygiene') {
  return {
    id: `${provider}:${ruleId}:${file}:${line}`,
    kind,
    file,
    line,
    column: null,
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

test('corroborateFindings collapses gitleaks + trivy secret overlap when the credential class matches, recording corroboration', () => {
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const trivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene');

  const result = corroborateFindings([gitleaks, trivy]);
  assert.equal(result.length, 1);
  assert.equal(result[0].source.provider, 'gitleaks');
  assert.deepEqual(result[0].corroboratedBy, ['trivy']);
  // Highest severity wins (gitleaks teardown is critical).
  assert.equal(result[0].severity, 'critical');
});

test('WP0-F03: shared file+line alone is NOT sufficient equivalence — distinct credential classes on the same line stay separate', () => {
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const trivy = make('trivy', 'github-pat', 'src/config.js', 11, 'hygiene');

  const result = corroborateFindings([gitleaks, trivy]);
  assert.equal(result.length, 2, 'distinct credential observations at the same location must not collapse pre-dedupe');
  assert.equal(result[0].source.provider, 'gitleaks');
  assert.equal(result[1].source.provider, 'trivy');
});

test('WP0-F03: a missing credential class provides no equivalence evidence — findings stay separate', () => {
  const gitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const trivy = make('trivy', '', 'src/config.js', 11, 'hygiene');
  const result = corroborateFindings([gitleaks, trivy]);
  assert.equal(result.length, 2);
});

test('WP0-F03 pipeline: corroborate + dedupe keep distinct same-line credentials separate and merge matching classes with provenance', () => {
  const awsGitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const awsTrivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene');
  const patTrivy = make('trivy', 'github-pat', 'src/config.js', 11, 'hygiene');
  const patGitleaks = make('gitleaks', 'github-pat', 'src/config.js', 11, 'teardown');

  const pipeline = dedupeFindings(corroborateFindings([awsGitleaks, awsTrivy, patTrivy, patGitleaks]));
  assert.equal(pipeline.length, 2, 'two credential classes → two normalized findings');
  const aws = pipeline.find((f) => f.teardownId === 'TD-016' && f.source.ruleId === 'aws-access-token');
  const pat = pipeline.find((f) => f.source.ruleId === 'github-pat');
  assert.ok(aws && pat, 'both credential classes survive as separate findings');
  assert.equal(aws?.observationIds?.length, 2, 'legitimate corroboration preserves both observations');
  assert.equal(pat?.observationIds?.length, 2);
  assert.deepEqual(aws?.corroboratedBy, ['trivy']);
});

test('WP0-F03 pipeline: permutation invariance of authoritative identities and provenance', () => {
  const awsGitleaks = make('gitleaks', 'aws-access-token', 'src/config.js', 11, 'teardown');
  const awsTrivy = make('trivy', 'aws-access-token', 'src/config.js', 11, 'hygiene');
  const patTrivy = make('trivy', 'github-pat', 'src/config.js', 11, 'hygiene');
  const patGitleaks = make('gitleaks', 'github-pat', 'src/config.js', 11, 'teardown');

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
  const a = make('gitleaks', 'generic-api-key', 'src/config.js', 11, 'teardown');
  const b = make('trivy', 'generic-api-key', 'src/config.js', 22, 'hygiene');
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
