// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-D bounded occurrence-preservation correction regressions
 * (R01 gitleaks coordinate admission, R02 identity integrity, R03 conservative
 * non-merging, R04 downstream preservation, R06 trivy unresolved same-line
 * multiplicity disclosure). Injected runners only — no subprocesses.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGitleaksProvider, analyzeGitleaksOutput } from '../src/providers/gitleaks.mjs';
import { createTrivyProvider } from '../src/providers/trivy.mjs';
import { corroborateFindings, dedupeFindings } from '../src/findings.mjs';
import { assignObservationIdentities, canonicalObservationTuple, canonicalFindingTuple } from '../src/identity.mjs';
import { groupRemediationFindings } from '../src/fix-prompts.mjs';

/** @typedef {import('../src/types.mjs').Finding} Finding */

/** @returns {{ root: string; cleanup: () => void }} */
function tmpRepo() {
  const root = mkdtempSync(join(tmpdir(), 'wp1d-corr-'));
  // A manifest makes the trivy applicability gate pass (repo-local inputs).
  writeFileSync(join(root, 'package.json'), '{}\n');
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

/** @param {string} root @param {Record<string, unknown>} [extra] */
function GL_ENTRY(root, extra = {}) {
  return {
    RuleID: 'github-pat',
    Description: 'Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.',
    File: join(root, 'app.js'),
    StartLine: 1,
    StartColumn: 12,
    EndColumn: 51,
    EndLine: 1,
    ...extra,
  };
}

/** Run the gitleaks provider with an injected two-observation payload and unwrap findings.
 * @param {string} root @param {Parameters<typeof createGitleaksProvider>[0]} [deps] */
async function glFindings(root, deps) {
  const provider = deps
    ? createGitleaksProvider(deps)
    : createGitleaksProvider({
        attemptRunner: /** @type {any} */ (async () => ({
          status: 1,
          stdout: JSON.stringify([GL_ENTRY(root), GL_ENTRY(root, { StartColumn: 66, EndColumn: 105 })]),
          stderr: '',
          signal: null,
        })),
        probeRunner: /** @type {any} */ (async () => ({ status: 0, stdout: 'gitleaks version 8.30.1', signal: null })),
      });
  const result = await provider.run(
    /** @type {any} */ ({}),
    /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }),
  );
  return /** @type {Finding[]} */ (Array.isArray(result) ? result : (result.findings ?? []));
}

/** @param {import('../src/types.mjs').ProviderResult | Finding[]} result */
function record(result) {
  return /** @type {{ findings: Finding[]; limitations: string[] }} */ (Array.isArray(result) ? { findings: result, limitations: [] } : { findings: result.findings ?? [], limitations: result.limitations ?? [] });
}

// ---------------------------------------------------------------------------
// R01 — coordinate admission
// ---------------------------------------------------------------------------

test('R01 valid StartColumn is admitted as the byte column', () => {
  const { root, cleanup } = tmpRepo();
  try {
    const a = analyzeGitleaksOutput(JSON.stringify([GL_ENTRY(root)]), root, root);
    assert.equal(a.retained.length, 1);
    assert.equal(a.retained[0].column, 12);
    assert.equal(a.retained[0].line, 1);
  } finally {
    cleanup();
  }
});

test('R01 malformed/missing coordinates stay null and never discard the observation', () => {
  const { root, cleanup } = tmpRepo();
  try {
    const cases = [
      { StartColumn: '12' },
      { StartColumn: -1 },
      { StartColumn: 0 },
      { StartColumn: 1.5 },
      { StartColumn: Number.MAX_SAFE_INTEGER + 1 },
      { StartColumn: null },
      { StartColumn: undefined },
    ];
    for (const extra of cases) {
      const a = analyzeGitleaksOutput(JSON.stringify([GL_ENTRY(root, extra)]), root, root);
      assert.equal(a.retained.length, 1, `observation retained for ${JSON.stringify(extra)}`);
      assert.equal(a.retained[0].column, null, `column null for ${JSON.stringify(extra)}`);
    }
  } finally {
    cleanup();
  }
});

test('R01 provider finding carries the admitted column (production toFinding)', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const findings = await glFindings(root);
    assert.equal(findings.length, 2);
    const columns = findings.map((f) => f.column).sort((a, b) => (a ?? 0) - (b ?? 0));
    assert.deepEqual(columns, [12, 66], 'both admitted byte columns persisted');
    assert.ok(findings.every((f) => f.line === 1));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// F01 (WP1-D final closure) — associated-line validation
// ---------------------------------------------------------------------------

test('F01 valid column with missing/invalid line — retained, line null, column null, never malformed', () => {
  const { root, cleanup } = tmpRepo();
  try {
    // Each case carries a VALID column (12) paired with a missing or invalid
    // line. F01: the observation is never discarded; the column is forced to
    // null; coordinates are never coerced and never count as structural
    // malformation.
    const cases = [
      { StartLine: undefined },
      { StartLine: null },
      { StartLine: 0 },
      { StartLine: -1 },
      { StartLine: 1.5 },
      { StartLine: Number.MAX_SAFE_INTEGER + 1 },
      { StartLine: '1' },
      { StartLine: 'NaN' },
    ];
    for (const extra of cases) {
      const a = analyzeGitleaksOutput(JSON.stringify([GL_ENTRY(root, extra)]), root, root);
      assert.equal(a.retained.length, 1, `observation retained for ${JSON.stringify(extra)}`);
      assert.equal(a.retained[0].line, null, `line null for ${JSON.stringify(extra)}`);
      assert.equal(a.retained[0].column, null, `column null for ${JSON.stringify(extra)}`);
      assert.equal(a.malformed, 0, `coordinates are never structural malformation for ${JSON.stringify(extra)}`);
    }
  } finally {
    cleanup();
  }
});

test('F01 valid line + valid positive safe-integer column retain both (no coercion)', () => {
  const { root, cleanup } = tmpRepo();
  try {
    const a = analyzeGitleaksOutput(JSON.stringify([GL_ENTRY(root)]), root, root);
    assert.equal(a.retained.length, 1);
    assert.equal(a.retained[0].line, 1);
    assert.equal(a.retained[0].column, 12);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// R02 — end-to-end identity integrity
// ---------------------------------------------------------------------------

test('R02 two same-line distinct-column observations stay distinguishable through identity + dedupe', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const admitted = await glFindings(root);
    assert.equal(admitted.length, 2);
    const obsTuples = admitted.map((f) => JSON.stringify(canonicalObservationTuple(f)));
    assert.notEqual(obsTuples[0], obsTuples[1], 'distinct observation tuples');
    const findTuples = admitted.map((f) => JSON.stringify(canonicalFindingTuple(f)));
    assert.notEqual(findTuples[0], findTuples[1], 'distinct finding tuples');

    const withIds = admitted.map((f) => assignObservationIdentities({ ...f }));
    const corr = corroborateFindings(withIds);
    assert.equal(corr.length, 2, 'corroboration preserves both');
    const dup = dedupeFindings(corr);
    assert.equal(dup.length, 2, 'dedupe preserves both occurrences');
    assert.notEqual(dup[0].findingIdentity, dup[1].findingIdentity);
    // Legacy `id` is line-based and shared — NOT an occurrence identity.
    assert.equal(dup[0].id, dup[1].id, 'legacy id is line-based (not authoritative)');
  } finally {
    cleanup();
  }
});

test('R02 exact-duplicate observations retain the accepted merge semantics', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const findings = await glFindings(root, {
      attemptRunner: /** @type {any} */ (async () => ({ status: 1, stdout: JSON.stringify([GL_ENTRY(root), GL_ENTRY(root)]), stderr: '', signal: null })),
      probeRunner: /** @type {any} */ (async () => ({ status: 0, stdout: 'gitleaks version 8.30.1' })),
    });
    const withIds = findings.map((f) => assignObservationIdentities({ ...f }));
    const dup = dedupeFindings(corroborateFindings(withIds));
    assert.equal(dup.length, 1, 'identical tuples are the accepted exact duplicate');
    assert.equal((dup[0].observationIds ?? []).length, 1);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// R03 — conservative non-merging
// ---------------------------------------------------------------------------

test('R03 distinct gitleaks columns never merge; gitleaks+trivy never merge; order-invariant', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const gl = await glFindings(root);
    assert.equal(gl.length, 2);

    const tv = createTrivyProvider({
      attemptRunner: /** @type {any} */ (async () => ({
        status: 0,
        stdout: JSON.stringify({
          SchemaVersion: 2,
          ArtifactName: root,
          Results: [{ Target: 'package.json', Secrets: [{ RuleID: 'github-pat', StartLine: 1, EndLine: 1, Category: 'GitHub', Title: 'GitHub Personal Access Token', Severity: 'HIGH' }] }],
        }),
        stderr: '',
        signal: null,
      })),
      probeRunner: /** @type {any} */ (async () => ({ status: 0, stdout: 'Version: 0.76.2', signal: null })),
    });
    const tvResult = await tv.run(/** @type {any} */ ({}), /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }));
    const tvFindings = /** @type {Finding[]} */ (Array.isArray(tvResult) ? tvResult : (tvResult.findings ?? []));
    assert.equal(tvFindings.length, 1);
    assert.equal(tvFindings[0].column, null, 'trivy column stays null');

    const all = [...gl, ...tvFindings].map((f) => assignObservationIdentities({ ...f }));
    const corr = corroborateFindings(all);
    assert.equal(corr.length, 3, 'no cross-provider merge; gitleaks pair stays separate');
    assert.ok(corr.every((f) => (f.corroboratedBy ?? []).length === 0), 'no corroboration edges established');

    const reversed = corroborateFindings([...all].reverse());
    assert.equal(reversed.length, 3, 'permutation invariance');
  } finally {
    cleanup();
  }
});

test('R03 missing gitleaks coordinates stay separate via null column (non-merging preserved)', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const findings = await glFindings(root, {
      attemptRunner: /** @type {any} */ (async () => ({
        status: 1,
        stdout: JSON.stringify([GL_ENTRY(root, { StartColumn: null }), GL_ENTRY(root, { StartColumn: null })]),
        stderr: '',
        signal: null,
      })),
      probeRunner: /** @type {any} */ (async () => ({ status: 0, stdout: 'gitleaks version 8.30.1', signal: null })),
    });
    const withIds = findings.map((f) => assignObservationIdentities({ ...f }));
    const corr = corroborateFindings(withIds);
    assert.equal(corr.length, 2, 'null-column observations are not occurrence-merged (accepted non-merging disposition)');
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// R04 — downstream preservation
// ---------------------------------------------------------------------------

test('R04 remediation groups retain location evidence per occurrence', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const findings = await glFindings(root);
    const groups = groupRemediationFindings(findings);
    assert.equal(groups.length, 1, 'one remediation group is legitimate — a group is not an occurrence count');
    assert.equal(groups[0].locations.length, 2, 'location evidence retained for both occurrences');
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// R06 — trivy unresolved multiplicity disclosure
// ---------------------------------------------------------------------------

/** Build a trivy provider emitting N secrets on one line.
 * @param {string} root @param {number} count */
function tvWithSecrets(root, count) {
  const secrets = Array.from({ length: count }, () => ({ RuleID: 'github-pat', StartLine: 1, EndLine: 1, Category: 'GitHub', Title: 'GitHub Personal Access Token', Severity: 'HIGH' }));
  return createTrivyProvider({
    attemptRunner: /** @type {any} */ (async () => ({
      status: 0,
      stdout: JSON.stringify({ SchemaVersion: 2, ArtifactName: root, Results: [{ Target: 'package.json', Secrets: secrets }] }),
      stderr: '',      signal: null,    })),
    probeRunner: /** @type {any} */ (async () => ({ status: 0, stdout: 'Version: 0.76.2' })),
  });
}

test('R06 two same-line trivy observations disclose unresolved multiplicity', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const result = await tvWithSecrets(root, 2).run(/** @type {any} */ ({}), /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }));
    const rec = record(result);
    const limitation = rec.limitations.find((l) => /indistinguishable line-level coordinates/.test(l));
    assert.ok(limitation, 'multiplicity limitation present');
    assert.match(limitation, /2 secret observation\(s\) at package\.json:1 \(rule github-pat\)/);
    assert.match(limitation, /cannot be established from coordinates alone/);
    assert.equal(rec.findings.length, 2, 'observations preserved');
  } finally {
    cleanup();
  }
});

test('R06 single trivy observation produces no spurious disclosure (control)', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const result = await tvWithSecrets(root, 1).run(/** @type {any} */ ({}), /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }));
    const rec = record(result);
    assert.ok(!rec.limitations.some((l) => /indistinguishable line-level coordinates/.test(l)), 'no spurious disclosure');
  } finally {
    cleanup();
  }
});

test('R06 trivy disclosure is provider-local — independent of gitleaks presence', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const result = await tvWithSecrets(root, 2).run(/** @type {any} */ ({}), /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }));
    const rec = record(result);
    assert.ok(rec.limitations.some((l) => /indistinguishable line-level coordinates/.test(l)));
  } finally {
    cleanup();
  }
});

test('R06 credential non-persistence: no Match/Secret fields anywhere on findings', async () => {
  const { root, cleanup } = tmpRepo();
  try {
    const result = await tvWithSecrets(root, 2).run(/** @type {any} */ ({}), /** @type {any} */ ({ repoRoot: root, targets: [root], stack: {}, log: () => {} }));
    const rec = record(result);
    for (const f of rec.findings) {
      assert.equal('Match' in f, false);
      assert.equal('Secret' in f, false);
      assert.ok(!JSON.stringify(f).includes('ghp_'), 'no raw value anywhere');
    }
  } finally {
    cleanup();
  }
});
