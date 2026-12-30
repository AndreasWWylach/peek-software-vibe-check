// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Increment 5 correctness closure (I5-F01–F04) discriminating
 * controls.
 *
 * F01 — readiness counts OCCURRENCES: category-level (teardown/rule) defect
 *   deduplication is withdrawn; the only supported deduplication is the
 *   existing findings-pipeline identity contract (exact canonical finding
 *   tuples merge; anything less identical stays distinct).
 * F02 — PHPStan review mode is gated on the positively supported diagnostic
 *   population (the provider admission families), pinned source-equal to
 *   PHPSTAN_KEEP_RE; unsupported identities keep the ordinary path.
 * F03 — trivy fixed-version information is reported evidence, never an
 *   instruction to upgrade beyond an unverified target; multiple/absent
 *   versions preserved without interpretation.
 * F04 — awareness-only entries never carry assigned actions (useful
 *   information renders as conditional), and AUDIT wording distinguishes
 *   review assignments from awareness-only observations.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessFinding, assessFindings, authorityOf, SUPPORTED_PHPSTAN_DIAGNOSTIC_RE } from '../src/assessment.mjs';
import { countCodeReadiness } from '../src/readiness.mjs';
import { renderFixPrompts } from '../src/fix-prompts.mjs';
import { renderMarkdown } from '../src/report.mjs';
import { dedupeFindings } from '../src/findings.mjs';
import { PHPSTAN_KEEP_RE } from '../src/providers/phpstan.mjs';
import { parseTrivyJson, analyzeTrivyOutput } from '../src/providers/trivy.mjs';

/** Build a minimal finding for contract fixtures.
 * @param {Record<string, unknown>} overrides
 * @returns {import('../src/types.mjs').Finding}
 */
function finding(overrides = {}) {
  return /** @type {import('../src/types.mjs').Finding} */ ({
    id: 'f1',
    kind: 'teardown',
    file: 'src/a.ts',
    line: 1,
    column: null,
    severity: 'critical',
    pillar: 'security',
    teardownId: 'TD-016',
    title: 'Hardcoded secret',
    message: 'x',
    fixSummary: 'y',
    source: { provider: 'gitleaks', ruleId: 'x' },
    dependency: null,
    advisory: false,
    ...overrides,
  });
}

/** A confirmed-defect assessment (qualifying application evidence).
 * @returns {import('../src/assessment.mjs').Assessment}
 */
function defectAssessment() {
  return /** @type {import('../src/assessment.mjs').Assessment} */ ({
    disposition: 'confirmed',
    mode: 'fix',
    confidence: 'high',
    artifactRole: 'production',
    rationale: 'x',
    evidence: { origin: 'application-evidence', proposition: 'defect-demonstrated', trustBoundary: 'unknown', limitations: [] },
    confirmation: 'defect',
  });
}

/** A minimal report wrapper for renderMarkdown.
 * @param {import('../src/types.mjs').Finding[]} findings
 * @returns {import('../src/types.mjs').Report}
 */
function reportWith(findings) {
  return /** @type {import('../src/types.mjs').Report} */ (/** @type {unknown} */ ({
    schemaVersion: 2,
    engine: { name: 'vibe-check', version: '0.1.0', commit: 't' },
    generatedAt: '2026-12-29T00:00:00Z',
    riskScore: { total: 0, max: 350, tier: 'green', riskPercentage: 0 },
    pillars: [],
    findings,
    dependencies: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    skippedProviders: [],
    providerExecution: [],
    disabledChecks: [],
    notStaticallyVerifiable: [],
  }));
}

// ---------------------------------------------------------------------------
// F01 — readiness occurrence counting
// ---------------------------------------------------------------------------

test('F01-1: readiness counts occurrences — shared teardown/rule identity never conflates independent findings', () => {
  const ev = () => ({ ...defectAssessment(), evidence: { ...defectAssessment().evidence } });
  const sharedTd = [
    finding({ id: 'a1', file: 'a.ts', teardownId: 'TD-008', assessment: ev() }),
    finding({ id: 'a2', file: 'b.ts', teardownId: 'TD-008', assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sharedTd)).criticalDefects, 2, 'same teardown, two occurrences');
  const sharedRule = [
    finding({ id: 'h1', file: 'a.ts', teardownId: null, source: { provider: 'gosec', ruleId: 'G101' }, assessment: ev() }),
    finding({ id: 'h2', file: 'b.ts', teardownId: null, source: { provider: 'gosec', ruleId: 'G101' }, assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sharedRule)).criticalDefects, 2, 'same rule, two occurrences');
  const sameFile = [
    finding({ id: 's1', file: 'a.ts', line: 1, teardownId: 'TD-008', assessment: ev() }),
    finding({ id: 's2', file: 'a.ts', line: 2, teardownId: 'TD-008', assessment: ev() }),
  ];
  assert.equal(countCodeReadiness(/** @type {any} */ (sameFile)).criticalDefects, 2, 'same file, two occurrences');
});

test('F01-2: the ONLY supported deduplication is the findings-pipeline identity contract (exact canonical tuples merge)', () => {
  const base = {
    kind: 'teardown',
    file: 'src/a.ts',
    line: 1,
    column: null,
    severity: 'critical',
    pillar: 'security',
    teardownId: 'TD-008',
    title: 'T',
    message: 'm',
    fixSummary: 'f',
    source: { provider: 'gitleaks', ruleId: 'x' },
    dependency: null,
    advisory: false,
  };
  // Exact-duplicate canonical tuple inputs = repeated representations of the
  // SAME established occurrence — the pipeline merges them (count 1).
  const dupA = finding({ ...base, id: 'd1' });
  const dupB = finding({ ...base, id: 'd2' });
  const merged = dedupeFindings([dupA, dupB]);
  assert.equal(merged.length, 1, 'identical canonical tuples merge');
  // Same category, different location = distinct occurrences — never merged.
  const distinct = dedupeFindings([dupA, finding({ ...base, id: 'd3', file: 'src/b.ts' })]);
  assert.equal(distinct.length, 2, 'distinct locations never merge');
  // Downstream: the merged population counts once; the distinct population twice.
  const assessed = assessFindings(merged.map((f) => ({ ...f, assessment: defectAssessment() })));
  const counts = countCodeReadiness(/** @type {any} */ (assessed));
  assert.equal(counts.criticalDefects, 1, 'one established occurrence contributes one count');
  const distinctAssessed = assessFindings(distinct.map((f) => ({ ...f, assessment: defectAssessment() })));
  assert.equal(countCodeReadiness(/** @type {any} */ (distinctAssessed)).criticalDefects, 2, 'two occurrences contribute two counts');
});

test('F01-3: authority-based eligibility is preserved (review / advisory / non-defect / unresolved semantics)', () => {
  const unresolved = finding({
    assessment: {
      disposition: 'suspected',
      mode: 'investigate',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'x',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'transitional',
    },
  });
  assert.equal(authorityOf(unresolved), 'unresolved');
  assert.equal(countCodeReadiness(/** @type {any} */ ([unresolved])).criticalUnresolved, 1, 'security unresolved counts');
  const hardening = finding({
    assessment: {
      disposition: 'hardening',
      mode: 'harden',
      confidence: 'medium',
      artifactRole: 'production',
      rationale: 'x',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'observation',
    },
  });
  assert.equal(countCodeReadiness(/** @type {any} */ ([hardening])).criticalUnresolved, 0, 'hardening never restricts launch');
  const review = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    source: { provider: 'phpstan', ruleId: 'method.notFound' },
  });
  const reviewAssessed = assessFinding(review);
  assert.equal(reviewAssessed.mode, 'review');
  assert.equal(countCodeReadiness(/** @type {any} */ ([{ ...review, assessment: reviewAssessed }])).criticalDefects, 0, 'review observations never defect-counted');
  assert.equal(countCodeReadiness(/** @type {any} */ ([{ ...review, assessment: reviewAssessed }])).criticalUnresolved, 0, 'review observations never unresolved-counted');
  const advisory = finding({ advisory: true });
  const advisoryAssessed = assessFinding(advisory);
  assert.equal(advisoryAssessed.mode, 'none');
  assert.equal(countCodeReadiness(/** @type {any} */ ([{ ...advisory, assessment: advisoryAssessed }])).criticalUnresolved, 0, 'advisories never count');
});

test('F01-4: dependency accounting is unchanged — the production caller excludes dependency findings', () => {
  // Source-consistency pin (D01-SCORE precedent): the production selection
  // predicate in run.mjs excludes dependency-kind findings before readiness.
  const runSource = readFileSync(fileURLToPath(new URL('../src/run.mjs', import.meta.url)), 'utf8');
  assert.ok(
    runSource.includes("finding.kind !== 'dependency'"),
    'production selection excludes dependency findings — readiness never sees them',
  );
  // And readiness itself applies no dependency-specific policy.
  const dep = finding({ kind: 'dependency', dependency: { package: 'django', version: '3.0.0', ecosystem: 'PyPI', cveIds: ['CVE-1'], fixedVersion: '3.0.1' }, assessment: defectAssessment() });
  assert.equal(countCodeReadiness(/** @type {any} */ ([dep])).criticalDefects, 1, 'occurrence semantics hold if ever passed directly');
});

// ---------------------------------------------------------------------------
// F02 — PHPStan review-mode applicability
// ---------------------------------------------------------------------------

test('F02-1: the supported diagnostic population equals the provider admission families (source-consistent)', () => {
  assert.equal(
    String(SUPPORTED_PHPSTAN_DIAGNOSTIC_RE),
    String(PHPSTAN_KEEP_RE),
    'assessment gating regex and provider admission regex must be behaviorally identical',
  );
});

test('F02-2: every supported family receives review mode; unsupported identities keep the ordinary path', () => {
  const families = ['method', 'class', 'function', 'property', 'constant', 'variable', 'trait', 'interface'];
  const kinds = ['notFound', 'undefined'];
  for (const family of families) {
    for (const kind of kinds) {
      const f = finding({
        kind: 'hygiene',
        teardownId: null,
        pillar: 'qa',
        advisory: true,
        source: { provider: 'phpstan', ruleId: `${family}.${kind}` },
        assessment: undefined,
      });
      const assessed = assessFinding(f);
      assert.equal(assessed.mode, 'review', `${family}.${kind} is a supported diagnostic`);
      assert.equal(assessed.disposition, 'informational');
      assert.equal(authorityOf({ ...f, assessment: assessed }), 'excluded', 'never defect authority');
    }
  }
  // Unsupported / ambiguous identities keep the ordinary assessment path —
  // review mode is never granted on diagnostic identity alone.
  for (const ruleId of ['phpstan', 'phpstan.parse', 'method.notStatic', 'class.deprecated', 'method.foo']) {
    const f = finding({
      kind: 'hygiene',
      teardownId: null,
      pillar: 'qa',
      advisory: true,
      source: { provider: 'phpstan', ruleId },
      assessment: undefined,
    });
    const assessed = assessFinding(f);
    assert.equal(assessed.mode, 'none', `${ruleId}: no review mode outside the supported population`);
    assert.equal(assessed.disposition, 'informational', 'ordinary advisory behavior preserved');
  }
});

test('F02-3: downstream consistency — JSON assessment, FIX-PROMPTS and AUDIT agree on the review assignment', () => {
  const f = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    title: 'Call to an undefined method X::y().',
    source: { provider: 'phpstan', ruleId: 'method.notFound' },
    assessment: undefined,
  });
  const assessed = assessFinding({ ...f, assessment: undefined });
  const withAssessment = { ...f, assessment: assessed };
  // JSON assessment is the single authoritative source.
  assert.equal(withAssessment.assessment.mode, 'review');
  // FIX-PROMPTS: a numbered REVIEW task, never awareness-only.
  const { markdown, count } = renderFixPrompts(reportWith([withAssessment]));
  assert.equal(count, 1);
  assert.ok(markdown.includes('— REVIEW'), 'rendered as a review task');
  assert.ok(!markdown.includes('Awareness-only'), 'not an awareness-only entry');
  // AUDIT: the informational block carries the assessed mode, and the
  // advisories intro distinguishes review assignments from awareness-only.
  const audit = renderMarkdown(reportWith([withAssessment]));
  assert.ok(audit.includes('(assessed mode: review)'), 'AUDIT communicates the review assignment');
  assert.ok(audit.includes('review-mode observations are engineering REVIEW assignments'), 'intro distinguishes review from awareness');
});

// ---------------------------------------------------------------------------
// F03 — dependency remediation honesty
// ---------------------------------------------------------------------------

test('F03-1: single fixed version — evidence, not an upgrade instruction (parser + production admission)', () => {
  const doc = JSON.stringify({
    Results: [
      {
        Target: '/repo/composer.lock',
        Type: 'composer',
        Vulnerabilities: [
          { VulnerabilityID: 'CVE-1', PkgName: 'known/pkg', InstalledVersion: '1.0.0', FixedVersion: '1.2.0', Severity: 'HIGH', Title: 't', Description: 'd' },
        ],
      },
    ],
  });
  const parsed = parseTrivyJson(doc, '/repo');
  assert.equal(parsed.length, 1);
  const parsedF = /** @type {import('../src/types.mjs').Finding} */ (parsed[0]);
  assert.equal(parsedF.dependency?.fixedVersion, '1.2.0', 'reported evidence preserved');
  assert.ok(parsedF.fixSummary?.includes('advisory record reports a fixed version: 1.2.0'), 'evidence communicated');
  assert.ok(!(parsedF.fixSummary ?? '').includes('beyond'), 'no unsupported upgrade-beyond instruction');
  assert.ok((parsedF.fixSummary ?? '').includes('not an independently verified compatible upgrade target'), 'reported-vs-verified distinction');

  const prod = analyzeTrivyOutput(
    JSON.stringify({
      SchemaVersion: 2,
      Trivy: { Version: '0.76.2' },
      ReportID: 'report-1',
      CreatedAt: '',
      ArtifactName: '/repo',
      ArtifactType: 'filesystem',
      Results: [
        {
          Target: '/repo/composer.lock',
          Type: 'composer',
          Vulnerabilities: [
            { VulnerabilityID: 'CVE-1', PkgName: 'known/pkg', InstalledVersion: '1.0.0', FixedVersion: '1.2.0', Severity: 'HIGH', Title: 't', Description: 'd' },
          ],
        },
      ],
    }),
    '/repo',
  );
  const prodF = prod.retained[0];
  assert.ok(prodF, 'production admission retained');
  assert.equal(prodF.dependency?.fixedVersion, '1.2.0');
  assert.ok(prodF.fixSummary?.includes('advisory record reports a fixed version: 1.2.0'));
  assert.ok(!(prodF.fixSummary ?? '').includes('beyond'));
});

test('F03-2: multiple / branch-specific fixed versions preserved verbatim, never interpreted', () => {
  const multi = '1.11.27, 2.2.9, 3.0.1';
  const doc = JSON.stringify({
    Results: [
      {
        Target: '/repo/requirements.txt',
        Type: 'pip',
        Vulnerabilities: [
          { VulnerabilityID: 'CVE-2', PkgName: 'django', InstalledVersion: '3.0.0', FixedVersion: multi, Severity: 'CRITICAL', Title: 't', Description: 'd' },
        ],
      },
    ],
  });
  const parsed = parseTrivyJson(doc, '/repo');
  const f = /** @type {import('../src/types.mjs').Finding} */ (parsed[0]);
  assert.equal(f.dependency?.fixedVersion, multi, 'reported versions preserved verbatim');
  assert.ok(f.fixSummary?.includes(`fixed version: ${multi}`), 'no invented interpretation of multiple versions');
});

test('F03-3: missing fixed-version evidence — no fabricated target', () => {
  const doc = JSON.stringify({
    Results: [
      {
        Target: '/repo/composer.lock',
        Type: 'composer',
        Vulnerabilities: [{ VulnerabilityID: 'CVE-3', PkgName: 'x/pkg', InstalledVersion: '1.0.0', Severity: 'HIGH', Title: 't', Description: 'd' }],
      },
    ],
  });
  const parsed = parseTrivyJson(doc, '/repo');
  const f = /** @type {import('../src/types.mjs').Finding} */ (parsed[0]);
  assert.equal(f.dependency?.fixedVersion, null);
  assert.equal(f.fixSummary, null, 'no target fabricated when evidence is absent');
});

test('F03-4: downstream rendering — dependency bullets communicate reported evidence, never a verified target', () => {
  const f = finding({
    kind: 'dependency',
    teardownId: null,
    pillar: 'security',
    severity: 'high',
    advisory: true,
    title: 'CVE-1',
    source: { provider: 'trivy', ruleId: 'CVE-1' },
    dependency: { package: 'known/pkg', version: '1.0.0', ecosystem: 'composer', cveIds: ['CVE-1'], fixedVersion: '1.2.0' },
    assessment: undefined,
  });
  const assessed = assessFindings([f]);
  const { markdown } = renderFixPrompts(reportWith(assessed));
  assert.ok(markdown.includes('advisory-record fixed version: 1.2.0'), 'reported evidence on the bullet');
  assert.ok(!markdown.includes(' beyond '), 'no upgrade-beyond instruction anywhere');
});

test('F03-5: osv dependency fixSummary is evidence-qualified too — affected version reported, never "upgrade beyond"', async () => {
  const { createOsvProvider } = await import('../src/providers/osv.mjs');
  const root = mkdtempSync(join(tmpdir(), 'vibe-i5c-osv-'));
  try {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'requirements.txt'), 'django==3.0.0\n', 'utf8');
    const doc = JSON.stringify({
      results: [
        {
          source: { type: 'lockfile', path: `${root}/src/requirements.txt` },
          packages: [
            {
              package: { name: 'django', version: '3.0.0', ecosystem: 'PyPI' },
              groups: [{ ids: ['CVE-2019-19844', 'GHSA-1'], max_severity: '8.2' }],
            },
          ],
        },
      ],
    });
    const provider = createOsvProvider({
      attemptRunner: async (_c, args, _o) => {
        if (args[0] === '--version') {
          return { status: 0, stdout: 'osv-scanner version: 2.7.1\nosv-scalibr version: 0.5.3\n', signal: null };
        }
        return { status: 1, signal: null, stdout: doc };
      },
    });
    const ctx = {
      repoRoot: root,
      targets: [join(root, 'src')],
      stack: {},
      log: () => {},
      noteDisabled: () => {},
      noteNotVerifiable: () => {},
    };
    const result = await provider.run(/** @type {any} */ ({}), ctx);
    const findings = /** @type {import('../src/types.mjs').Finding[]} */ (
      Array.isArray(result) ? result : result.findings
    );
    const f = findings[0];
    assert.ok(f, 'osv production path retained');
    assert.equal(f.kind, 'dependency');
    assert.ok((f.fixSummary ?? '').includes('advisory record reports the affected version: 3.0.0'), 'reported affected version is evidence');
    assert.ok(!(f.fixSummary ?? '').includes('beyond'), 'no unsupported upgrade-beyond instruction');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('F03-6: the canonical dependency merge preserves bounded fixed-version evidence (no interpretation)', () => {
  const mk = (/** @type {string | null} */ fixedVersion, /** @type {string} */ id) =>
    finding({
      id,
      kind: 'dependency',
      teardownId: null,
      pillar: 'security',
      severity: 'high',
      advisory: true,
      title: 'CVE-X',
      source: { provider: 'x', ruleId: 'CVE-X' },
      dependency: { package: 'django', version: '3.0.0', ecosystem: 'PyPI', cveIds: ['CVE-X'], fixedVersion },
    });
  // Retained record without evidence adopts the incoming reported value verbatim.
  const adopted = dedupeFindings([mk(null, 'a'), mk('1.11.27, 2.2.9, 3.0.1', 'b')]);
  assert.equal(adopted.length, 1);
  assert.equal(adopted[0]?.dependency?.fixedVersion, '1.11.27, 2.2.9, 3.0.1', 'reported evidence preserved verbatim');
  // Both non-null and different: the retained evidence is kept — no invented
  // union formatting of independent advisory claims.
  const distinct = dedupeFindings([mk('1.2.0', 'c'), mk('1.3.0', 'd')]);
  assert.equal(distinct.length, 1);
  assert.equal(distinct[0]?.dependency?.fixedVersion, '1.2.0', 'no invented merge of differing reports');
});

// ---------------------------------------------------------------------------
// F04 — cross-output engineering-judgment consistency
// ---------------------------------------------------------------------------

test('F04-1: awareness-only entries never issue assigned actions — useful information renders as conditional', () => {
  const f = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    title: 'Container image has no HEALTHCHECK',
    file: 'Dockerfile',
    fixSummary: 'Add a HEALTHCHECK instruction to the image.',
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'build',
      rationale: 'Provider observation, advisory.',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'observation',
    },
  });
  const { markdown, count } = renderFixPrompts(reportWith([f]));
  assert.equal(count, 0, 'awareness-only never counts as an assignment');
  assert.ok(markdown.includes('## Awareness-only observations'));
  assert.ok(markdown.includes('**Conditional information (not an assigned action):** Add a HEALTHCHECK instruction to the image.'), 'useful information is conditional, not assigned');
  assert.ok(markdown.includes('**No action:** recorded for awareness only'), 'no-action directive retained');
  assert.ok(!markdown.includes('**Fix:**'), 'no unconditional modification instruction');
  assert.ok(!markdown.includes('**Scope:**') && !markdown.includes('**Verify:**'), 'no assignment scaffold');
});

test('F04-2: AUDIT distinguishes review assignments from awareness-only observations (mode is authoritative)', () => {
  const review = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    title: 'Undefined method call',
    source: { provider: 'phpstan', ruleId: 'method.notFound' },
    assessment: undefined,
  });
  const awareness = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    title: 'No HEALTHCHECK',
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'build',
      rationale: 'Provider observation, advisory.',
      evidence: { origin: 'pattern-match', proposition: 'pattern-matched', trustBoundary: 'unknown', limitations: [] },
      confirmation: 'observation',
    },
  });
  const findings = assessFindings([review, awareness]);
  const audit = renderMarkdown(reportWith(findings));
  assert.ok(audit.includes('## Advisories (not scored)'));
  assert.ok(audit.includes('review-mode observations are engineering REVIEW assignments'), 'intro states the review/awareness distinction');
  assert.ok(audit.includes('(assessed mode: review)'), 'review finding labeled');
  assert.ok(audit.includes('(assessed mode: none)'), 'awareness finding labeled');
  // FIX-PROMPTS: exactly one numbered assignment (the review), one awareness entry.
  const { markdown, count } = renderFixPrompts(reportWith(findings));
  assert.equal(count, 1);
  assert.ok(markdown.includes('- [ ] 1.'));
  assert.ok(!markdown.includes('- [ ] 2.'), 'awareness never numbered');
});

test('F04-3: JSON assessment is the single authoritative source across outputs', () => {
  const f = finding({
    kind: 'hygiene',
    teardownId: null,
    pillar: 'qa',
    advisory: true,
    title: 'Undefined class',
    source: { provider: 'phpstan', ruleId: 'class.notFound' },
    assessment: undefined,
  });
  const findings = assessFindings([f]);
  const json = JSON.stringify(findings[0]?.assessment);
  assert.ok(json.includes('"mode":"review"'), 'JSON carries the authoritative mode');
  const { markdown } = renderFixPrompts(reportWith(findings));
  const audit = renderMarkdown(reportWith(findings));
  assert.ok(markdown.includes('**Mode:** Review'), 'FIX-PROMPTS honors the recorded mode');
  assert.ok(audit.includes('(assessed mode: review)'), 'AUDIT honors the recorded mode');
});
