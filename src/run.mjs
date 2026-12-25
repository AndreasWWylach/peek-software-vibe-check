// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Orchestrator — wires config → providers → dedup → score → report.
 *
 * This is the single entry point used by the CLI. It is deterministic in its
 * findings and score (stable ordering, capped totals); only `generatedAt`
 * varies with the wall clock.
 */
import { resolve } from 'node:path';
import { mkdir, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { loadConfig } from './config.mjs';
import { runProviders } from './providers/registry.mjs';
import { paint } from './color.mjs';
import { semgrepProvider } from './providers/semgrep.mjs';
import { osvProvider } from './providers/osv.mjs';
import { madgeProvider } from './providers/madge.mjs';
import { sccProvider } from './providers/scc.mjs';
import { gitleaksProvider } from './providers/gitleaks.mjs';
import { eslintProvider } from './providers/eslint.mjs';
import { testsProvider } from './providers/tests.mjs';
import { firebaseProvider } from './providers/firebase.mjs';
import { rlsProvider } from './providers/rls.mjs';
import { csrfProvider } from './providers/csrf.mjs';
import { corsProvider } from './providers/cors.mjs';
import { depsProvider } from './providers/deps.mjs';
import { headersProvider } from './providers/headers.mjs';
import { rateLimitProvider } from './providers/ratelimit.mjs';
import { ciProvider } from './providers/ci.mjs';
import { checkovProvider } from './providers/checkov.mjs';
import { hadolintProvider } from './providers/hadolint.mjs';
import { trivyProvider } from './providers/trivy.mjs';
import { banditProvider } from './providers/bandit.mjs';
import { gosecProvider } from './providers/gosec.mjs';
import { phpstanProvider } from './providers/phpstan.mjs';
import { isTestFile } from './ignore.mjs';
import { discoverSourceDirs, skipCoveredDirs } from './discover.mjs';
import { detectAppCheckOff, detectStack } from './stack.mjs';
import { detectAgentProvenance } from './agent-provenance.mjs';
import { renderFixPrompts } from './fix-prompts.mjs';
import { parseFixClaims, verifyFixClaims } from './claim-check.mjs';
import { corroborateFindings, dedupeFindings, sortFindings } from './findings.mjs';
import { assignFindingIdentities, assignObservationIdentities, verifyDistinctObservationIdentities } from './identity.mjs';
import { assessFindings, applyDockerContext, applySourceContext, applyTlsVerificationContext, authorityOf } from './assessment.mjs';
import { computeScores, MAX_TOTAL_SCORE, summarizeDependencies } from './scoring.mjs';
import { computeCalibration } from './calibration.mjs';
import { computeReadiness, countCodeReadiness } from './readiness.mjs';
import { listTeardowns } from './catalog.mjs';
import { renderMarkdown, coverageSummary, coverageConditions } from './report.mjs';
import { REPORT_SCHEMA_V2_PATH } from './report-reader.mjs';
import { createValidator, loadSchema, validate } from './schema-loader.mjs';
import { ENGINE_NAME, ENGINE_VERSION, readCommit } from './version.mjs';

/** @typedef {import('./types.mjs').Report} Report */
/** @typedef {import('./types.mjs').RunContext} RunContext */
/** @typedef {import('./types.mjs').DisabledCheck} DisabledCheck */

/**
 * The canonical provider registry (WP1-R06: every provider is listed here and
 * assigned an explicit adoption checkpoint in the WP1 adoption matrix — no
 * provider may silently escape the execution-integrity contract). The baseline
 * fixture `tests/wp1a-baseline.test.mjs` iterates this exact list.
 * @type {import('./types.mjs').Provider[]}
 */
export const PROVIDERS = [
  semgrepProvider,
  osvProvider,
  madgeProvider,
  sccProvider,
  gitleaksProvider,
  eslintProvider,
  testsProvider,
  firebaseProvider,
  rlsProvider,
  csrfProvider,
  corsProvider,
  depsProvider,
  headersProvider,
  rateLimitProvider,
  ciProvider,
  checkovProvider,
  hadolintProvider,
  trivyProvider,
  banditProvider,
  gosecProvider,
  phpstanProvider,
];

/** Absolute path to the published report schema (used for the output self-check).
 *  The engine emits schema v2 (foundation contracts); the v1 schema remains
 *  preserved for historical archives and version-aware consumers. */
const REPORT_SCHEMA_PATH = REPORT_SCHEMA_V2_PATH;

/**
 * True when a `ci`-provider advisory with the given ruleId is present.
 * @param {import('./types.mjs').Finding[]} findings
 * @param {string} ruleId
 * @returns {boolean}
 */
function hasCiAdvisory(findings, ruleId) {
  return findings.some((f) => f.source.provider === 'ci' && f.source.ruleId === ruleId);
}

/**
 * S1B-MC01 — the PRODUCTION scoring eligibility selection: the single filter
 * deciding which findings contribute risk points. Excluded: dependency
 * findings (separate accounting), test-file findings, advisory findings,
 * unsupported/suppressed dispositions, and established NON-DEFECT authority
 * (qualifying application-level non-defect evidence — excluded even without
 * an advisory flag or policy marker). Unresolved observations and legitimate
 * hardening contributions keep their existing severity-based eligibility.
 * Scoring weights, pillar caps, grouping semantics and the critical-tier
 * floor are untouched. Readiness and calibration consume this same
 * population (readiness applies its own authority/severity policy on top via
 * countCodeReadiness).
 * @param {import('./types.mjs').Finding[]} findings — assessed, sorted findings.
 * @returns {import('./types.mjs').Finding[]} the scored code-finding population.
 */
export function selectScoredCodeFindings(findings) {
  return findings.filter(
    (finding) =>
      finding.kind !== 'dependency' &&
      !finding.inTests &&
      !finding.advisory &&
      finding.assessment?.disposition !== 'unsupported' &&
      finding.assessment?.disposition !== 'suppressed' &&
      authorityOf(finding) !== 'non-defect',
  );
}

/**
 * Run the full audit: load config, run providers, dedupe, score, render, write.
 * @param {string} configPath — absolute path to `peek-config.json`.
 * @param {{ repoRoot: string; outDir: string; quiet: boolean; fixPrompts?: boolean }} options
 * @returns {Promise<Report>} the generated report (also written to disk).
 */
export async function run(configPath, options) {
  const startedAt = Date.now();
  const writeFixPrompts = options.fixPrompts !== false;
  const config = await loadConfig(configPath);
  const log = options.quiet
    ? /** @type {(line: string) => void} */ (() => {})
    : /** @param {string} line */ (line) => console.log(line);

  log(`${ENGINE_NAME} ${ENGINE_VERSION} — local deep scan`);
  log(`config: ${configPath}`);

  // `targets` are a hint from the manifest intake — but the upload may miss
  // whole folders (e.g. `shared/`). The engine runs on the full repo, so it
  // auto-includes any top-level directory containing source code of the
  // configured languages. No silently unchecked code. The config may `exclude`
  // repo-relative path prefixes (fixtures, vendored code) from both explicit
  // targets and auto-included dirs.
  const excludes = (config.exclude ?? []).map(normalizeRelPath);
  const configured = new Set(config.targets.map((target) => target.replace(/[/\\]+$/, '')));
  const autoIncluded = skipCoveredDirs(
    discoverSourceDirs(options.repoRoot, config.languages),
    configured,
  ).filter((dir) => !isExcludedPath(excludes, dir));
  const explicitTargets = config.targets.filter((target) => !isExcludedPath(excludes, target));
  const excludedConfigured = config.targets.filter((target) => isExcludedPath(excludes, target));
  if (excludedConfigured.length > 0) {
    log(`  excluded configured target(s): ${excludedConfigured.join(', ')}`);
  }
  if (autoIncluded.length > 0) {
    log(`  auto-included source dir(s) not in config: ${autoIncluded.join(', ')}`);
  }
  const targets = [
    ...explicitTargets.map((target) => resolve(options.repoRoot, target)),
    ...autoIncluded.map((dir) => resolve(options.repoRoot, dir)),
  ];

  // Detect the app stack ONCE — both the report's App Stack summary and the
  // framework-gated providers (Semgrep PHP packs, phpstan) read the same
  // markers, so they never disagree about what the app is built on.
  const stack = detectStack(options.repoRoot, targets);

  /** @type {DisabledCheck[]} */
  const disabled = [];
  /** @type {Array<{ teardownId: string, title: string, guidance: string }>} */
  const notVerifiable = [];
  /** @type {RunContext} */
  const ctx = {
    repoRoot: options.repoRoot,
    targets,
    stack,
    log,
    noteDisabled: (id, detail) => disabled.push({ id, detail }),
    noteNotVerifiable: (teardownId, title, guidance) => notVerifiable.push({ teardownId, title, guidance }),
  };

  // Agent provenance — official AI-coding tool markers + any custom agent-log
  // files the user named in the config. Report-level context, never scored.
  const agentProvenance = await detectAgentProvenance({
    repoRoot: options.repoRoot,
    targets,
    patterns: readAgentLogPatterns(config),
  });
  if (agentProvenance.signals.length > 0) {
    log(`  agent provenance: ${agentProvenance.signals.join('; ')}`);
  }

  const { findings, skipped, executions } = await runProviders(PROVIDERS, config, ctx);
  // WP0 identity contract: every provider diagnostic receives its observation
  // identity BEFORE normalization (dedupe/corroboration), so legitimate merges
  // can preserve the contributing `observationIds`. Distinct observations must
  // never share an observationId — a digest collision on distinct tuples FAILS
  // normalization explicitly (WP0-F02).
  for (const finding of findings) assignObservationIdentities(finding);
  verifyDistinctObservationIdentities(findings);
  // Cross-tool corroboration first (gitleaks ↔ trivy secret overlap), then
  // dedup (dependency CVE merge records corroboration too), then sort.
  const sorted = sortFindings(dedupeFindings(corroborateFindings(findings)));
  // Findings inside test files are reported but NOT scored: test code is not
  // shipped to production, yet a real key committed to a test file is still
  // public in git — so it must be flagged without tanking the readiness score.
  // The `tests` provider's own signal (TD-017, no-tests) stays scored.
  for (const finding of sorted) {
    if (
      finding.kind !== 'dependency' &&
      finding.source.provider !== 'tests' &&
      isTestFile(finding.file)
    ) {
      finding.inTests = true;
    }
  }

  // Agent-log claim cross-check: the remediation workflow records
  // `- [x] TD-xxx — fixed in <file>` lines in the agent-workflow logs. Re-verify
  // each claim against THIS scan — a claim is contradicted when the same
  // teardown is still reported in the same file. Contradictions are appended
  // as advisories (reported, not scored) so FIX-PROMPTS.md re-queues them.
  /** @type {import('./types.mjs').Report['claimCrossCheck']} */
  let claimCrossCheck;
  if (agentProvenance.agentLogFiles.length > 0) {
    /** @type {import('./claim-check.mjs').AgentClaim[]} */
    const claims = [];
    for (const logFile of agentProvenance.agentLogFiles) {
      let content = '';
      try {
        content = readFileSync(resolve(options.repoRoot, logFile), 'utf8');
      } catch {
        continue;
      }
      claims.push(...parseFixClaims(content));
    }
    if (claims.length > 0) {
      const verified = verifyFixClaims(sorted, config.enabledRules, claims);
      const contradicted = verified.filter((claim) => claim.status === 'contradicted');
      for (const claim of contradicted) {
        const synthesized = {
          id: `claims:contradicted:${claim.teardownId}:${claim.file ?? '?'}`,
          kind: 'hygiene',
          file: claim.file ?? agentProvenance.agentLogFiles[0],
          line: null,
          column: null,
          severity: 'medium',
          pillar: 'security',
          teardownId: claim.teardownId,
          title: `Claimed fix for ${claim.teardownId} did not take effect`,
          message: `An agent-workflow log claims ${claim.teardownId} was fixed${claim.file ? ` in \`${claim.file}\`` : ''}, but this scan still reports it there — the fix is missing or was reverted. Re-apply it and re-run the scan.`,
          fixSummary: `Re-apply the ${claim.teardownId} fix and re-run the scan until the claim holds.`,
          source: { provider: 'claims', ruleId: 'contradicted-fix-claim' },
          dependency: null,
          advisory: true,
        };
        // Engine-synthesized findings enter the same identity contract:
        // identities are assigned here (they bypass provider-level
        // observation assignment).
        assignFindingIdentities(/** @type {import('./types.mjs').Finding} */ (synthesized));
        sorted.push(/** @type {import('./types.mjs').Finding} */ (synthesized));
      }
      claimCrossCheck = {
        total: verified.length,
        contradicted: contradicted.length,
        claims: verified,
      };
      log(`  agent-log claims: ${verified.length} (${contradicted.length} contradicted, ${verified.filter((c) => c.status === 'holds').length} hold)`);
    }
  }
  // A3 source-level context refinement BEFORE assessment: recognize
  // abstraction boundaries the rule layer cannot see (e.g. `.DB()` transaction
  // accessors) and provider parser gaps (`ADD --checksum`) so the assessment
  // records 'unsupported'/'informational' instead of a confirmed defect the
  // engine cannot establish — and never instructs an agent to delete an
  // integrity control it cannot see.
  for (const finding of sorted) {
    applySourceContext(finding, options.repoRoot);
    applyDockerContext(finding, options.repoRoot);
    // Stage 1D: genuine production-path defect confirmation — the G402
    // literal-true configuration property (see assessment.mjs).
    applyTlsVerificationContext(finding, options.repoRoot);
  }

  // A0 shared contract: every finding carries its assessment (disposition,
  // remediation mode, confidence, artifact role, recorded rationale). Scoring
  // and remediation consume the ASSESSED finding — the same object that feeds
  // all three developer-facing artifacts.
  assessFindings(sorted);

  // Dependency CVEs score separately: "upgrade this package" is not the same
  // remediation as "rewrite this code", and the quiz has no dependency axis.
  // Advisory findings (e.g. a secret in a conventional config file) are flagged
  // but not scored — the team's config-placement choice is not a code defect.
  // Unsupported/suppressed dispositions are reported but never scored: the
  // engine must not count what it could not establish. S1B-MC01: established
  // non-defect authority (qualifying application-level non-defect evidence)
  // is likewise excluded from the score — it must not contribute risk points
  // merely because the finding lacks an advisory flag or another policy
  // marker. Unresolved observations and legitimate hardening contributions
  // keep their existing eligibility.
  const codeFindings = selectScoredCodeFindings(sorted);
  const scores = computeScores(codeFindings);
  const dependencies = summarizeDependencies(sorted);

  const { total, max, tier, riskPercentage } = scores;
  const teardownFacts = await listTeardowns();
  const calibration = computeCalibration({
    quiz: config.quiz,
    scanTotal: total,
    scanPillars: scores.pillars,
    findings: codeFindings,
    teardownFacts,
  });

  // Go-live readiness: dependency CVE severity + CI maturity + App Check +
  // disabled checks — the signals the headline score deliberately excludes.
  // Stage 1B closure (S1B-F07): the code-security population is split by the
  // derived authority classification through the production population
  // selection (readiness.mjs countCodeReadiness — scoring eligibility is NOT
  // readiness eligibility): demonstrated defects require resolution; eligible
  // unresolved security observations require investigation. Missing
  // assessment is unresolved, never defect.
  // Stage 1C (C03): the shared coverage interpretation from report.mjs is
  // consumed here too — material unavailable/incomplete applicable analysis
  // becomes an outstanding verification condition, so the persisted JSON
  // readiness and the AUDIT presentation agree automatically.
  const coverage = coverageSummary(executions, skipped, disabled);
  const readiness = computeReadiness({
    deps: { critical: dependencies.critical, high: dependencies.high },
    code: countCodeReadiness(codeFindings),
    ci: {
      noPipeline: hasCiAdvisory(sorted, 'no-pipeline'),
      noTests: hasCiAdvisory(sorted, 'no-tests'),
      noCoverage: hasCiAdvisory(sorted, 'no-coverage'),
    },
    appCheckOff: detectAppCheckOff(options.repoRoot, stack),
    disabledCount: disabled.length,
    coverageConditions: coverageConditions(coverage),
  });

  const report = /** @type {Report} */ ({
    schemaVersion: 2,
    engine: { name: ENGINE_NAME, version: ENGINE_VERSION, commit: readCommit() },
    generatedAt: new Date().toISOString(),
    riskScore: { total, max, tier, riskPercentage },
    pillars: scores.pillars,
    findings: sorted,
    dependencies,
    skippedProviders: skipped,
    providerExecution: executions,
    disabledChecks: disabled,
    notStaticallyVerifiable: notVerifiable,
    stack,
    readiness,
    ...(calibration ? { calibration } : {}),
    ...(agentProvenance.signals.length > 0 || agentProvenance.agentLogFiles.length > 0
      ? { agentProvenance }
      : {}),
    ...(claimCrossCheck ? { claimCrossCheck } : {}),
  });

  // AI remediation companion: one copy-paste prompt per finding group, written
  // next to the report. Attached to the report BEFORE validation so the
  // published contract describes the artifact too.
  /** @type {string | null} */
  let fixPromptsMarkdown = null;
  if (writeFixPrompts) {
    const rendered = renderFixPrompts(report);
    fixPromptsMarkdown = rendered.markdown;
    report.remediation = {
      promptsFile: 'FIX-PROMPTS.md',
      promptCount: rendered.count,
      generatedAt: new Date().toISOString(),
      // Single-assessment-contract: the persisted note uses the SAME
      // mode-specific completion semantics as the rendered prompts — a
      // re-scan alone never proves a vulnerability is corrected.
      note: 'One copy-paste remediation prompt per finding group, grounded in each finding\'s assessment. Completion criteria follow the assessment mode: fix = project tests + re-scan; investigate = recorded evidence; harden/review = documented decision (findings may remain).',
    };
  }

  // Self-check: the engine's own output must satisfy the published contract.
  const reportErrors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_PATH), report);
  if (reportErrors.length > 0) {
    throw new Error(`Internal error: generated report failed schema validation:\n  - ${reportErrors.join('\n  - ')}`);
  }

  await mkdir(options.outDir, { recursive: true });
  await writeFile(resolve(options.outDir, 'peek-report.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  await writeFile(resolve(options.outDir, 'AUDIT-REPORT.md'), renderMarkdown(report), 'utf8');
  if (fixPromptsMarkdown !== null) {
    await writeFile(resolve(options.outDir, 'FIX-PROMPTS.md'), fixPromptsMarkdown, 'utf8');
  }

  const tierColor = tier === 'green' ? '32' : tier === 'amber' ? '33' : '31';
  log(paint(`1;${tierColor}`, `risk score: ${total} / ${MAX_TOTAL_SCORE} (${tier})`));
  const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
  const wrote = writeFixPrompts
    ? 'peek-report.json + AUDIT-REPORT.md + FIX-PROMPTS.md'
    : 'peek-report.json + AUDIT-REPORT.md';
  log(paint('32', `wrote ${wrote} in ${options.outDir} (${seconds}s)`));

  return report;
}

/**
 * Read `ruleParams.agentLogPatterns` from the config — glob-like patterns for
 * custom agent-workflow log files (e.g. `BUILD_RUN_*.md`) the user asked the
 * scanner to watch. Validated to plain, bounded strings.
 * @param {import('./types.mjs').ScanConfig} config
 * @returns {string[]}
 */
function readAgentLogPatterns(config) {
  const raw = config.ruleParams?.agentLogPatterns;
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((value) => typeof value === 'string')
    .map((value) => value.trim())
    .filter((value) => value.length > 0 && value.length <= 200);
}

/**
 * Normalize a repo-relative path for exclude matching: forward slashes, no
 * trailing slash.
 * @param {string} path
 * @returns {string}
 */
function normalizeRelPath(path) {
  return path.replace(/\\/g, '/').replace(/\/+$/, '');
}

/**
 * Does a repo-relative path match an exclude entry (exact dir or prefix)?
 * `"examples/"` skips the whole `examples/` subtree; `"docs/legacy"` skips just
 * that directory. Both sides are normalized here (forward slashes, no trailing
 * slash), so callers may pass entries verbatim from the config.
 * @param {string[]} excludes — repo-relative entries (e.g. `"examples/"`).
 * @param {string} repoPath — repo-relative path (may carry a trailing slash).
 * @returns {boolean}
 */
export function isExcludedPath(excludes, repoPath) {
  const normalized = normalizeRelPath(repoPath);
  return excludes.some((exclude) => {
    const entry = normalizeRelPath(exclude);
    return normalized === entry || normalized.startsWith(`${entry}/`);
  });
}
