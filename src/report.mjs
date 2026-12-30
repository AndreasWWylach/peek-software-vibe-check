// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Report renderer — Markdown (human) + JSON (machine) for the audit.
 */
import { getRiskTier, MAX_TOTAL_SCORE, PILLAR_LABELS, SEVERITY_RANK } from './scoring.mjs';
import { authorityOf } from './assessment.mjs';

/** @typedef {import('./types.mjs').Report} Report */
/** @typedef {import('./types.mjs').Finding} Finding */
/** @typedef {import('./types.mjs').Tier} Tier */
/** @typedef {import('./types.mjs').Calibration} Calibration */

/** Emoji per risk tier (for the Markdown report). */
const TIER_EMOJI = /** @type {Record<Tier, string>} */ ({ green: '🟢', amber: '🟡', red: '🔴' });

// Stage 1C closure (S1C-F02): scanner-generated conclusions use OBSERVED-risk
// labels — the score reflects what the scan observed, never a claim of
// comprehensive security or production safety. Unqualified "Looks Solid"
// reassurance is deliberately absent.
/** Observed-risk label per risk tier (scanner-generated conclusions). */
const TIER_LABEL = /** @type {Record<Tier, string>} */ ({
  green: 'Low observed risk',
  amber: 'Elevated observed risk — needs hardening',
  red: 'High observed risk',
});

// The user's SELF-assessment is claimed, not observed — the calibration
// overlay keeps the two populations distinguishable (S1C-F02).
/** Self-reported (claimed) risk label per tier — never scanner-observed evidence. */
const SELF_TIER_LABEL = /** @type {Record<Tier, string>} */ ({
  green: 'Low self-reported risk',
  amber: 'Elevated self-reported risk',
  red: 'High self-reported risk',
});

/** Emoji per pillar (for the section headings). */
const PILLAR_EMOJI = /** @type {Record<string, string>} */ ({
  security: '🔒',
  runtime: '⚙️',
  architecture: '🏗️',
  qa: '🧪',
});

/** Emoji per severity (scored findings) — the at-a-glance severity cue. */
const SEVERITY_BADGE = /** @type {Record<string, string>} */ ({
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🔵',
});

/**
 * Deep-link to a teardown's editorial page on peek.software.
 * @param {string} teardownId — e.g. "TD-008".
 * @returns {string} the public URL.
 */
export function teardownPath(teardownId) {
  return `https://peek.software/teardowns/${teardownId}`;
}

/**
 * Deep-link to the LastMile hand-off (finding IDs only — never code).
 * @param {string[]} teardownIds — e.g. ["TD-008", "TD-016"].
 * @returns {string} the public fix URL (peek.software redirects to Last Mile).
 */
export function fixPath(teardownIds) {
  return `https://peek.software/fix?findings=${teardownIds.join(',')}`;
}

/**
 * Stage 1C (C01) — coverage interpretation built EXCLUSIVELY from the existing
 * WP1 provider-execution evidence. No new coverage framework, no numerical
 * percentage, nothing persisted — the summary is derived per report render.
 *
 * Distinctions honored (Stage 1C closure S1C-F01):
 * - completed-with-findings / completed-without-findings = successful
 *   applicable analysis (genuine zero-match results are successes).
 * - partially-completed / failed / missing-prerequisite / unsupported =
 *   materially incomplete applicable analysis (a known coverage limitation).
 * - not-applicable = POSITIVE non-applicability: the check was established not
 *   to apply. Never a failure, never a limitation.
 * - excluded-by-scope = a SEPARATE population (S1C-F01-A): analysis was NOT
 *   performed within the configured scope. Never a failure, never a material
 *   gap — but also never evidence that the corresponding risk is absent and
 *   never evidence that applicable analysis occurred.
 * - skippedProviders are consulted ONLY for providers WITHOUT an execution
 *   record (the registry emits both for the same provider — double counting
 *   the same unavailable analysis is excluded).
 * - Intentionally disabled checks are reported separately (`disabled` ids) and
 *   NEVER contribute to `hasMaterialGap` — disabling analysis does not
 *   establish its subject risk as absent, but it is not unsuccessful
 *   execution either.
 * - Coverage sufficiency (S1C-F01-B + MC01): record PRESENCE never establishes
 *   that usable analysis evidence exists. An observation basis exists ONLY
 *   when applicable analysis actually produced usable evidence — successful
 *   completion (including genuine zero-match results) or partial completion
 *   with usable evidence (the WP1 partially-completed contract). Failed,
 *   missing-prerequisite and unsupported execution, scope exclusions and
 *   positive non-applicability establish NO observation basis.
 *   `coverageUnestablished` is true whenever no observation basis exists; the
 *   cause is classified so the presentation can distinguish known execution
 *   failure from missing evidence, positive non-applicability, and scope
 *   exclusion.
 * @param {import('./assessment.mjs').ProviderExecution[] | undefined} providerExecution
 * @param {import('./types.mjs').SkipRecord[]} skippedProviders
 * @param {import('./types.mjs').DisabledCheck[] | undefined} disabledChecks
 * @returns {{
 *   materialIncomplete: Array<{ provider: string; state: string }>;
 *   coverageUnestablished: boolean;
 *   unestablishedCause: 'no-records' | 'scope-excluded' | 'non-applicable' | 'mixed' | 'known-failure';
 *   disabled: string[];
 *   notApplicableCount: number;
 *   scopeExcludedCount: number;
 *   successful: string[];
 *   hasMaterialGap: boolean;
 * }}
 */
export function coverageSummary(providerExecution, skippedProviders, disabledChecks) {
  const executions = providerExecution ?? [];
  /** @type {Set<string>} */
  const hasExecution = new Set(executions.map((record) => record.provider));
  /** @type {Array<{ provider: string; state: string }>} */
  const materialIncomplete = [];
  /** @type {string[]} */
  const successful = [];
  let notApplicableCount = 0;
  let scopeExcludedCount = 0;

  for (const run of executions) {
    switch (run.status) {
      case 'completed-with-findings':
      case 'completed-without-findings':
        successful.push(run.provider);
        break;
      case 'partially-completed':
        materialIncomplete.push({ provider: run.provider, state: 'completed partially' });
        break;
      case 'failed':
        materialIncomplete.push({ provider: run.provider, state: 'failed' });
        break;
      case 'missing-prerequisite':
        materialIncomplete.push({ provider: run.provider, state: 'missing prerequisite' });
        break;
      case 'unsupported':
        materialIncomplete.push({ provider: run.provider, state: 'unsupported' });
        break;
      case 'not-applicable':
        notApplicableCount += 1;
        break;
      case 'excluded-by-scope':
        // S1C-F01-A: scope exclusion is neither non-applicability nor a
        // failure — its own population, never a material gap.
        scopeExcludedCount += 1;
        break;
    }
  }

  for (const skip of skippedProviders) {
    if (hasExecution.has(skip.id)) continue; // never count the same gap twice
    switch (skip.reason) {
      case 'not-installed':
        materialIncomplete.push({ provider: skip.id, state: 'not installed' });
        break;
      case 'missing-prerequisite':
        materialIncomplete.push({ provider: skip.id, state: 'missing prerequisite' });
        break;
      case 'error':
        materialIncomplete.push({ provider: skip.id, state: 'could not execute' });
        break;
      case 'unsupported':
        materialIncomplete.push({ provider: skip.id, state: 'unsupported' });
        break;
      case 'not-applicable':
        notApplicableCount += 1;
        break;
    }
  }

  // MC01 (S1C-F01-B residual): an observation basis exists ONLY when
  // applicable analysis actually produced usable evidence — successful
  // completion (including genuine zero-match results) or partial completion
  // with usable evidence (the WP1 partially-completed contract). Failed,
  // missing-prerequisite and unsupported execution, scope exclusions and
  // positive non-applicability establish NO observation basis. Usable
  // evidence is never inferred from finding counts alone.
  const partialExecutions = executions.filter((record) => record.status === 'partially-completed').length;
  const observationBasis = successful.length > 0 || partialExecutions > 0;
  const coverageUnestablished = !observationBasis;
  /** @type {'no-records' | 'scope-excluded' | 'non-applicable' | 'mixed' | 'known-failure'} */
  let unestablishedCause;
  if (!coverageUnestablished) {
    unestablishedCause = 'no-records'; // unused; only meaningful when unestablished
  } else if (materialIncomplete.length > 0) {
    // Known execution limitations — actual failures/unavailability, never
    // described as missing execution records.
    unestablishedCause = 'known-failure';
  } else if (executions.length === 0 && skippedProviders.length === 0) {
    unestablishedCause = 'no-records';
  } else if (notApplicableCount === 0 && scopeExcludedCount > 0) {
    unestablishedCause = 'scope-excluded';
  } else if (notApplicableCount > 0 && scopeExcludedCount === 0) {
    unestablishedCause = 'non-applicable';
  } else {
    unestablishedCause = 'mixed';
  }
  return {
    materialIncomplete,
    coverageUnestablished,
    unestablishedCause,
    disabled: (disabledChecks ?? []).map((check) => check.id),
    notApplicableCount,
    scopeExcludedCount,
    successful,
    hasMaterialGap: materialIncomplete.length > 0 || coverageUnestablished,
  };
}

/**
 * Stage 1C (C03) — readiness conditions derived from the coverage summary.
 * Material unavailable/incomplete applicable analysis becomes an outstanding
 * VERIFICATION condition — never a confirmed defect and never an automatic
 * no-go. Positive non-applicability produces NO condition (S1C-F01-B: all
 * checks positively established as non-applicable is communicated as a
 * distinction, never as an invented failed-analysis condition). Unestablished
 * coverage with no records or scope exclusions keeps the conditional-readiness
 * mechanism. Disabled checks produce no conditions.
 * @param {ReturnType<typeof coverageSummary>} summary
 * @returns {string[]}
 */
export function coverageConditions(summary) {
  /** @type {string[]} */
  const conditions = [];
  for (const entry of summary.materialIncomplete) {
    conditions.push(`${entry.provider} ${entry.state} — verify this analysis separately before launch.`);
  }
  if (
    summary.coverageUnestablished &&
    (summary.unestablishedCause === 'no-records' ||
      summary.unestablishedCause === 'scope-excluded' ||
      summary.unestablishedCause === 'mixed')
  ) {
    conditions.push(
      summary.unestablishedCause === 'no-records'
        ? 'Analysis coverage is unestablished — verify that the intended checks actually ran before launch.'
        : 'No applicable analysis completed within the configured scan scope — verify the scan configuration covers the intended code before launch.',
    );
  }
  // MC01: cause 'known-failure' adds NO generic condition — the per-provider
  // verification conditions above are the actual limitation; cause
  // 'non-applicable' adds none (positive distinction).
  return conditions;
}

/**
 * One bounded sentence describing the material coverage gap, the unestablished
 * coverage state, or the positive non-applicability distinction — concise,
 * never reproducing the full provider limitation list (that stays in the
 * detailed Provider Execution / Provider Limitations sections).
 * @param {ReturnType<typeof coverageSummary>} summary
 * @returns {string}
 */
function coverageLimitationText(summary) {
  if (summary.materialIncomplete.length > 0) {
    const parts = summary.materialIncomplete.map((entry) => `${entry.provider} ${entry.state}`).join('; ');
    return `relevant analysis was unavailable or incomplete (${parts})`;
  }
  switch (summary.unestablishedCause) {
    case 'scope-excluded':
      return 'no applicable analysis completed within the configured scan scope — every record was scope-excluded';
    case 'non-applicable':
      return 'no applicable analysis was established — all checks were positively non-applicable for this app/configuration';
    case 'mixed':
      return 'no applicable analysis completed within the configured scan scope — all records were non-applicable or scope-excluded';
    default:
      return 'analysis coverage is unestablished — no provider execution records are available for this scan';
  }
}

/**
 * The bounded tier presentation for scanner-generated conclusions (S1C-F02):
 * observed-risk labels only; under a material gap the conclusion is scoped to
 * the available analysis; under unestablished coverage no observed-risk claim
 * is made at all.
 * @param {import('./types.mjs').Tier} tier
 * @param {ReturnType<typeof coverageSummary>} coverage
 * @returns {string}
 */
function observedTierLabel(tier, coverage) {
  if (coverage.coverageUnestablished) return 'observed risk not established';
  return coverage.materialIncomplete.length > 0
    ? `${TIER_LABEL[tier]} within the available analysis`
    : TIER_LABEL[tier];
}

/**
 * The single conclusion qualifier line for a section — the SAME branch logic
 * in every scanner-generated conclusion path (MC01). Known failures are
 * never described as missing execution records; exclusively positively
 * non-applicable analysis keeps its ℹ️ distinction.
 * @param {ReturnType<typeof coverageSummary>} coverage
 * @param {{
 *   limitation: string;
 *   unestablished: string;
 *   nonApplicable: string;
 *   knownFailure: string;
 * }} tails
 * @returns {string | null}
 */
function coverageConclusionBullet(coverage, tails) {
  if (coverage.coverageUnestablished) {
    if (coverage.unestablishedCause === 'non-applicable') {
      return `- ℹ️ **No applicable analysis:** ${coverageLimitationText(coverage)} — ${tails.nonApplicable}`;
    }
    if (coverage.unestablishedCause === 'known-failure') {
      return `- ⚠️ **Coverage limitation:** ${coverageLimitationText(coverage)} — ${tails.knownFailure}`;
    }
    return `- ⚠️ **Coverage unestablished:** ${coverageLimitationText(coverage)} — ${tails.unestablished}`;
  }
  if (coverage.materialIncomplete.length > 0) {
    return `- ⚠️ **Coverage limitation:** ${coverageLimitationText(coverage)} — ${tails.limitation}`;
  }
  return null;
}

/**
 * Render the human-readable Markdown report (`AUDIT-REPORT.md`).
 * @param {Report} report
 * @returns {string}
 */
export function renderMarkdown(report) {
  const { engine, generatedAt, riskScore, pillars, findings, skippedProviders, providerExecution, disabledChecks, notStaticallyVerifiable, dependencies } = report;
  const dependencyFindings = findings.filter((finding) => finding.kind === 'dependency');
  const testFindings = findings.filter((finding) => finding.inTests === true);
  const advisories = findings.filter((finding) => finding.advisory === true);
  const unsupported = findings.filter(
    (finding) =>
      finding.assessment?.disposition === 'unsupported' &&
      !finding.inTests &&
      finding.advisory !== true,
  );
  const codeFindings = findings.filter(
    (finding) =>
      finding.kind !== 'dependency' &&
      !finding.inTests &&
      !finding.advisory &&
      finding.assessment?.disposition !== 'unsupported' &&
      finding.assessment?.disposition !== 'suppressed',
  );

  /** @type {string[]} */
  const lines = [];

  // Stage 1C (C01/C02): one shared coverage interpretation derived from the
  // persisted execution evidence — every conclusion path below consumes the
  // SAME summary (no independent status lists, no duplicated predicates).
  const coverage = coverageSummary(providerExecution, skippedProviders, disabledChecks);

  lines.push('# Local Deep Code Audit Report');
  lines.push(`**Date:** ${generatedAt.slice(0, 10)}`);
  lines.push(`**Engine:** ${engine.name} ${engine.version} (public, commit ${engine.commit ?? 'n/a'})`);
  lines.push('');
  lines.push(...renderVerdict(riskScore, codeFindings, dependencies, dependencyFindings, coverage));
  if (report.readiness) {
    lines.push(...renderReadiness(report.readiness));
  }
  lines.push('## Overall Risk');
  lines.push(
    `- **Your code:** ${riskScore.total} / ${riskScore.max} — ${TIER_EMOJI[riskScore.tier]} ${observedTierLabel(riskScore.tier, coverage)}`,
  );
  // S1B-F08: the numerical risk score reflects assessed architectural risk
  // and can include unresolved observations — it is not a measurement of
  // confirmed defects (see the readiness verdict for demonstrated defects).
  lines.push('- The numerical score reflects assessed architectural risk and can include unresolved observations — it is not a count or measurement of confirmed defects.');
  // Stage 1C (C02): a material coverage limitation or unestablished coverage
  // is communicated NEXT TO the conclusion — never only in the detailed
  // provider table. The numerical score and tier stay exactly as computed.
  const overallCoverageBullet = coverageConclusionBullet(coverage, {
    limitation: 'the score reflects the available analysis only, not a comprehensive assessment.',
    unestablished: 'the score does not establish observed risk.',
    nonApplicable: 'the score does not reflect any executed checks.',
    knownFailure: 'the score does not establish observed risk.',
  });
  if (overallCoverageBullet) lines.push(overallCoverageBullet);
  if (dependencies && dependencies.total > 0) {
    // REG-002: affected components, canonical vulnerabilities and advisory
    // identifiers are DIFFERENT quantities — report all three, never one
    // dressed as another.
    const components = dependencies.components ?? dependencies.total;
    const vulnerabilities = dependencies.vulnerabilities ?? components;
    const identifiers = dependencies.identifiers;
    const identifierNote = identifiers != null && identifiers !== vulnerabilities
      ? ` from ${identifiers} advisory identifier(s)`
      : '';
    const unresolvedNote = dependencies.unresolved && dependencies.unresolved > 0
      ? `; ${dependencies.unresolved} identifier(s) lack alias-relationship evidence and count as provisionally distinct (REG-015)`
      : '';
    lines.push(
      `- **Dependencies:** ${components} affected package(s), ${vulnerabilities} canonical vulnerabilit${vulnerabilities === 1 ? 'y' : 'ies'}${identifierNote}${unresolvedNote} — ${severitySpread(dependencies)} (reported separately below)`,
    );
  } else {
    lines.push('- **Dependencies:** none found.');
  }
  if (
    riskScore.total === 0 &&
    (unsupported.length > 0 ||
      (report.notStaticallyVerifiable ?? []).length > 0 ||
      (disabledChecks ?? []).length > 0)
  ) {
    // Zero assessed risk points is a COVERAGE statement, not assurance —
    // unsupported contexts, unverifiable layers and opt-in checks are
    // disclosed in their sections below.
    lines.push('- **Zero assessed risk points ≠ complete assurance** — unsupported contexts, unverifiable layers and opt-in checks are disclosed below.');
  }
  lines.push('');
  lines.push(...renderStack(report.stack));

  if (report.agentProvenance) {
    lines.push(...renderAgentProvenance(report.agentProvenance));
  }

  if (report.claimCrossCheck) {
    lines.push(...renderClaimCrossCheck(report.claimCrossCheck));
  }

  lines.push('## Findings Summary');
  lines.push('| Check | Findings | What |');
  lines.push('| --- | ---: | --- |');
  lines.push(...renderSummary(codeFindings, dependencies, testFindings, advisories));
  if (advisories.length > 0) {
    lines.push(`_${advisories.length} advisory finding(s) are reported below and are not scored._`);
  }
  lines.push('');

  lines.push('## Pillar Breakdown');
  lines.push('| Pillar | Risk Score | Max |');
  lines.push('| --- | ---: | ---: |');
  for (const pillar of pillars) {
    lines.push(`| ${pillar.label} | ${pillar.score} | ${pillar.max} |`);
  }
  lines.push('');
  lines.push('_How this is scored: each risk group (a teardown or rule) scores once at its worst severity — critical 20, high 10, medium 5, low 2 — plus one point per additional affected location, per pillar (capped at the pillar max). Repeated manifestations of the same underlying risk do not accumulate (REG-005). Dependency advisories are not part of this score; they are reported separately below._');
  lines.push('');

  if (report.calibration) {
    lines.push(...renderCalibration(report.calibration, coverage));
  }

  if (dependencyFindings.length > 0) {
    lines.push('## External Dependencies (advisories)');
    lines.push('| Severity | Package | Version | Advisory identifiers | Fix |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const finding of dependencyFindings) {
      lines.push(formatDependency(finding));
    }
    lines.push('');
  }

  lines.push('## Findings (your code)');

  if (codeFindings.length === 0) {
    lines.push('_No findings._');
  } else {
    renderFindingBlocks(lines, codeFindings);
  }

  if (testFindings.length > 0) {
    lines.push('');
    lines.push('## Findings in test files (not scored)');
    lines.push('_Test code is not shipped to production, so these do not affect the risk score — but a real secret committed to a test file is still public in git and worth fixing._');
    renderFindingBlocks(lines, testFindings);
  }

  if (advisories.length > 0) {
    lines.push('');
    lines.push('## Advisories (not scored)');
    lines.push('_Informational — these do not affect the risk score and are not defects. Their recorded assessment mode is authoritative: review-mode observations are engineering REVIEW assignments (examine and document a decision; the finding may remain), while awareness-only observations (mode "none") expect no action._');
    renderFindingBlocks(lines, advisories);
  }

  if (unsupported.length > 0) {
    lines.push('');
    lines.push('## Unsupported abstraction context (not scored)');
    lines.push('_The engine could not establish these observations — each is reported with its limitation instead of a verdict (REG-009/REG-027)._');
    renderFindingBlocks(lines, unsupported);
  }

  if (report.remediation) {
    lines.push('');
    lines.push('## Fix Prompts');
    const { promptsFile, promptCount } = report.remediation;
    if (promptCount > 0) {
      lines.push(
        `\`${promptsFile}\` was written next to this report — ${promptCount} copy-paste remediation prompt(s), one per finding group.`,
      );
    } else {
      lines.push(
        `\`${promptsFile}\` was written next to this report — no actionable findings, nothing to fix.`,
      );
    }
    lines.push(
      'Paste each section into any AI coding agent that can edit files — Claude Code, Cursor, Codex, aider, OpenCode with DeepSeek — or use the bundled `skills/vibe-check` Claude Code skill.',
    );
    lines.push(
      'Each prompt closes by its mode\'s completion criterion: Fix prompts re-run the scan (detection-condition check) PLUS the project\'s tests; Investigate prompts close with recorded evidence; Harden and Review prompts close with a documented decision — the finding may remain. A re-scan does not by itself prove a vulnerability is corrected; behavioral verification remains the team\'s responsibility.',
    );
  }

  if (skippedProviders.length > 0) {
    lines.push('');
    lines.push('## Skipped Checks');
    for (const skipped of skippedProviders) {
      lines.push(`- **${skipped.id}** (${skipped.reason}): ${skipped.detail ?? ''}`);
    }
  }

  if (providerExecution && providerExecution.length > 0) {
    lines.push('');
    lines.push('## Provider Execution');
    lines.push('| Provider | Status | Files analyzed | Findings |');
    lines.push('| --- | --- | ---: | ---: |');
    for (const run of providerExecution) {
      const status = run.status.replace(/-/g, ' ');
      const count = run.status === 'completed-with-findings' || run.status === 'completed-without-findings' ? String(run.matches) : '—';
      const files = run.analyzedFiles != null ? String(run.analyzedFiles) : '—';
      lines.push(`| ${run.provider} | ${status} | ${files} | ${count} |`);
    }
    lines.push('');
    lines.push('_Zero-match executions are genuine negative results; `—` means the measurement is unavailable (not counted, not zero) or the provider never ran._');

    // F02 (WP1-D final closure): provider-execution limitations are persisted
    // in peek-report.json — they are user-facing trust-boundary facts and must
    // also be visible in the human report. Analyzer observation counts below
    // are distinct from normalized finding counts and never establish a count
    // of distinct credentials.
    const providerNotes = providerExecution.filter((run) => (run.limitations ?? []).length > 0);
    if (providerNotes.length > 0) {
      lines.push('');
      lines.push('### Provider Limitations');
      lines.push('_Persisted provider-execution limitations (as recorded in `peek-report.json`). Observation counts are analyzer counts — distinct from normalized finding counts and never an established count of distinct credentials._');
      for (const run of providerNotes) {
        for (const note of run.limitations) {
          lines.push(`- **${run.provider}:** ${note}`);
        }
      }
    }
  }

  if ((disabledChecks ?? []).length > 0) {
    lines.push('');
    lines.push('## Disabled Checks');
    lines.push('_These checks were not scored — the risk score above does not cover them._');
    for (const check of disabledChecks) {
      lines.push(`- **${check.id}** — ${check.detail}`);
    }
  }

  if (notStaticallyVerifiable.length > 0) {
    lines.push('');
    lines.push('## Not Statically Verifiable');
    for (const item of notStaticallyVerifiable) {
      lines.push(`- ${item.teardownId} — ${item.title} — ${item.guidance}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

/**
 * Render the scan-time App Stack summary — a brief, readable sentence of what
 * the app is built on (framework, database, services). Detection is offline and
 * deterministic; the user is never asked.
 * @param {Record<string, boolean> | undefined} stack
 * @returns {string[]}
 */
function renderStack(stack) {
  if (!stack || Object.keys(stack).length === 0) return [];

  /** @type {string[]} */
  const parts = [];
  const firebaseBits = [];
  if (stack.firestore) firebaseBits.push('Firestore database');
  if (stack.cloudFunctions) firebaseBits.push('Cloud Functions');
  if (stack.storage) firebaseBits.push('Storage');
  if (stack.firebase || stack.firebaseAdmin || firebaseBits.length > 0) {
    parts.push(`Firebase (${firebaseBits.join(', ') || 'project'})`);
  }
  if (stack.prisma) parts.push('Prisma ORM');
  if (stack.sql) parts.push('SQL migrations');
  if (stack.go) parts.push('Go backend');
  if (stack.express) parts.push('Express');

  // PHP backends (composer.json markers). Pimcore is Symfony-based and always
  // renders via Twig — its package.json `react` dep is the admin UI build
  // tooling, not the app's own frontend, so it must not claim a React frontend.
  if (stack.pimcore) {
    parts.push('Pimcore (Symfony)');
    parts.push('Twig templates');
  } else if (stack.laravel) {
    parts.push('Laravel');
    if (stack.twig) parts.push('Twig templates');
  } else if (stack.symfony) {
    parts.push('Symfony');
    if (stack.twig) parts.push('Twig templates');
  }
  if (stack.doctrine) parts.push('Doctrine ORM');

  // A JS "frontend" is only meaningful for JS-first apps; inside a Pimcore app
  // the JS deps are admin tooling, so we skip the label there.
  const frontendBits = [];
  if (!stack.pimcore) {
    if (stack.next) frontendBits.push('Next.js');
    else if (stack.react) frontendBits.push('React');
    if (stack.vue) frontendBits.push('Vue');
    if (stack.vite) frontendBits.push('Vite');
  }
  if (frontendBits.length > 0) parts.push(`${frontendBits.join(' + ')} frontend`);

  if (stack.stripe) parts.push('Stripe payments');

  if (parts.length === 0) return [];
  return ['## App Stack', `Detected: ${parts.join(' · ')}.`, ''];
}

/**
 * Render the agent-provenance note — official AI-coding tool markers plus any
 * user-named agent-workflow log files. Report-level context, never scored.
 * @param {import('./types.mjs').AgentProvenance} provenance
 * @returns {string[]}
 */
function renderAgentProvenance(provenance) {
  /** @type {string[]} */
  const lines = ['## Agent Provenance'];
  if (provenance.signals.length > 0) {
    lines.push('Official AI-coding tool markers detected:');
    for (const signal of provenance.signals) lines.push(`- ${signal}`);
  } else {
    lines.push('_No official AI-coding tool markers detected._');
  }
  if (provenance.agentLogFiles.length > 0) {
    lines.push('Agent-workflow log files you asked to watch:');
    for (const file of provenance.agentLogFiles) lines.push(`- \`${file}\``);
  }
  lines.push('');
  return lines;
}

/**
 * Render the agent-log claim cross-check — `- [x] TD-xxx — fixed in <file>`
 * claims from the workflow logs, each re-verified against THIS scan.
 * @param {import('./types.mjs').ClaimCrossCheck} crossCheck
 * @returns {string[]}
 */
function renderClaimCrossCheck(crossCheck) {
  /** @type {string[]} */
  const lines = ['## Agent-Log Claims Cross-Check'];
  lines.push(
    `_${crossCheck.total} remediation claim(s) found in the workflow logs — each re-verified against this scan. ${crossCheck.contradicted} contradicted._`,
  );
  const emoji = { holds: '✅', contradicted: '⚠️', acknowledged: '📝', 'not-checkable': '❓' };
  for (const claim of crossCheck.claims) {
    const where = claim.file ? ` \`${claim.file}\`` : '';
    const statusText = {
      holds: 'the scan no longer reports it',
      contradicted: 'STILL reported by this scan — the fix did not take effect',
      acknowledged: 'declared unfixed / false positive — left as-is',
      'not-checkable': 'not part of this scan\'s enabled rules',
    }[claim.status];
    lines.push(`- ${emoji[claim.status]} ${claim.teardownId}${where} — ${statusText}`);
  }
  lines.push('');
  return lines;
}

/**
 * The one-glance, plain-language verdict at the top of the report: the code
 * score in words, the single most common code issue, and the worst dependency.
 * Stage 1C (C02) + closure (S1C-F02): observed-risk terminology only. Under a
 * material gap the verdict is explicitly bounded to the available analysis;
 * under unestablished coverage NO observed-risk claim is made. The affected
 * providers/states are named next to the conclusion.
 * @param {{ total: number; max: number; tier: import('./types.mjs').Tier }} riskScore
 * @param {Finding[]} codeFindings
 * @param {import('./types.mjs').DependencySummary | undefined} dependencies
 * @param {Finding[]} dependencyFindings
 * @param {ReturnType<typeof coverageSummary>} coverage
 * @returns {string[]}
 */
function renderVerdict(riskScore, codeFindings, dependencies, dependencyFindings, coverage) {
  /** @type {string[]} */
  const lines = ['## Verdict'];

  const top = topCodeIssue(codeFindings);
  lines.push(
    `Your code scores **${riskScore.total}/${riskScore.max}** — ${observedTierLabel(riskScore.tier, coverage)}` +
      (top ? `; the top issue is **${top.title}** (${top.count} ${top.severity}).` : '.'),
  );
  const verdictCoverageBullet = coverageConclusionBullet(coverage, {
    limitation: 'this is NOT a comprehensive assessment.',
    unestablished: 'this is NOT an observed-risk conclusion.',
    nonApplicable: 'the score does not reflect any executed checks.',
    knownFailure: 'this is NOT an observed-risk conclusion.',
  });
  if (verdictCoverageBullet) lines.push(verdictCoverageBullet);

  if (dependencies && dependencies.total > 0) {
    const worst = [...dependencyFindings].sort(
      (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
    )[0];
    lines.push(
      `Your dependencies include **${dependencies.total} affected package(s) with advisories**` +
        (worst
          ? `; the worst is ${worst.severity} \`${worst.dependency?.package ?? worst.file}\` — upgrade to fix.`
          : '.'),
    );
  }

  lines.push('');
  return lines;
}

/**
 * Render the go-live readiness verdict (go / conditional / no-go) with its
 * concrete launch conditions. Leads the report because it answers the question
 * the headline score does not: "can I ship this?".
 * @param {import('./types.mjs').Readiness} readiness
 * @returns {string[]}
 */
function renderReadiness(readiness) {
  /** @type {string[]} */
  const lines = ['## Go-Live Readiness'];
  const emoji = readiness.status === 'go' ? '🟢' : readiness.status === 'conditional' ? '🟡' : '🔴';
  const label = readiness.status === 'go' ? 'Ready to go live' : readiness.status === 'conditional' ? 'Ready with conditions' : 'Please review before going live';
  lines.push(`**${emoji} ${label}**`);
  for (const condition of readiness.conditions) {
    lines.push(`- ${condition}`);
  }
  for (const note of readiness.notes ?? []) {
    lines.push(`- ℹ️ ${note}`);
  }
  lines.push('');
  return lines;
}

/**
 * The single most noteworthy code issue: Peek teardown findings outrank generic
 * linter hygiene, then severity, then count.
 * @param {Finding[]} codeFindings
 * @returns {{ title: string; count: number; severity: import('./types.mjs').Severity } | null}
 */
function topCodeIssue(codeFindings) {
  /** @type {Map<string, { title: string; count: number; severity: import('./types.mjs').Severity; teardownId?: string }>} */
  const groups = new Map();
  for (const finding of codeFindings) {
    const key = finding.teardownId ?? finding.source?.ruleId ?? finding.title;
    const group = groups.get(key);
    if (group) {
      group.count += 1;
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[group.severity]) group.severity = finding.severity;
    } else {
      groups.set(key, {
        title: finding.title,
        count: 1,
        severity: finding.severity,
        teardownId: finding.teardownId ?? undefined,
      });
    }
  }
  if (groups.size === 0) return null;
  return [...groups.values()].sort((a, b) => {
    // Curated teardown issues (the "I didn't know that" ones) beat linter noise.
    if (Boolean(a.teardownId) !== Boolean(b.teardownId)) return a.teardownId ? -1 : 1;
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.count - a.count;
  })[0];
}

/**
 * Render the per-provider "Findings Summary" table rows.
 * @param {Finding[]} codeFindings — scored findings.
 * @param {import('./types.mjs').DependencySummary | undefined} dependencies
 * @param {Finding[]} testFindings — in-test findings, counted but not scored.
 * @param {Finding[]} advisories — reported but not scored.
 * @returns {string[]}
 */
function renderSummary(codeFindings, dependencies, testFindings, advisories) {
  const byProvider = bucketByProvider(codeFindings);
  const advisoriesByProvider = bucketByProvider(advisories);
  const testsByProvider = bucketByProvider(testFindings);
  const order = ['semgrep', 'gitleaks', 'trivy', 'firebase', 'madge', 'deps', 'headers', 'ci', 'checkov', 'hadolint', 'bandit', 'gosec', 'phpstan', 'scc', 'eslint', 'tests', 'osv'];
  // C7-B2: providers absent from the known order but present in ANY of the
  // three buckets (code / advisory / test) get exactly one additional row, in
  // deterministic alphabetical order — future providers are included
  // automatically, and no eligible finding is silently omitted.
  /** @type {Set<string>} */
  const extra = new Set();
  for (const key of [...byProvider.keys(), ...advisoriesByProvider.keys(), ...testsByProvider.keys()]) {
    if (!order.includes(key)) extra.add(key);
  }
  const rows = [...order, ...[...extra].sort()];
  /** @type {string[]} */
  const lines = [];
  for (const provider of rows) {
    if (provider === 'osv') {
      if (dependencies && dependencies.total > 0) {
        lines.push(`| OSV-Scanner | ${dependencies.total} affected package(s) | ${severitySpread(dependencies)} — see External Dependencies |`);
      } else {
        lines.push('| OSV-Scanner | 0 | — |');
      }
      continue;
    }
    const scored = byProvider.get(provider) ?? [];
    const advisory = advisoriesByProvider.get(provider) ?? [];
    const tests = testsByProvider.get(provider) ?? [];
    if (scored.length === 0 && advisory.length === 0 && tests.length === 0) {
      lines.push(`| ${provider} | 0 | — |`);
      continue;
    }
    const counts = scored.length > 0 ? `${scored.length}` : '0';
    const qualifiers = [];
    if (advisory.length > 0) qualifiers.push(`${advisory.length} advisory`);
    if (tests.length > 0) qualifiers.push(`${tests.length} in tests`);
    const findingsCell = qualifiers.length > 0 ? `${counts} · ${qualifiers.join(' · ')}` : counts;
    const what = [
      scored.length > 0 ? summarizeGroup(scored) : null,
      advisory.length > 0 ? `advisory: ${summarizeGroup(advisory)}` : null,
      tests.length > 0 ? `test files: ${summarizeGroup(tests)}` : null,
    ]
      .filter((part) => part !== null)
      .join(' · ');
    lines.push(`| ${provider} | ${findingsCell} | ${what} |`);
  }
  return lines;
}

/**
 * Bucket findings by their source provider id.
 * @param {Finding[]} findings
 * @returns {Map<string, Finding[]>}
 */
function bucketByProvider(findings) {
  /** @type {Map<string, Finding[]>} */
  const byProvider = new Map();
  for (const finding of findings) {
    const provider = finding.source?.provider ?? 'unknown';
    const list = byProvider.get(provider);
    if (list) list.push(finding);
    else byProvider.set(provider, [finding]);
  }
  return byProvider;
}

/**
 * Compact "teardown ×count, …" description of a provider's findings.
 * @param {Finding[]} findings
 * @returns {string}
 */
function summarizeGroup(findings) {
  /** @type {Map<string, number>} */
  const byKey = new Map();
  for (const finding of findings) {
    const key = finding.teardownId ?? finding.source.ruleId ?? '?';
    byKey.set(key, (byKey.get(key) ?? 0) + 1);
  }
  return [...byKey.entries()].map(([key, count]) => `${key} ×${count}`).join(', ');
}

/**
 * A "5 critical, 7 high" severity rollup string.
 * @param {{ critical: number; high: number; medium: number; low: number }} summary
 * @returns {string}
 */
function severitySpread(summary) {
  const parts = [];
  if (summary.critical) parts.push(`${summary.critical} critical`);
  if (summary.high) parts.push(`${summary.high} high`);
  if (summary.medium) parts.push(`${summary.medium} medium`);
  if (summary.low) parts.push(`${summary.low} low`);
  return parts.length > 0 ? parts.join(', ') : '—';
}

/**
 * Format a dependency (CVE) finding as a Markdown table row.
 * @param {Finding} finding
 * @returns {string}
 */
function formatDependency(finding) {
  const dep = finding.dependency;
  const ids = dep?.cveIds ?? [];
  // Long CVE lists (e.g. undici) would blow up the table cell — truncate.
  const cves = ids.length > 3
    ? `${ids.slice(0, 3).join(', ')} … +${ids.length - 3} more`
    : ids.join(', ');
  const fix = finding.fixSummary ? ` ${finding.fixSummary}` : '';
  const pkg = dep?.package ?? finding.file;
  const corroboration = finding.corroboratedBy?.length
    ? ` *(confirmed by ${finding.corroboratedBy.join(' + ')})*`
    : '';
  return `| ${finding.severity} | \`${pkg}\`${corroboration} | ${dep?.version ?? '?'} | ${cves || (finding.source.ruleId ?? 'advisory')} |${fix} |`;
}

/**
 * Render the self-report vs. scan calibration overlay (docs §3 level 2).
 * Stage 1C (C02) + closure (S1C-F02): the scan tier uses OBSERVED-risk
 * labels; the self-reported tier stays explicitly claimed (never scanner-
 * observed evidence). The comparison is qualified when analysis coverage is
 * materially incomplete or unestablished.
 * @param {Calibration} calibration
 * @param {ReturnType<typeof coverageSummary>} coverage
 * @returns {string[]}
 */
function renderCalibration(calibration, coverage) {
  /** @type {string[]} */
  const lines = [];
  const selfTier = getRiskTier(Math.round((calibration.selfReport / MAX_TOTAL_SCORE) * 100));
  const scanTier = getRiskTier(Math.round((calibration.scan / MAX_TOTAL_SCORE) * 100));

  lines.push('## Self-Report vs. Scan');
  lines.push(`- Self-reported: ${calibration.selfReport} / ${MAX_TOTAL_SCORE} — ${TIER_EMOJI[selfTier]} ${SELF_TIER_LABEL[selfTier]}`);
  lines.push(`- Scan: ${calibration.scan} / ${MAX_TOTAL_SCORE} — ${TIER_EMOJI[scanTier]} ${observedTierLabel(scanTier, coverage)}`);
  const calibrationCoverageBullet = coverageConclusionBullet(coverage, {
    limitation: 'the comparison reflects the available analysis only.',
    unestablished: 'the comparison does not establish observed risk.',
    nonApplicable: 'the comparison does not reflect any executed checks.',
    knownFailure: 'the comparison does not establish observed risk.',
  });
  if (calibrationCoverageBullet) lines.push(calibrationCoverageBullet);
  lines.push('');
  lines.push('| Pillar | Self-report | Scan |');
  lines.push('| --- | ---: | ---: |');
  for (const pillar of calibration.pillars) {
    lines.push(`| ${PILLAR_LABELS[pillar.pillar]} | ${pillar.selfReport} | ${pillar.scan} |`);
  }
  lines.push('');
  lines.push('## Calibration');
  for (const moment of calibration.moments) {
    if (moment.teardownIds.length === 0) {
      lines.push(`- ℹ️ ${moment.questionId}: no static rule covers this question.`);
      continue;
    }
    for (const teardownId of moment.teardownIds) {
      if (moment.found.includes(teardownId)) {
        lines.push(`- ⚠️ ${moment.questionId} → ${teardownId}: you reported this handled, but the scan found it.`);
      } else {
        lines.push(`- ✅ ${moment.questionId} → ${teardownId}: not found by the scan.`);
      }
    }
  }
  lines.push('');
  return lines;
}

/**
 * A pillar section heading with its human label + a fixed emoji, so the report
 * reads as a guided tour rather than a flat list of lowercase keys.
 * @param {import('./types.mjs').Pillar} pillar
 * @returns {string}
 */
function pillarHeading(pillar) {
  const emoji = PILLAR_EMOJI[pillar] ?? '';
  const label = PILLAR_LABELS[pillar] ?? pillar;
  return `### ${emoji} ${label}`;
}

/** Assessment disposition → inline marker for finding blocks. */
const DISPOSITION_BADGE = {
  suspected: '🕵️',
  informational: '💡',
  unsupported: '⛔',
  suppressed: '🙈',
};

/**
 * Format a single finding as a Markdown bullet.
 * @param {Finding} finding
 * @returns {string}
 */
function formatFinding(finding) {
  const location = finding.line != null ? `${finding.file}:${finding.line}` : finding.file;

  if (finding.kind === 'dependency' && finding.dependency) {
    const cves = finding.dependency.cveIds.join(', ');
    const head = cves || finding.title;
    const fix = finding.fixSummary ? ` — fix: ${finding.fixSummary}` : '';
    return `- **${head}** \`${finding.dependency.package}@${finding.dependency.version ?? '?'}\` (\`${location}\`): ${finding.title}${fix}`;
  }

  // Scored findings carry a severity badge; advisories a neutral lightbulb —
  // so "errors" and "informational" never look the same at a glance.
  const marker = finding.advisory ? '💡' : SEVERITY_BADGE[finding.severity] ?? 'ℹ️';
  const head = finding.teardownId ?? finding.source.ruleId ?? finding.id;
  const parts = [`- ${marker} **${head}** · \`${location}\` — ${finding.title}`];
  if (finding.message && finding.message !== finding.title) {
    parts.push(`  - ${finding.message}`);
  }
  // Stage 1B + S1B-MC03: fix strategies render only for evidence-supported
  // DEFECT authority — the derived classification, never the raw label (an
  // unreconciled defect label without qualifying evidence must not authorize
  // correction). The assessment's own mode remains authoritative otherwise.
  const disposition = finding.assessment?.disposition;
  if (finding.fixSummary && authorityOf(finding) === 'defect') {
    parts.push(`  - 🔧 Fix: ${finding.fixSummary}`);
  }
  if (disposition === 'confirmed' && authorityOf(finding) !== 'defect') {
    parts.push(
      `  - ⚠️ Transitional confirmation — the pattern/advisory observation is recorded, not an established defect; assessed mode: ${finding.assessment?.mode ?? 'investigate'}.`,
    );
  }
  if (finding.corroboratedBy && finding.corroboratedBy.length > 0) {
    parts.push(`  - 🤝 Confirmed by ${finding.corroboratedBy.join(' + ')} (cross-tool agreement).`);
  }
  // Non-confirmed dispositions render their recorded limitation inline — a
  // reported-but-not-scored observation must never look like a verdict.
  if (disposition && disposition !== 'confirmed' && disposition !== 'hardening' && finding.assessment?.rationale) {
    const modeNote =
      disposition === 'informational' && finding.assessment.mode
        ? ` (assessed mode: ${finding.assessment.mode})`
        : '';
    parts.push(`  - ${DISPOSITION_BADGE[disposition] ?? 'ℹ️'} **${disposition}**${modeNote} — ${finding.assessment.rationale}`);
  }
  if (finding.teardownId) {
    parts.push(`  → ${teardownPath(finding.teardownId)}`);
  }
  return parts.join('\n');
}

/**
 * Render grouped findings as pillar blocks: `### <emoji> <label>` headings,
 * then the grouped entries. Findings / test-files / advisories all share this
 * layout, so it lives here once.
 * @param {string[]} lines — output sink.
 * @param {Finding[]} findings
 */
function renderFindingBlocks(lines, findings) {
  /** @type {string | null} */
  let currentPillar = null;
  for (const group of groupFindings(findings)) {
    if (group.pillar !== currentPillar) {
      currentPillar = group.pillar;
      lines.push('');
      lines.push(pillarHeading(group.pillar));
    }
    lines.push(formatFindingGroup(group.key, group.findings));
    lines.push('');
  }
}

/**
 * Group findings by (pillar, key) — teardown id, else rule id, else id —
 * preserving first-seen order, so one issue renders once with its sites listed.
 * @param {Finding[]} findings
 * @returns {Array<{ pillar: import('./types.mjs').Pillar; key: string; findings: Finding[] }>}
 */
function groupFindings(findings) {
  /** @type {Map<string, { pillar: import('./types.mjs').Pillar; key: string; findings: Finding[] }>} */
  const groups = new Map();
  for (const finding of findings) {
    const pillar = finding.pillar;
    const key = finding.teardownId ?? finding.source?.ruleId ?? finding.id;
    // Group only when the explanation is identical too — findings sharing an id
    // but with different messages (e.g. checkov per-resource detail) stay as
    // their own entries rather than collapsing the detail away.
    // S1B-F05 + S1B-MC02 + S1B-TC01: the grouping identity carries every
    // property the renderer inherits from the first member — the DISPLAYED
    // assessment semantics (severity, advisory marker, confirmation, mode,
    // disposition, fix summary, rationale, corroboration) AND the derived
    // authority (authorityOf) AND the teardown attribution. Equal displayed
    // fields alone do not establish compatible authority; equal authority
    // alone does not establish compatible displayed properties.
    const assessment = finding.assessment;
    const mapKey = [
      pillar,
      key,
      finding.title,
      finding.message ?? '',
      finding.severity,
      finding.advisory === true ? 'advisory' : 'scored',
      assessment?.confirmation ?? '',
      assessment?.mode ?? '',
      assessment?.disposition ?? '',
      finding.fixSummary ?? '',
      assessment?.rationale ?? '',
      (finding.corroboratedBy ?? []).join(','),
      authorityOf(finding),
      finding.teardownId ?? '',
    ].join('\u0000');
    const group = groups.get(mapKey);
    if (group) group.findings.push(finding);
    else groups.set(mapKey, { pillar, key, findings: [finding] });
  }
  return [...groups.values()];
}

/**
 * Format a group of findings sharing one key. A single-site finding stays an
 * inline bullet; a multi-site one becomes a header with the shared explanation
 * once, then a compact list of the files it touched.
 * @param {string} key
 * @param {Finding[]} findings
 * @returns {string}
 */
function formatFindingGroup(key, findings) {
  const first = findings[0];
  if (findings.length === 1) return formatFinding(first);

  const marker = first.advisory ? '💡' : SEVERITY_BADGE[first.severity] ?? 'ℹ️';
  /** @type {(finding: Finding) => string} */
  const location = (finding) =>
    finding.line != null ? `${finding.file}:${finding.line}` : finding.file;

  const lines = [`- ${marker} **${key}** — ${first.title} (${findings.length})`];
  if (first.message && first.message !== first.title) lines.push(`  - ${first.message}`);
  if (first.fixSummary && authorityOf(first) === 'defect') {
    lines.push(`  - 🔧 Fix: ${first.fixSummary}`);
  }
  if (first.assessment?.disposition === 'confirmed' && authorityOf(first) !== 'defect') {
    lines.push(
      `  - ⚠️ Transitional confirmation — the pattern/advisory observation is recorded, not an established defect; assessed mode: ${first.assessment?.mode ?? 'investigate'}.`,
    );
  }
  if (first.corroboratedBy?.length) {
    lines.push(`  - 🤝 Confirmed by ${first.corroboratedBy.join(' + ')} (cross-tool agreement).`);
  }
  const disposition = first.assessment?.disposition;
  if (disposition && disposition !== 'confirmed' && disposition !== 'hardening' && first.assessment?.rationale) {
    const modeNote =
      disposition === 'informational' && first.assessment.mode
        ? ` (assessed mode: ${first.assessment.mode})`
        : '';
    lines.push(`  - ${DISPOSITION_BADGE[disposition] ?? 'ℹ️'} **${disposition}**${modeNote} — ${first.assessment.rationale}`);
  }
  if (first.teardownId) lines.push(`  → ${teardownPath(first.teardownId)}`);
  for (const finding of findings) lines.push(`  - \`${location(finding)}\``);
  return lines.join('\n');
}
