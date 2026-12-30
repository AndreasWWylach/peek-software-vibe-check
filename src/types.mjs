// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Shared JSDoc type definitions for the vibe-check engine.
 *
 * These typedefs are the in-repo "contract" that mirrors the published JSON
 * Schemas in `schema/`. Keeping them in one module means every consumer
 * imports the same shapes (`import('./types.mjs').Finding`) instead of
 * re-declaring ad-hoc object literals. No runtime value is exported — this
 * module exists purely in type-space.
 */

/** The four diagnostic pillars (shared with the peek.software quiz). */
/** @typedef {'security' | 'runtime' | 'architecture' | 'qa'} Pillar */

/** Severity rating (shared with the peek.software teardown catalog). */
/** @typedef {'critical' | 'high' | 'medium' | 'low'} Severity */

/** Risk classification tier (shared with the quiz). */
/** @typedef {'green' | 'amber' | 'red'} Tier */

/** What kind of analysis produced a finding. */
/** @typedef {'teardown' | 'dependency' | 'hygiene'} FindingKind */

/**
 * Provenance of a finding — which provider + rule produced it.
 * @typedef {Object} FindingSource
 * @property {string} provider — provider id, e.g. "semgrep" or "osv".
 * @property {string | null} ruleId — the rule/check id within that provider.
 */

/**
 * Dependency (CVE) details, present only when `kind === 'dependency'`.
 * @typedef {Object} DependencyInfo
 * @property {string} package — package name.
 * @property {string | null} version — affected version (null when unknown).
 * @property {string | null} ecosystem — OSV ecosystem (npm/PyPI/Packagist/…).
 * @property {string[]} cveIds — ALL advisory identifiers (canonical ids +
 *   aliases) — the raw provider evidence (REG-002: not a vulnerability count).
 * @property {string[]} [primaryIds] - canonical advisory ids, one per OSV
 *   advisory group; absent on reports predating the canonical accounting
 *   (REG-015).
 * @property {Array<{ primary: string; identifiers: string[] }>} [groups] -
 *   per-advisory-group identifier sets; shared aliases between groups are the
 *   evidence two groups are one vulnerability (REG-015).
 * @property {string | null} [fixedVersion] - the advisory record's established
 *   fixed version, when the producing analyzer reports one (e.g. Trivy
 *   `FixedVersion`); null/absent when no fixed version is established — never
 *   a fabricated compatible upgrade target (I5-02).
 */

/**
 * A single scan finding in the shared `peek-report.json` shape.
 * @typedef {Object} Finding
 * @property {string} id — LEGACY public finding id (D-WP0-1: retained for
 *   compatibility; provider-generated ids may collide — NOT the authoritative
 *   unique finding identity).
 * @property {FindingKind} kind — teardown | dependency | hygiene.
 * @property {string} file — repo-relative path of the offending file.
 * @property {number | null} line — 1-based line number (null when N/A).
 * @property {number | null} column — 1-based column (null when N/A).
 * @property {Severity} severity
 * @property {Pillar} pillar
 * @property {string | null} teardownId — `TD-###` for teardown findings, else null.
 * @property {string} title — one-line description of the problem.
 * @property {string | null} message — expanded explanation (nullable).
 * @property {string | null} fixSummary — one-line fix (nullable).
 * @property {FindingSource} source — which provider + rule produced this.
 * @property {DependencyInfo | null} dependency — populated for dependency findings.
 * @property {boolean} [inTests] - true when the finding lives in a test/fixture
 *   file (reported, but excluded from the risk score).
 * @property {boolean} [advisory] - true when the finding is informational
 *   (e.g. a committed secret in a conventional config file) — reported, but
 *   excluded from the risk score.
 * @property {string[]} [corroboratedBy] - provider ids of other engines that
 *   independently flagged the same issue (cross-tool confirmation).
 * @property {import('./assessment.mjs').Assessment} [assessment] - A0 shared
 *   contract: disposition, remediation mode, confidence, artifact role and the
 *   recorded rationale (additive to the report schema).
 * @property {string | null} [observationId] - WP0 provider observation identity
 *   (pre-dedupe SHA-256; assigned by the engine before normalization; null on
 *   reports that predate the identity contract).
 * @property {string[] | null} [observationIds] - WP0 contributing observation
 *   identities; the full provenance set after legitimate merges (null when
 *   absent from historical reports).
 * @property {string | null} [fingerprint] - WP0 best-effort cross-revision
 *   fingerprint; LOCATION-DEPENDENT and explicitly NOT an authoritative dedupe
 *   key (documented limitation).
 * @property {string | null} [findingIdentity] - WP0 AUTHORITATIVE normalized
 *   finding identity (the dedupe key) — the unique identity new consumers must
 *   use (null on reports that predate the identity contract).
 */

/**
 * A per-pillar score cell in the report.
 * @typedef {Object} PillarScore
 * @property {Pillar} pillar
 * @property {string} label — human-readable pillar label.
 * @property {number} score — points contributed (capped at `max`).
 * @property {number} max — pillar maximum (from the quiz).
 */

/**
 * Dependency (CVE) severity rollup — reported separately from the code score.
 * `total`/`components` count affected packages; `vulnerabilities` counts
 * CANONICAL vulnerabilities after alias-aware collapsing; `identifiers`
 * counts every advisory id observed (REG-002/REG-015: three distinct
 * quantities, none may be presented as another).
 * @typedef {Object} DependencySummary
 * @property {number} total — affected components (compat alias of `components`).
 * @property {number} [components] - distinct affected package identities.
 * @property {number} [vulnerabilities] - canonical vulnerabilities (alias-aware).
 * @property {number} [identifiers] - distinct advisory identifiers (CVE/GHSA/GO/…).
 * @property {number} [unresolved] - identifiers without alias-relationship
 *   evidence, counted as provisionally distinct (REG-015 disclosure).
 * @property {number} critical
 * @property {number} high
 * @property {number} medium
 * @property {number} low
 */

/**
 * A provider that was skipped, with the reason.
 * @typedef {Object} SkipRecord
 * @property {string} id — provider id.
 * @property {'not-installed' | 'not-applicable' | 'error' | 'missing-prerequisite' | 'unsupported'} reason
 * @property {string | null} detail — human-readable explanation.
 */

/**
 * A0 telemetry contract: one execution record per provider, distinguishing
 * zero-match completions from partial runs and failures. Unknown measurements
 * are null, never invented zeros. See `src/assessment.mjs`.
 * @typedef {import('./assessment.mjs').ProviderExecution} ProviderExecution
 */

/**
 * A check the engine left DISABLED (an opt-in rule not enabled) — surfaced so
 * a low score is never mistaken for "every check ran and passed".
 * @typedef {Object} DisabledCheck
 * @property {string} id — e.g. "scc:TD-019".
 * @property {string} detail — why it is off, and how to enable it.
 */

/**
 * The validated scan configuration (`peek-config.json`).
 * @typedef {Object} ScanConfig
 * @property {number} version — config schema version.
 * @property {string} engine — minimum engine semver range.
 * @property {string[]} targets — paths to scan, relative to repo root.
 * @property {string[]} exclude — repo-relative path prefixes to skip (normalized).
 * @property {string[]} languages — detected languages (may be empty).
 * @property {string[]} enabledRules — facet-gated `TD-###` subset.
 * @property {Record<string, unknown>} ruleParams — reserved (v2).
 * @property {{ weights: Record<Pillar, number> }} scoring
 * @property {Record<string, unknown> | undefined} quiz — calibration data (v2).
 */

/**
 * Context handed to every provider while it runs.
 * @typedef {Object} RunContext
 * @property {string} repoRoot — absolute repo root.
 * @property {string[]} targets — resolved target paths (absolute).
 * @property {Record<string, boolean> | undefined} stack — detected framework/service markers.
 * @property {(line: string) => void} log — progress sink.
 * @property {(id: string, detail: string) => void} noteDisabled — record an opt-in check left disabled (not scored).
 * @property {(teardownId: string, title: string, guidance: string) => void} noteNotVerifiable — record a TD that cannot be scored statically (guidance, never findings).
 */

/**
 * Provider contract — see `src/providers/registry.mjs`.
 * @typedef {Object} ProviderResult
 * @property {Finding[]} [findings] - findings emitted (default []).
 * @property {import('./assessment.mjs').ProviderExecution['status']} [status] -
 *   declared non-completed execution state (missing prerequisite, unsupported
 *   context, partial analysis, …). Providers that did NOT execute must declare
 *   one — the registry never records them as completing with zero findings.
 * @property {string} [reason] - human-readable reason for a non-completed status.
 * @property {string[]} [limitations] - machine-readable limitation notes.
 * @property {{ eligibleFiles?: number | null; analyzedFiles?: number | null; skippedFiles?: number | null; executedRules?: number | null }} [counts] - A5 execution telemetry.
 * @property {import('./assessment.mjs').OutputCompleteness} [completeness] -
 *   declared output completeness (WP0/WP1-B).
 * @property {import('./assessment.mjs').SemanticContext} [semanticContext] -
 *   declared semantic-context adequacy (WP0/WP1-B).
 * @property {import('./assessment.mjs').EffectiveIdentity} [effectiveIdentity] -
 *   declared effective analyzer identity (WP0/WP1-B).
 * @property {import('./assessment.mjs').ExecutionEvidence | null} [executionEvidence] -
 *   optional structured execution evidence (WP1-B Option B).
 */

/**
 * @typedef {Object} Provider
 * @property {string} id
 * @property {string} name — human-readable name.
 * @property {() => Promise<boolean> | boolean} available — is the binary installed?
 * @property {(config: ScanConfig, ctx?: RunContext) => boolean} applicable — does it fit this app?
 * @property {(config: ScanConfig, ctx: RunContext) => Promise<Finding[] | ProviderResult>} run
 */

/**
 * A calibration moment — a quiz hotspot cross-checked against the scan.
 * @typedef {Object} CalibrationMoment
 * @property {string} questionId — quiz question id, e.g. "Q2.2".
 * @property {string[]} teardownIds — the mapped teardowns ([] when no rule covers it).
 * @property {string[]} found — the subset of teardownIds the scan actually found.
 */

/**
 * The self-report vs. scan calibration overlay (docs §3 level 2).
 * @typedef {Object} Calibration
 * @property {number} selfReport — quiz total score.
 * @property {number} scan — scan total score.
 * @property {Array<{ pillar: Pillar; selfReport: number; scan: number }>} pillars
 * @property {CalibrationMoment[]} moments
 */
/**
 * The go-live readiness verdict — an honest go/no-go call on top of the risk
 * score (which measures code defectiveness, not launch readiness).
 * @typedef {Object} Readiness
 * @property {'go' | 'conditional' | 'no-go'} status
 * @property {string[]} conditions — human-readable launch conditions.
 * @property {string[]} [notes] - informational notes (coverage disclosures
 *   like opt-in checks left disabled) that never block or condition go-live.
 */

/**
 * Agent provenance — official AI-coding tool markers plus user-named agent-log
 * files. Context for interpreting findings, never scored.
 * @typedef {Object} AgentProvenance
 * @property {string[]} signals — human-readable official markers
 *   (e.g. "Claude Code (CLAUDE.md)").
 * @property {string[]} agentLogFiles — repo-relative paths of the custom
 *   agent-workflow log files named in `ruleParams.agentLogPatterns`.
 */
/**
 * AI remediation companion — FIX-PROMPTS.md written next to the report.
 * @typedef {Object} Remediation
 * @property {string} promptsFile — file name of the generated prompts.
 * @property {number} promptCount — number of copy-paste remediation groups.
 * @property {string} [generatedAt] - ISO timestamp.
 * @property {string} [note] - human-readable usage note.
 */
/**
 * The complete audit report object (mirrors peek-report.schema.json).
 * @typedef {Object} Report
 * @property {number} schemaVersion
 * @property {{ name: string; version: string; commit: string | null }} engine
 * @property {string} generatedAt
 * @property {{ total: number; max: number; tier: Tier; riskPercentage: number }} riskScore
 * @property {PillarScore[]} pillars
 * @property {Finding[]} findings
 * @property {DependencySummary} dependencies — CVE rollup (reported separately from the code score).
 * @property {SkipRecord[]} skippedProviders
 * @property {ProviderExecution[]} [providerExecution] - A0 telemetry: one execution record per provider.
 * @property {DisabledCheck[]} disabledChecks — opt-in checks left disabled (not scored).
 * @property {Array<{ teardownId: string; title: string; guidance: string }>} notStaticallyVerifiable
 * @property {Calibration | undefined} calibration — self-report vs scan (when quiz data present).
 * @property {Readiness | undefined} [readiness] - go-live verdict (go / conditional / no-go).
 * @property {Record<string, boolean> | undefined} [stack] - scan-time stack markers (Firebase/Firestore/Prisma/…).
 * @property {AgentProvenance | undefined} [agentProvenance] - AI-coding tool markers + user-named agent-log files.
 * @property {ClaimCrossCheck | undefined} [claimCrossCheck] - agent-log remediation claims re-verified against this scan.
 * @property {Remediation | undefined} [remediation] - FIX-PROMPTS.md companion written next to the report.
 */

/**
 * Agent-log remediation claims re-verified against the current scan.
 * @typedef {Object} ClaimCrossCheck
 * @property {number} total — claims parsed from the agent-workflow logs.
 * @property {number} contradicted — `- [x]` claims the scan disproves.
 * @property {Array<{ teardownId: string; file: string | null; status: 'holds' | 'contradicted' | 'acknowledged' | 'not-checkable'; detail: string }>} claims
 */

export {};
