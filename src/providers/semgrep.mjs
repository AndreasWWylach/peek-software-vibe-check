// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Semgrep provider — runs the engine's custom `rules/peek/**`
 * (teardown) and `rules/hygiene/**` (always-on hygiene) rules.
 *
 * WP1-C4-B contract (REV 4, accepted): one typed authoritative invocation
 * plan, a single parse-based admission path for BOTH the results and the
 * errors streams, first-applicable status precedence, per-index population
 * accounting, and a restricted-unsupported representation that can never
 * acquire teardown, scoring or fix authority downstream.
 *
 * Rule enablement = the TD is enabled in the config AND a rule variant exists
 * for a detected language (the intersection described in docs §5.5). Each rule
 * carries `metadata.peek` ({ teardownId, pillar, severity, fixSummary }) so the
 * provider can map results to findings without re-reading the catalog; the
 * catalog still enriches `fixSummary` when a fact is vendored. Hygiene rules
 * are always-on hardening checks mapped from the LastMile framework.
 *
 * The analyzer never scans without valid submitted targets: a configs-only
 * invocation scans the entire cwd (capture A) and is forbidden. Legacy exports
 * (`parseSemgrepJson`, `normalizeCheckId`, `classifyVendoredFile`,
 * `isClassifiedSecret`) are preserved for fixture contracts.
 *
 * WP1-R3-A (selective shared-contract adoption):
 * - RC-5 ADOPTED: the representation bounds (title 300 / message 1000 /
 *   fixSummary 1000) are consumed from the shared `REPRESENTATION_BOUNDS`
 *   policy — the three provider-local constants were deleted.
 * - RC-1 NOT APPLICABLE (recorded mismatch): semgrep has TWO independent
 *   container states (`resultsState`/`errorsState`) with a `'missing'` state
 *   that has no canonical counterpart, plus per-family admission data. A
 *   single `AnalyzerOutcome` cannot represent the accepted dual-container
 *   contract without manufacturing counters or losing the `'missing'`
 *   distinction — the shared type is therefore not adopted here.
 * - RC-2 NOT APPLICABLE (recorded mismatch): `reconcilePopulations` yields
 *   ONE boolean per stream (admission ∧ retention ∧ cross-partition
 *   consistency), while the accepted C4-B contract
 *   (`reconcileSemgrepPartitions`, R-C4-31 fixtures) exposes the four
 *   partition propositions individually (results/errors × admission/
 *   retention). The provider keeps consuming the shared C1 predicates
 *   directly — they remain the semantic core the primitive wraps.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { commandAvailable, runCommandCapture, resolveBinary } from '../proc.mjs';
import { enrichTeardowns, listTeardowns } from '../catalog.mjs';
import { isIgnoredDir, isVendoredPath } from '../ignore.mjs';
import { classifySecretValue, readLine } from '../secretClassify.mjs';
import { materializeTenantRule, readTenantColumn } from './tenant-rule.mjs';
import { discoverTenant, guidanceFor } from '../tenant/discover.mjs';
import {
  admissionPartitionReconciled,
  classifyProcessOutcome,
  retainedExcludedPartitionReconciled,
  REPRESENTATION_BOUNDS,
} from './execution-outcome.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').ScanConfig} ScanConfig */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */
/** @typedef {import('../types.mjs').Severity} Severity */
/** @typedef {import('../types.mjs').Pillar} Pillar */

/** Absolute path to the custom rules root (`rules/peek/<TD-id>/<lang>.yaml`). */
const RULES_ROOT = fileURLToPath(new URL('../../rules/peek', import.meta.url));
/** Absolute path to the always-on hygiene rules root (`rules/hygiene/*.yaml`). */
const HYGIENE_ROOT = fileURLToPath(new URL('../../rules/hygiene', import.meta.url));

/** Absolute root of the vendored Semgrep PHP packs (`rules/vendored/php/*`). */
const VENDORED_PHP_ROOT = fileURLToPath(new URL('../../rules/vendored/php', import.meta.url));

/**
 * Vendored Semgrep PHP rule id → teardown, for **taint-proven** deterministic
 * defects only. Presence-of-sink rules (`exec-use`, `backticks-use`,
 * `doctrine-dbal-dangerous-query`, `wp-*-audit`) are heuristics — they stay
 * hygiene advisories rather than inflating the score on code that legitimately
 * shells out.
 */
const VENDORED_TD_MAP = /** @type {Array<{ re: RegExp; teardownId: string }>} */ ([
  {
    re: /tainted-sql-string|laravel-sql-injection|laravel-api-route-sql-injection|doctrine-orm-dangerous-query/i,
    teardownId: 'TD-033', // SQL injection (mode: taint)
  },
  { re: /tainted-exec/i, teardownId: 'TD-042' }, // command injection (mode: taint)
  { re: /tainted-url-host/i, teardownId: 'TD-057' }, // SSRF — user-controlled URL host (mode: taint)
]);

/**
 * S3D-A-F01/A07 — provider-authored recommendation content for the ONE
 * experimentally qualified vendored taint rule. Accurate rule-contract
 * wording (S3C-A-F01/F02): a modeled taint flow into SQL-shaped string
 * construction does not independently establish database execution or
 * injection. NO transfer to `tainted-exec`, `tainted-url-host` or other
 * vendored rules — unqualified rule contracts keep the catalog fallback.
 * S3D-B-F02: qualification is by the EXACT established rule identity
 * (`normalizedIdForFile` output for the vendored YAML), never a substring
 * or regex — similarly named but unqualified rules get nothing.
 */
const VENDORED_SQL_TAINT_RULE_ID = 'vendored.php.lang.security.injection.tainted-sql-string';
const VENDORED_SQL_TAINT_FIX_SUMMARY =
  'The observation is a modeled taint flow into SQL-shaped string construction (semgrep tainted-sql-string) — database execution and injection are NOT established by the observation. Determine whether the constructed string reaches a database and whether request input can influence it. Ordinary values must travel as placeholder arguments; identifiers require constrained selection from a known identifier set or a database-appropriate identifier-quoting helper; other structural SQL fragments (clause or ordering text) require application-controlled alternatives or a supported query-construction mechanism.';

/**
 * S3D-A-F01/A07 + S3D-B-F02 — qualified vendored recommendation content for
 * the exact qualified rule identity only (test surface + provider pipeline).
 * Returns null for every unqualified rule contract.
 * @param {string} ruleId
 * @returns {string | null}
 */
export function vendoredFixSummaryForRule(ruleId) {
  return ruleId === VENDORED_SQL_TAINT_RULE_ID ? VENDORED_SQL_TAINT_FIX_SUMMARY : null;
}

/** Map Semgrep's severity strings to our shared severity enum (fallback only). */
const SEMGREP_SEVERITY = /** @type {Record<string, Severity>} */ ({
  ERROR: 'high',
  WARNING: 'medium',
  INFO: 'low',
});

/** Bounded check_id / rule_id token contract (C4-B §5.2). */
const ID_TOKEN_RE = /^[A-Za-z0-9._/-]{1,200}$/;

/** Shared enums — relational admission never accepts out-of-domain values (C4-B §5.2). */
const PILLAR_DOMAIN = /** @type {ReadonlySet<Pillar>} */ (new Set(['security', 'runtime', 'architecture', 'qa']));
const SEVERITY_DOMAIN = /** @type {ReadonlySet<Severity>} */ (new Set(['critical', 'high', 'medium', 'low']));

/** The only diagnostic types observed in the accepted captures (C4-B §5.3 — bounded whitelist). */
const OBSERVED_TOOLING_TYPES = new Set(['Rule parse error', 'SemgrepError']);

/**
 * Representation bounds (RC-5 shared policy): message 1000, title 300,
 * fixSummary 1000 — consumed from `REPRESENTATION_BOUNDS` (single canonical
 * declaration in the shared execution-outcome module). Representation only,
 * NEVER validity: classification always happens on the original text before
 * any bound.
 */

/** Bounded declared-version token from the output JSON (`version` key). */
const VERSION_OUTPUT_MAX = 80;
const VERSION_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]{1,40})?$/;

/**
 * One recorded discovery/preparation/materialization/target-inspection
 * failure (C4-B §4.1): never asserted as absence, never swallowed.
 * @typedef {{ target: string; reason: string }} SemgrepFailureRef
 */
/**
 * One discovered rule file (provenance recorded per family).
 * @typedef {{ abs: string; kind: 'peek' | 'hygiene' | 'vendored' | 'tenant'; provenance: string }} SemgrepFileRef
 */
/**
 * One inspected, deduplicated scan target.
 * @typedef {{ abs: string; path: string; directory: boolean }} SemgrepTargetRef
 */
/**
 * The authoritative discovery + submission plan (C4-B §4): invocation
 * arguments AND submission-membership accounting derive from this plan.
 * @typedef {{
 *   requestedRules: string[];
 *   discovered: Record<'peek' | 'hygiene' | 'vendored' | 'tenant', SemgrepFileRef[]>;
 *   excluded: SemgrepFileRef[];
 *   failed: SemgrepFailureRef[];
 *   configFiles: SemgrepFileRef[];
 *   requestedTargets: string[];
 *   submittedTargets: SemgrepTargetRef[];
 *   targetFailures: SemgrepFailureRef[];
 *   deduplicated: number;
 *   languageFallbacks: number;
 * }} SemgrepInvocationPlan
 */
/**
 * One discovery family's outcome (files + recorded failures + disclosed
 * language fallbacks).
 * @typedef {{ files: string[]; failures: SemgrepFailureRef[]; languageFallbacks: number }} SemgrepDiscovery
 */
/**
 * One admitted results-stream entry (attributed + classified — C4-B §5.2).
 * `message` is the RAW rule-authored message; persisted only for AUTHORIZED
 * findings bounded to the shared `REPRESENTATION_BOUNDS.message` (RC-5) —
 * never for restricted entries.
 * @typedef {{
 *   file: string; line: number; column: number; checkId: string; ruleId: string;
 *   classification: 'teardown' | 'hygiene' | 'vendored' | 'restricted';
 *   severity: Severity; severityFallback: boolean; pillar: Pillar;
 *   teardownId: string | null; title: string | null; fixSummary: string | null;
 *   message: string | null; advisory: boolean;
 * }} SemgrepAdmittedItem
 */
/**
 * The complete analysis of one `semgrep --json` output population (both
 * streams — SG10: single authoritative parse).
 * @typedef {{
 *   output: 'absent' | 'not-json' | 'non-object' | 'object';
 *   reason: string | null;
 *   resultsState: 'valid-array' | 'missing' | 'non-array';
 *   errorsState: 'valid-array' | 'missing' | 'non-array';
 *   resultsEntries: number;
 *   malformed: number;
 *   unattributable: number;
 *   admitted: SemgrepAdmittedItem[];
 *   errorsEntries: number;
 *   tooling: number;
 *   unsupportedTooling: number;
 *   malformedErrors: number;
 *   toolingTypes: { type: string; count: number }[];
 *   scannedPaths: number | null;
 *   declaredVersion: string | null;
 * }} SemgrepAnalysis
 */

/**
 * Discover rule files whose TD is enabled and whose language is detected.
 * Failures are RECORDED (C4-B §4.1) — never swallowed, never asserted as
 * filesystem absence.
 * @param {ScanConfig} config
 * @returns {SemgrepDiscovery}
 */
function discoverPeekRules(config) {
  /** @type {SemgrepDiscovery} */
  const outcome = { files: [], failures: [], languageFallbacks: 0 };
  const enabled = new Set(config.enabledRules);
  if (enabled.size === 0) return outcome;
  // Established absence of the engine's own rules root is a clean
  // "nothing applicable" outcome — never a failure.
  if (!existsSync(RULES_ROOT)) return outcome;

  const languages = new Set(config.languages.map((language) => language.toLowerCase()));
  let tdDirs;
  try {
    tdDirs = readdirSync(RULES_ROOT);
  } catch {
    outcome.failures.push({ target: RULES_ROOT, reason: 'teardown rules root not readable (directory read unsuccessful)' });
    return outcome;
  }
  for (const tdId of tdDirs) {
    if (!enabled.has(tdId)) continue;
    const tdDir = join(RULES_ROOT, tdId);
    if (!existsSync(tdDir)) continue;
    /** @type {string[]} */
    const files = [];
    readRuleDir(tdDir, files, outcome.failures);
    for (const file of files) {
      // A variant applies when the config lists any of its declared languages
      // (or lists none). Rules may target several languages — e.g. a TypeScript
      // rule that also matches plain JavaScript — so we read the rule's own
      // `languages:` block rather than guessing from the file name.
      const { langs, fallback } = declaredLanguagesDetailed(file);
      if (fallback) outcome.languageFallbacks += 1;
      if (languages.size === 0 || langs.some((lang) => languages.has(lang))) {
        outcome.files.push(file);
      }
    }
  }
  outcome.files.sort();
  return outcome;
}

/**
 * Read one rule directory's `.yaml` files; a failed directory read is a
 * recorded failure, never an established absence.
 * @param {string} dir
 * @param {string[]} out
 * @param {SemgrepFailureRef[]} failures
 */
function readRuleDir(dir, out, failures) {
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    failures.push({ target: dir, reason: 'rule directory not readable (directory read unsuccessful)' });
    return;
  }
  for (const file of names) {
    if (file.endsWith('.yaml')) out.push(join(dir, file));
  }
}

/**
 * Discover always-on hygiene rule files for the config's detected languages.
 * @param {ScanConfig} config
 * @returns {SemgrepDiscovery}
 */
function discoverHygieneRules(config) {
  /** @type {SemgrepDiscovery} */
  const outcome = { files: [], failures: [], languageFallbacks: 0 };
  if (!existsSync(HYGIENE_ROOT)) return outcome;

  const languages = new Set(config.languages.map((language) => language.toLowerCase()));
  let names;
  try {
    names = readdirSync(HYGIENE_ROOT);
  } catch {
    outcome.failures.push({ target: HYGIENE_ROOT, reason: 'hygiene rules root not readable (directory read unsuccessful)' });
    return outcome;
  }
  for (const file of names) {
    if (!file.endsWith('.yaml')) continue;
    const { langs, fallback } = declaredLanguagesDetailed(join(HYGIENE_ROOT, file));
    if (fallback) outcome.languageFallbacks += 1;
    if (languages.size === 0 || langs.some((lang) => languages.has(lang))) {
      outcome.files.push(join(HYGIENE_ROOT, file));
    }
  }
  outcome.files.sort();
  return outcome;
}

/**
 * Discover vendored Semgrep PHP rule files for the app's PHP + framework.
 * `lang` always applies to PHP; the framework packs apply when the matching
 * marker is detected (`laravel`, `symfony`/`pimcore`, `doctrine`, or a root
 * `wp-config.php` for WordPress).
 * @param {ScanConfig} config
 * @param {RunContext} ctx
 * @returns {SemgrepDiscovery}
 */
function discoverVendoredPhpRules(config, ctx) {
  /** @type {SemgrepDiscovery} */
  const outcome = { files: [], failures: [], languageFallbacks: 0 };
  const hasPhp = config.languages.some((language) => language.toLowerCase() === 'php');
  if (!hasPhp || !existsSync(VENDORED_PHP_ROOT)) return outcome;

  const stack = ctx.stack ?? {};
  const packs = ['lang'];
  if (stack.laravel) packs.push('laravel');
  if (stack.symfony || stack.pimcore) packs.push('symfony');
  if (stack.doctrine) packs.push('doctrine');
  if (existsSync(join(ctx.repoRoot, 'wp-config.php'))) packs.push('wordpress');

  for (const pack of packs) {
    const dir = join(VENDORED_PHP_ROOT, pack);
    if (!existsSync(dir)) continue;
    collectYamlFiles(dir, outcome.files, outcome.failures);
  }
  ctx.log(`  vendored PHP rulesets: ${packs.join(', ')}`);
  outcome.files.sort();
  return outcome;
}

/**
 * Recursively collect `.yaml` rule files under a vendored pack dir; failed
 * directory reads are recorded failures.
 * @param {string} dir
 * @param {string[]} out
 * @param {SemgrepFailureRef[]} failures
 */
function collectYamlFiles(dir, out, failures) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    failures.push({ target: dir, reason: 'vendored rule directory not readable (directory read unsuccessful)' });
    return;
  }
  for (const entry of entries) {
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) collectYamlFiles(abs, out, failures);
    else if (entry.isFile() && entry.name.endsWith('.yaml')) out.push(abs);
  }
}

/**
 * Normalize a semgrep `check_id` to a machine-independent rule id.
 *
 * Semgrep derives `check_id` from the rule file's absolute path (`/`→`.`, no
 * `.yaml`), which embeds the machine path and breaks cross-machine
 * determinism. We strip everything up to the engine's `rules/` root so the id
 * is stable: `…/rules/vendored/php/lang/security/weak-crypto.yaml` →
 * `vendored.php.lang.security.weak-crypto`.
 * @param {string} checkId
 * @returns {string}
 */
export function normalizeCheckId(checkId) {
  const marker = '.rules.';
  const idx = checkId.lastIndexOf(marker);
  return idx === -1 ? checkId : checkId.slice(idx + marker.length);
}

/**
 * The normalized check_id a vendored rule file will produce in semgrep output.
 * @param {string} file — absolute path to a `.yaml` rule file.
 * @returns {string}
 */
function normalizedIdForFile(file) {
  const dotted = file.replace(/\\/g, '/').replace(/^\//, '').replace(/\//g, '.').replace(/\.yaml$/, '');
  return normalizeCheckId(dotted);
}

/**
 * Map a vendored rule FILE to a teardown, or null when it stays an advisory.
 * @param {string} file — absolute path to a `.yaml` rule file.
 * @returns {string | null}
 */
export function classifyVendoredFile(file) {
  for (const { re, teardownId } of VENDORED_TD_MAP) {
    if (re.test(file)) return teardownId;
  }
  return null;
}

/**
 * The languages a rule file declares across all of its `languages:` blocks,
 * plus whether the FILENAME fallback was used. The fallback stays (legacy
 * behavior preserved) but is DISCLOSED as a bounded limitation (C4-B §4.1).
 * @param {string} file
 * @returns {{ langs: string[]; fallback: boolean }}
 */
function declaredLanguagesDetailed(file) {
  /** @type {Set<string>} */
  const langs = new Set();
  try {
    const text = readFileSync(file, 'utf8');
    for (const block of text.matchAll(/languages:\s*((?:\s*-\s*\w+\s*)+)/g)) {
      for (const item of block[1].matchAll(/-\s*(\w+)/g)) langs.add(item[1].toLowerCase());
    }
  } catch {
    // Unreadable file — fall back to the file name below (disclosed).
  }
  if (langs.size === 0) {
    langs.add(file.slice(file.lastIndexOf('/') + 1, -'.yaml'.length).toLowerCase());
    return { langs: [...langs], fallback: true };
  }
  return { langs: [...langs], fallback: false };
}

/**
 * The authoritative discovery + submission plan (C4-B §4). Invocation
 * arguments AND submission-membership accounting derive from this same plan.
 * `deps` are test-only injection seams — production defaults are the real
 * discovery steps and real filesystem inspection (no production behavior
 * change; R-C4-19 uses the injected seam).
 * @param {ScanConfig} config
 * @param {RunContext} ctx
 * @param {{ discoverPeek?: (config: ScanConfig) => SemgrepDiscovery; discoverHygiene?: (config: ScanConfig) => SemgrepDiscovery; discoverVendored?: (config: ScanConfig, ctx: RunContext) => SemgrepDiscovery; inspectTarget?: (abs: string) => { ok: boolean; kind?: 'file' | 'directory'; reason?: string }; materializeTenant?: (columnOrColumns: string | string[], scopedEntities?: string[] | null, dir?: string) => string; discoverTenant?: typeof import('../tenant/discover.mjs').discoverTenant }} [deps]
 * @returns {SemgrepInvocationPlan}
 */
export function planSemgrepInvocation(config, ctx, deps = {}) {
  const discoverPeek = deps.discoverPeek ?? discoverPeekRules;
  const discoverHygiene = deps.discoverHygiene ?? discoverHygieneRules;
  const discoverVendored = deps.discoverVendored ?? discoverVendoredPhpRules;
  const inspectTarget = deps.inspectTarget ?? defaultInspectTarget;
  const materializeTenant = deps.materializeTenant ?? materializeTenantRule;
  const discoverTenantFn = deps.discoverTenant ?? discoverTenant;

  const peek = discoverPeek(config);
  const hygiene = discoverHygiene(config);
  const vendored = discoverVendored(config, ctx);

  /** @type {SemgrepInvocationPlan} */
  const plan = {
    requestedRules: [...(config.enabledRules ?? [])],
    discovered: {
      peek: peek.files.map((abs) => ({ abs, kind: 'peek', provenance: 'rules/peek' })),
      hygiene: hygiene.files.map((abs) => ({ abs, kind: 'hygiene', provenance: 'rules/hygiene' })),
      vendored: vendored.files.map((abs) => ({ abs, kind: 'vendored', provenance: 'rules/vendored/php' })),
      tenant: [],
    },
    excluded: [],
    failed: [...peek.failures, ...hygiene.failures, ...vendored.failures],
    configFiles: [],
    requestedTargets: [...(ctx.targets ?? [])],
    submittedTargets: [],
    targetFailures: [],
    deduplicated: 0,
    languageFallbacks: peek.languageFallbacks + hygiene.languageFallbacks + vendored.languageFallbacks,
  };

  // TD-008 tenant sharpening: use the config's explicit tenant column when
  // present, else DISCOVER the tenant entity (aggregate root) from the app's
  // data layer. The config stays inert — only column names are read.
  // Gate on the ENABLED rule, not on the TS variant being present: a
  // go-only config language-filters the TS variant out, but the materialized
  // rule carries its own Go variant. SEMANTICS PRESERVED VERBATIM (G02) —
  // only failure RECORDING was added (C4-B §4.1).
  // MC01 (3V-C closure): the generic TS variant asserts a conventional
  // vocabulary premise (organizationId / tenantId / userId) that is NOT
  // independently justified as a substitution for the app-specific premise.
  // EVERY failure/withholding path therefore removes it from the submitted
  // configuration set and records visible withholding — the failure stays a
  // recorded provider blocker, never a clean or substituted analysis.
  const hasTd008 = plan.requestedRules.includes('TD-008');
  if (hasTd008) {
    const withoutGeneric = plan.discovered.peek.filter(
      (file) => !file.abs.endsWith(join('TD-008', 'typescript.yaml')),
    );
    const explicitColumn = readTenantColumn(config);
    /** @type {ReturnType<typeof discoverTenant> | null} */
    let discovery = null;
    try {
      discovery = explicitColumn ? null : discoverTenantFn(ctx);
    } catch {
      // Discovery failure cannot authorize an unsupported tenant premise:
      // keep the failure accounting and route through the established
      // not-verifiable channel (single visible withholding record) — the
      // generic conventional-vocabulary rule is never substituted.
      plan.failed.push({ target: 'TD-008 tenant discovery', reason: 'tenant discovery unsuccessful — TD-008 tenant analysis withheld (no generic variant substituted)' });
      discovery = { notVerifiable: 'tenant-discovery-failed' };
      ctx.log('  TD-008: tenant discovery unsuccessful — tenant analysis withheld (no generic variant substituted)');
    }
    if (explicitColumn) {
      try {
        plan.discovered.tenant = [
          {
            abs: materializeTenant([explicitColumn], null, process.env.VIBE_CHECK_RULE_DIR),
            kind: 'tenant',
            provenance: 'TD-008 explicit tenant column',
          },
        ];
        plan.discovered.peek = withoutGeneric;
        ctx.log(`  TD-008 tenant scope: ${explicitColumn} (from config)`);
      } catch {
        // Explicit-column materialization failure cannot authorize a
        // DIFFERENT (generic conventional-vocabulary) premise: withhold
        // visibly, keep the failure accounting.
        plan.failed.push({ target: 'TD-008 tenant rule materialization', reason: 'materialization failed — TD-008 tenant analysis withheld (no generic variant substituted)' });
        plan.discovered.peek = withoutGeneric;
        ctx.noteNotVerifiable?.('TD-008', 'Query without tenant scope', guidanceFor('tenant-materialization-failed'));
        ctx.log('  TD-008: tenant rule materialization failed — tenant analysis withheld (no generic variant substituted)');
      }
    } else if (discovery?.descriptor) {
      const descriptor = discovery.descriptor;
      // EVIDENCE AUTHORITY GATE (C02-B): only a descriptor whose tenant
      // semantics are established by EXPLICIT evidence may authorize the
      // tenant-specific rule. The structural parsers (Prisma relation graph /
      // SQL FK graph) produce 'structural-candidate' descriptors — aggregate-
      // root topology alone must not become a tenant-semantic assertion (the
      // Documenso avatarImageId defect). Withholding reuses the established
      // not-verifiable mechanism: the generic TS variant is removed and the
      // gap is disclosed — never a silent conventional-vocabulary fallback
      // (C02-E), never a clean tenant-verification claim (C02-D).
      if (descriptor.premiseAuthority === 'explicit') {
        try {
          plan.discovered.tenant = [
            {
              abs: materializeTenant(descriptor.scopeColumns, descriptor.scopedEntities, process.env.VIBE_CHECK_RULE_DIR),
              kind: 'tenant',
              provenance: `TD-008 explicit tenant descriptor (${descriptor.tenantEntity})`,
            },
          ];
          plan.discovered.peek = withoutGeneric;
          ctx.log(
            `  TD-008 tenant scope: ${descriptor.tenantEntity} → ${descriptor.scopeColumns.join(', ')} (explicit descriptor; scoped ${descriptor.scopedEntities?.length ?? '?'} model(s))`,
          );
        } catch {
          // Explicit-descriptor materialization failure: same MC01 contract —
          // withhold visibly, keep the failure accounting, never substitute.
          plan.failed.push({ target: 'TD-008 tenant rule materialization', reason: 'materialization failed — TD-008 tenant analysis withheld (no generic variant substituted)' });
          plan.discovered.peek = withoutGeneric;
          ctx.noteNotVerifiable?.('TD-008', 'Query without tenant scope', guidanceFor('tenant-materialization-failed'));
          ctx.log('  TD-008: tenant rule materialization failed — tenant analysis withheld (no generic variant substituted)');
        }
      } else {
        // Structural candidate only: tenancy unestablished — withhold the
        // tenant-specific premise visibly (coverage limitation, never clean).
        plan.discovered.peek = withoutGeneric;
        ctx.noteNotVerifiable?.('TD-008', 'Query without tenant scope', guidanceFor('tenant-premise-unestablished', descriptor.tenantEntity));
        ctx.log(
          `  TD-008: structural tenant candidate ${descriptor.tenantEntity} discovered — tenant semantics unestablished; tenant-specific rule withheld`,
        );
      }
    } else {
      const reason = discovery?.notVerifiable ?? 'no-parseable-data-layer';
      plan.discovered.peek = withoutGeneric;
      ctx.noteNotVerifiable?.('TD-008', 'Query without tenant scope', guidanceFor(reason));
      ctx.log(`  TD-008: ${reason} — reported as not statically verifiable`);
    }
  }

  // Targets: requested absolute targets classified by inspection. Missing or
  // uninspectable targets are RECORDED failures, never asserted absent.
  // Deduplicated by normalized absolute path.
  const seenTargets = new Set();
  for (const target of plan.requestedTargets) {
    const normalized = normalize(target);
    if (seenTargets.has(normalized)) {
      plan.deduplicated += 1;
      continue;
    }
    seenTargets.add(normalized);
    const info = inspectTarget(normalized);
    if (info.ok && (info.kind === 'file' || info.kind === 'directory')) {
      plan.submittedTargets.push({ abs: normalized, path: normalized, directory: info.kind === 'directory' });
    } else {
      plan.targetFailures.push({
        target: normalized,
        reason: info.reason ?? 'not inspectable (filesystem inspection unsuccessful)',
      });
    }
  }

  // Config files: union of the discovered families (tenant AFTER the generic
  // peek set it replaces, matching the accepted invocation order), deduped.
  const unique = new Set();
  plan.configFiles = [
    ...plan.discovered.peek,
    ...plan.discovered.tenant,
    ...plan.discovered.hygiene,
    ...plan.discovered.vendored,
  ].filter((file) => {
    if (unique.has(file.abs)) return false;
    unique.add(file.abs);
    return true;
  });
  return plan;
}

/**
 * Real filesystem target inspection (production seam).
 * @param {string} abs
 * @returns {{ ok: boolean; kind?: 'file' | 'directory'; reason?: string }}
 */
function defaultInspectTarget(abs) {
  try {
    const stat = statSync(abs);
    if (stat.isDirectory()) return { ok: true, kind: 'directory' };
    if (stat.isFile()) return { ok: true, kind: 'file' };
    return { ok: false, reason: 'not a regular file or directory — excluded from submission' };
  } catch {
    return { ok: false, reason: 'not inspectable (filesystem inspection unsuccessful)' };
  }
}

/**
 * Bounded disclosure for recorded failures (never asserted absence).
 * @param {string} prefix
 * @param {SemgrepFailureRef[]} failures
 * @returns {string}
 */
function failureNote(prefix, failures) {
  const shown = failures
    .slice(0, 3)
    .map((failure) => `${failure.target} (${failure.reason})`)
    .join('; ');
  const extra = failures.length > 3 ? `; +${failures.length - 3} more` : '';
  return `${failures.length} ${prefix}: ${shown}${extra}`;
}

/** @param {SemgrepFailureRef[]} failures */
const discoveryFailureNote = (failures) => failureNote('rule-discovery/preparation failure(s)', failures);
/** @param {SemgrepFailureRef[]} failures */
const targetFailureNote = (failures) => failureNote('target-inspection failure(s)', failures);

/**
 * Create the Semgrep provider over injectable seams (production uses
 * `runCommandCapture` + real discovery; deterministic fixtures inject
 * scripted runners and discovery steps).
 * @param {{ attemptRunner?: (command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>; available?: () => boolean | Promise<boolean>; planDeps?: Parameters<typeof planSemgrepInvocation>[2] }} [deps]
 * @returns {Provider}
 */
export function createSemgrepProvider(deps = {}) {
  const attemptRunner =
    deps.attemptRunner ??
    /** @type {(command: string, args: string[], opts: { cwd?: string }) => Promise<{ status?: number | null; stdout?: string; stderr?: string; signal?: string | null }>} */ (runCommandCapture);

  /** @type {Provider} */
  const provider = {
    id: 'semgrep',
    name: 'Semgrep',
    available: deps.available ?? (() => commandAvailable('semgrep')),
    applicable: () => true,
    async run(config, ctx) {
      const plan = planSemgrepInvocation(config, ctx, deps.planDeps);
      const knownTeardowns = new Set((await listTeardowns()).map((fact) => fact.id));

      /** @type {{ eligibleFiles: number | null; analyzedFiles: number | null; skippedFiles: number | null; executedRules: number | null }} */
      const nullCounts = { eligibleFiles: null, analyzedFiles: null, skippedFiles: null, executedRules: null };

      /** @returns {string[]} */
      const discoveryNotes = () => {
        /** @type {string[]} */
        const notes = [];
        if (plan.failed.length > 0) notes.push(discoveryFailureNote(plan.failed));
        if (plan.languageFallbacks > 0) {
          notes.push(`semgrep discovery: ${plan.languageFallbacks} language fallback(s) from rule filenames (bounded limitation)`);
        }
        if (plan.deduplicated > 0) {
          notes.push(`semgrep discovery: ${plan.deduplicated} duplicate target(s) deduplicated`);
        }
        return notes;
      };

      // Non-execution decisions (C4-B §4.2) — first applicable. Recorded
      // failures survive on EVERY branch (G02).
      if (plan.configFiles.length === 0) {
        const notes = discoveryNotes();
        if (plan.failed.length > 0) {
          ctx.log('  partially-completed: discovery failed, no usable configurations — the analyzer did not execute');
          return {
            findings: [],
            status: 'partially-completed',
            reason: 'semgrep discovery produced no usable configurations and recorded failures — the analyzer did not execute',
            limitations: notes,
            completeness: 'unknown',
            semanticContext: 'unknown',
            counts: nullCounts,
          };
        }
        ctx.log('  excluded-by-scope: no enabled rules with matching variants — the analyzer did not execute');
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason: 'no enabled rules with matching variants — the analyzer did not execute',
          limitations: notes.length > 0 ? notes : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }
      if (plan.requestedTargets.length === 0) {
        // G02: recorded failures SURVIVE even though the non-execution branch
        // decides the status.
        const notes = discoveryNotes();
        ctx.log('  excluded-by-scope: no requested scan targets — the analyzer did not execute');
        return {
          findings: [],
          status: 'excluded-by-scope',
          reason: 'no requested scan targets — the analyzer did not execute',
          limitations: notes.length > 0 ? notes : undefined,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }
      if (plan.submittedTargets.length === 0) {
        const notes = [...discoveryNotes(), targetFailureNote(plan.targetFailures)];
        ctx.log('  partially-completed: no inspectable targets — the analyzer did not execute');
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'no inspectable scan targets — the analyzer did not execute',
          limitations: notes,
          completeness: 'unknown',
          semanticContext: 'unknown',
          counts: nullCounts,
        };
      }

      // Invocation: arguments derive EXCLUSIVELY from the plan (SG04/R-C4-10a).
      const args = [
        ...plan.configFiles.map((file) => ['--config', file.abs]).flat(),
        '--json',
        // `--no-git-ignore` makes semgrep scan exactly the targeted paths — it
        // neither limits to git-tracked files nor skips gitignored ones. It does
        // NOT guarantee per-file coverage: the invalid-source fixture still
        // appears in the scanned-paths report without findings or surfaced
        // errors (captures C0-5/B), so the reported scanned count never
        // establishes successful per-file analysis.
        '--no-git-ignore',
        ...plan.submittedTargets.map((target) => target.abs),
      ];
      ctx.log(`  ${plan.configFiles.length} rule configuration(s) — scanning ${plan.submittedTargets.length} target(s)`);
      const capture = await attemptRunner('semgrep', args, { cwd: ctx.repoRoot });
      // C1 contract: raw process observations pass through UNCHANGED.
      const outcome = classifyProcessOutcome(capture.status, capture.signal);
      const analysis = analyzeSemgrepOutput(capture.stdout ?? '', ctx.repoRoot, plan, { knownTeardowns });

      // Vendored taint-proven promotion map from the plan's vendored files.
      const vendoredTeardowns = new Map();
      for (const file of plan.discovered.vendored) {
        const teardownId = classifyVendoredFile(file.abs);
        if (teardownId) vendoredTeardowns.set(normalizedIdForFile(file.abs), teardownId);
      }

      // Findings pipeline (C4-B §5.6/§5.9): deliberate policy exclusions are
      // kept separate from attribution failures; restricted entries never
      // enter A3 classification (G2), vendored promotion (G1) or enrichment
      // (G3 — teardownId null).
      /** @type {Finding[]} */
      const findings = [];
      let policyExcluded = 0;
      let retainedRestricted = 0;
      let titlesBounded = 0;
      let fixSummariesBounded = 0;
      for (const item of analysis.admitted) {
        if (isIgnoredDir(item.file) || isVendoredPath(item.file)) {
          policyExcluded += 1;
          continue;
        }
        if (item.classification === 'restricted') {
          findings.push(restrictedToFinding(item));
          retainedRestricted += 1;
          continue;
        }
        let finding = authorizedToFinding(item);
        // F06: representation bounds (REV 4 §5.2 "bounded strings") — applied
        // AFTER classification; disclosed, never silently trimmed (RC-5:
        // the shared `REPRESENTATION_BOUNDS` policy).
        if (finding.title.length > REPRESENTATION_BOUNDS.title) {
          finding.title = finding.title.slice(0, REPRESENTATION_BOUNDS.title);
          titlesBounded += 1;
        }
        if (finding.fixSummary !== null && finding.fixSummary.length > REPRESENTATION_BOUNDS.fixSummary) {
          finding.fixSummary = finding.fixSummary.slice(0, REPRESENTATION_BOUNDS.fixSummary);
          fixSummariesBounded += 1;
        }
        // A3 (existing semantics): TD-016 findings from ANY provider go
        // through the shared secret classifier so they agree on what is a
        // real secret. Deliberate A3 drops are policy exclusions.
        const classified = classifiedSecretFinding(finding, ctx.repoRoot);
        if (classified === null) {
          policyExcluded += 1;
          continue;
        }
        finding = classified;
        // Promote vendored rules that map to a deterministic-defect teardown
        // (SQLi / command injection) from advisory hygiene to scored
        // teardowns. G1: only AUTHORIZED vendored entries qualify.
        if (item.classification === 'vendored') {
          const teardownId = vendoredTeardowns.get(finding.source.ruleId);
          if (teardownId) {
            finding.kind = 'teardown';
            finding.teardownId = teardownId;
            finding.advisory = false;
          }
        }
        // S3D-A-F01/A07 (VENDORED_FIX_SUMMARIES): the qualified vendored
        // taint rule only — applied AFTER promotion and BEFORE catalog
        // enrichment so provider-authored text wins (REG-019 precedence).
        const ruleIdentity = finding.source.ruleId;
        const vendoredSummary = ruleIdentity !== null ? vendoredFixSummaryForRule(ruleIdentity) : null;
        if (vendoredSummary !== null && finding.teardownId === 'TD-033') {
          finding.fixSummary = vendoredSummary;
        }
        findings.push(finding);
      }
      await enrichTeardowns(findings);

      // Dual-stream accounting (C4-B §5.6, H01): per-index assignment, never
      // arithmetic-only. retained = authorized + restrictedUnsupported;
      // attributed = retained + policyExcluded.
      const attributed = analysis.admitted.length;
      const retained = attributed - policyExcluded;
      const partitions = reconcileSemgrepPartitions({
        resultsEntries: analysis.resultsEntries,
        attributed,
        unattributable: analysis.unattributable,
        malformed: analysis.malformed,
        retained,
        policyExcluded,
        errorsEntries: analysis.errorsEntries,
        tooling: analysis.tooling,
        unsupportedTooling: analysis.unsupportedTooling,
        malformedErrors: analysis.malformedErrors,
      });

      // C1/C4-B status precedence (§5.7) — first applicable.
      /** @type {string[]} */
      const blockers = [];
      if (plan.failed.length > 0) {
        // Row 5: recorded discovery/preparation/materialization failures are
        // blockers BEFORE and AFTER invocation.
        blockers.push(discoveryFailureNote(plan.failed));
      }
      if (plan.targetFailures.length > 0) {
        blockers.push(targetFailureNote(plan.targetFailures));
      }
      const compatible =
        outcome.conclusion === 'zero-exit' ||
        (outcome.conclusion === 'non-zero-exit' && (outcome.status === 2 || outcome.status === 7));
      if (!compatible) {
        // Row 6: process outcome outside the captured contract.
        blockers.push(`semgrep invocation outcome: ${outcome.reason}`);
      } else if (outcome.status === 2) {
        // Row 7: exit 2 REGARDLESS of errors content — never completed.
        blockers.push('semgrep exited 2 (rule configuration failure) — valid findings retained');
      } else if (outcome.status === 7) {
        // Row 8: exit 7 REGARDLESS of errors content — never completed.
        blockers.push('semgrep exited 7 (configuration missing) — valid findings retained');
      }
      if (analysis.output !== 'object') {
        blockers.push(`semgrep produced no usable JSON payload (${analysis.reason}) — analysis extent unestablished`);
      }
      if (analysis.resultsState !== 'valid-array') {
        // Row 9: results container missing/malformed — independent blocker.
        blockers.push(`semgrep results container ${analysis.resultsState} — the result population is unestablishable`);
      }
      if (analysis.errorsState !== 'valid-array') {
        // Row 10: errors container missing/malformed — independent blocker.
        blockers.push(`semgrep errors container ${analysis.errorsState} — the tooling population is unestablishable`);
      }
      // Row 11: tooling / malformed / unsupported / restricted / unattributable.
      if (analysis.tooling > 0 || analysis.unsupportedTooling > 0) {
        blockers.push(toolingDisclosure(analysis, retained));
      }
      if (analysis.malformed > 0) {
        blockers.push(`semgrep ${analysis.malformed} malformed result entrie(s) — excluded, never findings`);
      }
      if (analysis.malformedErrors > 0) {
        blockers.push(`semgrep ${analysis.malformedErrors} malformed tooling entrie(s) — excluded`);
      }
      if (retainedRestricted > 0) {
        blockers.push(`semgrep ${retainedRestricted} result entrie(s) with unsupported rule metadata — reported without teardown authority`);
      }
      if (analysis.unattributable > 0) {
        blockers.push(`semgrep ${analysis.unattributable} result entrie(s) could not be attributed to a submitted target — excluded`);
      }

      // Completeness (§5.6, H02): partial NEVER overwritten by unknown;
      // restrictedUnsupported > 0 establishes partial.
      /** @type {'complete' | 'partial' | 'truncated' | 'unknown'} */
      let completeness = 'unknown';
      if (plan.failed.length > 0 || plan.targetFailures.length > 0) {
        completeness = 'partial';
      } else if (analysis.output === 'object' && analysis.resultsState === 'valid-array' && analysis.errorsState === 'valid-array') {
        if (analysis.errorsEntries > 0 || analysis.malformed > 0 || analysis.unsupportedTooling > 0 || retainedRestricted > 0) {
          completeness = 'partial';
        }
      }

      /** @type {string[]} */
      const limitations = [];
      if (analysis.output === 'object' && analysis.resultsState === 'valid-array' && analysis.errorsState === 'valid-array') {
        if (analysis.tooling > 0 || analysis.unsupportedTooling > 0) {
          limitations.push(toolingDisclosure(analysis, retained));
        }
        if (analysis.malformed > 0) limitations.push(`semgrep ${analysis.malformed} malformed result entrie(s) — excluded, never findings`);
        if (analysis.malformedErrors > 0) limitations.push(`semgrep ${analysis.malformedErrors} malformed tooling entrie(s) — excluded`);
        if (retainedRestricted > 0) {
          limitations.push(`semgrep ${retainedRestricted} result entrie(s) with unsupported rule metadata — reported without teardown authority`);
        }
        if (analysis.unattributable > 0) {
          limitations.push(`semgrep ${analysis.unattributable} result entrie(s) could not be attributed to a submitted target — excluded`);
        }
        if (policyExcluded > 0) {
          limitations.push(`semgrep ${policyExcluded} attributed result entrie(s) excluded by deliberate policy (ignored dirs, vendored paths, A3 secret classification)`);
        }
        if (titlesBounded > 0) {
          limitations.push(`semgrep ${titlesBounded} finding title(s) bounded to ${REPRESENTATION_BOUNDS.title} chars for safe representation`);
        }
        if (fixSummariesBounded > 0) {
          limitations.push(`semgrep ${fixSummariesBounded} fix summary(ies) bounded to ${REPRESENTATION_BOUNDS.fixSummary} chars for safe representation`);
        }
        if (analysis.scannedPaths !== null) {
          limitations.push(`semgrep reported ${analysis.scannedPaths} scanned path(s) — this does not establish successful per-file analysis`);
        }
      }
      if (plan.languageFallbacks > 0) {
        limitations.push(`semgrep discovery: ${plan.languageFallbacks} language fallback(s) from rule filenames (bounded limitation)`);
      }
      if (plan.deduplicated > 0) {
        limitations.push(`semgrep discovery: ${plan.deduplicated} duplicate target(s) deduplicated`);
      }
      limitations.push(
        `semgrep submitted ${plan.configFiles.length} rule configuration file(s) (${plan.discovered.peek.length} teardown, ${plan.discovered.hygiene.length} hygiene, ${plan.discovered.vendored.length} vendored, ${plan.discovered.tenant.length} tenant) — configuration files do not establish executed-rule counts`,
      );
      limitations.push('semgrep check_ids are invocation-context-dependent — normalization is the bounded ".rules." marker heuristic');
      if (!partitions.reconciled) {
        limitations.push('semgrep accounting: population partitions did not reconcile — internal accounting inconsistency');
      }
      const launcher = resolveBinary('semgrep');
      if (launcher.path === null) limitations.push('semgrep identity: launcher not resolved');
      if (analysis.declaredVersion === null) limitations.push('semgrep identity: version declaration unavailable');

      return {
        findings,
        status: blockers.length > 0 ? 'partially-completed' : undefined,
        // Blocker disclosures are the primary limitations for non-completed
        // outcomes; informational notes follow. Exact-duplicate strings are
        // collapsed — every distinct limitation is preserved.
        limitations: [...new Set([...blockers, ...limitations])],
        counts: {
          // No per-file completion records exist under the flat results/paths
          // contract — eligibility, analyzed, skipped and executed-rule
          // populations stay null (never invented).
          eligibleFiles: null,
          analyzedFiles: null,
          skippedFiles: null,
          executedRules: null,
        },
        completeness,
        semanticContext: 'unknown',
        effectiveIdentity: {
          binary: launcher.path,
          version: analysis.declaredVersion,
          provenance: /** @type {'path' | 'project-local' | 'declared' | 'unknown'} */ (
            launcher.path && analysis.declaredVersion ? 'declared' : 'unknown'
          ),
        },
      };
    },
  };
  return provider;
}

/** The registry instance (production runners). */
export const semgrepProvider = createSemgrepProvider();

/**
 * TD-016 findings from ANY provider go through the same secret classifier
 * (gitleaks, trivy, and now semgrep) so they agree on what is a real secret:
 * placeholder examples, `changeme`, alphabet constants and public-by-design
 * keys are skipped, never reported — the engine's own detector docs contain
 * `sk_test_placeholder` examples that would otherwise score against itself.
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {boolean} true when the finding is a classified non-secret.
 */
export function isClassifiedSecret(finding, repoRoot) {
  if (finding.teardownId !== 'TD-016' || finding.line == null) return false;
  const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
  const classification = classifySecretValue(readLine(abs, finding.line), abs);
  return classification === 'public-by-design' || classification === 'inert';
}

/**
 * A3 classification for semgrep TD-016 matches: public-by-design / inert
 * shapes are dropped; synthetic shapes become informational advisories with a
 * recorded rationale; everything else passes through untouched.
 * @param {Finding} finding
 * @param {string} repoRoot
 * @returns {Finding | null}
 */
function classifiedSecretFinding(finding, repoRoot) {
  if (finding.teardownId !== 'TD-016' || finding.line == null) return finding;
  const abs = isAbsolute(finding.file) ? finding.file : join(repoRoot, finding.file);
  const classification = classifySecretValue(readLine(abs, finding.line), abs);
  if (classification === 'public-by-design' || classification === 'inert') return null;
  if (classification === 'synthetic') {
    finding.advisory = true;
    finding.assessment = {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'unknown',
      rationale: 'Deterministic synthetic credential shape (A3 secret classification) — reported, not scored.',
    };
  }
  return finding;
}

/**
 * Analyze one `semgrep --json` output population — the SINGLE authoritative
 * parse for both the results stream and the errors stream (SG10).
 *
 * `plan === null` selects the LEGACY parse contract (permissive attribution +
 * legacy relational admission) used ONLY by `parseSemgrepJson`; the production
 * provider always passes the authoritative plan.
 * @param {string} stdout
 * @param {string} repoRoot — normalized absolute repository root.
 * @param {SemgrepInvocationPlan | null} plan
 * @param {{ knownTeardowns?: Set<string>; legacyAdmission?: boolean }} [options]
 * @returns {SemgrepAnalysis}
 */
export function analyzeSemgrepOutput(stdout, repoRoot, plan, options = {}) {
  const knownTeardowns = options.knownTeardowns ?? new Set();
  const legacyAdmission = options.legacyAdmission === true;

  /** @type {SemgrepAnalysis} */
  const analysis = {
    output: 'absent',
    reason: null,
    resultsState: 'missing',
    errorsState: 'missing',
    resultsEntries: 0,
    malformed: 0,
    unattributable: 0,
    admitted: [],
    errorsEntries: 0,
    tooling: 0,
    unsupportedTooling: 0,
    malformedErrors: 0,
    toolingTypes: [],
    scannedPaths: null,
    declaredVersion: null,
  };

  const text = String(stdout ?? '').trim();
  if (!text) {
    analysis.output = 'absent';
    analysis.reason = 'semgrep produced no output';
    return analysis;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    analysis.output = 'not-json';
    analysis.reason = 'semgrep output is not JSON';
    return analysis;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    analysis.output = 'non-object';
    analysis.reason = 'semgrep output is not a JSON object';
    return analysis;
  }
  analysis.output = 'object';
  const doc = /** @type {Record<string, unknown>} */ (parsed);

  // Declared version (bounded token; never executed identity — A05).
  if (typeof doc.version === 'string' && doc.version.length <= VERSION_OUTPUT_MAX && VERSION_RE.test(doc.version)) {
    analysis.declaredVersion = doc.version;
  }

  // Scanned-paths count (bounded limitation, never analyzed-file coverage).
  const pathsDoc =
    doc.paths !== null && typeof doc.paths === 'object' && !Array.isArray(doc.paths)
      ? /** @type {Record<string, unknown>} */ (doc.paths)
      : {};
  analysis.scannedPaths = Array.isArray(pathsDoc.scanned) ? pathsDoc.scanned.length : null;

  // ---- Results stream ----
  const rawResults = doc.results;
  if (rawResults === undefined) {
    analysis.resultsState = 'missing';
  } else if (!Array.isArray(rawResults)) {
    analysis.resultsState = 'non-array';
  } else {
    analysis.resultsState = 'valid-array';
    const root = normalize(repoRoot);
    const rootBoundary = root.endsWith(sep) ? root : root + sep;
    for (const entry of rawResults) {
      analysis.resultsEntries += 1;
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        analysis.malformed += 1;
        continue;
      }
      const d = /** @type {Record<string, unknown>} */ (entry);
      // Structural admission FIRST (C4-B §5.2): incorrect types / missing
      // required fields → malformed (never findings, never echoed).
      if (typeof d.check_id !== 'string' || !ID_TOKEN_RE.test(d.check_id)) {
        analysis.malformed += 1;
        continue;
      }
      if (typeof d.path !== 'string' || d.path.length === 0) {
        analysis.malformed += 1;
        continue;
      }
      const startRaw = d.start;
      const startOk = startRaw !== null && typeof startRaw === 'object' && !Array.isArray(startRaw);
      const start = startOk ? /** @type {Record<string, unknown>} */ (startRaw) : {};
      const lineRaw = startOk ? start.line : undefined;
      const colRaw = startOk ? start.col : undefined;
      const coordsOk =
        typeof lineRaw === 'number' &&
        Number.isSafeInteger(lineRaw) &&
        lineRaw > 0 &&
        typeof colRaw === 'number' &&
        Number.isSafeInteger(colRaw) &&
        colRaw > 0;
      if (!coordsOk) {
        // No coordinate fabrication — partial/absent coordinates are malformed.
        analysis.malformed += 1;
        continue;
      }
      const extraRaw = d.extra;
      const extraOk = extraRaw !== null && typeof extraRaw === 'object' && !Array.isArray(extraRaw);
      const extra = extraOk ? /** @type {Record<string, unknown>} */ (extraRaw) : {};
      if (!extraOk || typeof extra.message !== 'string') {
        analysis.malformed += 1;
        continue;
      }

      // Attribution (C4-B §5.5). Legacy = permissive containment (historical
      // behavior); production = normalized lexical containment +
      // directory-aware submitted-scope membership.
      const reported = d.path;
      /** @type {string | null} */
      let file = null;
      if (plan === null) {
        // Legacy parse contract (fixture compatibility): relative/outside
        // paths are kept as-is — attribution without submission membership.
        file = reported.startsWith(repoRoot)
          ? reported.slice(repoRoot.length).replace(/^[/\\]+/, '')
          : reported;
      } else if (isAbsolute(reported)) {
        const normalized = normalize(reported);
        const contained = normalized !== root && normalized.startsWith(rootBoundary);
        if (contained) {
          for (const target of plan.submittedTargets) {
            let inScope = false;
            if (target.directory) {
              const boundary = target.path.endsWith(sep) ? target.path : target.path + sep;
              inScope = normalized.startsWith(boundary);
            } else {
              inScope = normalized === target.path;
            }
            if (inScope) {
              file = relative(root, normalized).replace(/^[/\\]+/, '');
              break;
            }
          }
        }
      }
      if (file === null) {
        analysis.unattributable += 1;
        continue;
      }

      const checkId = normalizeCheckId(d.check_id);
      const classified = classifyEntry(extra.metadata, extra, checkId, knownTeardowns, legacyAdmission);
      analysis.admitted.push({
        file,
        line: /** @type {number} */ (lineRaw),
        column: /** @type {number} */ (colRaw),
        checkId,
        ...classified,
        message: extra.message,
      });
    }
  }

  // ---- Errors stream (never enters the results partition) ----
  const rawErrors = doc.errors;
  if (rawErrors === undefined) {
    analysis.errorsState = 'missing';
  } else if (!Array.isArray(rawErrors)) {
    analysis.errorsState = 'non-array';
  } else {
    analysis.errorsState = 'valid-array';
    /** @type {Map<string, number>} */
    const typeCounts = new Map();
    for (const entry of rawErrors) {
      analysis.errorsEntries += 1;
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        analysis.malformedErrors += 1;
        continue;
      }
      const e = /** @type {Record<string, unknown>} */ (entry);
      if (typeof e.type !== 'string' || e.type.length === 0) {
        analysis.malformedErrors += 1;
        continue;
      }
      if (e.code !== undefined && !(typeof e.code === 'number' && Number.isSafeInteger(e.code) && e.code >= 0)) {
        analysis.malformedErrors += 1;
        continue;
      }
      if (e.level !== undefined && typeof e.level !== 'string') {
        analysis.malformedErrors += 1;
        continue;
      }
      if (e.rule_id !== undefined && !(typeof e.rule_id === 'string' && ID_TOKEN_RE.test(e.rule_id))) {
        analysis.malformedErrors += 1;
        continue;
      }
      // Tooling content is NEVER persisted (G04): only the bounded type token
      // from the observed whitelist may be disclosed.
      if (OBSERVED_TOOLING_TYPES.has(e.type)) {
        analysis.tooling += 1;
        typeCounts.set(e.type, (typeCounts.get(e.type) ?? 0) + 1);
      } else {
        analysis.unsupportedTooling += 1;
      }
    }
    analysis.toolingTypes = [...typeCounts.entries()].map(([type, count]) => ({ type, count }));
  }

  return analysis;
}

/**
 * Relational admission (C4-B §5.2) — mutually exclusive populations assigned
 * ONCE at admission. Legacy mode preserves the historical mapping verbatim.
 * @param {unknown} metadataRaw
 * @param {Record<string, unknown>} extra
 * @param {string} checkId
 * @param {ReadonlySet<string>} knownTeardowns
 * @param {boolean} legacy
 * @returns {{ classification: 'teardown' | 'hygiene' | 'vendored' | 'restricted'; severity: Severity; severityFallback: boolean; pillar: Pillar; teardownId: string | null; ruleId: string; title: string | null; fixSummary: string | null; advisory: boolean }}
 */
function classifyEntry(metadataRaw, extra, checkId, knownTeardowns, legacy) {
  // F01/F02: the RAW metadata state decides the family. `peek` ABSENT → the
  // external/vendored family. `peek` (or metadata itself) PRESENT but not an
  // object → restricted-unsupported (wrong field type — NEVER the vendored
  // family, which carries the promotion path).
  const metadataIsObject =
    metadataRaw !== null && metadataRaw !== undefined && typeof metadataRaw === 'object' && !Array.isArray(metadataRaw);
  // F01/F02 (micro-closure): only ABSENT metadata (`undefined`) receives the
  // absent interpretation. Explicit `null` (and any other present-but-invalid
  // shape) is present-but-invalid → restricted, never the vendored family.
  const metadataPresentInvalid = metadataRaw !== undefined && !metadataIsObject;
  const metadata = metadataIsObject ? /** @type {Record<string, unknown>} */ (metadataRaw) : {};
  const peekPresent = metadataIsObject && 'peek' in metadata;
  const peekRaw = peekPresent ? metadata.peek : undefined;
  const hasPeek = peekPresent && peekRaw !== null && typeof peekRaw === 'object' && !Array.isArray(peekRaw);
  const peek = hasPeek ? /** @type {Record<string, unknown>} */ (peekRaw) : {};
  const extSeverity =
    typeof extra.severity === 'string' && SEMGREP_SEVERITY[extra.severity] !== undefined
      ? SEMGREP_SEVERITY[extra.severity]
      : null;

  if (legacy) {
    // Legacy relational mapping (verbatim historical behavior).
    const teardownId = hasPeek && typeof peek.teardownId === 'string' ? peek.teardownId : null;
    const hygiene = hasPeek ? peek.hygiene === true : true;
    const severity = /** @type {Severity} */ ((hasPeek ? peek.severity : undefined) ?? extSeverity ?? 'low');
    const pillar = /** @type {Pillar} */ (hasPeek ? (typeof peek.pillar === 'string' ? peek.pillar : 'qa') : 'security');
    const ruleId = hygiene ? String(peek.ruleId ?? checkId) : checkId;
    return {
      classification: hygiene ? 'hygiene' : 'teardown',
      severity,
      severityFallback: false,
      pillar,
      teardownId: hygiene ? null : teardownId,
      ruleId,
      title: typeof peek.title === 'string' ? peek.title : String(extra.message ?? checkId),
      fixSummary: typeof peek.fixSummary === 'string' ? peek.fixSummary : null,
      advisory: hasPeek ? peek.advisory === true : true,
    };
  }

  // Production relational admission (§5.2).
  const peekTeardownId =
    hasPeek && typeof peek.teardownId === 'string' && peek.teardownId.length > 0 ? peek.teardownId : null;
  const hygieneFlag = hasPeek && peek.hygiene === true;
  const ruleIdOk =
    hasPeek && typeof peek.ruleId === 'string' && ID_TOKEN_RE.test(peek.ruleId) ? peek.ruleId : null;
  const pillarOk = hasPeek && typeof peek.pillar === 'string' && PILLAR_DOMAIN.has(/** @type {Pillar} */ (peek.pillar));
  const severityOk =
    hasPeek && typeof peek.severity === 'string' && SEVERITY_DOMAIN.has(/** @type {Severity} */ (peek.severity));
  const shapesOk =
    (!('advisory' in peek) || typeof peek.advisory === 'boolean') &&
    (!('title' in peek) || typeof peek.title === 'string') &&
    (!('fixSummary' in peek) || typeof peek.fixSummary === 'string');

  // External/vendored family: the `peek` key is ABSENT (F01/F02). Present-but-
  // invalid peek/metadata is NEVER this family (it carries the promotion path).
  if (!peekPresent && !metadataPresentInvalid) {
    return {
      classification: 'vendored',
      severity: extSeverity ?? 'low',
      severityFallback: extSeverity === null,
      pillar: 'security',
      teardownId: null,
      ruleId: checkId,
      title: null,
      fixSummary: null,
      advisory: true,
    };
  }
  // Custom hygiene family.
  if (hygieneFlag && ruleIdOk !== null && peekTeardownId === null && pillarOk && severityOk && shapesOk) {
    return {
      classification: 'hygiene',
      severity: /** @type {Severity} */ (peek.severity),
      severityFallback: false,
      pillar: /** @type {Pillar} */ (peek.pillar),
      teardownId: null,
      ruleId: ruleIdOk,
      title: typeof peek.title === 'string' ? peek.title : null,
      fixSummary: typeof peek.fixSummary === 'string' ? peek.fixSummary : null,
      advisory: peek.advisory === true,
    };
  }
  // Custom teardown family — catalog membership verified at admission (F1/F2).
  if (!hygieneFlag && peekTeardownId !== null && knownTeardowns.has(peekTeardownId) && pillarOk && severityOk && shapesOk) {
    return {
      classification: 'teardown',
      severity: /** @type {Severity} */ (peek.severity),
      severityFallback: false,
      pillar: /** @type {Pillar} */ (peek.pillar),
      teardownId: peekTeardownId,
      ruleId: checkId,
      title: typeof peek.title === 'string' ? peek.title : null,
      fixSummary: typeof peek.fixSummary === 'string' ? peek.fixSummary : null,
      advisory: peek.advisory === true,
    };
  }
  // peek (or metadata itself) present but outside the supported relational
  // families — contradictions, unknown teardown ids, out-of-domain values,
  // wrong field types (incl. non-object peek/metadata) → restricted
  // (C4-B §5.9; F01/F02).
  return {
    classification: 'restricted',
    severity: extSeverity ?? 'low',
    severityFallback: extSeverity === null,
    pillar: 'security',
    teardownId: null,
    ruleId: checkId,
    title: null,
    fixSummary: null,
    advisory: true,
  };
}

/**
 * Build a finding from one admitted AUTHORIZED entry (mapping preserved from
 * the historical `toFinding`; the rule-authored message is persisted bounded
 * to the shared `REPRESENTATION_BOUNDS.message` — RC-5; source excerpts and
 * metavars are never persisted).
 * @param {SemgrepAdmittedItem} item
 * @returns {Finding}
 */
function authorizedToFinding(item) {
  const kind = item.classification === 'teardown' ? 'teardown' : 'hygiene';
  const title =
    item.title ?? (item.message !== null && item.message.length > 0 ? item.message : item.checkId);
  return {
    id: `${kind === 'teardown' && item.teardownId ? item.teardownId : item.ruleId}:${item.file}:${item.line}:${item.column}`,
    kind,
    file: item.file,
    line: item.line,
    column: item.column,
    severity: item.severity,
    pillar: item.pillar,
    teardownId: kind === 'teardown' ? item.teardownId : null,
    title,
    message:
      item.message !== null && item.message.length > REPRESENTATION_BOUNDS.message
        ? item.message.slice(0, REPRESENTATION_BOUNDS.message)
        : item.message,
    fixSummary: item.fixSummary,
    source: { provider: 'semgrep', ruleId: item.ruleId },
    dependency: null,
    advisory: item.advisory,
  };
}

/**
 * Restricted-unsupported canonical representation (C4-B §5.9): advisory, no
 * teardown authority, pre-attached informational/none assessment, engine
 * wording only — no tool/rule prose, no metadata values. Immutable downstream
 * (guards G1–G5 keep it out of promotion, A3, enrichment, scoring and
 * remediation).
 * @param {SemgrepAdmittedItem} item
 * @returns {Finding}
 */
function restrictedToFinding(item) {
  return {
    id: `semgrep-restricted:${item.ruleId}:${item.file}:${item.line}:${item.column}`,
    kind: 'hygiene',
    file: item.file,
    line: item.line,
    column: item.column,
    severity: item.severity, // mapped analyzer severity, or engine-assigned 'low' fallback
    pillar: 'security',
    teardownId: null,
    title: 'Unsupported Semgrep rule metadata — reported without teardown authority',
    message: null,
    fixSummary: null,
    source: { provider: 'semgrep', ruleId: item.ruleId },
    dependency: null,
    advisory: true,
    assessment: {
      disposition: 'informational',
      mode: 'none',
      confidence: 'high',
      artifactRole: 'unknown',
      rationale:
        'Unsupported Semgrep rule metadata — the engine could not establish teardown or quality-rule authority for this observation. Reported without scoring eligibility and without fix authority. Severity is engine-assigned when the analyzer severity is not established.',
      evidence: {
        origin: 'unknown',
        proposition: 'unrecognized-metadata',
        trustBoundary: 'unknown',
        limitations: ['Unrecognized rule-metadata semantics; no teardown, quality-rule or fix authority is granted.'],
      },
      confirmation: 'observation',
    },
  };
}

/**
 * Legacy finding mapping (historical `toFinding` output shape).
 * @param {SemgrepAdmittedItem} item
 * @returns {Finding}
 */
function legacyToFinding(item) {
  const kind = item.classification === 'teardown' ? 'teardown' : 'hygiene';
  const title =
    item.title ?? (item.message !== null && item.message.length > 0 ? item.message : item.checkId);
  return {
    id: `${kind === 'teardown' && item.teardownId ? item.teardownId : item.ruleId}:${item.file}:${item.line}:${item.column}`,
    kind,
    file: item.file,
    line: item.line,
    column: item.column,
    severity: item.severity,
    pillar: item.pillar,
    teardownId: kind === 'teardown' ? item.teardownId : null,
    title,
    message:
      item.message !== null && item.message.length > REPRESENTATION_BOUNDS.message
        ? item.message.slice(0, REPRESENTATION_BOUNDS.message)
        : item.message,
    fixSummary: item.fixSummary,
    source: { provider: 'semgrep', ruleId: item.ruleId },
    dependency: null,
    advisory: item.advisory,
  };
}

/**
 * Fixed neutral tooling wording (C4-B §5.3 / G04): no message prefixes, no
 * stderr, no source excerpts, no metavars, no unvalidated metadata values.
 * The retention clause appears ONLY when the retained population is nonempty.
 * @param {SemgrepAnalysis} analysis
 * @param {number} retainedCount
 * @returns {string}
 */
function toolingDisclosure(analysis, retainedCount) {
  const n = analysis.tooling + analysis.unsupportedTooling;
  const qualifiers = analysis.toolingTypes.map(
    (entry) => `the analyzer labeled ${entry.count} entrie(s) as '${entry.type}'`,
  );
  const base = `semgrep reported ${n} tooling diagnostic entrie(s) — diagnostic content is not persisted${
    qualifiers.length > 0 ? `; ${qualifiers.join('; ')}` : ''
  }`;
  return retainedCount > 0 ? `${base}. ${retainedCount} valid finding(s) were retained` : base;
}

/**
 * Dual-stream accounting reconciliation (C4-B §5.6 / H01) — actual accepted
 * C1 predicate signatures, object arguments, shared predicates UNMODIFIED.
 * Results admission puts unattributable INSIDE validApplication; results
 * retention partitions the admitted valid-application population (excluded =
 * policyExcluded + unattributable); errors admission puts unsupported tooling
 * in the tooling component; errors retention is trivially satisfied (the
 * errors stream has no valid-application population — malformedErrors was
 * already excluded at admission).
 * @param {{ resultsEntries: number; attributed: number; unattributable: number; malformed: number; retained: number; policyExcluded: number; errorsEntries: number; tooling: number; unsupportedTooling: number; malformedErrors: number }} populations
 * @returns {{ resultsAdmission: boolean; resultsRetention: boolean; errorsAdmission: boolean; errorsRetention: boolean; reconciled: boolean }}
 */
export function reconcileSemgrepPartitions(populations) {
  const {
    resultsEntries,
    attributed,
    unattributable,
    malformed,
    retained,
    policyExcluded,
    errorsEntries,
    tooling,
    unsupportedTooling,
    malformedErrors,
  } = populations;
  const resultsAdmission = admissionPartitionReconciled({
    raw: resultsEntries,
    validApplication: attributed + unattributable,
    tooling: 0,
    malformed,
  });
  const resultsRetention = retainedExcludedPartitionReconciled({
    validApplication: attributed + unattributable,
    retained,
    excluded: policyExcluded + unattributable,
  });
  const errorsAdmission = admissionPartitionReconciled({
    raw: errorsEntries,
    validApplication: 0,
    tooling: tooling + unsupportedTooling,
    malformed: malformedErrors,
  });
  const errorsRetention = retainedExcludedPartitionReconciled({
    validApplication: 0,
    retained: 0,
    excluded: 0,
  });
  return {
    resultsAdmission,
    resultsRetention,
    errorsAdmission,
    errorsRetention,
    reconciled: resultsAdmission && resultsRetention && errorsAdmission && errorsRetention,
  };
}

/**
 * Legacy parse contract (fixture compatibility — admitted ATTRIBUTED
 * application findings only, attribution without submission membership).
 * Implemented as a thin wrapper over `analyzeSemgrepOutput` (C4-B §8.3).
 * @param {string} stdout
 * @param {string} repoRoot
 * @returns {Finding[]}
 */
export function parseSemgrepJson(stdout, repoRoot) {
  const analysis = analyzeSemgrepOutput(stdout, repoRoot, null, { legacyAdmission: true });
  return analysis.admitted.map((item) => legacyToFinding(item));
}
