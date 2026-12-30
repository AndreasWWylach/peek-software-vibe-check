// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview CI provider — LastMile "Hardener" framework.
 *
 * Three deterministic, offline facts about the repo's CI pipeline (read from
 * the CI config files themselves, never executing anything):
 *
 *   1. **No CI pipeline** — no CI config file is committed.
 *   2. **No recognized test invocation** — a pipeline exists but no recognized
 *      test command appears in the inspected configuration.
 *   3. **No coverage reference** — a test invocation is configured, but no
 *      coverage tool is referenced.
 *
 * These are process signals (not code defects), so they are **advisories**
 * (reported, not scored) — same rationale as committed config secrets.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { recognizeProjectTestWrapper } from './tests.mjs';

/** @typedef {import('../types.mjs').Provider} Provider */
/** @typedef {import('../types.mjs').RunContext} RunContext */
/** @typedef {import('../types.mjs').Finding} Finding */

/** CI config paths relative to the repo root (files or dirs to glob). */
const CI_LOCATIONS = [
  '.github/workflows', // dir — glob *.yml / *.yaml
  '.gitlab-ci.yml',
  '.circleci/config.yml',
  '.buildkite/pipeline.yml',
  'Jenkinsfile',
  'bitbucket-pipelines.yml',
  'azure-pipelines.yml',
  '.travis.yml',
];

/** A test-runner invocation anywhere in a CI config. */
const TEST_CMD_RE =
  /\b(npm (test|run test|run ci:test)|yarn test|pnpm test|bun test|pytest|python -m pytest|manage\.py\s+test|go test|cargo test|phpunit|composer test|composer run test|jest|vitest|mvn (test|verify)|gradle test|rspec|bundle exec rspec|make test|dotnet test)\b/i;

/** A coverage tool / flag reference in a CI config. */
const COVERAGE_RE = /codecov|coveralls|--cov\b|--coverage\b|coverage\.run|pytest-cov|nyc\b|\bc8\b|lcov|gcov|jest --coverage|\bcargo tarpaulin\b/i;

/** @type {Provider} */
export const ciProvider = {
  id: 'ci',
  name: 'CI pipeline',
  available: () => Promise.resolve(true),
  applicable: () => true,
  async run(_config, ctx) {
    /** @type {string[]} */
    const discoveryFailures = [];
    const ciFiles = findCiFiles(ctx.repoRoot, discoveryFailures);
    if (ciFiles.length === 0) {
      ctx.log('  no CI pipeline detected');
      if (discoveryFailures.length > 0) {
        // I3-F01 (C7-INV-01): no CI configuration was enumerated and
        // discovery could not be completed — nothing was inspected, so the
        // established no-usable-evidence non-success ('failed') applies;
        // the pipeline-absence conclusion is withheld without claiming an
        // observation basis.
        return {
          findings: [],
          status: 'failed',
          reason: 'CI discovery incomplete — pipeline absence not established; no CI configuration enumerated (no observation basis)',
          limitations: discoveryFailures.map((f) => `${f} could not be listed — its pipeline files were not inspected`),
          counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
        };
      }
      // C6-F04: absence is established under the supported discovery contract
      // (the fixed CI_LOCATIONS set) — the no-CI finding is preserved.
      return {
        findings: [noCiFinding(ctx)],
        counts: { eligibleFiles: 0, analyzedFiles: 0, skippedFiles: 0 },
      };
    }
    ctx.log(`  ${ciFiles.length} CI file(s)`);
    /** @type {string[]} */
    const contents = [];
    /** @type {string[]} */
    const unreadable = [];
    // I3-03: a partially listable discovery is disclosed with the same
    // semantics as an unreadable configuration file — absence propositions
    // are withheld while any location was not inspected.
    for (const failure of discoveryFailures) {
      unreadable.push(`<location> ${failure}`);
    }
    for (const file of ciFiles) {
      try {
        contents.push(readFileSync(join(ctx.repoRoot, file), 'utf8'));
      } catch {
        unreadable.push(file);
      }
    }
    const all = contents.join('\n');
    const counts = { eligibleFiles: ciFiles.length, analyzedFiles: contents.length, skippedFiles: unreadable.length };
    // I3-02: when no direct runner invocation appears in the readable
    // configuration, a recognized project-local test wrapper may establish a
    // CONFIGURED invocation (a referenced repo script carrying a test-runner
    // reference — static evidence; never executed).
    const testCmdFound = TEST_CMD_RE.test(all);
    const wrapper = testCmdFound ? null : recognizeProjectTestWrapper(ctx.repoRoot, all);
    const wrapperLimitation = wrapper
      ? [`project-local test wrapper recognized (${wrapper.wrapper}) — a configured test invocation is established by the referenced script; its EXECUTION and BEHAVIOR remain unestablished`]
      : [];

    // C6-F04: an unreadable CI configuration is never evidence that the
    // pipeline contains no test or coverage command.
    if (unreadable.length > 0) {
      const detail = `${unreadable.length} CI configuration file(s) could not be read (${unreadable.join(', ')}) — their test/coverage commands were not inspected`;
      if (contents.length === 0) {
        // No usable evidence at all — the inspection failed; no absence
        // proposition may be derived from unreadable content.
        ctx.log(`  ${detail}`);
        return { findings: [], status: 'failed', reason: 'CI configuration could not be read — no usable evidence', limitations: [detail], counts };
      }
      const limitations = [detail];
      if (!testCmdFound && !wrapper) {
        // Test-command absence is NOT established while some configs are
        // unreadable — suppress the unsupported absence proposition.
        ctx.log('  tests may run in unreadable config — absence not established');
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'incomplete CI inspection — test-command absence not established while configuration is unreadable',
          limitations,
          counts,
        };
      }
      if (!COVERAGE_RE.test(all)) {
        ctx.log('  coverage may be configured in unreadable config — absence not established');
        return {
          findings: [],
          status: 'partially-completed',
          reason: 'incomplete CI inspection — coverage absence not established while configuration is unreadable',
          limitations: [...limitations, ...wrapperLimitation],
          counts,
        };
      }
      // Readable configs carry a recognized test invocation + coverage
      // reference; unreadable ones are disclosed. C6A-R02: positive evidence
      // never erases the incomplete status arising from unreadable
      // configurations — partial with usable evidence.
      ctx.log(`  recognized test invocation + coverage reference in readable config — ${detail}`);
      return {
        findings: [],
        status: 'partially-completed',
        reason: 'recognized test invocation and coverage reference in readable configuration; inspection incomplete — unreadable configuration disclosed',
        limitations: [...limitations, ...wrapperLimitation],
        counts,
      };
    }

    if (!testCmdFound && !wrapper) {
      ctx.log('  no recognized test invocation in the inspected configuration');
      return { findings: [noTestsFinding(ciFiles[0])], counts };
    }
    if (wrapper && !testCmdFound) {
      ctx.log(`  project-local test wrapper recognized (${wrapper.wrapper}) — configured invocation; execution and behavior unestablished`);
      if (!COVERAGE_RE.test(all)) {
        ctx.log('  test invocation configured via project-local wrapper without a recognized coverage reference');
        return { findings: [noCoverageFinding(ciFiles[0])], limitations: wrapperLimitation, counts };
      }
      return { findings: [], limitations: wrapperLimitation, counts };
    }
    if (!COVERAGE_RE.test(all)) {
      ctx.log('  no recognized coverage reference for the configured test invocation');
      return { findings: [noCoverageFinding(ciFiles[0])], counts };
    }
    ctx.log('  recognized test invocation + coverage reference — nothing to flag');
    return { findings: [], counts };
  },
};

/**
 * Locate committed CI config files (repo-root convention), repo-relative.
 * @param {string} repoRoot
 * @returns {string[]} sorted, deduplicated repo-relative paths.
 * @param {string[]} [failures] - receives unlistable CI locations.
 */
export function findCiFiles(repoRoot, failures = []) {
  /** @type {string[]} */
  const found = [];
  for (const location of CI_LOCATIONS) {
    const abs = join(repoRoot, location);
    if (!existsSync(abs)) continue;
    let stat;
    try {
      stat = statSync(abs);
    } catch {
      failures.push(location);
      continue;
    }
    if (stat.isDirectory()) {
      // Glob .yml / .yaml (and .json for Azure) one level deep.
      let entries;
      try {
        entries = readdirSync(abs);
      } catch {
        failures.push(location);
        continue;
      }
      for (const name of entries.sort()) {
        if (/\.(ya?ml|json)$/i.test(name)) found.push(`${location}/${name}`);
      }
    } else {
      found.push(location);
    }
  }
  return [...new Set(found)].sort();
}

/**
 * The "no CI pipeline" advisory.
 * @param {RunContext} ctx
 * @returns {Finding}
 */
function noCiFinding(ctx) {
  return {
    id: 'ci:no-pipeline',
    kind: 'hygiene',
    file: ctx.targets[0] ? ctx.targets[0].replace(/^[/\\]+/, '') : '.',
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'qa',
    teardownId: null,
    // I5-03 (FND-16 measured-vs-enforced): the observation establishes that
    // no CI configuration is COMMITTED — it never claims tests and checks
    // are not enforced (they may be enforced outside the inspected
    // repository).
    title: 'No CI pipeline detected',
    message: 'No CI config file (.github/workflows, .gitlab-ci.yml, Jenkinsfile, …) was found in the inspected repository — automated enforcement of tests and checks on every change is not established by this repository.',
    fixSummary: 'Add a CI pipeline that installs dependencies and runs the test suite on every push.',
    source: { provider: 'ci', ruleId: 'no-pipeline' },
    dependency: null,
    advisory: true,
  };
}

/**
 * The "no recognized test invocation" advisory.
 * @param {string} ciFile — repo-relative path of the first CI config.
 * @returns {Finding}
 */
function noTestsFinding(ciFile) {
  return {
    id: `ci:${ciFile}:no-tests`,
    kind: 'hygiene',
    file: ciFile,
    line: null,
    column: null,
    severity: 'medium',
    pillar: 'qa',
    teardownId: null,
    // I3-F02: the proposition is bounded to the inspected configuration —
    // the pipeline may run tests the recognizer does not see, so execution
    // is never asserted.
    title: 'No recognized test invocation in inspected CI configuration',
    message: 'A CI pipeline exists, but no recognized test command (npm test, pytest, go test, manage.py test, …) and no recognized project-local test wrapper was found in the inspected CI configuration. Whether the pipeline executes tests remains unestablished.',
    fixSummary: 'Add a test step to the pipeline so regressions are caught on every change.',
    source: { provider: 'ci', ruleId: 'no-tests' },
    dependency: null,
    advisory: true,
  };
}

/**
 * The "no recognized coverage reference" advisory.
 * @param {string} ciFile
 * @returns {Finding}
 */
function noCoverageFinding(ciFile) {
  return {
    id: `ci:${ciFile}:no-coverage`,
    kind: 'hygiene',
    file: ciFile,
    line: null,
    column: null,
    severity: 'low',
    pillar: 'qa',
    teardownId: null,
    // I3-F02: the observation establishes only that no recognized coverage
    // tool/flag is REFERENCED for the CONFIGURED invocation — it does not
    // establish that tests execute, nor that coverage is not enforced
    // elsewhere.
    title: 'Configured test invocation without a recognized coverage reference',
    message: 'A test invocation is configured in the CI pipeline, but no coverage tool (jest --coverage, pytest-cov, codecov, …) is referenced in the inspected configuration — coverage instrumentation is not established by the inspected configuration. Test execution, wrapper behavior, and coverage enforcement remain unestablished.',
    fixSummary: 'Add coverage instrumentation and fail the pipeline when coverage drops below a threshold.',
    source: { provider: 'ci', ruleId: 'no-coverage' },
    dependency: null,
    advisory: true,
  };
}
