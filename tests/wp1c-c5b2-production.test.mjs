// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B2 production-chain verification — real SCC / Gitleaks /
 * Checkov binaries through `run()` + the registry + assessment + report
 * generation, with report schema validation (C5-F06 / B2 verification
 * obligations). Skipped only when a binary is unavailable.
 *
 * Demonstrates:
 * - SCC: TD-019 threshold finding AND valid below-threshold measurement
 *   evidence (disclosed, never findings).
 * - Gitleaks: a synthetic informational observation (complete DEF-CHECKOV-01
 *   assessment) AND a legitimate scored finding, with credential
 *   non-persistence (fixture values asserted ABSENT from the report).
 * - Checkov: normal failed-check findings AND a VISIBLE parsing-error
 *   execution failure (partially-completed disclosure).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/run.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH } from '../src/report-reader.mjs';
import { readCommit } from '../src/version.mjs';

const BIN_HOME = '/tmp/freshhome/.local/bin';
/** @param {string} name */
const has = (name) => existsSync(join(BIN_HOME, name));
const available = has('scc') && has('gitleaks') && has('checkov');
const skipReason = available ? false : 'one or more B2 binaries are not installed — production chain skipped';

// Synthetic and scored fixture values (deliberately deterministic; the report
// must NEVER contain them — credential non-persistence).
const SYNTHETIC_VALUE = '0123456789abcdef0123456789abcdef';
const SCORED_VALUE = 'c3a1f0e2b6d7489a5c4e2f1b0d9a8c7e6f5d4b3a29180706050403020100';

test('C5-B2 production chain: scc TD-019 + below-threshold evidence, gitleaks synthetic + scored with non-persistence, checkov findings + visible parsing errors', { skip: skipReason }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b2-prod-'));
  const previousPath = process.env.PATH;
  try {
    const src = join(root, 'src');
    mkdirSync(src, { recursive: true });
    // SCC fixtures: one monolithic file (over threshold) + one small file.
    const bigLines = Array.from({ length: 250 }, (_, i) => `function fn${i}(x) { return x + ${i}; }\n`).join('');
    writeFileSync(join(src, 'big.js'), bigLines);
    writeFileSync(join(src, 'small.js'), 'export const small = 1;\n');

    // Gitleaks fixtures: a synthetic shape and a scored shape.
    writeFileSync(join(src, 'keys.js'), `apiKey = "${SYNTHETIC_VALUE}"\n`);
    writeFileSync(join(src, 'real.js'), `const apiKey = "${SCORED_VALUE}";\n`);

    // Checkov fixtures: a Dockerfile with real findings + a tf file with a
    // syntax error (visible parsing-error population).
    writeFileSync(join(root, 'Dockerfile'), 'FROM python:3.11\nRUN pip install flask\nCMD ["python", "app.py"]\n');
    writeFileSync(join(src, 'broken.tf'), 'resource "aws_s3_bucket" "b" {\n  bucket = "broken\n}\n');

    writeFileSync(
      join(root, 'peek-config.json'),
      JSON.stringify({
        version: 1,
        engine: '>=0.1.0',
        targets: ['src'],
        languages: ['typescript'],
        enabledRules: [],
        ruleParams: { maxFileLines: 200 },
      }),
    );
    const outDir = join(root, 'out');

    // Restrict PATH to the B2 tools + system base.
    const scanbin = join(root, 'scanbin');
    mkdirSync(scanbin, { recursive: true });
    for (const tool of ['scc', 'gitleaks', 'checkov']) {
      symlinkSync(join(BIN_HOME, tool), join(scanbin, tool));
    }
    process.env.PATH = `${scanbin}:/home/aw/.nvm/versions/node/v22.22.2/bin:/usr/bin:/bin`;

    const report = await run(join(root, 'peek-config.json'), { repoRoot: root, outDir, quiet: true });

    // Artifacts + schema.
    assert.ok(existsSync(join(outDir, 'peek-report.json')), 'peek-report.json written');
    assert.ok(existsSync(join(outDir, 'AUDIT-REPORT.md')), 'AUDIT-REPORT.md written');
    assert.ok(existsSync(join(outDir, 'FIX-PROMPTS.md')), 'FIX-PROMPTS.md written');
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), JSON.parse(JSON.stringify(report)));
    assert.equal(errors.length, 0, `report schema-validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);
    assert.equal(report.engine?.commit, readCommit(), 'engine.commit identifies the checked-out source state');

    // SCC: threshold finding + below-threshold evidence, both disclosed.
    const sccFindings = report.findings.filter((f) => f.source.provider === 'scc');
    assert.ok(sccFindings.some((f) => f.teardownId === 'TD-019'), 'TD-019 threshold finding present');
    const sccExec = (report.providerExecution ?? []).find((e) => e.provider === 'scc');
    assert.equal(sccExec?.status, 'completed-with-findings', 'scc normal measurement outcome');
    assert.ok((sccExec?.limitations ?? []).some((l) => /below the 200-code-line threshold/.test(l)), 'below-threshold measurement evidence disclosed');

    // Gitleaks: synthetic informational + scored finding + non-persistence.
    const glFindings = report.findings.filter((f) => f.source.provider === 'gitleaks');
    const synthetic = glFindings.find((f) => f.title === 'Synthetic / placeholder secret shape');
    assert.ok(synthetic, 'synthetic observation retained');
    assert.equal(synthetic?.advisory, true);
    assert.ok(synthetic?.assessment?.evidence && synthetic?.assessment?.confirmation === 'observation', 'complete DEF-CHECKOV-01 assessment');
    const scored = glFindings.find((f) => f.teardownId === 'TD-016');
    assert.ok(scored, 'legitimate scored finding preserved');
    const reportJson = JSON.stringify(report);
    assert.ok(!reportJson.includes(SYNTHETIC_VALUE), 'synthetic fixture value NEVER persisted in the report');
    assert.ok(!reportJson.includes(SCORED_VALUE), 'scored fixture value NEVER persisted in the report');

    // Checkov: normal failed-check findings + visible parsing errors → partial.
    const ckFindings = report.findings.filter((f) => f.source.provider === 'checkov');
    assert.ok(ckFindings.some((f) => /^CKV_DOCKER_/.test(f.source.ruleId ?? '')), 'normal checkov failed-check findings present');
    const ckExec = (report.providerExecution ?? []).find((e) => e.provider === 'checkov');
    assert.equal(ckExec?.status, 'partially-completed', 'parsing errors with retained findings are visible partial completion');
    assert.ok((ckExec?.limitations ?? []).some((l) => /parsing error/.test(l)), 'parsing-error population disclosed');
  } finally {
    process.env.PATH = previousPath;
    rmSync(root, { recursive: true, force: true });
  }
});
