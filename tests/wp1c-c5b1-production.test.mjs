// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B1 production-chain verification: the REAL bandit,
 * gosec and madge binaries through the full production path (providers →
 * orchestration → assessment → scoring → report → schema validation →
 * artifact generation) on a controlled fixture.
 *
 * Real-analyzer verification must EXECUTE for the available B1 binaries
 * (C5-F06) — the test skips only when a binary is unavailable; a skipped
 * test is not verified behavior and must not be treated as such during
 * release validation. The PATH is temporarily restricted to the B1 tools so
 * every other external provider degrades to `skipped` deterministically and
 * no network-capable provider is invoked.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/run.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH } from '../src/report-reader.mjs';

const BIN_HOME = '/tmp/freshhome/.local/bin';
/** @param {string} name */
const has = (name) => existsSync(join(BIN_HOME, name));
const B1_AVAILABLE = has('bandit') && has('gosec') && has('madge') && existsSync('/usr/bin/go');

test('C5-B1 production chain: bandit + gosec + madge findings survive orchestration, persistence and report validation', { skip: !B1_AVAILABLE && 'bandit/gosec/madge binaries not installed' }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b1-prod-'));
  const scanbin = join(root, 'scanbin');
  mkdirSync(scanbin);
  for (const tool of ['bandit', 'gosec', 'madge']) symlinkSync(join(BIN_HOME, tool), join(scanbin, tool));
  symlinkSync('/usr/bin/go', join(scanbin, 'go'));
  const previousPath = process.env.PATH ?? '';

  try {
    // Fixture: python findings, go module with G204, js cycle.
    mkdirSync(join(root, 'py'));
    writeFileSync(join(root, 'py', 'vuln.py'), "import os\npassword = '0123456789abcdef'\n\ndef run(cmd):\n    return os.system(cmd)\n", 'utf8');
    writeFileSync(join(root, 'go.mod'), 'module c5b1prod\n\ngo 1.18\n', 'utf8');
    writeFileSync(
      join(root, 'main.go'),
      "package main\n\nimport (\n\t\"fmt\"\n\t\"os/exec\"\n)\n\nfunc run(name string, args ...string) {\n\tcmd := exec.Command(name, args...)\n\tfmt.Println(cmd)\n}\n\nfunc main() { run(\"echo\", \"hi\") }\n",
      'utf8',
    );
    mkdirSync(join(root, 'app'));
    writeFileSync(join(root, 'app', 'a.ts'), "import { b } from './b.js';\nexport const a = b + 1;\n", 'utf8');
    writeFileSync(join(root, 'app', 'b.ts'), "import { a } from './a.js';\nexport const b = a + 1;\n", 'utf8');
    writeFileSync(
      join(root, 'peek-config.json'),
      JSON.stringify({ version: 1, engine: '>=0.1.0', targets: ['.'], languages: ['python', 'go', 'typescript'], enabledRules: [] }),
    );
    const outDir = join(root, 'out');

    // Restrict PATH to the B1 tools + system base (go toolchain included).
    process.env.PATH = `${scanbin}:/home/aw/.nvm/versions/node/v22.22.2/bin:/usr/bin:/bin`;

    const report = await run(join(root, 'peek-config.json'), { repoRoot: root, outDir, quiet: true });

    // Artifact generation + schema validation.
    assert.ok(existsSync(join(outDir, 'peek-report.json')), 'peek-report.json written');
    assert.ok(existsSync(join(outDir, 'AUDIT-REPORT.md')), 'AUDIT-REPORT.md written');
    assert.ok(existsSync(join(outDir, 'FIX-PROMPTS.md')), 'FIX-PROMPTS.md written');
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), JSON.parse(JSON.stringify(report)));
    assert.equal(errors.length, 0, `report schema-validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);

    // Bandit: findings retained. I2-02: B105/B106 password-shaped
    // observations are NOT promoted to TD-016 (credential-shaped syntax
    // cannot establish a hardcoded credential — S3A-F01); they stay
    // advisories with the analyzer's own bounded wording.
    const banditFindings = report.findings.filter((f) => f.source.provider === 'bandit');
    assert.ok(banditFindings.length >= 1, 'bandit findings present');
    const passwordShaped = banditFindings.filter((f) => f.source.ruleId === 'B105' || f.source.ruleId === 'B106' || f.source.ruleId === 'B107');
    assert.ok(passwordShaped.length >= 1, 'B105/B106/B107 observations present');
    assert.ok(passwordShaped.every((f) => f.advisory === true && f.teardownId === null), 'password-shaped observations stay advisory (I2-02)');

    // Gosec: advisory G204 retained; declared analyzedFiles persisted.
    const gosecFindings = report.findings.filter((f) => f.source.provider === 'gosec');
    assert.ok(gosecFindings.length >= 1, 'gosec findings present');
    assert.ok(gosecFindings.every((f) => f.advisory === true), 'G204 stays advisory');
    const gosecExec = (report.providerExecution ?? []).find((e) => e.provider === 'gosec');
    assert.ok(gosecExec, 'gosec providerExecution present');
    assert.ok(typeof gosecExec.analyzedFiles === 'number' && gosecExec.analyzedFiles >= 1, 'declared analyzedFiles persisted');
    assert.equal(gosecExec.effectiveIdentity?.version, '2.30.0', 'gosec declared version established from multi-line probe output');

    // Madge: TD-021 cycle retained.
    const madgeFindings = report.findings.filter((f) => f.source.provider === 'madge');
    assert.equal(madgeFindings.length, 1, 'one cycle finding');
    assert.equal(madgeFindings[0]?.teardownId, 'TD-021');

    // Statuses: normal findings-bearing outcomes.
    const banditExec = (report.providerExecution ?? []).find((e) => e.provider === 'bandit');
    assert.equal(banditExec?.status, 'completed-with-findings', 'bandit normal findings outcome');
    assert.equal(banditExec?.effectiveIdentity?.version, '1.9.4', 'bandit declared version established');
    const madgeExec = (report.providerExecution ?? []).find((e) => e.provider === 'madge');
    assert.equal(madgeExec?.status, 'completed-with-findings', 'madge normal findings outcome');
    assert.equal(madgeExec?.effectiveIdentity?.version, '8.0.0', 'madge declared version established');

  } finally {
    process.env.PATH = previousPath;
    rmSync(root, { recursive: true, force: true });
  }
});
