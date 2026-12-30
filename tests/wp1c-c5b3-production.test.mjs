// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview WP1-C5-B3 production-chain verification — real OSV-Scanner /
 * Trivy binaries through `run()` + the registry + assessment + report
 * generation, with report schema validation (C5-F06 / B3 verification
 * obligations). Skipped only when a binary is unavailable.
 *
 * Demonstrates:
 * - OSV-Scanner: exit-1 findings on a vulnerable lockfile (documented network
 *   provider) → dependency findings with the canonical dependency identity.
 * - Trivy: findings-bearing exit 0 → dependency findings; a github-pat-shaped
 *   INVENTED secret → hygiene advisory; numeric coordinates attributed.
 * - Credential non-persistence: the invented secret value is asserted ABSENT
 *   from the report JSON.
 * - Both providers' providerExecution entries are schema-valid with the new
 *   status/identity/limitation dimensions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/run.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH } from '../src/report-reader.mjs';
import { readCommit } from '../src/version.mjs';

const BIN_HOME = '/tmp/freshhome/.local/bin';
/** @param {string} name */
const has = (name) => existsSync(join(BIN_HOME, name));
const available = has('osv-scanner') && has('trivy');
const skipReason = available ? false : 'one or more B3 binaries are not installed — production chain skipped';

// Invented, non-functional secret fixture (never a real credential).
const INVENTED_SECRET = 'ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP';

test('C5-B3 production chain: osv findings + trivy findings/secret, schema-valid, non-persistence', { skip: skipReason }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'vibe-c5b3-prod-'));
  const previousPath = process.env.PATH;
  try {
    const src = join(root, 'src');
    mkdirSync(src, { recursive: true });
    // Vulnerable dependency manifest (both analyzers).
    writeFileSync(join(root, 'requirements.txt'), 'django==3.0.0\n');
    // Invented secret fixture for trivy (github-pat shape fires — capture
    // trivy-07).
    writeFileSync(join(src, 'keys.txt'), `token = "${INVENTED_SECRET}"\n`);
    writeFileSync(
      join(root, 'peek-config.json'),
      JSON.stringify({
        version: 1,
        engine: '>=0.1.0',
        targets: ['src'],
        languages: ['typescript'],
        enabledRules: [],
        ruleParams: {},
      }),
    );
    const outDir = join(root, 'out');

    const scanbin = join(root, 'scanbin');
    mkdirSync(scanbin, { recursive: true });
    for (const tool of ['osv-scanner', 'trivy']) {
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

    // OSV: dependency findings with canonical identity (exit-1 findings).
    const osvExec = (report.providerExecution ?? []).find((e) => e.provider === 'osv');
    assert.ok(osvExec, 'osv providerExecution present');
    assert.equal(osvExec?.status, 'completed-with-findings', 'osv findings-bearing outcome');
    assert.equal(osvExec?.effectiveIdentity?.version, '2.7.1');
    assert.ok((osvExec?.limitations ?? []).some((l) => /B1-F04/.test(l)), 'network wording disclosed');

    // Trivy: findings-bearing exit 0 + secret advisory.
    const trivyExec = (report.providerExecution ?? []).find((e) => e.provider === 'trivy');
    assert.ok(trivyExec, 'trivy providerExecution present');
    assert.equal(trivyExec?.status, 'completed-with-findings', 'trivy findings-bearing exit 0');
    assert.equal(trivyExec?.effectiveIdentity?.version, '0.76.2');
    assert.ok((trivyExec?.limitations ?? []).some((l) => /second documented network consumer/.test(l)), 'DB-update wording disclosed');

    // Canonical dependency identity: at least one django dependency finding
    // (osv and trivy may merge downstream — identity must survive).
    const depFindings = report.findings.filter((f) => f.kind === 'dependency' && f.dependency?.package === 'django');
    assert.ok(depFindings.length > 0, 'canonical dependency finding present');
    assert.ok(depFindings.some((f) => f.dependency?.ecosystem === 'PyPI'), 'ecosystem preserved');

    // I5-F03 (real analyzer evidence, canonical output path): reported
    // fixed-version information is evidence — never an instruction to
    // upgrade beyond an unverified target, and never fabricated.
    for (const f of report.findings.filter((x) => x.kind === 'dependency')) {
      const fix = f.fixSummary ?? '';
      assert.ok(!fix.includes('beyond'), 'no unsupported upgrade-beyond instruction');
      if (fix !== '') {
        assert.ok(
          /advisory record reports|Consult the advisory/.test(fix),
          'evidence-qualified remediation intent',
        );
      }
      const fixed = f.dependency?.fixedVersion ?? null;
      assert.ok(fixed === null || typeof fixed === 'string', 'fixedVersion persisted as bounded evidence or null');
    }
    const auditText = existsSync(join(outDir, 'AUDIT-REPORT.md')) ? readFileSync(join(outDir, 'AUDIT-REPORT.md'), 'utf8') : '';
    assert.ok(!auditText.includes(' beyond '), 'AUDIT carries no upgrade-beyond instruction');

    // Secret advisory from trivy (or merged corroboration) + non-persistence.
    const secretFindings = report.findings.filter((f) => f.kind === 'hygiene' && /github-pat|GitHub/.test(`${f.title ?? ''} ${f.source?.ruleId ?? ''}`));
    assert.ok(secretFindings.length > 0, 'secret advisory present');
    const reportJson = JSON.stringify(report);
    assert.ok(!reportJson.includes(INVENTED_SECRET), 'invented secret value NEVER persisted in the report');
  } finally {
    process.env.PATH = previousPath;
    rmSync(root, { recursive: true, force: true });
  }
});
