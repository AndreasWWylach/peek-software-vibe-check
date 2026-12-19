// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview DEF-CHECKOV-01 regression coverage (descriptive title:
 * "Assessment schema contract violation — incomplete provider-attached
 * assessments"). Discriminating fixtures:
 *
 * 1. The gitleaks synthetic/placeholder finding carries a COMPLETE
 *    assessment (schema-required `evidence` + `confirmation`), with
 *    disposition `informational` / mode `none` preserved.
 * 2. The RLS REG-004 finding carries a COMPLETE assessment, with
 *    disposition `hardening` / mode `harden` preserved and observation-level
 *    confirmation (never promoted to a confirmed vulnerability).
 * 3. The full production report-generation path succeeds — all three report
 *    artifacts are written and `peek-report.json` schema-validates — with
 *    BOTH affected findings present.
 *
 * The gitleaks production path needs the real binary; the test skips (never
 * fails) when it is not installed, per the repository's provider convention.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { commandAvailable } from '../src/proc.mjs';
import { run } from '../src/run.mjs';
import { createValidator, loadSchema, validate } from '../src/schema-loader.mjs';
import { REPORT_SCHEMA_V2_PATH } from '../src/report-reader.mjs';

const GITLEAKS_AVAILABLE = await commandAvailable('gitleaks');

test('DEF-CHECKOV-01: full production report path succeeds with gitleaks synthetic + RLS REG-004 findings present', { skip: !GITLEAKS_AVAILABLE && 'gitleaks binary not installed' }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'def-assessment-contract-'));
  try {
    mkdirSync(join(root, 'src'));
    mkdirSync(join(root, 'migrations'));
    writeFileSync(join(root, 'src', 'key.ts'), "// demo client key shape\nconst apiKey = '0123456789abcdef';\n");
    writeFileSync(join(root, 'migrations', '001_init.sql'), 'CREATE TABLE logs (id BIGSERIAL PRIMARY KEY);\n');
    writeFileSync(
      join(root, 'peek-config.json'),
      JSON.stringify({ version: 1, engine: '>=0.1.0', targets: ['.'], languages: ['typescript'], enabledRules: [] }),
    );
    const outDir = join(root, 'out');

    // Full production path: providers → assessment → scoring → report →
    // artifact writing. A schema-contract violation ABORTS this call.
    const report = await run(join(root, 'peek-config.json'), { repoRoot: root, outDir, quiet: true });

    // 3. Successful report generation with the affected assessments present.
    assert.ok(existsSync(join(outDir, 'peek-report.json')), 'peek-report.json written');
    assert.ok(existsSync(join(outDir, 'AUDIT-REPORT.md')), 'AUDIT-REPORT.md written');
    assert.ok(existsSync(join(outDir, 'FIX-PROMPTS.md')), 'FIX-PROMPTS.md written');
    const cloned = JSON.parse(JSON.stringify(report));
    const errors = validate(createValidator(), await loadSchema(REPORT_SCHEMA_V2_PATH), cloned);
    assert.equal(errors.length, 0, `report schema-validates: ${errors.map((e) => JSON.stringify(e)).join('; ')}`);

    // 1. Gitleaks synthetic finding: informational/none preserved; complete
    //    assessment; advisory authority preserved (never scored).
    const synthetic = report.findings.find(
      (finding) => finding.source.provider === 'gitleaks' && /Synthetic/.test(finding.title ?? ''),
    );
    assert.ok(synthetic, 'gitleaks synthetic finding present in the report');
    assert.equal(synthetic.advisory, true, 'advisory authority preserved');
    assert.equal(synthetic.severity, 'low');
    assert.equal(synthetic.assessment?.disposition, 'informational', 'disposition preserved');
    assert.equal(synthetic.assessment?.mode, 'none', 'remediation mode preserved');
    assert.equal(synthetic.assessment?.confirmation, 'observation', 'occurrence-only confirmation — no defect claim');
    assert.equal(synthetic.assessment?.evidence?.origin, 'application-evidence');
    assert.equal(synthetic.assessment?.evidence?.proposition, 'observation-occurred');
    assert.equal(synthetic.assessment?.evidence?.trustBoundary, 'unknown');
    assert.ok((synthetic.assessment?.evidence?.limitations ?? []).length >= 1, 'limitations disclosed');

    // 2. RLS REG-004 finding: hardening/harden preserved; complete
    //    assessment; observation-level confirmation — never promoted.
    const reg004 = report.findings.find(
      (finding) => finding.source.provider === 'rls' && finding.assessment?.disposition === 'hardening',
    );
    assert.ok(reg004, 'RLS REG-004 hardening finding present in the report');
    assert.equal(reg004.severity, 'medium', 'severity preserved');
    assert.equal(reg004.assessment?.mode, 'harden', 'remediation mode preserved');
    assert.equal(reg004.assessment?.confirmation, 'observation', 'occurrence-only confirmation — never a confirmed vulnerability');
    assert.equal(reg004.assessment?.evidence?.origin, 'application-evidence');
    assert.equal(reg004.assessment?.evidence?.proposition, 'observation-occurred');
    assert.equal(reg004.assessment?.evidence?.trustBoundary, 'unknown');
    assert.ok((reg004.assessment?.evidence?.limitations ?? []).length >= 1, 'limitations disclosed');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
