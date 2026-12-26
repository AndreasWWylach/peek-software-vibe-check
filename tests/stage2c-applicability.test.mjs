// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Stage 2C — framework applicability transparency (V-WP1-08).
 *
 * C02/S2A-Q04: a recognized Go application context with unsupported
 * inspection is typed `unsupported` — distinguishable from positive
 * non-applicability, establishes NO observation basis (Stage 1C), never
 * fabricates usable partial-analysis evidence. Server applicability is NOT
 * inferred from Go presence alone; cookie authentication is NOT inferred
 * from framework recognition, cookie syntax or dependency presence.
 * Existing NodeJS/TS, Python and PHP behavior is preserved.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { corsProvider } from '../src/providers/cors.mjs';
import { headersProvider } from '../src/providers/headers.mjs';
import { rateLimitProvider } from '../src/providers/ratelimit.mjs';
import { csrfProvider } from '../src/providers/csrf.mjs';
import { coverageSummary, coverageConditions } from '../src/report.mjs';
import { computeReadiness } from '../src/readiness.mjs';

/** @typedef {import('../src/types.mjs').ProviderResult} ProviderResult */
/** @typedef {import('../src/types.mjs').RunContext} RunContext */
/** @typedef {import('../src/types.mjs').ScanConfig} ScanConfig */

/** @param {string} repoRoot @param {boolean} go */
function makeContext(repoRoot, go) {
  return /** @type {RunContext} */ ({
    repoRoot,
    targets: [join(repoRoot, 'src')],
    stack: go ? { go: true } : {},
    log: () => {},
    noteDisabled: () => {},
    noteNotVerifiable: () => {},
  });
}

function makeConfig() {
  return /** @type {ScanConfig} */ ({
    version: 1,
    engine: '>=0.1.0',
    targets: ['src/'],
    languages: [],
    enabledRules: [],
    ruleParams: {},
    exclude: [],
    scoring: { weights: { security: 1, runtime: 1, architecture: 1, qa: 1 } },
    quiz: undefined,
  });
}

/** @param {{ [k: string]: string }} files @param {string[]} [goDeps] */
function fixture(files, goDeps = []) {
  const root = mkdtempSync(join(tmpdir(), 'vibe-s2c-'));
  mkdirSync(join(root, 'src'), { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    writeFileSync(join(root, rel), content);
  }
  if (goDeps.length > 0) {
    writeFileSync(join(root, 'go.mod'), `module m\n\ngo 1.23\n\nrequire (\n${goDeps.map((d) => `\t${d}\n`).join('')})\n`);
  }
  return root;
}

/** @param {ProviderResult} r */
function assertUnsupported(r) {
  assert.equal(r.status, 'unsupported');
  assert.equal((r.findings ?? []).length, 0, 'no fabricated findings');
  assert.ok(String(r.reason).includes('not established'), r.reason);
  assert.ok((r.limitations ?? []).some((l) => String(l).includes('not supported for Go stacks')), JSON.stringify(r.limitations));
}

const goWebFiles = {
  'go.mod': 'module m\n\ngo 1.23\n\nrequire github.com/gin-gonic/gin v1.12.0\n',
  'src/main.go': 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/gin-gonic/gin"\n)\n\nfunc main() {\n\tr := gin.Default()\n\t_ = http.ListenAndServe\n\t_ = r\n}\n',
};
const goCliFiles = {
  'go.mod': 'module m\n\ngo 1.23\n',
  'src/main.go': 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("cli") }\n',
};

test('S2C-T01: recognized Go web-application context with unsupported inspection is typed unsupported by all four providers', async () => {
  const root = fixture(goWebFiles);
  try {
    const ctx = makeContext(root, true);
    const config = makeConfig();
    assertUnsupported(/** @type {ProviderResult} */ (await corsProvider.run(config, ctx)));
    assertUnsupported(/** @type {ProviderResult} */ (await headersProvider.run(config, ctx)));
    assertUnsupported(/** @type {ProviderResult} */ (await rateLimitProvider.run(config, ctx)));
    const csrf = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(csrf.status, 'unsupported');
    assert.ok(String(csrf.reason).includes('cookie-based-authentication applicability is not established'), csrf.reason);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T02: Go non-web context — server applicability is not established, never claimed as a web server', async () => {
  const root = fixture(goCliFiles);
  try {
    const ctx = makeContext(root, true);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'unsupported');
      assert.ok(String(r.reason).includes('server applicability is not established'), r.reason);
      assert.ok(!String(r.reason).includes('web application'), 'no web-server claim from Go presence alone');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T03: established positive non-applicability is preserved (no server framework, no Go module)', async () => {
  const root = fixture({ 'package.json': '{"dependencies":{"lodash":"1.0.0"}}', 'src/app.js': 'const _ = require("lodash");\n' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider, csrfProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'not-applicable', provider.id);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

const goHttpServer = `package main

import (
	"fmt"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	_ = http.ListenAndServe(":8080", nil)
}
`;

test('S2C-T04: mixed-language context — supported inspection runs AND the Go limitation is disclosed (S2C-F01)', async () => {
  const root = fixture({
    'package.json': '{"dependencies":{"express":"4.19.0"}}',
    'go.mod': 'module m\n\ngo 1.23\n',
    'src/app.js': 'const express = require("express");\nconst app = express();\napp.listen(3000);\n',
    'src/main.go': goHttpServer,
  });
  try {
    const ctx = makeContext(root, true);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'partially-completed', `${provider.id}: usable supported evidence + Go limitation`);
      assert.ok(
        (r.limitations ?? []).some((l) => String(l).includes('supported-framework inspection does not cover the Go portion')),
        `${provider.id} Go-portion disclosure missing: ${JSON.stringify(r.limitations)}`,
      );
    }
    const cors = /** @type {ProviderResult} */ (await corsProvider.run(config, ctx));
    assert.ok((cors.counts?.eligibleFiles ?? 0) > 0, 'measured populations preserved');
    const headers = /** @type {ProviderResult} */ (await headersProvider.run(config, ctx));
    assert.equal((headers.findings ?? []).length, 1, 'supported absence finding preserved');
    const csrf = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(csrf.status, 'unsupported', 'Go-side cookie-auth applicability is not established');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T15: mixed context with supported cookie authentication — CSRF keeps usable evidence and discloses the Go limitation', async () => {
  const root = fixture({
    'package.json': '{"dependencies":{"express":"4.19.0","express-session":"1.18.0"}}',
    'go.mod': 'module m\n\ngo 1.23\n',
    'src/app.js': "const express = require('express');\nconst session = require('express-session');\nconst app = express();\napp.use(session({ secret: 'x' }));\napp.listen(3000);\n",
    'src/main.go': goHttpServer,
  });
  try {
    const ctx = makeContext(root, true);
    const config = makeConfig();
    const csrf = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(csrf.status, 'partially-completed', 'usable supported cookie-auth evidence + Go limitation');
    assert.equal((csrf.findings ?? []).length, 1, 'supported CSRF absence finding preserved');
    assert.ok(
      (csrf.limitations ?? []).some((l) => String(l).includes('supported authentication evidence does not cover the Go portion')),
      JSON.stringify(csrf.limitations),
    );
    const cors = /** @type {ProviderResult} */ (await corsProvider.run(config, ctx));
    assert.equal(cors.status, 'partially-completed');
    assert.ok((cors.limitations ?? []).some((l) => String(l).includes('does not cover the Go portion')));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T16: mixed context WITHOUT usable supported evidence never manufactures a partial outcome', async () => {
  const root = fixture({
    'package.json': '{"dependencies":{"express":"4.19.0"}}',
    'go.mod': 'module m\n\ngo 1.23\n',
    'src/app.js': 'const express = require("express");\n',
    'src/main.go': goHttpServer,
  });
  try {
    chmodSync(join(root, 'src', 'app.js'), 0o000);
    chmodSync(join(root, 'src', 'main.go'), 0o000);
    const ctx = makeContext(root, true);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'failed', `${provider.id}: all eligible reads failed — no usable evidence, never partial`);
      assert.ok(
        (r.limitations ?? []).some((l) => String(l).includes('does not cover the Go portion')),
        `${provider.id}: Go-portion disclosure still present: ${JSON.stringify(r.limitations)}`,
      );
    }
    const csrf = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(csrf.status, 'unsupported', 'no cookie-auth evidence + Go context stays unsupported, not partial');
  } finally {
    chmodSync(join(root, 'src', 'app.js'), 0o644);
    chmodSync(join(root, 'src', 'main.go'), 0o644);
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T17: mixed-context partial outcomes keep a qualified observation basis with the remaining limitation named', () => {
  const executions = [
    { provider: 'headers', status: 'partially-completed' },
    { provider: 'csrf', status: 'partially-completed' },
  ];
  const summary = coverageSummary(/** @type {any} */ (executions), [], []);
  assert.equal(summary.coverageUnestablished, false, 'usable supported evidence keeps an observation basis');
  assert.deepEqual(summary.materialIncomplete.map((e) => e.state), ['completed partially', 'completed partially']);
  const conditions = coverageConditions(summary);
  assert.ok(conditions.includes('headers completed partially — verify this analysis separately before launch.'));
  assert.ok(conditions.includes('csrf completed partially — verify this analysis separately before launch.'));
});

test('S2C-T18: zero-eligible-input mixed context never manufactures a partial basis (S2C-F01-B M01)', async () => {
  // Express manifest + express-session + go.mod, but ONLY Go source — no
  // scannable supported inputs and no hosting config (eligible = 0).
  const root = fixture({
    'package.json': '{"dependencies":{"express":"4.19.0","express-session":"1.18.0"}}',
    'go.mod': 'module m\n\ngo 1.23\n',
    'src/main.go': goHttpServer,
  });
  try {
    const ctx = makeContext(root, true);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider, csrfProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'unsupported', `${provider.id}: zero eligible inputs + Go context must not manufacture partial`);
      assert.equal((r.findings ?? []).length, 0, `${provider.id}: no absence finding over an uninspected population`);
      assert.ok(
        (r.limitations ?? []).some((l) => String(l).includes('not supported')),
        `${provider.id}: Go limitation retained: ${JSON.stringify(r.limitations)}`,
      );
    }
    const executions = [
      { provider: 'cors', status: 'unsupported' },
      { provider: 'headers', status: 'unsupported' },
      { provider: 'ratelimit', status: 'unsupported' },
      { provider: 'csrf', status: 'unsupported' },
    ];
    const summary = coverageSummary(/** @type {any} */ (executions), [], []);
    assert.equal(summary.coverageUnestablished, true, 'no usable evidence — no observation basis');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T19: zero-eligible-input pure supported context is typed non-applicable, never a completed clean result', async () => {
  const root = fixture({ 'package.json': '{"dependencies":{"express":"4.19.0"}}' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    for (const provider of [corsProvider, headersProvider, rateLimitProvider]) {
      const r = /** @type {ProviderResult} */ (await provider.run(config, ctx));
      assert.equal(r.status, 'not-applicable', `${provider.id}: recognized framework alone is not usable evidence`);
      assert.equal((r.findings ?? []).length, 0, `${provider.id}: no absence finding over an uninspected population`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T20: supported cookie-auth recognition without any evidence inputs does not establish CSRF inspection evidence', async () => {
  const root = fixture({ 'package.json': '{"dependencies":{"express":"4.19.0","express-session":"1.18.0"}}' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const r = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(r.status, 'not-applicable', 'cookie-auth recognition alone is not usable protection evidence');
    assert.equal((r.findings ?? []).length, 0, 'no CSRF absence finding over an uninspected population');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T05: existing NodeJS/TS framework inspection behavior is preserved', async () => {
  const root = fixture({ 'package.json': '{"dependencies":{"express":"4.19.0"}}', 'src/app.js': 'const express = require("express");\n' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const headers = /** @type {ProviderResult} */ (await headersProvider.run(config, ctx));
    assert.ok(headers.status !== 'unsupported' && headers.status !== 'not-applicable', `headers: ${headers.status}`);
    assert.equal((headers.findings ?? []).length, 1, 'absence finding retained over the supported stack');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T06: existing Python framework inspection behavior is preserved', async () => {
  const root = fixture({ 'requirements.txt': 'flask==3.0.0\n', 'src/app.py': 'from flask import Flask\napp = Flask(__name__)\n' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const headers = /** @type {ProviderResult} */ (await headersProvider.run(config, ctx));
    assert.ok(headers.status !== 'unsupported' && headers.status !== 'not-applicable', `headers: ${headers.status}`);
    assert.equal((headers.findings ?? []).length, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T07: existing PHP behavior is preserved (cors php signal; csrf genuine not-applicable)', async () => {
  const root = fixture({ 'composer.json': '{}', 'src/index.php': '<?php echo "hi";\n' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const cors = /** @type {ProviderResult} */ (await corsProvider.run(config, ctx));
    assert.ok(cors.status !== 'unsupported' && cors.status !== 'not-applicable', `cors: ${cors.status}`);
    const csrf = /** @type {ProviderResult} */ (await csrfProvider.run(config, ctx));
    assert.equal(csrf.status, 'not-applicable', 'no cookie auth and no Go module — genuine positive non-applicability');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T08: CSRF applicability uncertainty without established cookie authentication is unsupported, not non-applicable', async () => {
  const root = fixture({ 'go.mod': 'module m\n\ngo 1.23\n\nrequire github.com/gin-gonic/gin v1.12.0\n', 'src/main.go': 'package main\n\nfunc main() {}\n' });
  try {
    const ctx = makeContext(root, true);
    const r = /** @type {ProviderResult} */ (await csrfProvider.run(makeConfig(), ctx));
    assert.equal(r.status, 'unsupported');
    assert.equal((r.findings ?? []).length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T09: genuine supported inspection with zero findings stays a clean completion', async () => {
  const root = fixture({ 'package.json': '{"dependencies":{"express":"4.19.0"}}', 'src/app.js': 'const express = require("express");\nconst app = express();\napp.listen(3000);\n' });
  try {
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const cors = /** @type {ProviderResult} */ (await corsProvider.run(config, ctx));
    assert.equal(cors.status, undefined, 'clean zero-match completion');
    assert.equal((cors.findings ?? []).length, 0);
    assert.ok((cors.counts?.eligibleFiles ?? 0) > 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T10: genuine partially-completed inspection with usable evidence is preserved', async () => {
  const root = fixture({
    'package.json': '{"dependencies":{"express":"4.19.0"}}',
    'src/app.js': "const express = require('express');\nconst cors = require('cors');\nconst app = express();\napp.use(cors({ origin: '*' }));\napp.listen(3000);\n",
    'src/unreadable.js': 'const x = 1;\n',
  });
  try {
    chmodSync(join(root, 'src', 'unreadable.js'), 0o000);
    const ctx = makeContext(root, false);
    const config = makeConfig();
    const cors = /** @type {ProviderResult} */ (await corsProvider.run(config, ctx));
    assert.equal(cors.status, 'partially-completed');
    assert.equal((cors.findings ?? []).length, 1, 'usable wildcard evidence retained');
  } finally {
    chmodSync(join(root, 'src', 'unreadable.js'), 0o644);
    rmSync(root, { recursive: true, force: true });
  }
});

test('S2C-T11: unsupported-only execution establishes NO observation basis and yields per-provider verification conditions', () => {
  const executions = [
    { provider: 'cors', status: 'unsupported' },
    { provider: 'headers', status: 'unsupported' },
    { provider: 'ratelimit', status: 'unsupported' },
    { provider: 'csrf', status: 'unsupported' },
  ];
  const summary = coverageSummary(/** @type {any} */ (executions), [], []);
  assert.equal(summary.coverageUnestablished, true, 'no usable inspection evidence — no observation basis');
  assert.equal(summary.unestablishedCause, 'known-failure');
  assert.deepEqual(summary.materialIncomplete.map((e) => e.state), ['unsupported', 'unsupported', 'unsupported', 'unsupported']);
  const conditions = coverageConditions(summary);
  assert.equal(conditions.length, 4, 'per-provider verification conditions only — no generic invented condition');
  assert.ok(conditions.every((c) => c.includes('unsupported — verify this analysis separately before launch.')), JSON.stringify(conditions));
});

test('S2C-T12: unsupported inspection alongside successful inspection retains a qualified observed-risk conclusion', () => {
  const executions = [
    { provider: 'gosec', status: 'completed-with-findings' },
    { provider: 'cors', status: 'unsupported' },
  ];
  const summary = coverageSummary(/** @type {any} */ (executions), [], []);
  assert.equal(summary.coverageUnestablished, false, 'usable evidence exists from the successful provider');
  assert.deepEqual(summary.materialIncomplete, [{ provider: 'cors', state: 'unsupported' }]);
  assert.ok(coverageConditions(summary).includes('cors unsupported — verify this analysis separately before launch.'));
});

test('S2C-T13: positive non-applicability remains distinguishable — no material gap, no verification condition', () => {
  const executions = [{ provider: 'cors', status: 'not-applicable' }];
  const summary = coverageSummary(/** @type {any} */ (executions), [], []);
  assert.equal(summary.materialIncomplete.length, 0);
  assert.equal(summary.notApplicableCount, 1);
  assert.equal(summary.unestablishedCause, 'non-applicable');
  assert.deepEqual(coverageConditions(summary), [], 'no invented failed-analysis condition');
});

test('S2C-T14: readiness preserves no-go precedence; unsupported conditions alone never escalate to no-go', () => {
  const base = { deps: { critical: 0, high: 0 }, ci: { noPipeline: false, noTests: false, noCoverage: false }, appCheckOff: false, disabledCount: 0 };
  const unsupported = ['cors unsupported — verify this analysis separately before launch.'];
  const noGo = computeReadiness({
    ...base,
    code: { criticalDefects: 1, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 },
    coverageConditions: unsupported,
  });
  assert.equal(noGo.status, 'no-go', 'confirmed critical defect keeps no-go precedence');
  assert.ok(noGo.conditions.includes('cors unsupported — verify this analysis separately before launch.'));
  const conditional = computeReadiness({
    ...base,
    code: { criticalDefects: 0, highDefects: 0, criticalUnresolved: 0, highUnresolved: 0 },
    coverageConditions: unsupported,
  });
  assert.equal(conditional.status, 'conditional', 'unsupported inspection alone is a condition, never an automatic no-go');
  assert.equal(conditional.conditions.length, 1);
});
