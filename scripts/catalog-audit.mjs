// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Catalog audit — invariant vs technology-specific remediation.
 *
 * Phase B A1: separate a teardown's INVARIANT (language-agnostic defect
 * definition) from its technology-specific remediations, with evidence
 * requirements. This script scans the vendored catalog for:
 *
 *   1. Technology-marker fix text (Stripe, WordPress, Node, MySQLi, …) that
 *      must not reach findings from other stacks (REG-019).
 *   2. Language-coverage gaps: TDs that have rule variants for a language the
 *      catalog's `languages` list does not include — findings in that language
 *      fall back to 'investigate' mode instead of inherited fix text.
 *
 * The catalog itself is vendored from peek.software (facts only) — the FIX is
 * a peek-software catalog change + re-vendor; this script produces the
 * worklist and re-runs after every re-vendor.
 *
 * Usage: node scripts/catalog-audit.mjs [--json out.json]
 */
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const catalog = JSON.parse(readFileSync(join(ROOT, 'catalog', 'teardowns.json'), 'utf8'));
const facts = /** @type {Array<Record<string, any>>} */ (Array.isArray(catalog.teardowns) ? catalog.teardowns : []);

/** Technology markers: pattern → { tech, languages } (lowercase regex). */
/** @type {Array<{ pattern: RegExp; tech: string; languages: string[] }>} */
const MARKERS = [
  { pattern: /wp_ajax_|check_ajax_referer|wp_verify_nonce/i, tech: 'WordPress/PHP', languages: ['php'] },
  { pattern: /prepare\(\)|\b%s\b|mysqli|pdo/i, tech: 'MySQLi/PDO (PHP)', languages: ['php'] },
  { pattern: /execFile\(\)|spawn\(\)/i, tech: 'Node child_process', languages: ['javascript', 'typescript'] },
  { pattern: /\bmulter\b/i, tech: 'Multer (Node)', languages: ['javascript', 'typescript'] },
  { pattern: /paymentintent|stripe/i, tech: 'Stripe', languages: ['stripe'] },
  { pattern: /webhooks\.constructevent/i, tech: 'Stripe Node SDK', languages: ['javascript', 'typescript'] },
  { pattern: /webhook\.constructevent/i, tech: 'Stripe Go SDK', languages: ['go'] },
  { pattern: /\bzod\b|@ts-ignore/i, tech: 'Zod/TypeScript', languages: ['typescript'] },
  { pattern: /firestore|firebase/i, tech: 'Firebase', languages: ['firebase'] },
];

/** Variant language per rule-file prefix (`go.yaml` → go, `typescript.yaml` → typescript). */
const PREFIX_TO_LANG = { go: 'go', python: 'python', php: 'php', typescript: 'typescript', javascript: 'javascript' };

/** @type {Array<Record<string, any>>} */
const rows = [];

for (const fact of facts) {
  const fix = String(fact.fixSummary ?? '');
  const ruleDir = join(ROOT, 'rules', 'peek', String(fact.id));
  const variants = existsSync(ruleDir)
    ? readdirVariantLangs(ruleDir)
    : [];

  const markers = MARKERS.filter((m) => m.pattern.test(fix)).map((m) => m.tech);
  const catalogLangs = /** @type {string[]} */ (fact.languages ?? []);

  // Coverage gap: rule variant exists for a language the catalog doesn't list.
  const gaps = variants.filter((lang) => !catalogLangs.includes(lang));

  rows.push({
    id: fact.id,
    techMarkers: markers,
    catalogLanguages: catalogLangs,
    ruleVariants: variants,
    coverageGaps: gaps,
    fixSummary: fix,
  });
}

function readdirVariantLangs(ruleDir) {
  try {
    return readdirSync(ruleDir)
      .map((name) => /** @type {string | undefined} */ (PREFIX_TO_LANG[name.split('.')[0] ?? '']))
      .filter((lang) => lang !== undefined)
      .sort();
  } catch {
    return [];
  }
}

// Human report.
console.log('Catalog audit — invariant vs technology-specific remediation');
console.log('─'.repeat(96));
for (const row of rows) {
  const flags = [];
  if (row.techMarkers.length > 0) flags.push(`tech-specific fix text: ${row.techMarkers.join(', ')}`);
  if (row.coverageGaps.length > 0) flags.push(`catalog language gaps: ${row.coverageGaps.join(', ')} (rule variants exist)`);
  const status = flags.length > 0 ? flags.join(' · ') : 'clean (language-agnostic fix text)';
  console.log(`${row.id.padEnd(7)} ${status}`);
  if (row.coverageGaps.length > 0) {
    console.log(`         fix: ${row.fixSummary.slice(0, 88)}`);
  }
}
const flagged = rows.filter((r) => r.techMarkers.length > 0 || r.coverageGaps.length > 0);
console.log('─'.repeat(96));
console.log(`${flagged.length}/${rows.length} catalog entries need peek-software-side specialization.`);

const outArg = process.argv.indexOf('--json');
if (outArg !== -1 && process.argv[outArg + 1]) {
  writeFileSync(resolve(ROOT, process.argv[outArg + 1]), JSON.stringify({ generatedAt: new Date().toISOString(), rows }, null, 2) + '\n', 'utf8');
}
