// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Step 6 — finding-level before/after disposition comparison
 * (Phase B B-14).
 *
 * Compares the frozen-engine campaign report with the corrected-engine report
 * for each pinned specimen and classifies every original teardown finding:
 *
 *   retained               — still present and scored (severity may differ)
 *   reclassified           — still present but advisory / disposition changed
 *   suppressed             — gone; the detecting provider still ran
 *                            (recorded evidence: zero-match execution)
 *   newly detected         — only in the corrected report
 *   unexplained disappear. — gone AND the detecting provider did not run
 *
 * Usage: node scripts/step6-compare.mjs
 * Reads  /tmp/fullscan/<repo>/full/peek-report.json        (frozen engine)
 *        /tmp/fullscan-phaseb/<repo>/full/peek-report.json (corrected engine)
 * Writes /tmp/fullscan-phaseb/<repo>/DISPOSITION.md
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const REPOS = ['vergo', 'go-starter', 'platformkit', 'lastsaas'];
const OLD_ROOT = '/tmp/fullscan';
const NEW_ROOT = '/tmp/fullscan-phaseb';

/**
 * A finding key for matching: teardown + file + line (specimens are pinned,
 * so locations are identical between runs).
 * @param {import('../src/types.mjs').Finding} finding
 * @returns {string}
 */
function keyOf(finding) {
  return `${finding.teardownId ?? finding.source.ruleId}:${finding.file}:${finding.line ?? 0}`;
}

/**
 * @param {string} path
 * @returns {any | null}
 */
function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

/** @type {Array<Record<string, any>>} */
const summary = [];

for (const repo of REPOS) {
  const oldReport = readJson(join(OLD_ROOT, repo, 'full', 'peek-report.json'));
  const newReport = readJson(join(NEW_ROOT, repo, 'full', 'peek-report.json'));
  if (!oldReport || !newReport) {
    console.log(`${repo}: missing report(s) — skipped`);
    continue;
  }

  const oldTeardowns = (oldReport.findings ?? []).filter((f) => f.kind === 'teardown');
  const newTeardowns = (newReport.findings ?? []).filter((f) => f.kind === 'teardown');
  const oldKeys = new Map(oldTeardowns.map((f) => [keyOf(f), f]));
  const newKeys = new Map(newTeardowns.map((f) => [keyOf(f), f]));

  /** @type {Array<{ transition: string; teardownId: string; file: string; line: number | null; detail: string }>} */
  const rows = [];

  for (const [key, oldFinding] of oldKeys) {
    const newFinding = newKeys.get(key);
    if (!newFinding) {
      const provider = oldFinding.source?.provider ?? '?';
      const ran = (newReport.providerExecution ?? []).find((r) => r.provider === provider);
      const ranOk = ran && ran.status.startsWith('completed');
      rows.push({
        transition: ranOk ? 'suppressed' : 'unexplained disappearance',
        teardownId: oldFinding.teardownId ?? oldFinding.source?.ruleId ?? '?',
        file: oldFinding.file,
        line: oldFinding.line,
        detail: ranOk
          ? `provider ${provider} ran with zero matches at this location`
          : `provider ${provider} did not complete (${ran?.status ?? 'missing record'}) — INVESTIGATE`,
      });
      continue;
    }
    const scored = newFinding.advisory !== true;
    const disposition = newFinding.assessment?.disposition ?? 'confirmed';
    const severityChanged = newFinding.severity !== oldFinding.severity;
    if (!scored || disposition !== 'confirmed' || severityChanged) {
      rows.push({
        transition: 'reclassified',
        teardownId: oldFinding.teardownId ?? oldFinding.source?.ruleId ?? '?',
        file: oldFinding.file,
        line: oldFinding.line,
        detail: `${oldFinding.severity} → ${newFinding.severity}; disposition ${disposition}${newFinding.advisory ? ' (advisory)' : ''}`,
      });
    } else {
      rows.push({
        transition: 'retained',
        teardownId: oldFinding.teardownId ?? oldFinding.source?.ruleId ?? '?',
        file: oldFinding.file,
        line: oldFinding.line,
        detail: `still scored (${newFinding.severity})`,
      });
    }
  }
  for (const [key, newFinding] of newKeys) {
    if (!oldKeys.has(key)) {
      rows.push({
        transition: 'newly detected',
        teardownId: newFinding.teardownId ?? newFinding.source?.ruleId ?? '?',
        file: newFinding.file,
        line: newFinding.line,
        detail: `new in corrected engine (${newFinding.severity})`,
      });
    }
  }

  const counts = {
    retained: rows.filter((r) => r.transition === 'retained').length,
    reclassified: rows.filter((r) => r.transition === 'reclassified').length,
    suppressed: rows.filter((r) => r.transition === 'suppressed').length,
    newlyDetected: rows.filter((r) => r.transition === 'newly detected').length,
    unexplained: rows.filter((r) => r.transition === 'unexplained disappearance').length,
  };

  // Markdown per repo.
  const lines = [
    `# ${repo} — finding-level disposition comparison (Step 6)`,
    '',
    `- Engine: frozen \`9e669bc\` → corrected (\`feat/stack-go\` @ ${process.env.CURRENT_COMMIT ?? 'current'})`,
    `- Specimen pinned: ${repo} (full scan config)`,
    `- Risk score: ${oldReport.riskScore.total} → ${newReport.riskScore.total} / ${oldReport.riskScore.max} (${oldReport.riskScore.tier} → ${newReport.riskScore.tier})`,
    '',
    '## Transitions',
    '',
    `| Count | Transition |`,
    `| ---: | --- |`,
    `| ${counts.retained} | retained (still scored) |`,
    `| ${counts.reclassified} | reclassified (severity / disposition changed) |`,
    `| ${counts.suppressed} | suppressed (provider ran, zero matches) |`,
    `| ${counts.newlyDetected} | newly detected |`,
    `| ${counts.unexplained} | unexplained disappearance (investigate) |`,
    '',
    '## Detail',
    '',
    '| Transition | TD | File:line | Detail |',
    '| --- | --- | --- | --- |',
  ];
  const order = { retained: 0, reclassified: 1, suppressed: 2, 'newly detected': 3, 'unexplained disappearance': 4 };
  rows
    .sort((a, b) => (order[a.transition] - order[b.transition]) || a.file.localeCompare(b.file))
    .forEach((row) => {
      lines.push(`| ${row.transition} | ${row.teardownId} | \`${row.file}:${row.line ?? '?'}\` | ${row.detail} |`);
    });

  const outDir = join(NEW_ROOT, repo);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'DISPOSITION.md'), lines.join('\n') + '\n', 'utf8');

  summary.push({
    repo,
    score: { before: oldReport.riskScore.total, after: newReport.riskScore.total, tierBefore: oldReport.riskScore.tier, tierAfter: newReport.riskScore.tier },
    ...counts,
  });
  console.log(
    `${repo}: ${oldReport.riskScore.total}→${newReport.riskScore.total} (${oldReport.riskScore.tier}→${newReport.riskScore.tier}) · retained ${counts.retained} · reclassified ${counts.reclassified} · suppressed ${counts.suppressed} · new ${counts.newlyDetected} · unexplained ${counts.unexplained}`,
  );
}

writeFileSync(join(NEW_ROOT, 'SUMMARY.json'), JSON.stringify({ generatedAt: new Date().toISOString(), summary }, null, 2) + '\n', 'utf8');
console.log('summary written:', join(NEW_ROOT, 'SUMMARY.json'));
