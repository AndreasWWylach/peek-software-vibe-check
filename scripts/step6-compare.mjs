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
 *   reclassified           — still present but no longer scored (inTests /
 *                            advisory / disposition changed / severity changed)
 *   suppressed             — gone, with class-level verified-FP or explicit
 *                            assessment evidence (see SUPPRESSED_REASONS)
 *   no longer detected     — gone; the detecting provider still ran (zero
 *                            matches) but no class-level evidence yet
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
 * Class-level reasons that turn an absence into a SUPPRESSED transition with
 * verified evidence, instead of a bare 'no longer detected'. Each entry maps a
 * teardownId / ruleId to the evidence for its expected disappearance.
 * @type {Record<string, string>}
 */
const SUPPRESSED_REASONS = {
  'TD-017': 'Phase A reconciliation: 67/70 individually confirmed FPs; the 3 Phase A review candidates (shell test, Output-only example test, one unrecorded) fall under the same root-cause class fix — Go test-analysis gate + language-aware handling',
  'TD-016': 'explicit classification: synthetic / placeholder credential (synthetic-credential contract)',
  'TD-051': 'REG-012 (ac05dec): checkout pattern-nots corrected — verified FP regression',
  'xss-dangerously-set-html': 'REG-025 (3bf719a): direct sanitizer calls at the sink are recognized — verified FP regression',
};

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

  // Hygiene findings that were scored in the frozen engine are compared too —
  // the campaign accounting must not silently drop them (ChatGPT review §7).
  const oldHygiene = (oldReport.findings ?? []).filter((f) => f.kind === 'hygiene' && f.advisory !== true);
  const newHygieneKeys = new Set(
    (newReport.findings ?? [])
      .filter((f) => f.kind === 'hygiene')
      .map((f) => keyOf(f)),
  );

  /** @type {Array<{ transition: string; teardownId: string; file: string; line: number | null; detail: string }>} */
  const rows = [];

  for (const [key, oldFinding] of oldKeys) {
    const newFinding = newKeys.get(key);
    if (!newFinding) {
      const provider = oldFinding.source?.provider ?? '?';
      const ran = (newReport.providerExecution ?? []).find((r) => r.provider === provider);
      const ranOk = ran && ran.status.startsWith('completed');
      const id = oldFinding.teardownId ?? oldFinding.source?.ruleId ?? '?';
      const reason = SUPPRESSED_REASONS[id];
      // The same file:line may still be detected under another kind (e.g. a
      // synthetic secret reclassified to an advisory hygiene finding) — say so
      // instead of claiming a zero-match run.
      const reclassifiedMatch = (newReport.findings ?? []).find(
        (f) => f.file === oldFinding.file && (f.line ?? 0) === (oldFinding.line ?? 0),
      );
      rows.push({
        transition: !ranOk ? 'unexplained disappearance' : reason ? 'suppressed' : 'no longer detected',
        teardownId: id,
        file: oldFinding.file,
        line: oldFinding.line,
        detail: !ranOk
          ? `provider ${provider} did not complete (${ran?.status ?? 'missing record'}) — INVESTIGATE`
          : reason
            ? reclassifiedMatch
              ? `${reason}; still detected but reclassified to ${reclassifiedMatch.kind}/${reclassifiedMatch.source?.ruleId ?? '?'} (${reclassifiedMatch.assessment?.disposition ?? 'confirmed'}) in the corrected report`
              : `${reason}; provider ${provider} ran with zero matches at this location`
            : reclassifiedMatch
              ? `reclassified to ${reclassifiedMatch.kind}/${reclassifiedMatch.source?.ruleId ?? '?'} in the corrected report (no class-level evidence yet)`
              : `provider ${provider} ran with zero matches at this location (no class-level evidence yet)`,
      });
      continue;
    }
    const disposition = newFinding.assessment?.disposition ?? 'confirmed';
    const scored =
      newFinding.advisory !== true &&
      newFinding.inTests !== true &&
      disposition !== 'unsupported' &&
      disposition !== 'suppressed';
    const severityChanged = newFinding.severity !== oldFinding.severity;
    if (!scored || disposition !== 'confirmed' || severityChanged) {
      const extra = [
        disposition !== 'confirmed' ? `disposition ${disposition}` : '',
        newFinding.advisory ? 'advisory' : '',
        newFinding.inTests ? 'test fixture (not scored)' : '',
        severityChanged ? `severity ${oldFinding.severity}→${newFinding.severity}` : '',
      ].filter(Boolean);
      rows.push({
        transition: 'reclassified',
        teardownId: oldFinding.teardownId ?? oldFinding.source?.ruleId ?? '?',
        file: oldFinding.file,
        line: oldFinding.line,
        detail: extra.join('; '),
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
      const disposition = newFinding.assessment?.disposition ?? 'confirmed';
      rows.push({
        transition: 'newly detected',
        teardownId: newFinding.teardownId ?? newFinding.source?.ruleId ?? '?',
        file: newFinding.file,
        line: newFinding.line,
        detail: `new in corrected engine (${newFinding.severity}${disposition !== 'confirmed' ? `; disposition ${disposition}` : ''})`,
      });
    }
  }
  for (const oldHygieneFinding of oldHygiene) {
    if (newHygieneKeys.has(keyOf(oldHygieneFinding))) continue;
    const ruleId = oldHygieneFinding.source?.ruleId ?? '?';
    const reason = SUPPRESSED_REASONS[ruleId];
    rows.push({
      transition: reason ? 'suppressed' : 'no longer detected',
      teardownId: ruleId,
      file: oldHygieneFinding.file,
      line: oldHygieneFinding.line,
      detail: reason
        ? `${reason}; hygiene provider ran, zero matches at this location`
        : 'hygiene finding absent in corrected engine; provider ran with zero matches (no class-level evidence yet)',
    });
  }

  const counts = {
    retained: rows.filter((r) => r.transition === 'retained').length,
    reclassified: rows.filter((r) => r.transition === 'reclassified').length,
    suppressed: rows.filter((r) => r.transition === 'suppressed').length,
    noLongerDetected: rows.filter((r) => r.transition === 'no longer detected').length,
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
    `| ${counts.reclassified} | reclassified (not scored / disposition changed) |`,
    `| ${counts.suppressed} | suppressed (verified FP regression or explicit assessment reason) |`,
    `| ${counts.noLongerDetected} | no longer detected (provider ran, no class-level evidence yet) |`,
    `| ${counts.newlyDetected} | newly detected |`,
    `| ${counts.unexplained} | unexplained disappearance (investigate) |`,
    '',
    '## Detail',
    '',
    '| Transition | TD | File:line | Detail |',
    '| --- | --- | --- | --- |',
  ];
  const order = { retained: 0, reclassified: 1, suppressed: 2, 'no longer detected': 3, 'newly detected': 4, 'unexplained disappearance': 5 };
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
    `${repo}: ${oldReport.riskScore.total}→${newReport.riskScore.total} (${oldReport.riskScore.tier}→${newReport.riskScore.tier}) · retained ${counts.retained} · reclassified ${counts.reclassified} · suppressed ${counts.suppressed} · no-longer-detected ${counts.noLongerDetected} · new ${counts.newlyDetected} · unexplained ${counts.unexplained}`,
  );
}

writeFileSync(join(NEW_ROOT, 'SUMMARY.json'), JSON.stringify({ generatedAt: new Date().toISOString(), summary }, null, 2) + '\n', 'utf8');
console.log('summary written:', join(NEW_ROOT, 'SUMMARY.json'));
