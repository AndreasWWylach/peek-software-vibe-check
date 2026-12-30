// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview AI remediation prompts (FIX-PROMPTS.md).
 *
 * Turns a machine-readable `peek-report.json` into copy-paste prompts any AI
 * coding agent can act on — Claude Code, Cursor, Codex, aider, OpenCode with
 * DeepSeek, … — grounding each prompt in the finding's evidence (file:line,
 * message) and its teardown's fixSummary, never in generic advice. The
 * verification step is the closed loop the other scanners lack: re-run the
 * same scan and confirm the specific finding is gone.
 */
import { severityRank } from './scoring.mjs';
import { authorityOf } from './assessment.mjs';

/** @typedef {import('./types.mjs').Finding} Finding */
/** @typedef {import('./types.mjs').Report} Report */
/** @typedef {import('./assessment.mjs').RemediationMode} RemediationMode */

/** One remediation group: findings that share a fix. */
/**
 * @typedef {Object} RemediationGroup
 * @property {'teardown' | 'hygiene' | 'dependency'} kind
 * @property {string} title — group heading.
 * @property {string | null} teardownId — TD id (teardown groups only).
 * @property {string | null} ruleId — hygiene rule id (hygiene groups only).
 * @property {string | null} message — shared explanation (deterministic pick).
 * @property {string | null} fixSummary — shared fix (the group's strategy evidence).
 * @property {string | null} rationale — the members' assessed rationale (why this mode was chosen).
 * @property {RemediationMode} mode — fix / investigate / harden / review / none (REG-008, B-03).
 * @property {RemediationMode | null} assessmentMode — the members' effective authorized action (S1B-F04; null when findings carry no assessment).
 * @property {boolean} unsupported — members carry an unsupported-abstraction disposition.
 * @property {string} key — the complete grouping identity (kind, id, title, disposition, mode, strategy) used as the deterministic sort tie-breaker.
 * @property {Array<{ file: string; line: number | null; note: string }>} locations
 * @property {Array<{ package: string; ecosystem: string | null; cveIds: string[]; version: string | null; fixedVersion: string | null }>} packages
 * @property {'critical' | 'high' | 'medium' | 'low'} severity — the group's highest severity.
 * @property {boolean} advisory — every member is advisory (policy signal, not scored).
 */

/**
 * Group actionable findings into remediation groups.
 *
 * A1 contracts (Phase B backlog A1):
 * - **Conservative grouping (REG-018/B-03):** findings group only on POSITIVE
 *   evidence of a compatible strategy — same teardown/hygiene id, same title
 *   AND the same fixSummary text. Different fix text (e.g. the catalog's
 *   Stripe-specific TD-016 wording next to a provider's generic wording) splits
 *   into separate groups instead of contaminating one prompt.
 * - **Permutation invariance:** every merge (message/fixSummary pick, group
 *   order, location order) is deterministic — the output does not depend on
 *   provider ordering or finding discovery sequence.
 * - **Dependency CVEs** collapse into ONE group — "upgrade these packages" is
 *   a single remediation, listing every affected package.
 *
 * Groups are ordered by highest severity first (teardown groups beat equal
 * hygiene groups — curated fixes outrank linter noise), then by title and key.
 * @param {Finding[]} findings
 * @returns {RemediationGroup[]}
 */
export function groupRemediationFindings(findings) {
  /** @type {Map<string, RemediationGroup>} */
  const byKey = new Map();

  for (const finding of findings) {
    const key = remediationKey(finding);
    let group = byKey.get(key);
    if (!group) {
      group = emptyGroup(finding, key);
      byKey.set(key, group);
    }
    if (finding.severity && severityRank(finding.severity) > severityRank(group.severity)) {
      group.severity = finding.severity;
    }
    if (group.advisory && !finding.advisory) group.advisory = false;
    // Deterministic shared-text picks (permutation invariance): prefer
    // non-empty, then the lexicographically smallest wording.
    group.message = betterText(group.message, finding.message);
    group.fixSummary = betterText(group.fixSummary, finding.fixSummary);
    group.rationale = betterText(group.rationale, finding.assessment?.rationale ?? null);
    if (finding.kind === 'dependency' && finding.dependency) {
      group.packages.push({
        package: finding.dependency.package,
        ecosystem: finding.dependency.ecosystem,
        cveIds: finding.dependency.cveIds,
        version: finding.dependency.version,
        fixedVersion: finding.dependency.fixedVersion ?? null,
      });
      continue;
    }
    group.locations.push({
      file: finding.file,
      line: finding.line,
      note: finding.inTests
        ? 'in a test/fixture file — reported, not scored'
        : finding.advisory
          ? 'advisory — reported, not scored'
          : '',
    });
  }

  const groups = [...byKey.values()];
  for (const group of groups) {
    group.mode = deriveMode(group);
    // Deterministic member ordering (insertion order depends on provider
    // execution order — sort by file/line for permutation invariance).
    group.locations.sort((a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0));
    group.packages.sort((a, b) => {
      const byName = a.package.localeCompare(b.package);
      if (byName !== 0) return byName;
      return (a.ecosystem ?? '').localeCompare(b.ecosystem ?? '');
    });
  }

  return groups.sort((a, b) => {
    const sev = severityRank(b.severity) - severityRank(a.severity);
    if (sev !== 0) return sev;
    // Curated teardown fixes outrank linter noise at equal severity.
    /** @param {RemediationGroup} g */
    const curated = (g) => (g.kind === 'teardown' ? 0 : g.kind === 'dependency' ? 2 : 1);
    const kind = curated(a) - curated(b);
    if (kind !== 0) return kind;
    const title = a.title.localeCompare(b.title);
    if (title !== 0) return title;
    // Total order: the COMPLETE grouping identity (kind, id, title,
    // disposition, mode, strategy) is the final tie-breaker — identical
    // inputs sort identically regardless of insertion order, and groups that
    // differ only in disposition/mode never compare as equal.
    return a.key.localeCompare(b.key);
  });
}

/**
 * Pick the deterministic "better" of two texts: non-empty wins over null, then
 * lexicographically smallest (so equal groups merge identically in any order).
 * @param {string | null} current
 * @param {string | null | undefined} incoming
 * @returns {string | null}
 */
function betterText(current, incoming) {
  const next = incoming ?? null;
  if (!current) return next;
  if (!next) return current;
  return next < current ? next : current;
}

/**
 * Stage 1B closure (S1B-F04) — the EFFECTIVE authorized per-finding action,
 * computed BEFORE grouping from the authoritative assessment (which
 * assessFindings has already reconciled):
 *
 * - dependency findings → `fix` (universal upgrade strategy).
 * - defect authority → the assessment's fix mode.
 * - any recorded mode `fix` without defect authority → `investigate`
 *   (a fix label never authorizes correction by itself).
 * - other assessed modes (`investigate`/`harden`/`review`/`none`) pass
 *   through unchanged.
 * - unassessed findings: advisory → `review`, unsupported → `review`,
 *   otherwise `investigate` (B-03 safe fallback).
 *
 * The grouping identity uses this effective action, so members with
 * different ACTUAL authority never share a prompt regardless of their
 * recorded labels — no first-member/majority/all-members authority policy.
 * @param {Finding} finding
 * @returns {RemediationMode}
 */
function effectiveActionOf(finding) {
  if (finding.kind === 'dependency') return 'fix';
  const assessment = finding.assessment;
  if (assessment) {
    // S1B-MC03: established non-defect evidence can neither authorize
    // correction nor create an investigation obligation — regardless of a
    // contradictory recorded mode.
    if (authorityOf(finding) === 'non-defect') return 'none';
    if (assessment.mode === 'fix') {
      return authorityOf(finding) === 'defect' ? 'fix' : 'investigate';
    }
    return assessment.mode;
  }
  if (finding.advisory === true) return 'review';
  return 'investigate';
}

/**
 * Derive the group's remediation mode from its members' effective action
 * (S1B-F04): every member of a group carries the SAME effective authorized
 * action (the grouping key enforces it), so the group mode IS the members'
 * action — no group-level authority judgment exists. The defensive
 * investigate default is unreachable for engine-built groups (the effective
 * action is always computed) and exists only for future callers.
 * @param {RemediationGroup} group
 * @returns {RemediationMode}
 */
function deriveMode(group) {
  if (group.kind === 'dependency') return 'fix'; // universal upgrade strategy
  return group.assessmentMode ?? 'investigate';
}

/**
 * A stable, dedup-safe key for one remediation group — includes the strategy
 * text so incompatible strategies can never share a group (REG-018), AND the
 * EFFECTIVE authorized per-finding action (S1B-F04) so findings with
 * different actual authority can never share a prompt, regardless of their
 * recorded disposition/mode labels (no group-level authority judgment).
 * @param {Finding} finding
 * @returns {string}
 */
function remediationKey(finding) {
  if (finding.kind === 'dependency') return 'dep:all';
  const strategy = finding.fixSummary?.trim() ?? '';
  const action = effectiveActionOf(finding);
  if (finding.kind === 'teardown') {
    return `td:${finding.teardownId ?? '?'}:${finding.title}:${action}:${strategy}`;
  }
  return `hy:${finding.source?.ruleId ?? '?'}:${finding.title}:${action}:${strategy}`;
}

/**
 * Create the initial group for a finding.
 * @param {Finding} finding
 * @param {string} key
 * @returns {RemediationGroup}
 */
function emptyGroup(finding, key) {
  const isDependency = finding.kind === 'dependency';
  return {
    kind: finding.kind,
    // One group holds EVERY dependency CVE — title it by the remediation, not
    // by whichever CVE happened to sort first.
    title: isDependency ? 'Upgrade dependencies with known advisories' : finding.title,
    teardownId: finding.kind === 'teardown' ? finding.teardownId : null,
    ruleId: finding.kind === 'hygiene' ? (finding.source?.ruleId ?? key) : null,
    message: isDependency ? null : finding.message,
    fixSummary: isDependency ? null : finding.fixSummary,
    rationale: finding.assessment?.rationale ?? null,
    mode: isDependency ? 'fix' : 'investigate', // re-derived after the loop
    assessmentMode: isDependency ? 'fix' : effectiveActionOf(finding),
    unsupported: finding.assessment?.disposition === 'unsupported',
    key,
    locations: [],
    packages: [],
    severity: finding.severity,
    advisory: finding.advisory === true,
  };
}

/**
 * Render `FIX-PROMPTS.md` from a report.
 * @param {Report} report
 * @returns {{ markdown: string; count: number }}
 */
export function renderFixPrompts(report) {
  const groups = groupRemediationFindings(report.findings ?? []);
  // I5-03 semantic worklist correction: awareness-only observations (mode
  // `none`) are NOT engineering assignments — they leave the numbered task
  // population entirely and render as an informational section (no task
  // numbers, no unchecked work obligations). Their evidence is preserved in
  // the assessment record (peek-report.json) and the report's advisory
  // sections.
  const actionable = groups.filter((group) => group.mode !== 'none');
  const awarenessOnly = groups.filter((group) => group.mode === 'none');
  /** @type {string[]} */
  const lines = [];

  lines.push(`# Fix Prompts — ${report.engine?.name ?? 'vibe-check'} remediation guide`);
  lines.push('');
  lines.push(
    `Generated from \`peek-report.json\` (${new Date(report.generatedAt ?? Date.now()).toISOString().slice(0, 10)}).`,
  );
  lines.push(
    'Copy ONE section at a time into any AI coding agent that can edit files —',
    'Claude Code, Cursor, Codex, aider, OpenCode (incl. DeepSeek) — or use the',
    'bundled Claude Code skill (`skills/vibe-check/`). Fix, verify, move on.',
  );
  lines.push('');

  if (actionable.length === 0 && awarenessOnly.length === 0) {
    lines.push('No actionable findings — nothing to fix.');
    return { markdown: lines.join('\n') + '\n', count: 0 };
  }

  if (actionable.length > 0) {
    lines.push(`## Checklist (${actionable.length} remediation items)`);
    lines.push('');
    actionable.forEach((group, index) => {
      const sev = group.severity.toUpperCase();
      lines.push(`- [ ] ${index + 1}. ${groupHeading(group)} — ${sev} — ${group.mode.toUpperCase()}`);
    });
    lines.push('');
    lines.push('---');
    lines.push('');
  } else {
    lines.push('No actionable findings — nothing to fix.');
    lines.push('');
  }

  actionable.forEach((group, index) => {
    lines.push(`## Fix ${index + 1} — ${groupHeading(group)}`);
    lines.push('');
    lines.push(`**Mode:** ${modeBlurb(group.mode)}`);
    lines.push('');

    const locations = group.kind === 'dependency' ? group.packages : group.locations;
    const bullet = locations
      .map((location) => {
        if (group.kind === 'dependency') {
          const pkg = /** @type {{ package: string; ecosystem: string | null; cveIds: string[]; version: string | null; fixedVersion: string | null }} */ (location);
          const cves = pkg.cveIds.length > 0 ? ` (${pkg.cveIds.join(', ')})` : '';
          const version = pkg.version ? ` — observed ${pkg.version}` : '';
          const fixed = pkg.fixedVersion ? ` — advisory-record fixed version: ${pkg.fixedVersion}` : ' — advisory-record fixed version: not established';
          return `- \`${pkg.package}\`${pkg.ecosystem ? ` [${pkg.ecosystem}]` : ''}${version}${fixed}${cves}`;
        }
        const loc = /** @type {{ file: string; line: number | null; note: string }} */ (location);
        // S3D-A-F01/A01: never fabricate a location — findings without an
        // established file/line render no location bullet.
        if (!loc.file && loc.line == null) return '';
        const note = loc.note ? ` — ${loc.note}` : '';
        return `- \`${loc.file}${loc.line ? `:${loc.line}` : ''}\`${note}`;
      })
      .filter((entry) => entry !== '')
      .join('\n');

    if (group.kind === 'dependency') {
      lines.push('**Affected packages:**');
      lines.push(bullet);
      lines.push('');
      // I5-02: evidence-appropriate dependency guidance — fixed-version
      // evidence is communicated only where the advisory record establishes
      // it (per-component bullet); no fabricated compatible upgrade targets,
      // no generic blanket advice. Exploitability, reachability and
      // application impact stay unestablished.
      lines.push('**Fix:** Upgrade each affected component to a non-vulnerable',
        'version. Where the advisory record establishes a fixed version it is',
        'listed on the component bullet above; otherwise consult the advisory',
        'or ecosystem database for the first fixed release — do not guess a',
        'target version. Then re-run the lockfile install for the affected',
        'ecosystem(s), run the project\'s test suite, and re-scan.',
        'Exploitability and reachability of these advisories in THIS',
        'application are not established by the scanner.',
      );
      lines.push('');
    } else {
      if (bullet !== '') {
        lines.push('**Locations:**');
        lines.push(bullet);
        lines.push('');
      }
      if (group.message) {
        lines.push('**What\'s wrong:**');
        lines.push(group.message);
        lines.push('');
      }
      renderModeDirective(lines, group);
      if (group.teardownId) {
        lines.push(`**Deep dive:** https://peek.software/teardowns/${group.teardownId}`);
        lines.push('');
      }
    }

    renderScopeAndVerify(lines, group);
    lines.push('---');
    lines.push('');
  });

  if (awarenessOnly.length > 0) {
    lines.push('## Awareness-only observations');
    lines.push('');
    lines.push(
      'These observations are recorded for awareness only — they are NOT',
      'engineering assignments, they carry no task numbers, and no modification',
      'is expected. Their evidence is preserved in the assessment record.',
    );
    lines.push('');
    for (const group of awarenessOnly) {
      lines.push(`### ${groupHeading(group)}`);
      lines.push('');
      const locations = group.kind === 'dependency' ? group.packages : group.locations;
      const bullet = locations
        .map((location) => {
          if (group.kind === 'dependency') {
            const pkg = /** @type {{ package: string; ecosystem: string | null; cveIds: string[]; version: string | null; fixedVersion: string | null }} */ (location);
            const version = pkg.version ? ` (observed ${pkg.version})` : '';
            return `- \`${pkg.package}\`${pkg.ecosystem ? ` [${pkg.ecosystem}]` : ''}${version}`;
          }
          const loc = /** @type {{ file: string; line: number | null; note: string }} */ (location);
          if (!loc.file && loc.line == null) return '';
          return `- \`${loc.file}${loc.line ? `:${loc.line}` : ''}\``;
        })
        .filter((entry) => entry !== '')
        .join('\n');
      if (bullet !== '') {
        lines.push(bullet);
        lines.push('');
      }
      if (group.message) {
        lines.push(group.message);
        lines.push('');
      }
      // I5-F04: where potentially useful remediation information is retained
      // for an awareness-only observation, it is presented as CONDITIONAL
      // information — never as an assigned action. The entry must not issue
      // an unconditional modification instruction while stating that no
      // action is expected.
      if (group.fixSummary) {
        lines.push(`**Conditional information (not an assigned action):** ${group.fixSummary}`);
        lines.push('');
      }
      lines.push('**No action:** recorded for awareness only — no modification is expected.');
      lines.push('');
      lines.push('---');
      lines.push('');
    }
  }

  lines.push('');
  lines.push(
    'When every box above is ticked, record the result in the team\'s run log',
    '(e.g. `docs/BUILD_RUN_<date>.md`) as `- [x] <finding id> — fixed in <file>`,',
    '`- [x] <finding id> — investigated, <conclusion + evidence>`, or',
    '`- [ ] <finding id> — false positive, <why>` when you intentionally left it.',
    'A later scan can then cross-check each claim against the code.',
  );

  return { markdown: lines.join('\n') + '\n', count: actionable.length };
}

/**
 * A compact heading for a group: `TD-033: String-concatenated SQL`.
 * @param {RemediationGroup} group
 * @returns {string}
 */
function groupHeading(group) {
  const id = group.teardownId ?? group.ruleId;
  return id ? `${id}: ${group.title}` : group.title;
}

/**
 * S3D-A-F01/A01: is this remediation group credential-classed on ESTABLISHED
 * metadata (teardown TD-016 or the gosec G101 rule identity)? Only these
 * groups may carry credential-specific investigation examples.
 * @param {RemediationGroup} group
 * @returns {boolean}
 */
function isCredentialGroup(group) {
  return group.teardownId === 'TD-016' || group.ruleId === 'G101';
}

/**
 * Render the group's action directive. C1/C2: the MODE determines the whole
 * prompt structure — a catalog fixSummary is subordinate to the assessment and
 * is never rendered as a mandatory instruction outside fix mode.
 * @param {string[]} lines
 * @param {RemediationGroup} group
 */
function renderModeDirective(lines, group) {
  switch (group.mode) {
    case 'fix':
      lines.push('**Fix:**');
      lines.push(group.fixSummary ?? 'Correct the defect at each location below.');
      lines.push('');
      break;
    case 'investigate':
      // REG-008/B-03 + suspected credentials: evidence first, code later.
      // S3D-A-F01/A01: the credential-specific example renders ONLY for
      // credential-class groups (TD-016 / G101). Unrelated groups receive
      // neutral investigation guidance — no leaked credential examples.
      lines.push('**Investigate:**');
      if (isCredentialGroup(group)) {
        lines.push(
          'Establish whether the finding exists at each location BEFORE changing',
          'code — e.g. confirm whether a credential-like value is a real secret',
          'or a placeholder fixture. If you confirm a genuine defect or live',
          'credential, remediate it and record the evidence; otherwise document',
          'your conclusion and leave the location unchanged.',
        );
      } else {
        lines.push(
          'Establish whether the finding exists at each location BEFORE changing',
          'code. If you confirm a genuine defect, remediate it and record the',
          'evidence; otherwise document your conclusion and leave the location',
          'unchanged.',
        );
      }
      renderRationale(lines, group);
      lines.push('');
      break;
    case 'harden':
      lines.push('**Evaluate:**');
      lines.push(
        'This is an optional defense-in-depth observation, not a demonstrated',
        'defect. Evaluate whether the change fits this application — a',
        'legitimate outcome is NO change (e.g. a single-tenant app may not',
        'need row-level security).',
      );
      if (group.fixSummary) {
        lines.push('');
        lines.push(`Possible hardening (only where appropriate): ${group.fixSummary}`);
      }
      renderRationale(lines, group);
      lines.push('');
      break;
    case 'review':
      lines.push('**Review:**');
      lines.push(
        'Examine the observation — an advisory or a control the engine could',
        'not conclusively assess (not scored). Document your decision; the',
        'finding may legitimately REMAIN after review.',
      );
      renderRationale(lines, group);
      lines.push('');
      break;
    default:
      lines.push('**No action:**');
      lines.push('Recorded for awareness only — no modification is expected.');
      lines.push('');
  }
}

/**
 * Render the recorded assessment rationale — the agent must know WHY the
 * engine chose this mode, not just what to do.
 * @param {string[]} lines
 * @param {RemediationGroup} group
 */
function renderRationale(lines, group) {
  if (!group.rationale) return;
  lines.push('');
  lines.push(`**Why this assessment:** ${group.rationale}`);
}

/**
 * Render mode-specific scope, guardrails and verification criteria (C2).
 *
 * - fix: mandatory correction, full scope, control-preservation guardrail,
 *   behavioral verification + re-scan (honest about what a re-scan proves).
 * - investigate: gather evidence before code changes; conclusion + evidence
 *   is the completion criterion.
 * - harden: optional; may legitimately end in no change.
 * - review: document a decision; re-scan disappearance is NOT required.
 * - none: nothing to render.
 * @param {string[]} lines
 * @param {RemediationGroup} group
 */
function renderScopeAndVerify(lines, group) {
  const preserveControls = [
    '- Do not remove or weaken existing security controls while changing code —',
    'sanitizers, signature verification, checksums and auth checks stay.',
  ];
  switch (group.mode) {
    case 'fix':
      lines.push('**Scope:**');
      lines.push(
        '- Fix every location listed above.',
        '- Then search this codebase for the same pattern and fix those occurrences too.',
        '- Do not change unrelated behavior, and keep the public API/UX identical.',
      );
      // REG-024: remediation must preserve existing security controls.
      lines.push(...preserveControls);
      lines.push('');
      lines.push('**Verify:**');
      lines.push(
        '- Run the project\'s own test suite and any behavioral or security-specific',
        'verification relevant to this change.',
        '- Re-run the same `vibe-check run --config <your-config>` that produced this',
        'report and confirm none of the locations above is reported again.',
      );
      lines.push(
        'Note: a re-scan confirms only that the detection condition no longer',
        'triggers — it does not by itself prove the vulnerability is corrected;',
        'behavioral verification remains the team\'s responsibility.',
      );
      break;
    case 'investigate':
      lines.push('**Scope:**');
      lines.push('- Examine each location; do not modify code until the question is settled.');
      // Punch list §4.2: an investigation that CONFIRMS a real defect and
      // transitions into code changes is a code-modifying action — it gets
      // the same preservation guardrail and behavioral verification as Fix.
      lines.push(...preserveControls);
      lines.push('');
      lines.push('**Verify:**');
      lines.push(
        '- Record the conclusion and supporting evidence for every location',
        '(real defect → remediated with evidence; fixture/placeholder → documented).',
        'A finding may remain if it was intentionally left.',
      );
      lines.push(
        '- If you confirmed a genuine defect and changed code, run the project\'s',
        'own test suite and any behavioral or security-specific verification —',
        'a re-scan confirms only that the detection condition no longer triggers.',
      );
      break;
    case 'harden':
      lines.push('**Scope:**');
      lines.push(
        '- Evaluate each location; implement only where appropriate, or document',
        'why no change is needed.',
      );
      // Any mode that may lead to code modification carries the guardrail.
      lines.push(...preserveControls);
      lines.push('');
      lines.push('**Verify:**');
      lines.push(
        '- Document the decision per location. If implemented, verify the benefit',
        'and that existing behavior is preserved.',
      );
      break;
    case 'review':
      lines.push('**Scope:**');
      lines.push('- Examine the observation and document a decision; the finding may remain.');
      lines.push(...preserveControls);
      lines.push('');
      lines.push('**Verify:**');
      lines.push(
        '- A documented decision (accepted, rejected, or mitigated) closes this item —',
        're-scan disappearance is NOT required.',
      );
      break;
    default:
      break;
  }
  lines.push('');
}

/**
 * One-line instruction per remediation mode (REG-008).
 * @param {RemediationMode} mode
 * @returns {string}
 */
function modeBlurb(mode) {
  switch (mode) {
    case 'fix':
      return 'Fix — apply the correction below, verify with tests and a re-scan.';
    case 'harden':
      return 'Harden — optional defense-in-depth; implement only where appropriate.';
    case 'investigate':
      return 'Investigate — establish whether the finding exists before changing anything.';
    case 'review':
      return 'Review — examine and document a decision; the finding may remain.';
    case 'none':
      return 'No action — recorded for awareness only.';
    default:
      return mode;
  }
}
