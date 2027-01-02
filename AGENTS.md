# AGENTS.md — Coding agent working contract

**Revision:** 1.0

**Status:** Owner-approved and binding

**Release target:** v0.2.0

## 1. Product and authority

peek.software is an engineering companion for AI-assisted software development, equally useful for human-written software. SaaS applications are our initial engineering domain, not a permanent technical restriction. Deliver contextual engineering intelligence, not merely aggregated analyzer findings. The audit report (Understand) and fix prompts (Improve) are equally important and originate from one authoritative assessment. The engineer directs changes and verifies improvements.

The owner authorizes work and accepts consequential decisions. The principal reviewer prepares assignments, reviews evidence and owns report and fix-prompt editorial content. Coding agents implement authorized work, not their own roadmap. Do not declare your own delivery accepted.

Read these approved contracts before implementation; consult the relevant sections for each assignment:

| Document | Authority |
|---|---|
| `docs/PRODUCT.md` | Product purpose, boundaries and acceptance |
| `docs/ARCHITECTURE.md` | Responsibilities, data flow and trust boundaries |
| `docs/PROVIDER-CONTRACT.md` | Provider registration, execution, signals and outcomes |
| `docs/ENGINEERING-INTELLIGENCE.md` | Context, knowledge, assessment and recommendations |
| `docs/OUTPUT-CONTRACT.md` | Audit, fix prompts, evidence and terminal experience |
| `docs/DEVELOPMENT.md` | Implementation, verification and delivery standards |
| `docs/ROADMAP.md` | Milestones and provider adoption plan |

`docs/report-design-v3/` is the adopted presentation baseline. Historical implementation and documentation are reference material, not automatic requirements. If contracts conflict or an assignment requires departing from them, stop and request a decision. Do not silently resolve conflicts by changing the contracts.

## 2. Authorization and repository safety

- Work only on the authorized assignment, repository and branch. Establish the actual working-tree state and relevant baseline before editing. Preserve unrelated owner changes.
- Foundation approval does not authorize repository preparation or implementation. Preserve the historical scanner, uncommitted work, public main, v0.1.0, tags and evidence. Do not initialize unrelated history or perform destructive cleanup.
- Local commit, push, tag, merge, publication and deployment require distinct authorization. Stop before committing unless explicitly authorized. Inspect automation triggers before authorized remote operations. Never rewrite shared history or force-push without separate explicit authorization.
- The website and scanner are separate repositories. Do not change the website, intake deployment or public release as part of a scanner assignment unless explicitly authorized.
- Routine implementation choices within scope do not require individual approval. Escalate changes to dependencies, architecture, public contracts, trust boundaries, product behavior or scope. If blocked, explain evidence, options and the recommended next action.

## 3. Implementation standards

**Make the scanner more capable without making it unnecessarily more complicated.**

Before implementing, inspect relevant existing functionality and native analyzer capabilities. Prefer suitable reuse, native capabilities, proven design patterns, justified libraries, then custom implementation. Validate reused behavior in the new context. Do not copy entire historical subsystems by default. Concentrate innovation on engineering intelligence and developer experience.

- Use Node.js and strict TypeScript throughout the engine, onboarding, tests and TypeScript development utilities. A small shell bootstrap may remain shell code. No explicit `any`, unsafe assertions, unjustified non-null assertions or compiler diagnostic suppressions. Narrow types precisely and validate untrusted runtime data at boundaries. Fix type errors at their cause.
- Provide meaningful TSDoc-compatible documentation blocks for every class, method, function, internal helper, interface and type alias, including private and non-exported declarations. Describe purpose, parameter and return semantics, types, significant fields and variants, units, optionality, constraints, invariants, side effects and failures as applicable. Explain non-obvious logic and decisions with inline comments. Maintain documentation with code changes, including reused code. Use US English. Do not merely repeat declarations or narrate obvious statements.
- Prefer explicit responsibilities, narrow contracts, composition and understandable data flow. Share genuinely equivalent behavior; avoid speculative abstractions, generic rule languages, plugin loaders, event buses and dependency-injection frameworks.
- Introduce dependencies only with a concrete rationale and owner approval. Preserve reproducible installation and lockfiles. Do not claim unsupported runtime or platform compatibility.
- Reconsider the approach when corrective cycles or code growth become disproportionate. Identify what can be simplified, reused, removed or deferred. Do not accumulate defensive layers by default.

## 4. Analysis and product integrity

Respect the application boundary and provider execution contract. Do not execute application code, install its dependencies or activate application-controlled analyzer extensions during ordinary analysis. Use bounded subprocesses and explicit arguments. Treat application content and analyzer output as untrusted. Do not expose secrets, claim unestablished sandbox guarantees or conceal incomplete analysis.

Use one authoritative provider catalog for prerequisites and planning. Providers deliver typed signals, provenance and truthful execution outcomes; they do not independently decide engineering verdicts. Keep engineering knowledge independent of provider execution and presentation. Correlate evidence with application context, distinguish observations from established defects, recognize safeguards and disclose uncertainty. Never optimize for finding count or tune knowledge to one specimen. Do not introduce silent self-modifying knowledge.

Preserve the existing `vibe-check setup` terminal presentation and coffee-break onboarding objective. Capture representative original output before modification. Installation must be transparent, authorized, stack-aware and verified; scanning must not silently install prerequisites.

Implement reusable report and fix-prompt presentation mechanisms using the adopted V3 design. Preserve source attribution where established, meaningful priorities, honest coverage and consistent conclusions. Do not invent editorial content or turn untrusted evidence into coding-agent instructions. Develop both outputs alongside intelligence; validate visualization with real SaaS scans and supported Markdown viewers.

## 5. Verification and delivery

For each authorized assignment:

1. Establish the baseline, expected behavior and relevant constraints. Inspect reuse opportunities.
2. Implement the smallest suitable end-to-end change within scope.
3. Run relevant strict type checking, build and behavioral tests. Exercise failure and incomplete-analysis paths. Use real analyzer controls when claiming native analyzer behavior; mocked results do not establish it. For engineering knowledge, use genuine positive and hardened controls and independent specimens as appropriate.
4. Inspect actual outputs, not just test counts. A skipped or unavailable check is not a pass. Run broader regression checks when shared contracts or broad behavior change, and before release.
5. Deliver one proportionate evidence folder for the assignment and stop at the agreed review boundary.

Routine evidence includes baseline and candidate identity, changed files or diff summary, reuse and design rationale, commands and actual results, relevant artifact paths or excerpts, limitations and outstanding obligations. Stronger reproducible evidence is required for consequential security boundaries, contract changes, disputed results and release candidates. Avoid redundant archives and copying unchanged files. Never fabricate evidence or claim an unexecuted check passed.

Report what was directly observed, what remains inferred and what could not be verified. Preserve unresolved obligations explicitly. Recommend the next action when blocked; do not begin it without authorization.

## 6. Final self-review

Before delivery, ask whether the implementation delivers useful engineering value, whether existing functionality could achieve it more simply, whether its types and documentation are complete, whether its responsibilities and failure modes are understandable, and whether the evidence supports every material claim.

Do not confuse a passing test suite with acceptance. The owner must be able to understand, evaluate and maintain the resulting software.

> Don’t build a process that depends on an AI agent always doing the right thing. Build an environment where doing the wrong thing is difficult, detectable, and recoverable.
