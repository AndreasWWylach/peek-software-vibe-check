# peek.software — Vibe Check

**Engineering intelligence for AI-assisted software development.**

Better software starts with understanding it.

peek.software Vibe Check is an open-source engineering companion designed to help developers understand their applications, identify meaningful engineering risks, direct improvements, and verify the results — whether the software was written by humans, AI coding agents, or both.

Our initial focus is Software as a Service (SaaS) applications, without limiting the architecture to SaaS alone.

> **Development status:** This working tree is the foundation for the planned v0.2.0 release. The capabilities described below establish the intended product experience, not a claim of completed implementation. For the existing public release, see the [repository releases](https://github.com/AndreasWWylach/peek-software-vibe-check/releases). Installation instructions and verified capability coverage for v0.2.0 will be published as the implementation matures.

## More than a collection of findings

Established analysis tools provide valuable signals. Vibe Check aims to turn those signals into contextual engineering intelligence: what the evidence means for this application, what deserves attention, what is already working well, and what the engineer can do next.

The intended analysis spans three perspectives:

| Perspective | Engineering questions |
|---|---|
| Local | Are individual functions, queries, dependencies and configuration entries sound? |
| Structural | Are component responsibilities, dependencies and architectural boundaries appropriate? |
| Systemic | Are cross-cutting concerns such as authorization, state management and operational resilience addressed consistently? |

The goal is not to maximize finding counts. It is to deliver useful, evidence-based conclusions, including opportunities to simplify software rather than add more code.

## Understand. Improve. Verify.

Two equally important outputs originate from one engineering assessment:

### Understand — Audit report

`AUDIT-REPORT.md` is intended to explain engineering priorities, significant risks, existing safeguards, architectural concerns and analysis limitations. Findings include supporting evidence and source locations wherever established. A concise overview leads to actionable detail.

### Improve — Fix prompts

`FIX-PROMPTS.md` translates engineering conclusions into standalone assignments for coding agents or human developers. Each assignment defines an objective, evidence, scope, constraints, acceptance criteria and verification steps. Uncertain concerns call for investigation rather than speculative fixes.

Machine-readable evidence supports traceability and integration. The engineer retains authority over changes; generated prompts do not authorize automatic modifications.

### Verify — Close the engineering loop

Develop → Analyze → Understand → Improve → Verify → Continue development.

Repeat analysis and appropriate behavioral tests help establish whether changes achieved their intended results. A scan alone cannot certify that software is secure or production-ready.

## Planned analysis capabilities

The provider architecture is designed to integrate established analyzers and built-in signal collection, while keeping engineering interpretation independent of individual tools. The planned initial sequence is Semgrep, SCC and OSV-Scanner, followed by Gitleaks. Additional providers and knowledge domains will be admitted according to their demonstrated engineering value.

The [roadmap](docs/ROADMAP.md) contains the intended provider portfolio, built-in capabilities and future investigation candidates. It is a development plan, not a list of currently supported tools.

## Developer experience

The intended workflow is a convenient, application-aware setup, minimal configuration, local scanning and clear, visually coherent reports and fix prompts. Onboarding should fit within a typical coffee break under normal installation conditions, with transparent prerequisites, explicit approval before environment changes and verification of installed tools.

The adopted [V3 report design](docs/report-design-v3/) guides the presentation. Its drafts and assets are prototypes, to be refined using real scans of diverse SaaS applications. The existing terminal setup experience guides the CLI design.

## Trust and limitations

- Free and open source; useful guidance does not require paid services.
- Local analysis without required source-code uploads to peek.software or scanner telemetry.
- Core engineering intelligence designed to work without an external LLM.
- Explicit analysis coverage, uncertainty and unavailable capabilities; missing analysis is not a clean result.
- Local execution does not imply enforced isolation. External analyzers may have their own network and resource access behavior.
- The engineer remains responsible for interpretation, implementation decisions and release acceptance.

These are product commitments to be verified during development, not guarantees about an unfinished implementation.

## Development foundation

| Document | Purpose |
|---|---|
| [Product](docs/PRODUCT.md) | Product purpose, scope and commitments |
| [Architecture](docs/ARCHITECTURE.md) | Responsibilities and trust boundaries |
| [Provider contract](docs/PROVIDER-CONTRACT.md) | Provider integration and evidence contracts |
| [Engineering intelligence](docs/ENGINEERING-INTELLIGENCE.md) | Contextual assessment and knowledge evolution |
| [Output contract](docs/OUTPUT-CONTRACT.md) | Reports, fix prompts, evidence and terminal experience |
| [Development](docs/DEVELOPMENT.md) | Engineering and verification standards |
| [Roadmap](docs/ROADMAP.md) | Implementation milestones and provider adoption |
| [AGENTS.md](AGENTS.md) | Coding agent working contract |

The implementation favors strict TypeScript, proven engineering patterns, selective reuse, native capabilities and understandable code. Contributions should follow the development contract and agreed scope.

## Project

- Website: [peek.software](https://peek.software/)
- Repository: [peek-software-vibe-check](https://github.com/AndreasWWylach/peek-software-vibe-check)
- License: see the repository license. Preserve existing licensing and third-party notices during repository preparation.

Scanning is a capability. Engineering intelligence is the differentiation. Actionable guidance is the developer experience. Better software is the purpose.
