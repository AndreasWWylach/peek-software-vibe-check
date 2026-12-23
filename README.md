# peek.software vibe-check

[![License](https://img.shields.io/github/license/AndreasWWylach/peek-software-vibe-check)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D22-green)](https://nodejs.org)
[![Telemetry](https://img.shields.io/badge/telemetry-zero-blue)](https://github.com/AndreasWWylach/peek-software-vibe-check#trust-statement)
[![Release](https://img.shields.io/github/v/release/AndreasWWylach/peek-software-vibe-check?sort=semver)](https://github.com/AndreasWWylach/peek-software-vibe-check/releases)

Open-source, local deep-scan engine for [peek.software](https://peek.software). It turns Peek's teardown catalog into an executable audit of your codebase — running **entirely on your machine, against your own source code**.

> **Release 0.1.0.** The engine runs end-to-end and is golden-tested against real apps — but the rule catalog still covers a growing subset of the teardown catalog, and findings & scoring will keep evolving as it is tuned against real codebases. Treat the report as a strong, specific signal to review — not a finished audit.

> **Status:** 0.1.0 — the engine scans real repos end-to-end with twenty-one providers and sixteen golden-tested teardown rules, plus automatic tenant-identity discovery (Prisma schema + SQL migrations), a helper-aware Firestore rules cross-check (rule/query mismatches, write-denied paths, and cross-product fence reads), and a PostgreSQL/Supabase row-level-security check. The full design doc is internal (not published in this repo); see **[peek.software/scan](https://peek.software/scan)** for more about the scanner.

## Trust statement

1. **Zero telemetry.** The engine never calls peek.software.
2. **Local execution, no isolation guarantee.** `run` executes entirely on your machine. Local execution does **not** establish enforced filesystem, credential or network isolation. The scanner itself performs no network communication except through the external analyzers it invokes: the OSV advisory-API lookup and Trivy's self-managed vulnerability-database updates. Trivy database updates are a documented network surface — **not** an exhaustive guarantee of all possible analyzer network activity: external analyzers may initiate network activity depending on their own configuration and environment. The separately authorized, opt-in `probe <url>` command talks exclusively to the URL you provide. The scanner enforces **no network-isolation guarantee**. Processing of fixed inputs is deterministic; results across runs can differ when analyzer versions, vulnerability databases or advisory data change.
3. **Inert config.** `peek-config.json` is schema-validated data — never executed code.
4. **Open & reviewable.** Apache-2.0. No hidden actions.

## Prerequisites (for all supported stacks)

- Node.js ≥ 22
- [semgrep](https://semgrep.dev) — custom teardown rules (core)
- [osv-scanner](https://google.github.io/osv-scanner) **v2** — dependency CVEs (core)
- [madge](https://github.com/pahen/madge) — circular-dependency graph → architecture findings (core)
- [scc](https://github.com/boyter/scc) — file-size metrics → monolithic-file findings (core)
- [gitleaks](https://github.com/gitleaks/gitleaks) — secrets → hardcoded-secret findings (core)
- [eslint](https://eslint.org) **9** — language linter → QA hygiene findings (core)
- [checkov](https://www.checkov.io) — IaC misconfiguration + IAM wildcard scanning (optional)
- [hadolint](https://github.com/hadolint/hadolint) — Dockerfile quality & hygiene lint (optional)
- [trivy](https://trivy.dev) — filesystem vulnerability + secret scanning (optional)
- [bandit](https://bandit.readthedocs.io) — Python security SAST (optional, Python repos only)
- [gosec](https://github.com/securego/gosec) — Go security SAST (optional, Go repos only)
- [phpstan](https://phpstan.org) — PHP static analysis, hallucination checks (optional, PHP ≥ 8.1; composer-installed PHP apps)

The **tests**, **dependency-hygiene**, **security-headers**, **CSRF**, **wildcard-CORS**, **CI**, **rate-limiting**, **Firebase** and **PostgreSQL/Supabase RLS** providers are built into the engine — no binary to install. The **Semgrep PHP packs** (core + Laravel/Symfony/Doctrine/WordPress) are vendored into `rules/vendored/php/` (offline, pinned SHA) and selected automatically from `composer.json`. The **PHPStan framework extensions** (phpstan-symfony, phpstan-doctrine) are likewise vendored into `rules/vendored/phpstan/` — Symfony/Pimcore/Doctrine apps need only the `phpstan` PHAR, no Composer. **Laravel** is the one exception: `larastan` is *not* vendored (it boots the app's own Illuminate), so run `composer require --dev larastan/larastan` inside the Laravel app first.

A missing binary is reported as **"skipped"** in the report — never a failure. The engine degrades gracefully.

## Usage

New to the scanner? The three-step quick start in [SETUP.md](SETUP.md) (or the
one-line `setup.sh` bootstrapper below) gets you from zero to a first scan.

```bash
git clone https://github.com/AndreasWWylach/peek-software-vibe-check.git
cd peek-software-vibe-check
npm install
node bin/vibe-check.mjs run --config /path/to/peek-config.json
```

`peek-config.json` is the inert, schema-validated input (peek.software generates
it for you):

```json
{
  "version": 1,
  "engine": ">=0.1.0",
  "targets": ["src/"],
  "languages": ["typescript"],
  "enabledRules": ["TD-016", "TD-045"]
}
```

This writes `AUDIT-REPORT.md` (human), `peek-report.json` (machine) and
`FIX-PROMPTS.md` (copy-paste AI remediation prompts, one per finding group)
into the current directory. Skip the prompts with `--no-fix-prompts`;
regenerate them from an existing report with `vibe-check fix-prompts`.

See [what a scan looks like](#what-a-scan-looks-like) for a real example of
all three outputs.

### Fix it with AI

Every run also writes **`FIX-PROMPTS.md`**: one copy-paste remediation prompt
per finding group, grounded in the actual finding's evidence (file, line,
message) and its teardown's fixSummary — never generic advice. Paste each
section into any AI coding agent that can edit files (Claude Code, Cursor,
Codex, aider, OpenCode with DeepSeek). Each prompt ends with verification:
re-run the scan and confirm the finding is gone — the fix is proven by the
scanner, not claimed by the model. For Claude Code there is a bundled skill
(`skills/vibe-check/`); `AI-FIX-GUIDE.md` is the harness-neutral version of the
same workflow. A real run's prompts are published as
**[`SAMPLE-FIX-PROMPTS.md`](SAMPLE-FIX-PROMPTS.md)**.

### Onboarding (installer)

One command gets the machine ready — no two-mile setup guide. Every install is
shown (command + source + checksum) before it runs, and is interruptible and
idempotent:

```bash
vibe-check doctor                 # read-only: what's installed / missing / outdated
vibe-check setup                  # interactive installer (y/n/skip per tool)
vibe-check setup --dry-run        # print every planned step, install nothing
vibe-check setup --yes            # non-interactive (accept everything)
vibe-check setup --all            # consider every tool, even those this stack does not need
vibe-check setup --skip madge     # skip a tool
```

`setup` is **stack-aware**: it detects the repo you run it in (package.json,
Python manifests, composer.json, go.mod, Dockerfiles) and auto-skips tools the
stack cannot use — a JS-only repo won't be offered phpstan, a Python repo won't
be offered eslint. Override with `--all`.

Or bootstrap everything from a shell (checks Node ≥ 22, clones the engine,
installs its dependency, puts `vibe-check` on PATH, then runs the onboarding):

```bash
curl -fsSL https://raw.githubusercontent.com/AndreasWWylach/peek-software-vibe-check/main/setup.sh -o setup.sh
less setup.sh   # review before running — transparency first
bash setup.sh
```

### CLI

| Command | Description |
| --- | --- |
| `vibe-check run --config <path>` | Run the scan against a `peek-config.json` |
| `vibe-check run --config <path> [--out <dir>]` | Run the scan against a `peek-config.json` and write reports to `<dir>` |
| `vibe-check run --config <path> --no-fix-prompts` | Run the scan without writing `FIX-PROMPTS.md` |
| `vibe-check fix-prompts --report <path>` | Re-generate `FIX-PROMPTS.md` from an existing `peek-report.json` (no re-scan, offline) |
| `vibe-check probe <url>` | Opt-in, read-only live check of a deployed site you own (bounded requests, private targets rejected) |
| `vibe-check run --config <path> --quiet` | Suppress progress output |
| `vibe-check doctor` | Read-only onboarding check |
| `vibe-check setup` | Interactive onboarding (installs the tools) |
| `vibe-check --version` | Print the engine version |
| `vibe-check --help` | Print help |

## What a scan looks like

One command writes three files — `AUDIT-REPORT.md` (human), `peek-report.json`
(machine), `FIX-PROMPTS.md` (AI remediation):

![vibe-check scanning a marketplace app](assets/vibe-check-scan.png)

**Colors:** cyan = provider section · yellow = counts & risk score · green =
files written · dim = skipped/zero counts · red = errors. Each provider prints
its own count or `skipped`; the run ends with the risk score, the files
written, and the scan duration.

A real (lightly redacted) scan of a marketplace app under development — the same app the [marketplace-rebuild case study](https://peek.software/case-study/marketplace-rebuild) documents:

> **Verdict** — scores **133/350** — Needs Hardening; the top issue is
> **Firestore has no security rules** (2 critical). **Go-Live:** 🔴 Please
> review before going live. **Dependencies:** 18 known CVEs (2 critical).

- **[SAMPLE-REPORT.md](SAMPLE-REPORT.md)** — the full report: verdict, go-live
  readiness, app stack, agent provenance, pillar breakdown, findings with fix
  summaries, advisories, CVEs, and the skipped/disabled checks.
- **[SAMPLE-FIX-PROMPTS.md](SAMPLE-FIX-PROMPTS.md)** — the `FIX-PROMPTS.md`
  from the same run: 15 copy-paste remediation prompts, one per finding group.

`peek-report.json` is the schema-validated machine output (`schema/`) that the
peek.software dashboard consumes:

```json
{ "engine": { "name": "peek.software vibe-check", "version": "0.1.0" },
  "riskScore": { "total": 133, "max": 350, "tier": "amber", "riskPercentage": 38 } }
```

### Covered teardowns

Sixteen golden-tested teardown rules (one per `(TD × language)` group under
`rules/peek/`), each linked to its teardown:

| Rule | Detects |
| --- | --- |
| [TD-002](https://peek.software/teardowns/TD-002) | LLM calls without a `max_tokens` cap (unbounded spend) |
| [TD-008](https://peek.software/teardowns/TD-008) | Tenant-scope violations — IDOR lookups, missing Firestore rules, rule/query mismatches |
| [TD-016](https://peek.software/teardowns/TD-016) | Hardcoded API keys / secrets |
| [TD-032](https://peek.software/teardowns/TD-032) | Cloud handlers reachable without authentication |
| [TD-033](https://peek.software/teardowns/TD-033) | SQL injection via assembled queries |
| [TD-042](https://peek.software/teardowns/TD-042) | Shell command injection |
| [TD-045](https://peek.software/teardowns/TD-045) | TypeScript escape hatches (`@ts-ignore`, `any`) |
| [TD-046](https://peek.software/teardowns/TD-046) | Swallowed exceptions (`except: pass`) |
| [TD-050](https://peek.software/teardowns/TD-050) | Billing webhooks without signature verification |
| [TD-051](https://peek.software/teardowns/TD-051) | Client-controlled billing entitlements |
| [TD-052](https://peek.software/teardowns/TD-052) | Firestore listeners that write back (read/write loops) |
| [TD-054](https://peek.software/teardowns/TD-054) | Failures silently swallowed into falsy defaults |
| [TD-055](https://peek.software/teardowns/TD-055) | Signature checks without a presence check |
| [TD-057](https://peek.software/teardowns/TD-057) | Server-side fetch of request-supplied URLs (SSRF) |
| [TD-058](https://peek.software/teardowns/TD-058) | Weak, fast, unsalted password hashing |
| [TD-059](https://peek.software/teardowns/TD-059) | File uploads without validation (`multer` without `fileFilter`) |

For a full overview of teardowns and their details please visit [https://peek.software/teardowns](https://peek.software/teardowns).

Hardening rules that are not teardown-specific (XSS, secrets, HTTP headers, …)
live under `rules/hygiene/` and run on every scan.

## Development

```bash
npm test             # node:test — unit + parser + golden + integration tests
npm run typecheck    # tsc --noEmit (JSDoc type-checked, @ts-check)
```

Install the twelve provider binaries to run the full suite (unit + parser tests run
without them; golden + integration tests skip when a binary is missing):

```bash
pipx install semgrep
pipx install checkov
npm install -g madge
npm install -g eslint@9
# scc (Linux amd64):
curl -sSL -o /tmp/scc.tar.gz \
  https://github.com/boyter/scc/releases/download/v3.5.0/scc_Linux_x86_64.tar.gz
tar -xzf /tmp/scc.tar.gz -C /tmp
install -m 0755 /tmp/scc ~/.local/bin/scc
# gitleaks (Linux amd64):
curl -sSL -o /tmp/gitleaks.tar.gz \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
tar -xzf /tmp/gitleaks.tar.gz -C /tmp
install -m 0755 /tmp/gitleaks ~/.local/bin/gitleaks
# osv-scanner v2 (Linux amd64):
curl -sSL -o ~/.local/bin/osv-scanner \
  https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64
chmod +x ~/.local/bin/osv-scanner
# hadolint (Linux amd64):
curl -sSL -o ~/.local/bin/hadolint \
  https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-x86_64
chmod +x ~/.local/bin/hadolint
# trivy (Linux amd64):
curl -sSL -o /tmp/trivy.tar.gz \
  https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz
tar -xzf /tmp/trivy.tar.gz -C ~/.local/bin trivy
# bandit (Python):
pipx install bandit
# gosec (Linux amd64):
curl -sSL -o /tmp/gosec.tar.gz \
  https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz
tar -xzf /tmp/gosec.tar.gz -C ~/.local/bin gosec
# phpstan (PHAR, needs PHP ≥ 8.1):
curl -sSL -o ~/.local/bin/phpstan \
  https://github.com/phpstan/phpstan/releases/download/2.3.1/phpstan.phar
chmod +x ~/.local/bin/phpstan
```

- **Golden tests** (`tests/golden.test.mjs`) run each custom Semgrep rule against
  its teardown's `vulnerableCode` (must fire) and `hardenedCode` (must stay silent).
- **Integration test** (`tests/integration.test.mjs`) runs the full engine against
  a checked-in sample app and asserts the report.
- CI (`.github/workflows/ci.yml`) installs the twelve provider binaries and runs
  typecheck + tests on every push.

## Layout

```
bin/            CLI entry
src/            engine — config, scoring, providers, report
schema/         published JSON Schema contracts (config + report)
catalog/        vendored teardown facts snapshot
rules/          custom Semgrep rules — teardown (peek/) + always-on hardening (hygiene/)
skills/         Claude Code remediation skill (vibe-check)
AI-FIX-GUIDE.md harness-neutral remediation workflow for any AI agent
examples/       sample app used by the integration test
tests/          unit, parser, golden, and integration tests
```

## Contributing

The scanner is open (Apache-2.0) precisely so it can be sharpened in the open — contributions that make the scan quieter or catch one more real bug are the most valuable, and very welcome.

- **Rules** — every teardown rule lives in `rules/peek/<TD-id>/` and must ship with a golden test under `tests/golden/fixtures/<td-id>/`: the TD's `vulnerableCode` must fire and its `hardenedCode` must stay silent.
- **Providers** — one module per analysis capability in `src/providers/`; a missing binary degrades gracefully ("skipped"), never fails.
- **Tenant discovery** — data-layer parsers live in `src/tenant/parsers/` and emit a shared `TenantDescriptor` (see the internal design doc §5.4).

Start from an issue or open a small, focused PR. `npm test` (and `npm run typecheck`) is the bar; the design lives in the internal design doc (`docs/`, not published), and `AGENTS.md` is the quick start.

**Branching & releases:** trunk-based — one short-lived branch per teardown or
stack, merged when CI is green. Semver: patch for fixes (`0.1.1`), minor for new
rules or stacks (`0.2.0`); a release is a tag + GitHub release, and published
tags never move.

## License

Apache-2.0 — see `LICENSE`.
