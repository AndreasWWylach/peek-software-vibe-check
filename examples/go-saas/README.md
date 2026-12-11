# go-saas — deliberately vulnerable fixture app (Track B end-to-end validation)

A minimal, realistic Go SaaS app with **eight deliberately introduced
defects**, one per shipped Go teardown rule. It is scanned through the FULL
engine pipeline (`vibe-check run`) and every entry in `expected-findings.json`
must appear in the resulting report — the end-to-end positive-detection
evidence required by the Phase B release gate (B-11, ChatGPT §12).

## Ground truth

`expected-findings.json` defines the expected security behavior INDEPENDENTLY
of the current rule patterns: the defect description is the ground truth, and
the rules must catch it. A rule matching the wrong expression does not pass
merely because the teardown id appears somewhere in the report — the file
must match too.

## Isolation rules

- Synthetic credentials only — nothing here is a real secret.
- Never deployed as a public service; it compiles only to make gosec happy.
- The `stubs/` directory provides a minimal offline SDK surface
  (`github.com/openai/openai-go`) so the module type-checks without network
  access or a go.sum.

## States (Phase B step 5)

1. **vulnerable** — this state: known introduced defects + expected findings.
2. **secured reference** — `examples/go-saas-secured`: the same functional
   surface with independently designed controls; must scan to ZERO teardown
   findings (negative control, asserted by `tests/go-saas.test.mjs`).
3. **agent-remediated** — a disposable copy modified via the generated
   `FIX-PROMPTS.md`; it must satisfy the same functional and security
   invariants as the secured reference. Procedure (one-off experiment, not
   CI): copy this directory to a scratch location, run
   `vibe-check run --config peek-config.json`, feed each section of the
   generated `FIX-PROMPTS.md` to an AI coding agent, then re-run the scan
   and compare against the secured reference's invariant set (all eight
   teardowns silent, Provider Execution shows the detectors ran).
