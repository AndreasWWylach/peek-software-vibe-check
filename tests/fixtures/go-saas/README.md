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
2. **secured reference** — a separate copy with independently designed
   controls (to be added).
3. **agent-remediated** — a disposable copy modified via the generated
   `FIX-PROMPTS.md`; it must satisfy the same functional and security
   invariants as the secured reference.
