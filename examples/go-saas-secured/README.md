# go-saas-secured — the secured reference state (Track B end-to-end validation)

The **secured reference** of the `go-saas` fixture: the same functional
surface with independently designed security controls. Scanned through the
full engine pipeline, it must produce **zero teardown findings** — the
negative control that proves the eight detections disappear on correctly
secured code (and not because a provider failed to run; the Provider
Execution section shows every provider's status).

## Controls (one per rule)

| Rule | Control |
| --- | --- |
| TD-002 | explicit `MaxTokens` cap on the LLM call |
| TD-008 | `organization_id` tenant filter from the authenticated session |
| TD-016 | secret from the environment, fail-fast |
| TD-032 | identity from the authenticated session (context) |
| TD-033 | placeholder arguments, no string building |
| TD-042 | argument array, no shell |
| TD-050 | signature verification before body decode |
| TD-051 | tier derived server-side from the provider-verified subscription |

## Isolation rules

- Synthetic credentials only — nothing here is a real secret.
- Never deployed as a public service; it compiles only to make gosec happy.
- `stubs/` provides minimal offline SDK surfaces (`openai-go`, Stripe
  `webhook`) so the module type-checks without network access or a go.sum.

## States (Phase B step 5)

1. **vulnerable** — `examples/go-saas`: known defects + expected findings.
2. **secured reference** — this state: independently designed controls.
3. **agent-remediated** — a disposable copy modified via the generated
   `FIX-PROMPTS.md`; it must satisfy the same functional and security
   invariants as this reference.
