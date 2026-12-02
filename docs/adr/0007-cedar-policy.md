# ADR-0007: Cedar policy engine

## Status

Accepted (target intent; feature-gated adapter scaffold, not production-verified)

## Date

2026-12-02

## Context

PRD §8.2 and §9 select Cedar for authorization. The gateway must decide allow, deny or require-approval for each tool call using principal (a task token with scopes), action (a tool), resource and context (taint labels, time, call count). Defaults are deny, with forbid overriding permit.

Forces:
- Policy code must be analyzable and fast, and embeddable in a Rust `core` crate that stays free of I/O.
- Policy errors deny (PRD §8.6), so evaluation must be deterministic and bounded.
- Beginners write YAML scopes; power users write raw Cedar. The YAML form compiles to Cedar.
- `docs/STATUS.md` records no Cedar guarantee sign-off.

## Decision

Use `cedar-policy` (v4 in the workspace manifest) as the policy engine.

- Keep the in-memory policy model and evaluation seam in `crates/core` without a Cedar dependency.
- Expose a feature-gated (`cedar`) adapter that compiles Cedar text and evaluates `(principal, action, resource, context)` requests.
- Effects are `permit` and `forbid`; the gateway handles the `@approval("required")` annotation as a require-approval outcome.
- Simple YAML scopes compile to Cedar as a developer-facing convenience; raw Cedar remains the authority.
- Policy versions feed the decision-cache key (PRD §7, ADR-0011).

Out of scope: a verified YAML compiler, a verified `scopegate policy check` CI gate, measured evaluation latency, and any production enforcement claim.

## Alternatives considered

### Option A: OPA / Rego
- **Pros:** mature policy language and ecosystem.
- **Cons:** heavier runtime, harder to embed, per PRD §9.
- **Why not:** rejected in PRD §9 on runtime weight and embeddability.

### Option B: Cedar (chosen)
- **Pros:** analyzable, fast, deny-by-default semantics that match the gateway's fail-closed intent.
- **Cons:** newer ecosystem; integration still needs wiring and version verification.
- **Why chosen:** fits the Rust core and the stated authorization model.

## Consequences

### Positive
- Deny-by-default and forbid-precedence intent is already modeled in `core` primitives, so semantics can be tested before full integration.
- One policy language serves CI checks, the dashboard editor and runtime evaluation.

### Negative / trade-offs
- Two representations (YAML and Cedar) need a compiler that must not drift from raw Cedar semantics.
- Feature-gated adapter code is not the same as enforced runtime policy.

### Follow-ups
- [ ] Wire the Cedar adapter into the request path with fail-closed error handling.
- [ ] Implement and test YAML-to-Cedar compilation and `@approval` handling.
- [ ] Add the CI policy check and publish evaluation evidence before claiming guarantees.

## References

- [PRD §8.2 and §9](../PRD.md)
- [Status](../STATUS.md)
- [ADR-0011: Policy decision cache](./0011-decision-cache.md)
