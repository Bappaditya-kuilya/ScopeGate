# ADR-0006: Biscuit tokens for task capability credentials

## Status

Accepted (target intent; feature-gated adapter scaffold, not production-verified)

## Date

2026-12-02

## Context

PRD §8.1 and §9 select Biscuit as the format for task capability tokens. The gateway sits between an agent and its tools, so a token must carry scopes, expiry and a call budget, and a parent must be able to mint a strictly narrower child. The legacy `reference/` scope-intersection rule (`child = parent ∩ requested`) has to survive the port, now enforced cryptographically.

Forces:
- Verify offline on the request hot path. PRD §8.5 says the hot path touches no database.
- Check revocation without a store lookup per call.
- Rotate keys with an overlap window so in-flight tokens stay valid.
- This is an S1 preview. `docs/STATUS.md` records no Biscuit guarantee sign-off.

## Decision

Use `biscuit-auth` (v5 in the workspace manifest) as the token format for task capability credentials.

- A root token is issued by the gateway root key with scopes, expiry and a call budget.
- Attenuation appends caveats only, so a child can never widen its parent's scope. This replaces the scope-intersection rule with cryptographic enforcement.
- Verification is offline against a root key; revocation IDs are checked against a small in-memory set synced from the store; keys carry a `kid` with an overlap window during rotation.
- `crates/core` keeps the dependency feature-gated (`biscuit`) and exposes adapter hooks for parsing, verifying and attenuating encoded tokens. The pure token model stays usable without the dependency.

Out of scope: production key custody, verified runtime revocation sync, rotation operations, and any claim that enforcement is live or signed off.

## Alternatives considered

### Option A: JWT
- **Pros:** broad tooling support.
- **Cons:** cannot attenuate offline without re-issuing the token.
- **Why not:** PRD §9 rejects it for exactly this reason.

### Option B: Macaroons
- **Pros:** also support attenuation.
- **Cons:** less tooling, per PRD §9.
- **Why not:** weaker ecosystem for the same property.

### Option C: Biscuit (chosen)
- **Pros:** native attenuation maps to the parent ∩ child rule; offline verification fits the no-DB hot path.
- **Cons:** smaller ecosystem; key and revocation state still need operational wiring.
- **Why chosen:** matches the existing scope logic and the stated latency path.

## Consequences

### Positive
- Gives the scope-intersection rule a cryptographic enforcement path.
- Adapter hooks let `core` exercise token semantics before runtime wiring.

### Negative / trade-offs
- Revocation and rotation add state machines the gateway must operate correctly.
- Feature-gated adapter code can be mistaken for enforced behavior if docs are careless.

### Follow-ups
- [ ] Wire the adapter into the request path and verify attenuation end to end.
- [ ] Implement and test revocation-ID sync and `kid` rotation overlap.
- [ ] Record evidence before claiming token guarantees or sign-off.

## References

- [PRD §8.1 and §9](../PRD.md)
- [Status](../STATUS.md)
- [ADR-0003: Fail-closed semantics](./0003-fail-closed-scaffold-semantics.md)
