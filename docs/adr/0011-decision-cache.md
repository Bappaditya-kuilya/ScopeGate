# ADR-0011: Policy decision cache to keep the hot path database-free

## Status

Accepted (target intent; not implemented in the S1 scaffold)

## Date

2026-12-02

## Context

PRD §7 lists the Policy component with a "decision cache keyed by (policy version, request shape)". §8.5 states the rule plainly: hot path touches no database, with Biscuit verification plus a cached policy decision only. §6.2 sets added latency targets of p50 ≤ 2 ms and p99 ≤ 10 ms and requires bounded queues with no unbounded growth.

Forces:
- Cedar evaluation plus a database read per call would put a store round trip on every request.
- Policy versions are activatable and rollbackable (PRD §12), so a cached decision must not outlive the version that produced it.
- Sessions are not sticky; taint state is snapshotted and hydrated on a miss (§8.5).

Source check: no decision-cache code exists in `crates/` at this commit. Only PRD §7 and `docs/runbook.md` refer to it.

## Decision

Cache policy decisions in process, keyed by `(policy version, request shape)`.

- The key includes the active policy version so activation and rollback start a fresh key space rather than serving a stale decision.
- The request shape covers principal, action, resource and the context fields policy reads. It is canonicalized before lookup.
- The cache is bounded with an explicit eviction policy, consistent with the no-unbounded-growth requirement.
- Database reads for policy bodies stay off the request path; policy load and version tracking happen outside evaluation.

Out of scope: a shipped cache, measured hit rate or latency, and multi-node invalidation in S2.

## Alternatives considered

PRD records no rejected alternative for this decision. The option below is the one its §8.5 rule rules out.

### Option A: Load active policy from the store on every call
- **Pros:** always current policy; no cache state to manage.
- **Cons:** puts a database read on the request path and makes the latency targets harder to meet.
- **Why not:** conflicts with the §8.5 hot-path rule.

### Option B: Versioned in-process decision cache (chosen)
- **Pros:** keeps the hot path database-free; version in the key prevents stale decisions after activation or rollback.
- **Cons:** needs canonical keys, bounded size and eviction, and per-node memory.
- **Why chosen:** matches the component listed in PRD §7 and the scaling rule in §8.5.

## Consequences

### Positive
- Aligns the policy path with the stated latency targets.
- Version-scoped keys make rollback safe without a cross-node purge in S1.

### Negative / trade-offs
- Request-shape canonicalization is a correctness risk: a missing context field can produce a wrong allow.
- Per-node caches waste memory on N stateless nodes, and S2 has no defined invalidation protocol.

### Gaps
- No implementation in the current source; no cache metrics, eviction policy or canonical key format.
- No evidence that latency targets are met, and no S2 invalidation design.

### Follow-ups
- [ ] Implement the cache with a canonical request-shape key and the policy version in the key.
- [ ] Add bounded eviction and hit/miss metrics.
- [ ] Measure hot-path latency against §6.2 targets and define S2 invalidation before staging it.

## References

- [PRD §7, §8.5 and §6.2](../PRD.md)
- [Runbook](../runbook.md)
- [ADR-0007: Cedar policy engine](./0007-cedar-policy.md)
