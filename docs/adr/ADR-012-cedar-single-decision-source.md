# ADR-012: Cedar single decision source, starter policy pack, tools/list filtering

Date: 2026-12-22
Status: Accepted
Supersedes: none (adds to ADR-011 scope grammar)

## Context

ScopeGate has a Cedar adapter (`crates/core/src/policy.rs:967`, feature `cedar`) compiled into the gateway, but MCP policy decisions are **not** yet Cedar-sourced:

- `mcp.rs:1780-1785` falls back to local `[[rule]]` evaluation (`evaluate(&preq, &state.config.rules)`) whenever no Cedar policy source is configured. Cedar is therefore optional, not the single decision source.
- `[[rule]]` is compiled to in-memory `Rule` values (`config.rs:850-858`), never to Cedar. There is no starter policy pack.
- `policy_allows_mcp` (`mcp.rs:412`) lets a store-backed policy **grant** (`permit`) independently of Cedar, so the store is a second grant source — violating "single decision source."
- `tools/list` filtering (`filter_visible_tools`, `mcp.rs:438`) already calls `policy_allows_mcp`, so it inherits whatever decision source is in place.

The request model (`Principal`/`Action`/`Resource`/`Context`), deny-by-default, `Forbid` override, deny-all empty set, CLI scope grammar (`action[:resource-glob]`, ADR-011), and split listener/auth middleware are all in place and tested. Phase 1 must not regress those.

## Decision

Make Cedar the single decision source for MCP policy grants, ship a starter policy pack, and keep `tools/list` filtered per verified principal.

### 1. Cedar engine always initialized at startup

`AppState::initialize_cedar_engine` (`state.rs:1446`) is invoked unconditionally during gateway startup (and on reload). It compiles a single `PolicySet` from:

1. the **starter policy pack** (see §2), then
2. each `[[rule]]` compiled to a Cedar policy (§3), then
3. the optional inline `cedar_policy` (§4), then
4. the optional `cedar_policy_path` (§4).

`cedar_policy` and `cedar_policy_path` remain mutually exclusive and are **merged into the same compiled set** (not a replacement). There is **no** local `[[rule]]` fallback for MCP grants: if no Cedar source is configured at all, the starter pack alone applies (empty additional rules → deny-all by Cedar semantics).

If compilation fails, gateway startup fails closed (error), matching the existing `from_path`/`compile` fail-closed behavior.

### 2. Starter policy pack

A minimal starter pack permits only the safe/read surface; everything else is denied by Cedar's default-deny (no catch-all permit, no catch-all forbid needed):

```
permit(principal, action == Action::"initialize", resource);
permit(principal, action == Action::"ping", resource);
permit(principal, action == Action::"tools/list", resource);
permit(principal, action == Action::"tools/call", resource == Resource::"gateway.health");
```

Consequences:
- `tools/call:demo.forbidden`, `tools/call:github.create_issue`, etc. → Deny (fail-closed).
- `tools/list`, `ping`, `initialize` remain permitted for any principal (exempt-method short-circuit in `is_exempt_method` already bypasses the gate for these methods; the pack documents them as permitted too).
- Operators add `[[rule]]` or `cedar_policy` to broaden scope.

### 3. Compiling `[[rule]]` to Cedar

Each `RuleSection { principal, action, resource, decision }` becomes one Cedar policy:

- Exact `resource` → `resource == Resource::"<resource>"`.
- Resource glob (`*`/`?`) → Cedar `like`: `like(resource, "<pattern>%)` where glob `*` → `%`, `?` → `_`, and literal `\`, `%`, `_` are escaped (`\\`, `\%`, `\_`). All other characters are literal. No glob subsumption inference (matches ADR-011 rule 4).
- Exact `action` → `action == Action::"<action>"`. (Scope grammar already validates the action is a known MCP action at issue/attenuate time; gateway enforcement checks action+resource.)
- `principal`: exact match `principal == Principal::"<principal>"` when principal is non-empty; if principal is empty/omitted the policy matches any principal (omit the principal clause).
- `decision = "permit"` → plain `permit(...)`. `decision = "forbid"` → `forbid(...)`. `decision = "require_approval"` → `permit(...) @decision("require_approval")` (detected by existing `is_require_approval_policy`, `policy.rs:1172`).
- Policy id: `rule_<n>` for rules, `require_approval_rule_<n>` for approval-marked rules (so annotation detection + id detection both work).

Cedar semantics give us deny-by-default and forbid-overrides-permit for free, matching the existing `evaluate` semantics (`policy.rs:775`).

### 4. `mcp.rs`: always evaluate through Cedar; store vetoes only

Replace the `else { evaluate(&preq, &state.config.rules) }` local-rule fallback (`mcp.rs:1780-1785`) with Cedar evaluation only. When the Cedar engine is `None` (defensive; should not occur post-startup), deny-all (`Forbid`) rather than local rules.

`policy_allows_mcp` (`mcp.rs:412`) becomes:
- Grant: Cedar permit only (new `cedar_allows_mcp` helper evaluating `PolicyRequest { principal, action, resource, context: default }`).
- Store-backed active policy: **veto only**. If the store policy matches and denies/forbids, the result is false. A store `permit` does **not** grant beyond Cedar.

This preserves `tools/list` filtering (`filter_visible_tools`) and approval gating while making Cedar the single grant source. `demo_forbidden_call` special-case and preview/dry-run behavior (`state.config.dry_run`) are unchanged.

### 5. `config.rs`: mutual-exclusivity validation

Add validation in `build_gateway_config`/`load_gateway_config_from_path`: if both `cedar_policy` and `cedar_policy_path` are non-empty, return a startup error. Env vars `GATEWAY_CEDAR_POLICY` / `GATEWAY_CEDAR_POLICY_PATH` follow the same rule.

### 6. Tests (red first, then implementation)

- `crates/core/tests/cedar_single_decision_source.rs`:
  - starter pack permits `initialize`/`ping`/`tools/list`/`tools/call:gateway.health`; denies `tools/call:demo.forbidden` and unknown tools; default-deny with empty pack.
  - `[[rule]]` compilation: exact match permit/forbid, resource glob `*`/`?` matching/non-matching, `require_approval` annotation, empty principal matches any, unknown action still evaluated as literal.
  - deny precedence: Cedar `forbid` overrides `permit`; `require_approval` flag set on approval-marked policies.
  - fail-closed: malformed Cedar policy text → engine compile error; eval error → `Forbid`.
- `crates/gateway/tests/cedar_policy_filter.rs` (using existing `state_with_store`/`permit_all_config` helpers where applicable):
  - `tools/list` filtered to Cedar-permitted tools for a verified principal; denied tools excluded.
  - `tools/call:demo.forbidden` → `403`/`policy_denied_or_missing` audited (fail-closed, non-preview).
  - `tools/call:gateway.health` → permitted via starter pack.
  - store policy forbid vetoes a Cedar permit; store permit alone does **not** grant when Cedar denies.
  - `cedar_policy` + `cedar_policy_path` both set → config load error.
  - gateway with no Cedar source still denies-all via starter pack (engine initialized from pack).

### 7. Gate

`cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all --all-features`, plus the new Cedar tests under the `cedar` feature. Re-run the quickstart blocked-attack probe (`demo.forbidden` denied + audited) after merge.

## Consequences

- MCP grants come from one compiled Cedar policy set; local `[[rule]]` no longer decides grants independently.
- Store-backed policy can narrow (veto) but not widen (grant) access — a behavior change for store `permit`-only policies; operators should express grants in Cedar/`[[rule]]`.
- `tools/list` continues to be fail-closed per tool (`filter_visible_tools`).
- Cedar compile errors at startup are surfaced as config errors (fail-closed startup).
- No new dependencies; `cedar-policy` already a dependency with `cedar` feature enabled in the gateway.

## Cedar 4 syntax notes (verified at compile/test)

Cedar 4.15 (schema-less, empty entity set) does **not** provide `like`/`startsWith`/`endsWith`/regex, and does **not** support attribute access (`.id`) against request entities. Boolean conjunction is `&&` (not `and`). Therefore:

- Exact `[[rule]]` principal/action/resource compile to Cedar entity equality:
  `principal == Principal::"x" && action == Action::"y" && resource == Resource::"z"`.
- Resource globs (`*`/`?`) in `[[rule]]` cannot be expressed precisely; they are compiled as exact literal matches (fail-closed: a glob only matches an entity literally named that way). This is a documented preview limitation; operators needing prefix/substring matching should use exact resources until Cedar gains `like`.
- Rich `Match` variants (`Prefix`/`Suffix`/`Contains`/`AnyOf`) add no Cedar constraint in this preview; `[[rule]]` from config only ever produces `Match::exact`.
- Context-gated rules (`when_tainted`, `when_args_sensitive`, `when_budget_or_rate_exceeded`) compile to Cedar context conditions (`context.taint_present`, etc.), which are supported.

## Consequences

- MCP grants come from one compiled Cedar policy set; local `[[rule]]` no longer decides grants independently.
- Store-backed policy can narrow (veto) but not widen (grant) access — a behavior change for store `permit`-only policies; operators should express grants in Cedar/`[[rule]]`.
- `tools/list` continues to be fail-closed per tool (`filter_visible_tools`).
- Cedar compile errors at startup are surfaced as config errors (fail-closed startup).
- No new dependencies; `cedar-policy` already a dependency with `cedar` feature enabled in the gateway.

---

Implementation complete on branch `p1-1-cedar-single-decision-source` (red tests → implementation → gate → PR/merge into protected `main`).
