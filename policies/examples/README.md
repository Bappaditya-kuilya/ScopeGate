# Policy examples

Illustrative least-privilege policy/scope definitions for ScopeGate.

## Files

- `allow-readonly.yaml` — **illustrative, not runtime-loaded** YAML example (no YAML→engine loader exists).
- `runtime-rules.example.toml` — `[[rule]]` snippet matching the gateway config schema (`principal`, `action`, `resource`, `decision`).

## Current state / alignment

- MCP grants are evaluated by one compiled Cedar policy set at startup: the built-in starter safe-surface pack (`initialize`, `ping`, `tools/list`, `tools/call gateway.health`) plus optional `cedar_policy`/`cedar_policy_path` and validated `[[rule]]` entries. Setting both Cedar config sources is a startup error.
- Core supports `Permit` / `Forbid` / `RequireApproval`, deny-by-default, and `Forbid`-wins semantics; config `[[rule]]` entries compile into that Cedar set. Store-backed policy bodies are typed JSON and can veto (forbid) a Cedar permit but cannot grant.
- Under Cedar 4.15 (schema-less), `[[rule]]` resource globs (`*`/`?`) compile as exact literal resource matches; use exact resources or a Cedar policy. Configuration/cedar compile errors fail closed at startup.
- `policies_path`/YAML policy loading is not implemented; treat `allow-readonly.yaml` as future-facing design intent. Taint/approval/budget context-gated rules compile to supported Cedar context conditions (`when_tainted`, etc.).

## Usage intent

- For a runnable local preview, copy rules from `runtime-rules.example.toml` into `scopegate.toml`/`scopegate.toml.example`-style config and run `scripts/run_sqlite_demo.sh` or `scripts/run_gateway.sh`.
- The shipped `scopegate.toml.example` demo rules are intentionally broad and **not** a secure default; `docker/scopegate.toml` keeps only the starter safe surface plus a no-op rule.
- Keep examples least-privilege and explicit; prefer `Forbid`/`RequireApproval` for risky actions and external egress under taint.

## Notes

- See `scopegate.toml.example`, `docs/adr/ADR-012-cedar-single-decision-source.md`, and `SECURITY.md` for current limits and blockers.
