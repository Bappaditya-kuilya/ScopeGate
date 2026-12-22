# ADR-011: Task token scope grammar

Date: 2026-12-22
Status: Accepted

## Context

Task tokens used a flat opaque string compared for exact equality with the MCP
action (`tools/call`). Operators reasonably tried to scope a token to a tool
name (for example `gateway.health` or `github.create_issue`), which never
matched `tools/call` and produced confusing denials (N-4). The model also had
no way to constrain a token to a subset of tools.

## Decision

A scope is one of:

- `action` — grants the action for every resource.
- `action:resource-glob` — grants the action only for resources whose name
  matches the glob.

Rules:

1. Action is the outer MCP method (`tools/call`, `tools/list`, `resources/read`,
   `prompts/get`, ...), never the tool name itself. For tool calls the resource
   is the tool name (`gateway.health`, `github.create_issue`).
2. Glob supports `*` (any run of characters, including empty) and `?` (one
   character); all other characters match literally.
3. `scopegatectl token issue` and `token attenuate` validate scopes before
   reading the root key. Unknown actions or malformed syntax fail with an error
   that names the accepted `action` / `action:resource-glob` forms and shows
   the correct form for a tool name.
4. Attenuation keeps the existing conservative rule: child scopes must be an
   exact subset of parent scope strings. Glob subsumption is not inferred.
5. Gateway enforcement checks both action and resource
   (`TaskToken::allows_scope_for`); the compatibility helper
   `TaskToken::allows_scope("action:resource")` treats the part after the first
   colon as a literal resource.

## Consequences

- Tokens can be least-privilege per tool: `tools/call:github.issues.*`.
- Operators cannot silently mint a token whose scope can never match a call.
- Old exact scopes keep working: a policy/token using `tool.invoke` still
  matches action `tool.invoke`, and `tool:read` matches action `tool` resource
  `read`.
