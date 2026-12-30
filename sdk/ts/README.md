# ScopeGate TypeScript SDK (HTTP client, scaffold)

**Status:** fetch-based HTTP client toward current gateway APIs. Integration scaffold, not production-hardened.

## Current state (factual)

- `package.json`: `@scopegate/sdk` (`0.0.1-dev`, private), exports `src/index.ts`.
- Thin preview HTTP client (not security-signed-off); gateway-side enforcement includes Cedar single-source policy, signed Biscuit tokens, optional keyed audit, and stdio upstream dispatch, but the SDK itself only sends requests and surfaces fail-closed responses.
- `src/index.ts` implements `ScopeGateClient` (uses `fetch`) for current gateway surfaces:
  - ops: `GET /healthz`, `GET /readyz`, `GET /metrics`
  - tasks: `GET/POST /v1/tasks`, `GET /v1/tasks/{id}`, `POST /v1/tasks/{id}/revoke`
  - audit: `POST /v1/audit` (query body), `GET /v1/audit/verify`
  - approvals: `GET /v1/approvals` (query params), `GET /v1/approvals/{id}`, create/resolve via `POST /v1/approvals` and path resolve fallback
  - policies: `GET/POST /v1/policies`
  - MCP: `POST /mcp` via gateway wrapper (`client.mcp(...)` sends `{ payload_json: "<json-rpc>", upstream? }`) and `client.tools.call(...)`
- Request handling: unwraps gateway `ApiResponse` envelopes to `body` for v1/ops responses, preserves MCP wrapper responses (`{ ok, payload_json, fail_closed }`), throws `ScopeGateError` on HTTP/envelope errors, and performs minimal retry once on transient failures (network / 502 / 503 / 504). MCP calls may be denied/fail-closed depending on policy/auth/runtime.
- Types/helpers aligned to current contracts where practical; behavior still depends on evolving gateway/store wiring (fail-closed semantics, limited MCP methods/tools, store-backed approvals/audit).

## Usage

```ts
import { ScopeGateClient } from "@scopegate/sdk";

const client = new ScopeGateClient({ baseUrl: "http://localhost:8080" });
console.log(await client.health());
console.log(await client.ready());
console.log(await client.listPolicies());
try {
  console.log(await client.approvals.list());
} catch (e) {
  console.error("approvals unavailable", e);
}
console.log(await client.mcp("initialize", { clientInfo: { name: "sdk", version: "dev" } }, 1));
console.log(await client.tools.call("gateway.health"));
```

## Testing

Requirements:

- Node.js `>=18` (from `package.json`). CI runs Node 20. Verified locally on Node 24.
- Network access on the first run if TypeScript is not cached, because `npm test` uses `npx` to fetch `typescript`.

Run unit and local mock HTTP tests:

```bash
cd sdk/ts
npm test
```

`npm test` compiles `src/index.ts` into `.test-dist/` (ignored by git), then runs `tests/*.test.mjs` with `node --test`.

- `tests/client.test.mjs`: injected-fetch unit tests for origin, bearer token, redirect, retry, and query behavior.
- `tests/integration.test.mjs`: local HTTP integration tests against an in-process mock server on `127.0.0.1` with an ephemeral port.

On Windows with Node 20, `npm test` can fail because `node --test` does not expand `tests/*.test.mjs` through `cmd.exe`. Use this verified workaround after compilation:

```bash
cd sdk/ts
npx --yes -p typescript tsc src/index.ts --ignoreConfig --module nodenext --moduleResolution nodenext --target es2022 --skipLibCheck --outDir .test-dist
node --test tests/client.test.mjs tests/integration.test.mjs
```

TypeScript typecheck (TypeScript is not a declared dependency in `package.json`):

```bash
cd sdk/ts
npx --yes -p typescript tsc -p tsconfig.json --noEmit
```

This command is verified. `npm run typecheck` and `npm run build` require an available TypeScript compiler, which is not declared as a package dependency. If `tsc` is not available in a clean checkout, use the `npx` commands above. To produce `dist/`, use:

```bash
npx --yes -p typescript tsc -p tsconfig.json
```

No running gateway is required for `npm test`. The mock tests use synthetic data and dummy tokens only.

The SDK CI job runs mock tests and does not start a live gateway. Other repository CI jobs may launch managed gateways for their own checks.

Optional live gateway smoke test:

- Start the gateway locally. See the [root README](../../README.md#2-run-the-gateway-local-sqlite-demo) for local startup instructions.
- Agent plane is `http://127.0.0.1:8080` for `/healthz`, `/readyz`, and `/mcp`.
- Admin plane is `http://127.0.0.1:8081` for `/metrics` and `/v1/*`. Admin routes need `Authorization: Bearer <admin token>`.
- The SDK does not choose a plane; set `baseUrl` for the route you call.

```ts
const agent = new ScopeGateClient({ baseUrl: "http://127.0.0.1:8080" });
console.log(await agent.health());
```

`.test-dist/` is generated and ignored by git. The cleanup commands below are intended to run from the repository root:

- POSIX: `rm -rf sdk/ts/.test-dist`
- Windows cmd: `rmdir /s /q sdk\ts\.test-dist`

Remaining integration limits:

- The SDK CI job does not run a live gateway.
- The SDK is a preview scaffold.
- Mock server responses follow current gateway contracts but can differ from a real configured gateway.
- Mock HTTP tests do not establish actual gateway policy or security enforcement.
- No live gateway test covers policy, token, or broker behavior.

## Remaining gaps

- Stable client-side auth helpers beyond the optional bearer token/header; token issuance/attenuation remains in `scopegatectl`, not the SDK.
- Approval wait/poll/stream consumers, richer retry/backoff strategies, tracing propagation, build artifacts/publish workflow.
- Integration tests against a live gateway and S2 configuration (env-gated only elsewhere; SDK has none yet).

See `README.md` for build and run instructions.
