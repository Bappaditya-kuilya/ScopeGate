# ScopeGate TypeScript SDK (HTTP client, scaffold)

**Status:** fetch-based HTTP client toward current gateway APIs. Integration scaffold, not production-hardened.

## Current state (factual)

- `package.json`: `@scopegate/sdk` (`0.0.1-dev`, private), exports compiled ESM JavaScript at `dist/index.js` and declarations at `dist/index.d.ts`. The package remains private because this preview is not approved for public npm publishing; local tarballs can be packed and installed.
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

Requirements: Node.js `>=18` and npm. CI uses Node 20.

```bash
cd sdk/ts
npm ci
npm run typecheck
npm run build
npm test
npm pack --dry-run
```

`npm ci` installs the pinned TypeScript development compiler. `npm test` builds the same `dist/` artifact shipped in the tarball, runs the existing mock HTTP tests, and verifies that a fresh plain Node.js project can install and import the packed SDK. The `prepack` hook builds the package before packing, and the dry-run lists compiled JavaScript and declarations, not raw TypeScript.

The SDK uses ESM. Use `import` from JavaScript or TypeScript (no transpiler is required for JavaScript consumers). CommonJS `require` is not advertised on the minimum supported Node version.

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

`dist/` is generated, ignored by git, and included in npm tarballs.

Remaining integration limits:

- The SDK CI job does not run a live gateway.
- The SDK is a preview scaffold.
- Mock server responses follow current gateway contracts but can differ from a real configured gateway.
- Mock HTTP tests do not establish actual gateway policy or security enforcement.
- No live gateway test covers policy, token, or broker behavior.

## Remaining gaps

- Stable client-side auth helpers beyond the optional bearer token/header; token issuance/attenuation remains in `scopegatectl`, not the SDK.
- Approval wait/poll/stream consumers, richer retry/backoff strategies, tracing propagation, public publish workflow.
- Integration tests against a live gateway and S2 configuration (env-gated only elsewhere; SDK has none yet).

See `README.md` for build and run instructions.
