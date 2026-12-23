# ScopeGate Dashboard

Vite + React + TypeScript dashboard scaffold for ScopeGate admin surfaces.

## Structure

- `index.html` — app entry
- `vite.config.ts` — Vite config
- `tsconfig*.json` — TypeScript config
- `.env.example` — API base URL/config
- `src/main.tsx` — React bootstrap
- `src/App.tsx` — navigation shell + SSE stream panel
- `src/types.ts` — API-aligned and view models
- `src/api/config.ts` — `VITE_API_BASE_URL`, token, stream path, timeout
- `src/api/client.ts` — typed gateway client for implemented ops/admin/MCP-adjacent HTTP endpoints
- `src/api/mockApi.ts` / `src/api/mockData.ts` — screen-facing API with gateway-first + mock fallback
- `src/api/useStream.ts` — EventSource hook for `/v1/stream` with reconnect + mock fallback
- `src/screens/` — Timeline, Task Tree, Approvals, Policies, Upstreams, Audit, Benchmark, Dry Run

## Run

A clean checkout has no `node_modules/`. Install from the committed lockfile before any other command:

- `npm ci` (required; `package-lock.json` is the source of truth)
- `npm run dev`
- `npm run build` (`tsc -b && vite build`)

`npm run build` regenerates `dist/` (gitignored) and `tsconfig*.tsbuildinfo` (tracked). Restore the tracked `.tsbuildinfo` files after a build to keep `git status` clean.

## Accessibility checks (scaffold, opt-in)

`e2e/a11y.spec.ts` scans every screen with axe (WCAG 2 A/AA, 2.1 AA) and checks keyboard access to Timeline details. Playwright and axe are not project dependencies; the normal build does not need them. To run the scaffold:

```bash
npm ci
npm install --no-save --package-lock=false @playwright/test @axe-core/playwright
npx playwright install chromium
npm run build && npm run preview -- --port 4173   # keep running
# second shell:
DASHBOARD_URL=http://127.0.0.1:4173 npx playwright test e2e/a11y.spec.ts
```

This is a scaffold, not a CI gate and not an accessibility sign-off; no pass result is claimed. The test file sits outside `src/` so `tsc -b` does not type-check it. `npm ci` removes the temporary tooling and restores the locked dependency tree.

## Config

- `VITE_API_BASE_URL` — gateway base URL (see `.env.example`)
- `VITE_API_TOKEN` — optional bearer token
- `VITE_STREAM_PATH` — SSE path (default `/v1/stream`)
- `VITE_API_TIMEOUT_MS` — request timeout

When unset/unreachable, screens use mock data/fallback behavior and stream falls back to mock events where applicable.

## Current integration notes (factual)

- Typed client covers implemented gateway surfaces where available: `/healthz`, `/readyz`, `/metrics`, `/v1/tasks` (list/create/get/revoke), `/v1/approvals` (list/get/create/resolve), `/v1/audit` (query), `/v1/audit/verify`, `/v1/policies` (get/upsert), and `/v1/stream` (SSE). `/mcp` JSON-RPC dispatch is supported by SDK clients (not a primary dashboard screen flow).
- Approvals UI attempts list/get/resolve flows and degrades gracefully when store/runtime support is unavailable or returns fail-closed/errors.
- Audit view supports store-backed chain verification via `/v1/audit/verify` when available.
- `/v1/upstreams` is not an implemented gateway route in current builds; the Upstreams screen remains forward-compatible and falls back to mock data.
- Gateway responses are envelope-wrapped (`status/body/fail_closed/error`) in current axum handlers; client unwraps with error handling.
- The gateway now compiles Cedar as its single MCP policy source (starter safe-surface pack + config/Cedar rules, filtered `tools/list`), verifies signed Biscuit tokens when configured, supports optional keyed audit and stdio upstream forwarding, and enforces split listener admin auth. Beta hardening, signed release provenance, native TLS (use a reverse proxy), and security sign-off remain incomplete. The dashboard is still a preview UI with mock fallback and is not an admin security boundary; route `/v1/*` calls through an auth-injecting TLS proxy where needed.

See `README.md` for build and run instructions.
