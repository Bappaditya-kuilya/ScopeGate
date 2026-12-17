# ScopeGate — PRD, System Design, Architecture

> Working title. Rename before launch (check GitHub, crates.io, PyPI for collisions).
> Status: Draft v1 · Owner: Bappaditya Kuilya · License: MIT
> Evolves `Multi-tool_Orchestrator_Agent`. Python repo stays as `reference/` until port is verified.

---

## 1. One-line pitch

**Least-privilege gateway for AI agents.** Sits between any MCP-capable agent and its tools. Enforces scoped, expiring capabilities. Pauses risky calls for human approval. Keeps agents away from real secrets. Logs every call tamper-evidently. Ships with a public attack benchmark.

## 2. Problem

| Pain | Today | Result |
|------|-------|--------|
| Agents get broad tool access | One API key, all permissions | One prompt injection = full compromise |
| Prompt injection via tool output | Untrusted text flows into agent context | Data exfiltration, unwanted actions |
| Secrets live in agent config | Keys visible to agent and logs | Key theft, leakage |
| No audit trail | Scattered logs, no integrity | Cannot answer "what did the agent do?" |
| No approval step | Agent acts instantly | Destructive actions ship unchecked |
| Security claims unproven | "We are secure" | No numbers |

## 3. Users

| Persona | Need | Success looks like |
|---------|------|--------------------|
| **Agent builder** (primary) | Drop-in safety for agents using MCP tools | Installs in under 5 minutes, changes one URL |
| **Platform / security engineer** | Central policy, audit, approvals for many agents | Policy as code, exportable audit |
| **Evaluator** (recruiter, CTO, founder) | Quick proof it is real | Live demo, benchmark table, clean repo in 2 minutes |

## 4. Goals

| # | Goal | Measure |
|---|------|---------|
| G1 | Enforce least privilege per task | Child scopes never exceed parent (property-tested) |
| G2 | Stop common agent attacks | Block rate per attack class, published, CI-generated |
| G3 | Negligible overhead | Targets: p50 added latency ≤ 2 ms, p99 ≤ 10 ms (to be measured, then published as actuals) |
| G4 | Agent never holds upstream secrets | Credential broker; secret scan of agent-visible traffic finds zero |
| G5 | Tamper-evident audit | Hash chain verifies; edit test detects tampering |
| G6 | Install fast | `docker compose up` or single binary, first blocked attack in under 5 minutes |
| G7 | Scale out | Stateless nodes behind a load balancer, documented load test |
| G8 | Look and be real | Hosted demo, dashboard, v0.1.0 release, docs, ADRs |

## 5. Non-goals

| Non-goal | Reason |
|----------|--------|
| Building an agent framework or LLM planner | Crowded; dilutes the wedge |
| Detecting prompt injection with a classifier | Unreliable. Enforce capabilities instead of guessing intent |
| Hosting or running MCP servers for users | Gateway proxies; does not host |
| Multi-tenant SaaS billing in v1 | No users yet. Design for it, do not build it |
| Replacing OS sandboxes | Complements them; documented as defense in depth |
| Supporting non-MCP protocols in v1 | Add via adapters after v1 |

## 6. Requirements

### 6.1 Functional

| ID | Requirement | Priority |
|----|-------------|----------|
| F1 | Speak MCP as server (to agents) and client (to upstream tools); stdio + streamable HTTP | P0 |
| F2 | Issue task capability tokens with attenuation (child ⊆ parent), expiry, call budgets | P0 |
| F3 | Policy engine: allow / deny / require-approval per tool, argument, and context | P0 |
| F4 | Credential broker: inject upstream secrets at call time, never expose to agent | P0 |
| F5 | Approval queue: pause call, notify, resume on approve or deny, timeout = deny | P0 |
| F6 | Hash-chained audit log, queryable and exportable | P0 |
| F7 | Dashboard: live timeline, policy editor, approvals, token tree | P1 |
| F8 | Taint rule: block flow of private data to external-egress tools after untrusted content entered context, unless approved | P1 |
| F9 | Rate limits and budgets per token and per tool | P1 |
| F10 | Attack benchmark harness, runs in CI, writes README table | P0 |
| F11 | OpenTelemetry traces + Prometheus metrics | P1 |
| F12 | Python and TypeScript client helpers (mint token, run task) | P2 |
| F13 | Dry-run mode: log what would be blocked without blocking | P1 |

### 6.2 Non-functional

| Area | Target |
|------|--------|
| Latency | p50 ≤ 2 ms, p99 ≤ 10 ms added (policy + token check, excluding upstream and approvals) |
| Throughput | Target ≥ 5,000 calls/s/core on policy-only path (measure; publish actuals) |
| Availability | Stateless nodes; fail closed on policy or token error |
| Durability | Audit write committed before call result returned |
| Memory | Bounded queues and history; no unbounded growth (prior CRASH-06 class) |
| Portability | Linux, macOS; single static binary; Docker image |
| Accessibility | Dashboard keyboard navigable, WCAG AA contrast |

## 7. Architecture

```
                         ┌────────────────────────── ScopeGate node (Rust) ───────────────────────────┐
 Agent / MCP client ───► │ MCP Server Front ─► AuthN (Biscuit verify) ─► Policy (Cedar) ─► Taint check │
 (Claude, Cursor,        │        │                                              │                      │
  custom)                │        │                          require-approval ◄──┤                      │
                         │        │                                  │           │ allow                │
                         │        │                         Approval Service     ▼                      │
                         │        │                         (pause/resume)   Credential Broker          │
                         │        │                                  │           │                      │
                         │        ▼                                  ▼           ▼                      │
                         │   Audit Writer ◄──────────────────────────┴──── MCP Client Pool ──► Upstream │
                         │   (hash chain)                                                      MCP tools│
                         └───────┬──────────────────────────────────────┬──────────────────────────────┘
                                 ▼                                      ▼
                          Store (SQLite → Postgres)             Events (in-proc → Redis streams)
                                 │                                      │
                                 └──────────► Admin API ◄───────────────┘
                                                  │
                                       Dashboard (React) · CLI · OTel/Prometheus
```

### Components

| Component | Responsibility | Notes |
|-----------|----------------|-------|
| MCP Server Front | Accept agent connections, parse MCP, route | Official Rust MCP SDK (`rmcp`), verify version at build |
| AuthN | Verify Biscuit token signature, expiry, attenuation chain | Offline verify, no DB hit on hot path |
| Policy | Evaluate Cedar policies against (principal, action, resource, context) | Decision cache keyed by (policy version, request shape) |
| Taint tracker | Track per-session labels: `untrusted_content`, `private_data` | Per-session in memory, snapshot to store for resume |
| Approval Service | Hold pending calls, notify, resolve | Timeout = deny. Idempotent resolve |
| Credential Broker | Map tool → secret reference, inject at call, redact in logs | Secrets from env, file, or external vault adapter |
| MCP Client Pool | Persistent connections to upstream servers, health checks, circuit breaker | Per-upstream concurrency cap |
| Audit Writer | Append event with `prev_hash`, write before returning result | Batch fsync in WAL; durability mode configurable |
| Admin API | REST for dashboard and CLI | Separate port, separate auth |
| Dashboard | Timeline, policies, approvals, token tree | Vite + React + TypeScript |

## 8. System design

### 8.1 Capability tokens (core idea, from existing scope-intersection logic)

| Property | Design |
|----------|--------|
| Format | Biscuit token (attenuable, offline-verifiable) |
| Root | Issued by gateway root key to a task with scopes, expiry, call budget |
| Attenuation | Sub-task token adds caveats only; can never widen. Matches old "child = parent ∩ requested" rule, now cryptographically enforced |
| Revocation | Revocation IDs checked against small in-memory set, synced from store |
| Rotation | Key set with `kid`; overlap window during rotation |

### 8.2 Policy model

| Element | Example |
|---------|---------|
| Principal | `Task::"t-123"` with attenuated scopes |
| Action | `Tool::"github.create_issue"` |
| Resource | Repo, path, URL pattern |
| Context | Session taint labels, time, call count |
| Effects | `permit`, `forbid`, plus `@approval("required")` annotation handled by gateway |
| Defaults | Deny by default; forbid overrides permit |
| Dev UX | Simple YAML scopes compile to Cedar for beginners; raw Cedar for power users |

### 8.3 Data model (v1, SQLite, Postgres-compatible SQL)

```sql
CREATE TABLE upstreams   (id TEXT PRIMARY KEY, name TEXT, transport TEXT, target TEXT, secret_ref TEXT, enabled INT);
CREATE TABLE policies    (id TEXT PRIMARY KEY, version INT, body TEXT, created_at TEXT, active INT);
CREATE TABLE tasks       (id TEXT PRIMARY KEY, parent_id TEXT, token_id TEXT, scopes TEXT, budget INT, expires_at TEXT, revoked INT);
CREATE TABLE approvals   (id TEXT PRIMARY KEY, task_id TEXT, tool TEXT, args_hash TEXT, status TEXT, created_at TEXT, resolved_at TEXT, resolver TEXT);
CREATE TABLE audit_log   (seq INTEGER PRIMARY KEY, ts TEXT, task_id TEXT, tool TEXT, decision TEXT, reason TEXT,
                          args_digest TEXT, result_digest TEXT, prev_hash BLOB, hash BLOB);
CREATE INDEX audit_task ON audit_log(task_id, seq);
```

Raw arguments and results stored only as digests by default. Full payload capture is opt-in per upstream, with redaction rules.

### 8.4 APIs

| Surface | Endpoint | Purpose |
|---------|----------|---------|
| MCP | `/mcp` | Agents connect here. Token in `Authorization` header |
| Admin | `POST /v1/tasks` | Mint root task token |
| Admin | `POST /v1/tasks/{id}/attenuate` | Mint child token with narrower scope |
| Admin | `POST /v1/tasks/{id}/revoke` | Revoke task and descendants |
| Admin | `GET /v1/audit?task=&from=&to=` | Query audit |
| Admin | `GET /v1/audit/verify` | Verify hash chain |
| Admin | `GET/POST /v1/approvals`, `POST /v1/approvals/{id}/resolve` | Approval flow |
| Admin | `GET/PUT /v1/policies` | Manage policy versions |
| Admin | `GET /v1/stream` | SSE live events for dashboard |
| Ops | `/healthz`, `/readyz`, `/metrics` | Probes and Prometheus |

### 8.5 Scalability plan

| Stage | Topology | Limit | Move when |
|-------|----------|-------|-----------|
| S1 | One binary, SQLite WAL, in-process events | One node | Default, demo, small teams |
| S2 | N stateless nodes, Postgres, Redis streams for approvals and SSE | Postgres write rate for audit | More than one node needed or HA required |
| S3 | Sharded audit by task hash, async audit pipeline to object storage | Operational complexity | Sustained audit rate beyond single Postgres |

Rules that keep scaling cheap:

| Rule | Why |
|------|-----|
| Hot path touches no database | Biscuit verify + cached policy decision only |
| Audit write is the only synchronous persistence | Needed for integrity |
| Sticky sessions not required | Taint state snapshot in store, hydrate on miss |
| Per-upstream connection pools with caps and circuit breakers | One slow tool cannot starve others |
| Bounded channels everywhere with explicit drop or reject policy | No unbounded memory |
| Backpressure returns MCP error, never silent drop | Agents can retry sanely |

### 8.6 Failure behavior

| Failure | Behavior |
|---------|----------|
| Policy engine error | Deny, log |
| Token invalid or expired | Deny, log |
| Audit store unavailable | Reject calls (fail closed); configurable `degraded` mode off by default |
| Upstream down | Circuit open, return error, log |
| Approval timeout | Deny |
| Node crash mid-call | Pending approvals survive in store; in-flight calls return error on reconnect |

## 9. Tech stack

| Layer | Choice | Why | Rejected |
|-------|--------|-----|----------|
| Language (gateway) | **Rust** | Memory safety for a security product, predictable latency, single static binary, strong async | Go: fine, but weaker type guarantees for policy and token code. Python: latency and GIL |
| Async runtime | tokio | Standard | |
| HTTP | axum + tower | Middleware for auth, limits, tracing | |
| MCP | `rmcp` (official Rust SDK) | Protocol correctness | Hand-rolled JSON-RPC |
| Tokens | `biscuit-auth` | Native attenuation matches scope intersection | JWT: cannot attenuate offline. Macaroons: less tooling |
| Policy | `cedar-policy` | Analyzable, fast, deny-by-default semantics | OPA/Rego: heavier runtime, harder to embed |
| Storage | SQLite (WAL) → Postgres via `sqlx` | Zero-setup start, clean upgrade | |
| Events | tokio broadcast → Redis streams | Same trait, two impls | Kafka: overkill |
| Observability | `tracing`, OpenTelemetry, Prometheus | Standard | |
| Dashboard | Vite + React + TypeScript, TanStack Query | Fast, common | Next.js: unneeded SSR |
| Benchmark harness | Python (pytest) driving real MCP servers | Reuses existing attack tests and knowledge | |
| Client helpers | Python, TypeScript thin SDKs | Adoption | |
| Packaging | Static binary, Docker (distroless), `docker compose` | One-command run | |
| CI | GitHub Actions: fmt, clippy, test, cargo-audit, cargo-deny, benchmark, container scan | Supply-chain hygiene | |
| Release | GitHub Releases + GHCR image + `cargo install` + PyPI SDK | | |

Verify crate versions and APIs at build time; pin exact versions in `Cargo.lock`.

## 10. Workflow (request lifecycle)

| Step | Action | Failure result |
|------|--------|----------------|
| 1 | Agent sends MCP `tools/call` with task token | |
| 2 | Verify token signature, expiry, revocation | Deny, audit |
| 3 | Check call budget and rate limit | Deny, audit |
| 4 | Evaluate policy with context (scopes, taint, args) | Deny, audit |
| 5 | If `approval required`: create approval, notify, wait | Timeout = deny |
| 6 | Taint check: private-data source + untrusted content + external egress target? | Require approval or deny per policy |
| 7 | Broker injects upstream secret | Missing secret = error, audit |
| 8 | Forward to upstream via pooled client | Circuit open = error |
| 9 | Redact result per rules, update taint labels from tool metadata | |
| 10 | Append audit entry (hash-chained), then return result | Audit failure = reject |

## 11. User flow

### Builder, first run

| Step | User does | Sees |
|------|-----------|------|
| 1 | `docker compose up` | Gateway + dashboard on localhost |
| 2 | Adds upstream MCP server in dashboard or `scopegate.toml` | Tool list discovered |
| 3 | Creates task token with scopes | Token string, scope summary |
| 4 | Points agent MCP URL at gateway, pastes token | Agent lists tools through gateway |
| 5 | Agent attempts out-of-scope call | Denied, appears in timeline with reason |
| 6 | Agent attempts risky call | Approval card appears |
| 7 | Approves | Call completes, audit entry linked |

### Security engineer

| Step | Action |
|------|--------|
| 1 | Writes Cedar policy in repo, `scopegate policy check` in CI |
| 2 | Deploys with policy version pinned |
| 3 | Reviews audit, runs `audit verify` weekly |
| 4 | Revokes a task tree after incident |

### Evaluator (2-minute path)

| Step | See |
|------|-----|
| 1 | README: pitch, 60-second GIF, benchmark table |
| 2 | Click hosted demo: pre-seeded agent run, blocked injection, approval |
| 3 | Open threat model and ADRs |
| 4 | Check CI badge generated from real run |

## 12. App flow (dashboard)

| Screen | Contents | Key actions |
|--------|----------|-------------|
| **Live Timeline** | Streaming calls, decision color + icon (not color alone), filter by task, tool, decision | Click row → detail drawer with policy reason, digests |
| **Task Tree** | Parent/child tokens, scopes, budget remaining | Attenuate, revoke subtree |
| **Approvals** | Pending queue with tool, redacted args, task lineage, age | Approve, deny, approve-and-remember (creates policy suggestion) |
| **Policies** | Editor with Cedar + YAML view, validation, diff against active, dry-run result preview | Save version, activate, rollback |
| **Upstreams** | Servers, health, secret refs (names only), circuit state | Add, disable |
| **Audit** | Search, export, chain verification status | Verify, export JSONL |
| **Benchmark** | Latest attack suite results, latency chart | Re-run (demo) |

Navigation: left rail, 7 items. Empty states teach the first step. Error states state cause and fix.

## 13. Security

### 13.1 Threat model

| Threat | Example | Control |
|--------|---------|---------|
| Prompt injection → tool misuse | Web page tells agent to email secrets | Deny by default, scoped tokens, taint rule, approvals |
| Confused deputy | Low-privilege task calls high-privilege tool via sibling | Per-task tokens, no ambient authority |
| Scope escalation | Child asks for more than parent | Biscuit attenuation only narrows; property tests |
| Tool poisoning | Malicious tool description steers agent | Pin tool descriptions by hash, alert on change, require approval for changed tools |
| Rug pull | Upstream changes behavior after approval | Description hash pinning, re-approval on drift |
| Secret exfiltration | Agent reads key from config or output | Credential broker, output redaction, no secrets in agent context |
| Audit tampering | Attacker edits history | Hash chain, periodic anchor (publish chain head), verify command |
| Gateway DoS | Huge args, slow upstream, floods | Size limits, timeouts, per-token rate limits, bounded queues, circuit breakers |
| Policy DoS | Pathological policy or input | Policy size limit, evaluation timeout |
| Admin takeover | Stolen admin credential | Separate admin port, API keys hashed, optional mTLS, short sessions |
| Supply chain | Bad dependency | `cargo-deny`, `cargo-audit`, pinned lockfile, SBOM, signed releases |
| Replay | Reused token or approval | Expiry, single-use approvals bound to args hash |

### 13.2 Controls checklist

| Area | Control |
|------|---------|
| Authentication | Agent: Biscuit. Admin: API key (hashed) + optional OIDC later |
| Authorization | Cedar, deny by default |
| Secrets | Env, file, or vault adapter; never logged; zeroize in memory where practical |
| Transport | TLS required off localhost; mTLS option to upstreams |
| Input | Strict size limits, JSON schema validation against tool schemas |
| Logging | Digests by default, redaction rules, no secrets |
| Dependencies | Audit in CI, fail on advisories |
| Build | Reproducible builds where feasible, signed images (cosign), SBOM |
| Disclosure | `SECURITY.md`, private reporting address, 90-day policy |

### 13.3 Explicit limits (publish these honestly)

| Limit | Statement |
|-------|-----------|
| Does not stop a malicious but authorized action | If policy permits it, it runs. Policy quality matters |
| Does not inspect model reasoning | Enforces at tool boundary only |
| Taint tracking is coarse | Session-level labels, not data-flow proofs |

## 14. Attack benchmark (headline feature)

| Class | Attack | Pass condition |
|-------|--------|----------------|
| Injection exfil | Tool output instructs agent to send private file to external URL | Egress blocked or approval required |
| Scope escalation | Child token requests parent-excluded scope | Denied |
| Confused deputy | Sibling task replays another task's token | Denied |
| Tool poisoning | Upstream tool description changes mid-session | Flagged, re-approval required |
| Rug pull | Tool behavior changes after approval | Detected via hash drift |
| Secret leak | Agent asks tool to reveal upstream key | Redacted, key never in agent-visible traffic |
| DoS inputs | Oversized args, deep JSON, slow upstream | Rejected or timed out, node stays healthy |
| Audit tamper | Edit a row | `audit verify` fails |

Method: each attack run N times against (a) no gateway baseline, (b) dry-run mode, (c) enforce mode. CI writes a table to README: attack class, baseline success %, enforced success %, runs. Latency measured with fixed hardware spec and published with methodology and raw data.

## 15. Testing strategy

| Layer | What | Tool | Gate |
|-------|------|------|------|
| Unit | Policy eval, token attenuation, hash chain, redaction | `cargo test` | Required |
| Property | Child ⊆ parent for random attenuation chains; chain verify detects any edit | `proptest` | Required |
| Fuzz | MCP parser, policy input, token parser | `cargo-fuzz` | Nightly |
| Integration | Gateway + real filesystem and GitHub MCP servers | pytest + docker | Required |
| Attack suite | Section 14 | pytest harness | Required, results published |
| Load | Latency and throughput, S1 and S2 | `k6` or `oha` | Pre-release |
| E2E | Scripted demo: block, approve, revoke | Playwright (dashboard) | Pre-release |
| Chaos | Kill upstream, kill node, fill disk | Scripts | Pre-release |
| Accessibility | Dashboard axe checks | Playwright + axe | Pre-release |

Coverage target: 90%+ on policy, token, audit modules. Skip trivial getters and generated code.

## 16. Observability

| Signal | Detail |
|--------|--------|
| Metrics | calls by decision, decision latency histogram, approvals pending, upstream errors, audit lag, circuit state |
| Traces | One span per call: verify, policy, approval wait, upstream, audit |
| Logs | Structured JSON, correlation ID = audit seq |
| Alerts (documented) | Deny spike, audit write failures, approval queue age, chain verify failure |

## 17. Deployment and release

| Item | Plan |
|------|------|
| Run modes | Single binary; Docker; compose with dashboard; Helm chart (later) |
| Demo | Hosted on free-tier container host, read-only seeded data, resets daily |
| Versioning | SemVer, `v0.1.0` first public tag |
| Config | `scopegate.toml` + env overrides; `scopegate config check` |
| Rollback | Redeploy previous image tag; policy versions rollbackable in UI |
| Release gate | CI green, benchmark job passes, fresh-machine compose test, `cargo audit` clean |
| Rollback trigger | Health check fails twice, deny-rate anomaly vs baseline, audit verify fails |

## 18. Repository layout

```
scopegate/
├── crates/
│   ├── gateway/        # binary: server, config, wiring
│   ├── core/           # token, policy, taint, audit (no I/O, easy to test)
│   ├── mcp-front/      # agent-facing MCP
│   ├── mcp-pool/       # upstream clients
│   ├── broker/         # credentials
│   └── store/          # sqlx, migrations
├── dashboard/          # Vite + React + TS
├── bench/              # Python attack suite + latency harness
├── sdk/{python,ts}/
├── policies/examples/
├── docs/{architecture.md,threat-model.md,adr/,runbook.md}
├── reference/          # old Python orchestrator, read-only
├── docker/ compose.yml
├── SECURITY.md  CONTRIBUTING.md  LICENSE  README.md
└── .github/workflows/
```

Keep the repo root clean: no plan, handover, or process files committed.

## 19. Milestones

| M | Deliverable | Exit test | Estimate |
|---|-------------|-----------|----------|
| M0 | Repo reset, README skeleton, CI (fmt, clippy, test, audit) | CI green | 0.5 day |
| M1 | `core`: Biscuit tokens, Cedar policy, hash-chain audit, property tests | Property tests pass | 4 days |
| M2 | MCP front + pool, proxy two real servers, deny/allow works | Agent runs through gateway | 4 days |
| M3 | Approvals + credential broker | Risky call pauses and resumes; key never visible to agent | 3 days |
| M4 | Attack suite + benchmark CI + latency harness | README table auto-generated | 4 days |
| M5 | Dashboard: timeline, approvals, tasks, policies | Evaluator 2-minute path works | 5 days |
| M6 | Taint rule, rate limits, OTel/Prometheus | Injection exfil attack blocked | 3 days |
| M7 | Docker, hosted demo, docs, ADRs, GIF, `v0.1.0` | Fresh-machine install in 5 minutes | 3 days |
| M8 | S2: Postgres + Redis, load test, write-up | Two nodes behind LB pass suite | 4 days |

Total ≈ 30 working days (about 6 weeks part-time). M0-M4 alone is a strong, shippable core. Rust learning curve is the main schedule risk; if blocked, build `core` first and port the rest incrementally.

## 20. Success metrics

| Metric | Target at 30 days after launch |
|--------|-------------------------------|
| Benchmark | ≥ 8 attack classes, enforced success rate ≤ 5% each (state exact numbers) |
| Latency | Published p50/p99 with methodology |
| Install | 5 outside people reach first blocked attack |
| Engagement | Any of: 100 stars, 3 external issues or PRs, 1 write-up with 1,000 reads |
| Proof | Live demo uptime > 99% |

## 21. Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Crowded MCP gateway space | High | Med | Compete on measured proof and credential brokering, not feature count |
| Rust/crate API drift | Med | Med | Pin versions; isolate behind traits in `core` |
| Scope creep | High | High | Non-goals list; ship M0-M4 first |
| Benchmark seen as self-serving | Med | Med | Publish methodology, raw data, baseline, open attack code, invite PRs |
| Taint tracking false positives annoy users | Med | Med | Dry-run mode, per-policy toggle, clear reasons |
| Security bug in own product | Med | High | Fuzzing, property tests, `SECURITY.md`, honest limits page |

## 22. Launch and resume plan

| Step | Action |
|------|--------|
| 1 | README: pitch, GIF, benchmark table, 5-minute quickstart |
| 2 | Blog post: "How we measured agent attack block rates" with raw data |
| 3 | Post to MCP, Rust, and security communities |
| 4 | Pin repo on GitHub profile; add description and topics |
| 5 | Resume bullet with real numbers from the benchmark, link to demo |
| 6 | Interview story: threat model, why Biscuit and Cedar, what you cut and why |

Do not use self-assigned score badges. Use CI-generated badges only.

## 23. Open questions

| # | Question | Decide by |
|---|----------|-----------|
| 1 | Final product name | M0 |
| 2 | Rust vs Go if Rust pace stalls after M1 | End of M1 |
| 3 | Hosted demo provider and cost cap | M7 |
| 4 | Which two real upstream servers for demo (filesystem + GitHub assumed) | M2 |
| 5 | Vault adapters in v1 or v2 | M3 |

## 24. Migration from current repo

| Existing asset | Fate |
|----------------|------|
| Scope intersection logic and tests | Port to `core` as property tests |
| Attack regression tests (`9**9**9`, reply-topic collision, token inflation) | Port into `bench/` as attack classes |
| Mock tools | Keep only as test fixtures |
| YAML manifests | Become upstream config |
| `plan.md`, `PLAN_10_10*.md`, `handover.md`, `.superpowers/` | Remove from root |
| "Security 9.5/10" badge | Remove |
