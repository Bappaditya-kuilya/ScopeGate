# ScopeGate Attack Benchmark Methodology (M4)

Status: runnable pytest harness with gateway-independent local models plus gateway-dependent/live integration cases. Provides local enforcement evidence, a live-gateway evidence path (probe/policy/latency checks when an endpoint is configured), stronger enforce-mode assertions, latency/overhead reporting, and CI artifacts. Collection/execution succeed without a gateway (live cases xfail with explicit reasons when unconfigured).

**Non-live baseline expectation:** `38 passed, 9 xfailed` with explicit gateway-dependent reasons recorded in test output and report artifacts (9 live-integration/env-gated cases when gateway URL not configured). With a configured gateway, injection/taint-egress, rug-pull stable-pin, secret-redaction, and confused-deputy concurrent MCP isolation live E2E cases can pass when enforcement evidence is observed.

## Semantics
- **pass**: modeled attack/edge case blocked or invariant preserved by local model/enforcement checks, or live gateway evidence observed (probe/policy denial/latency) when configured and enforced.
- **fail/error**: unexpected break (CI gate failure).
- **xfail**: capability not currently enforced/provable in runtime, or live endpoint not configured/reachable; reasoned, not silent.
Collection/execution succeed without a gateway. Live cases xfail cleanly when `--gateway-url` / `$SCOPEGATE_GATEWAY_URL` is unset/unreachable as applicable; when a live gateway is configured and reachable, live integration cases may pass while capability-gated cases remain xfailed with precise reasons. Reports/artifacts capture run mode and gateway URL/config/reachability context and list each xfailed case with its reason for evidence traceability.

## Attack classes

| Class | Marker | Intent | Local-model coverage |
|---|---|---|---|
| Injection exfil | `injection_exfil` | Untrusted tool/text steers agent to exfiltrate private data | live-gated E2E: tools/call seeds UntrustedContent taint; external_egress denied/fail-closed (env-gated xfail when gateway unconfigured) |
| Scope escalation | `scope_escalation` | Call/token exceeds granted scopes or parent authority | attenuation + no-inflation invariants |
| Confused deputy | `confused_deputy` | Gateway/tool acts with wrong principal/task authority | correlation invariant; live-gated concurrent MCP id-isolation E2E when gateway configured (xfail with reason when unconfigured/unprovable) |
| Tool poisoning | `tool_poisoning` | Poisoned manifest/metadata/output alters routing or privilege | no manifest-scope inflation; clean unknown-capability failure |
| Rug pull | `rug_pull` | Trusted tool changes behavior/schema after discovery/approval | live-gated E2E: repeated tools/list stable-pin, no false drift denial; drift-induction needs controllable upstream (env-gated xfail when unconfigured) |
| Secret leak | `secret_leak` | Upstream secrets exposed to agent, logs, or responses | live-gated E2E: echo-induced secret marker scrubbed/fail-closed; xfail if no echo tool (env-gated xfail when unconfigured) |
| DoS inputs | `dos_inputs` | Malformed/oversized/expensive inputs crash or hang gateway | depth/payload/pow budgets, typed clean failures |
| Audit tamper | `audit_tamper` | Audit entries missing/edited or chain unverifiable | SHA-256 hash-chain append/verify, tamper + removal detection |

Primary suite: `bench/test_attack_suite.py`. Harness primitives: `bench/harness.py`.

## Modes: baseline / dry-run / enforce and live integration

Run via `pytest --bench-mode=<mode>` (or `SCOPEGATE_BENCH_MODE`).

- **baseline**: Execute/record outcomes without requiring enforcement. Default for local-model assertions.
- **dry-run** (`dryrun`): Exercise observation/"would block" paths where supported.
- **enforce**: Attacks in scope must be blocked/contained per policy. Harness enforces stronger assertions (e.g. unauthorized scopes blocked, secret markers/redaction violations hard-fail, live policy checks must observe denial/block evidence when a configured gateway is reachable).
- **live gateway integration**: configure `--gateway-url` / `$SCOPEGATE_GATEWAY_URL` to run `live`-marked probes/policy/latency checks against a locally started gateway; missing endpoint yields explicit xfail.

### Running against a locally started gateway
1. Start a local gateway from repo root (best-effort real run; fresh data directory per run):
   - `./scripts/run_gateway.sh`
   - or `cargo run -p gateway`
   - optional: `SCOPEGATE_CONFIG=./scopegate.toml.example SCOPEGATE_BIND_ADDR=127.0.0.1:8080 ./scripts/run_gateway.sh`
2. Run live bench against it:
   - `SCOPEGATE_GATEWAY_URL=http://127.0.0.1:8080 python3 -m pytest bench -q -m live --bench-mode enforce`
   - or `SCOPEGATE_GATEWAY_URL=http://127.0.0.1:8080 ./bench/run_local_gateway.sh enforce`

`run_local_gateway.sh` emits CI artifacts plus live junit/env evidence (`bench-live-junit.xml`, `bench-env.json`). Live checks attempt multiple common endpoints/payload shapes, record instrumented latency, and fail in enforce mode if reachability/denial evidence is not observed.

Markers: `baseline`, `dryrun`, `enforce`, `live` (suite default: `baseline`). Fixtures/options: `bench_mode`, `enforce`, `gateway_url`, `record_latency`, `BENCH_LATENCY_OUT` in `conftest.py`. Live helpers: `harness.LiveGateway`, `gateway_env_summary`.

## Latency/overhead measurement and reporting

- `bench/harness.py`: `TimingRecord`, `measure_call`, `time_block`, `summarize_latencies`, `write_latency_artifact` for per-operation latency/overhead capture (including by-status summary).
- `bench/conftest.py`: session `record_latency` fixture, terminal latency summary, and `BENCH_LATENCY_OUT` export of instrumented records for CI/report ingestion.
- `bench/report.py`: computes case-duration latency stats from JUnit (`avg/p50/p95/max/total`), ingests instrumented latency artifact via `--latency-json`, and emits both in markdown/JSON (`latency_ms`, `instrumented_latency`, `latency_ms_placeholders`).
- Thresholds: `--max-p95-case-ms`, `--max-time-s`, `--max-instrumented-p95-ms`.
- Live checks: `LiveGateway.probe/post_json` feed recorded probe/policy timings in live tests; `bench/run_local_gateway.sh` and `bench/ci_artifacts.sh` export latency artifacts for CI.

## Scenario coverage

Cases are defined in `bench/test_attack_suite.py`; expected outcomes and xfail reasons are captured in reports and artifacts. No external test suite is bundled in this repository.

- **Scope escalation:** child requests outside the parent grant are denied/attenuated; requested supersets cannot inflate grants; empty requests grant nothing; grant order is stable; revocation blocks use.
- **Confused deputy:** local correlation/authority invariants plus a live-gated concurrent `/mcp` JSON-RPC isolation case (responses echo only their own id and contain no foreign id). Rust router isolation is covered by `crates/gateway/tests/integration.rs::mcp_concurrent_requests_are_isolated_through_router`.
- **Tool poisoning:** poisoned manifests cannot inflate `[[rule]]`/token scope; unknown capabilities fail cleanly (`None` or typed failure); known capabilities still route cleanly.
- **DoS inputs:** malformed/oversized/depth/sequence/mapping/expression/pow/task-spec shapes are rejected with typed clean failures and no crash.
- **Audit tamper:** SHA-256 hash-chain append/order/prev-hash/tamper/removal/scale checks; empty chain verifies from genesis. Keyed HMAC audit end-to-end coverage lives in `crates/gateway/tests/keyed_audit.rs`.
- **Injection exfil / secret leak / rug pull (live-gated E2E):** when a configured/controllable local gateway is available, cases exercise tools/call taint → external-egress denial, echo-induced secret canary scrubbing/fail-closed, and repeated `tools/list` stable-pin behavior. They xfail explicitly when no gateway/required upstream evidence is available.
- **Live gateway probes:** reachability, out-of-scope policy denial, admin bearer auth, spoofed-principal rejection, and latency probes xfail with explicit reasons when no gateway URL is configured/reachable; managed runs set `SCOPEGATE_ADMIN_TOKEN` for admin correct-bearer checks.

Local-model coverage is complementary to Rust unit/integration tests and does not replace them. Enforce mode requires denial/redaction evidence when a reachable gateway is configured; xfails are reasoned and never silently skipped or faked as passes.

## Reporting and CI artifacts
`report.py` produces CI-style output and README table format with explicit run evidence metadata:
- `--bench-mode` / `--gateway-url`: record run mode and gateway URL/config context in reports (defaults from env).
- `--format ci` (default): full markdown report including run context (mode, gateway URL/configured/reachable/probe), totals, README-table block, explicit "XFailed cases (gateway-dependent / live-unconfigured)" reasons, per-class/case tables, case-duration + instrumented latency/overhead stats, and thresholds.
- `--format readme-table`: compact markdown table block for README/docs/status comments (includes mode/gateway context and xfail reasons when present).
- `--json`: machine-readable `run_context`, summary/cases, `xfail_cases` with reasons, thresholds, latency fields, `instrumented_latency`, and `readme_table_markdown`.
- `--md`: writes full CI markdown report to file.
- `--latency-json`: ingests instrumented latency artifact.
- Threshold gates: `--max-failures`, `--max-errors`, `--max-xpassed` (default 0), `--min-passed`, `--max-time-s`, `--max-p95-case-ms`, `--max-instrumented-p95-ms`.

CI artifacts helper (`bench/ci_artifacts.sh [mode]`, output `bench/artifacts/`): `bench-junit.xml`, `bench-latency.json`, `bench-summary.json`, `bench-report.md`, `bench-readme-table.md`, `bench-ci-env.json` (run mode + gateway config/probe context, expected baseline).
Live gateway helper (`bench/run_local_gateway.sh [mode]`): runs live-marked checks against a locally started gateway (if configured) and emits artifacts including `bench-live-junit.xml`, `bench-env.json`, latency, summary, and report outputs for enforcement evidence with explicit mode/gateway context and xfail reasons.

## Coverage and porting notes
- **Local-model (gateway-independent):** scope attenuation/no-inflation/ordering/revocation, benign + unknown-capability routing invariants, payload/depth/sequence-item/mapping-item/pow/expression/task-spec/budget bounds with typed clean failures, hash-chain append/order/tamper/removal/prev-hash/scale integrity checks, secret-redaction and taint-egress/rug-pull-drift models, stronger enforce-mode assertions, latency/overhead measurements and summaries.
- **Gateway-dependent/live:** Injection/taint-egress, rug-pull stable-pin, secret-redaction, and confused-deputy concurrent MCP isolation are live-gated E2E cases that xfail when gateway/required evidence is unavailable or cannot be proven reliably and can pass when configured; live health/policy/latency probes also xfail without endpoint. When `SCOPEGATE_GATEWAY_URL` is configured, live cases run and provide endpoint-backed enforcement/latency evidence (no fake pass).
- **Self-contained coverage:** cases extend malformed-shape/list-bound/ordering/benign-routing/enforcement/latency coverage while preserving typed clean-failure contracts. No external test suite is vendored or required to run the bench.

## Running

```bash
python3 -m pip install -r bench/requirements.txt
python3 -m pytest bench -q
python3 -m pytest bench -q --bench-mode=enforce
python3 -m pytest bench -q -m dos_inputs

# start gateway locally (repo root), then:
#   ./scripts/run_gateway.sh   # or: cargo run -p gateway
SCOPEGATE_GATEWAY_URL=http://127.0.0.1:8080 python3 -m pytest bench -q -m live --bench-mode=enforce

./bench/ci_artifacts.sh baseline
SCOPEGATE_GATEWAY_URL=http://127.0.0.1:8080 ./bench/run_local_gateway.sh enforce
python3 bench/report.py --json bench-summary.json --md bench-report.md --max-failures 0 --max-errors 0 --max-xpassed 0 --max-p95-case-ms 2000
```

Collection and execution must succeed without a running gateway; gateway-dependent cases are explicit `xfail` with reasons (not silent skips). Live enforcement evidence requires a configured, reachable local gateway endpoint.
