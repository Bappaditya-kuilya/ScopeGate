# Load-test baseline

`scripts/run_load_test.sh` is an end-to-end loopback smoke load test. It is a
baseline measurement, **not** a production capacity claim and **not** proof
that the PRD G3 isolated added-latency target (p50 <= 2 ms, p99 <= 10 ms) is
met.

## Reproduce

```bash
bash scripts/run_load_test.sh
```

The script:

- starts `cargo run -p gateway --release` on a free loopback agent port and a
  free loopback admin port;
- writes a temporary fail-closed benchmark config (in-memory store, anonymous
  `tools/call` permitted on `gateway.health`) unless `GATEWAY_CONFIG` /
  `SCOPEGATE_CONFIG` is already set;
- drives 30 s of requests with 25 concurrent Python stdlib workers over one
  new TCP connection per request, 70% `GET /healthz` and 30% `POST /mcp`
  (`tools/call` `gateway.health`, exercising parse + Cedar policy + audit with
  an in-memory store);
- writes `bench/artifacts/load_test_<utc>.json` with per-endpoint and overall
  counts, error rate, percentiles, host metadata, commit, and config notes;
- stops the gateway and removes the temporary config on exit.

Environment overrides: `LOAD_TEST_DURATION_S`, `LOAD_TEST_CONCURRENCY`,
`LOAD_TEST_HEALTHZ_SHARE`, `LOAD_TEST_MCP_SHARE`, `SCOPEGATE_GATEWAY_URL`,
`GATEWAY_ADDR`, `GATEWAY_ADMIN_ADDR`.

## Latest recorded baseline

Artifact: `bench/artifacts/load_test_20261223T162155Z.json` (commit `8331e6b`,
clean tree). Host recorded in the artifact: Linux x86_64, 4 CPUs, rustc
1.100.0. Run: 30.0 s at concurrency 25.

| Scope | Requests | Errors | p50 (ms) | p99 (ms) | avg (ms) | max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| overall | 23382 | 0 (0.0%) | 23.514 | 101.326 | 29.243 | 350.950 |
| `/healthz` | 16368 | 0 (0.0%) | 20.519 | 85.352 | 25.371 | 350.950 |
| `/mcp` | 7014 | 0 (0.0%) | 32.205 | 115.520 | 38.279 | 336.872 |

The artifact reports `target_met: false` for the G3 target. These are
end-to-end HTTP round-trip numbers that include the Python driver, TCP setup
per request, and loopback/OS scheduling, so they cannot be attributed to
gateway hot-path overhead or used as a G3 sign-off.

## What this run does not cover

- no token verification path (anonymous rule in the generated config);
- no upstream MCP hop (local `gateway.health`);
- no durable store, Postgres, Redis, TLS, large-body, timeout, or fail-closed
  error-path load;
- no memory/fd leak soak or multi-process deployment.

Those remain future performance/reliability evidence, not implied by this
baseline.
