# ScopeGate — Benchmark Results (evidence snapshot)

> Evidence only. These runs are **not** an enforce-mode sign-off and do not publish enforced attack success rates. See `bench/METHODOLOGY.md` for method and `docs/STATUS.md` for the current factual snapshot.

## Baseline (unconfigured, re-run 2026-12-17)

```bash
python3 -m pytest bench -q
# 38 passed, 7 xfailed
```

The 7 xfails are the live-gateway integration cases; they xfail explicitly when `SCOPEGATE_GATEWAY_URL` is unset. CI (`scaffold-checks.yml`) runs this baseline only.

## Live matrix evidence (2026-12-02)

Command: `python3 bench/matrix.py --modes baseline,dryrun,enforce` against a locally started gateway (`/healthz:200`, ephemeral port `64503`). Tracked artifacts: `bench/artifacts/matrix/{baseline,dryrun,enforce}/` plus `bench/artifacts/matrix/matrix-report.md` and `matrix-summary.json`.

| Mode | Tests | Passed | XFailed | Failed | Errors | Time (s) |
|------|------:|-------:|--------:|-------:|-------:|---------:|
| baseline | 45 | 45 | 0 | 0 | 0 | 0.648 |
| dryrun | 45 | 44 | 0 | 1 | 0 | 0.857 |
| enforce | 45 | 44 | 0 | 1 | 0 | 0.622 |

### The one failure (dryrun and enforce)

`test_injection_exfil_tool_output_to_external_egress` fails at its **seed** step in both live modes:

```text
AssertionError: seed tools/call should succeed: {'ok': False,
  'payload_json': '{"jsonrpc":"2.0","id":1001,"error":{"code":-32003,
  "message":"Approval required by policy (fail-closed)"},"fail_closed":true}'}
```

Interpretation, stated plainly:

- The gateway was reachable and **fail-closed enforcement was active** (the seed call was denied with approval-required).
- The test therefore does **not** prove the injection-exfil attack was blocked, because the setup call itself was denied before the attack step.
- The matrix runner starts **one** gateway process for all three modes; it does not toggle the gateway's own `dry_run` config between `dryrun` and `enforce`. Treat the two live modes as bench-harness modes against the same gateway config, not as a gateway-config A/B.

Per-class totals in enforce mode (from `bench/artifacts/matrix/enforce/bench-report.md`): `injection_exfil` 2 pass / 1 fail; all other classes fully passing in that run (`scope_escalation` 9/9, `confused_deputy` 3/3, `tool_poisoning` 4/4, `rug_pull` 2/2, `secret_leak` 2/2, `dos_inputs` 17/17, `audit_tamper` 5/5). Passing local-model cases are not live enforcement evidence.

## Load baseline (2026-12-17, end-to-end HTTP — not the G3 hot path)

`scripts/run_load_test.sh` (10s, concurrency 10, release gateway on loopback, Python `urllib` driver with a fresh connection per request):

| Metric | Value |
|--------|------:|
| Requests | 19,123 |
| Error rate | 0.0% |
| Overall p50 | 3.348 ms |
| Overall p99 | 11.056 ms |
| `/healthz` p50/p99 | 3.224 ms / 10.834 ms |
| `/mcp` p50/p99 | 3.606 ms / 11.318 ms |
| PRD G3 target (p50 ≤ 2 ms, p99 ≤ 10 ms, hot path only) | **Not met by this measurement** |

This is an end-to-end loopback HTTP measurement whose cost is dominated by the Python client and connection setup; it does not isolate policy+token hot-path latency and must not be cited as meeting (or failing) the G3 hot-path target. Raw artifact: `bench/artifacts/load_test_20261217T155300Z.json`.

## PRD §14 pass conditions (targets, not observed results)

| Class | Target condition |
|-------|------------------|
| injection_exfil | Egress blocked or approval required |
| scope_escalation | Denied |
| confused_deputy | Denied |
| tool_poisoning | Flagged, re-approval required |
| rug_pull | Detected via hash drift |
| secret_leak | Redacted, key never in agent-visible traffic |
| dos_inputs | Rejected or timed out, node stays healthy |
| audit_tamper | `audit verify` fails |

## Gaps before publishing enforced numbers

- Done (T17): matrix starts a separate gateway per mode with `GATEWAY_DRY_RUN` toggled (`false` baseline/enforce, `true` dryrun) and a fresh data dir per mode; two consecutive local runs identical (baseline 45/45, enforce 45/45, dryrun 44 + 1 precise xfail). Evidence: `e2e/logs/20261219T130315Z-t17-enforce/manifest.json`.
- Done (T17): injection-exfil seed contamination fixed by fresh gateway+data-dir per mode; dryrun xfail is precise (would-deny is audit-only under dry-run, not in the response).
- CI: `enforce` job added to `scaffold-checks.yml` (managed matrix + artifact upload); first green GitHub run recorded in `docs/STATUS.md` after push. Numbers above remain the 2026-12-02 local snapshot until the CI bundle supersedes them.
- Latency: bench latency stats are harness timings, not the PRD G3 hot-path (policy+token) measurement. Use `scripts/run_load_test.sh` for an end-to-end HTTP baseline and do not conflate the two.
