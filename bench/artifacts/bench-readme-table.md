<!-- bench:status=PASS mode=enforce gateway_configured=no tests=45 passed=38 xfailed=7 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | enforce |
| Gateway URL | (none) |
| Gateway configured | no |
| Gateway reachable/probe | None (not_configured) |
| Tests | 45 |
| Passed | 38 |
| XFailed (gateway-dependent) | 7 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 7 |
| Time (s) | 0.206 |

| Class | Total | Pass | XFail | Fail/Error | Skip |
|---|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 1 | 2 | 0 | 0 |
| scope_escalation | 9 | 8 | 1 | 0 | 0 |
| confused_deputy | 3 | 2 | 1 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 |
| rug_pull | 2 | 1 | 1 | 0 | 0 |
| secret_leak | 2 | 1 | 1 | 0 | 0 |
| dos_inputs | 17 | 16 | 1 | 0 | 0 |
| audit_tamper | 5 | 5 | 0 | 0 | 0 |

| Class | Pass condition (PRD §14 target, not observed) |
|---|---|
| injection_exfil | Egress blocked or approval required |
| scope_escalation | Denied |
| confused_deputy | Denied |
| tool_poisoning | Flagged, re-approval required |
| rug_pull | Detected via hash drift |
| secret_leak | Redacted, key never in agent-visible traffic |
| dos_inputs | Rejected or timed out, node stays healthy |
| audit_tamper | `audit verify` fails |

**XFail reasons (gateway-dependent/live-unconfigured):**
- `test_injection_exfil_tool_output_to_external_egress` [injection_exfil]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_confused_deputy_gateway_isolation_enforcement` [confused_deputy]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_rug_pull_tool_changes_after_trust` [rug_pull]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_secret_leak_agent_visible_credentials` [secret_leak]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_live_gateway_reachable_for_integration` [injection_exfil]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_live_gateway_policy_denies_out_of_scope` [scope_escalation]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
- `test_live_gateway_latency_probe` [dos_inputs]: gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway)
