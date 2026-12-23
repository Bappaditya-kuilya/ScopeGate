<!-- bench:status=PASS mode=baseline gateway_configured=yes tests=47 passed=47 xfailed=0 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | baseline |
| Gateway URL | http://127.0.0.1:57435 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 47 |
| Passed | 47 |
| XFailed (gateway-dependent) | 0 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Time (s) | 0.900 |

| Class | Total | Pass | XFail | Fail/Error | Skip |
|---|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 3 | 0 | 0 | 0 |
| scope_escalation | 9 | 9 | 0 | 0 | 0 |
| confused_deputy | 3 | 3 | 0 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 |
| rug_pull | 2 | 2 | 0 | 0 | 0 |
| secret_leak | 2 | 2 | 0 | 0 | 0 |
| dos_inputs | 17 | 17 | 0 | 0 | 0 |
| audit_tamper | 5 | 5 | 0 | 0 | 0 |
| unclassified | 2 | 2 | 0 | 0 | 0 |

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
