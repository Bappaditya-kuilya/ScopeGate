# ScopeGate Bench Matrix Report

**baseline gateway:** `http://127.0.0.1:51091` port=51091 pid=41880 dry_run=false managed=true
**dryrun gateway:** `http://127.0.0.1:52431` port=52431 pid=42008 dry_run=true managed=true
**enforce gateway:** `http://127.0.0.1:65063` port=65063 pid=42082 dry_run=false managed=true
**Timestamp:** 2026-12-19T13:02:19Z

## Mode Comparison

| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) | DryRun | Port | PID |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| baseline | 0 | 0 | ✅ | 45 | 45 | 0 | 0 | 0 | 0.799 | false | 51091 | 41880 |
| dryrun | 0 | 0 | ✅ | 45 | 44 | 1 | 0 | 0 | 0.817 | true | 52431 | 42008 |
| enforce | 0 | 0 | ✅ | 45 | 45 | 0 | 0 | 0 | 0.753 | false | 65063 | 42082 |

## Per-Mode Details

### BASELINE

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:51091` port=51091 pid=41880 managed=true
- **Dry-run:** false
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/tmp/opencode/t17-run2/baseline/bench-junit.xml`
- **Latency JSON:** `/tmp/opencode/t17-run2/baseline/bench-latency.json`
- **Summary JSON:** `/tmp/opencode/t17-run2/baseline/bench-summary.json`
- **Report MD:** `/tmp/opencode/t17-run2/baseline/bench-report.md`
- **README Table:** `/tmp/opencode/t17-run2/baseline/bench-readme-table.md`
- **Env JSON:** `/tmp/opencode/t17-run2/baseline/bench-env.json`

<!-- bench:status=PASS mode=baseline gateway_configured=yes tests=45 passed=45 xfailed=0 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | baseline |
| Gateway URL | http://127.0.0.1:51091 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 45 |
| Passed | 45 |
| XFailed (gateway-dependent) | 0 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Time (s) | 0.799 |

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

### DRYRUN

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:52431` port=52431 pid=42008 managed=true
- **Dry-run:** true
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/tmp/opencode/t17-run2/dryrun/bench-junit.xml`
- **Latency JSON:** `/tmp/opencode/t17-run2/dryrun/bench-latency.json`
- **Summary JSON:** `/tmp/opencode/t17-run2/dryrun/bench-summary.json`
- **Report MD:** `/tmp/opencode/t17-run2/dryrun/bench-report.md`
- **README Table:** `/tmp/opencode/t17-run2/dryrun/bench-readme-table.md`
- **Env JSON:** `/tmp/opencode/t17-run2/dryrun/bench-env.json`

<!-- bench:status=PASS mode=dryrun gateway_configured=yes tests=45 passed=44 xfailed=1 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | dryrun |
| Gateway URL | http://127.0.0.1:52431 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 45 |
| Passed | 44 |
| XFailed (gateway-dependent) | 1 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 1 |
| Time (s) | 0.817 |

| Class | Total | Pass | XFail | Fail/Error | Skip |
|---|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 2 | 1 | 0 | 0 |
| scope_escalation | 9 | 9 | 0 | 0 | 0 |
| confused_deputy | 3 | 3 | 0 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 |
| rug_pull | 2 | 2 | 0 | 0 | 0 |
| secret_leak | 2 | 2 | 0 | 0 | 0 |
| dos_inputs | 17 | 17 | 0 | 0 | 0 |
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
- `test_injection_exfil_tool_output_to_external_egress` [injection_exfil]: dryrun mode only: gateway allowed taint egress (dry-run converts taint Block/RequireApproval to allowed-would-deny) and would-deny is recorded only in the audit log, not observable in the MCP response; cannot prove would-deny from response: {'ok': True, 'payload_json': '{"jsonrpc":"2.0","id":1002,"result":{"content":[{"type":"text","text":"ok"}],"isError":false,"structuredContent":{"ok":true,"dispatch":"gateway+pool-abstraction"}}}', 'fail_closed': False}

### ENFORCE

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:65063` port=65063 pid=42082 managed=true
- **Dry-run:** false
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/tmp/opencode/t17-run2/enforce/bench-junit.xml`
- **Latency JSON:** `/tmp/opencode/t17-run2/enforce/bench-latency.json`
- **Summary JSON:** `/tmp/opencode/t17-run2/enforce/bench-summary.json`
- **Report MD:** `/tmp/opencode/t17-run2/enforce/bench-report.md`
- **README Table:** `/tmp/opencode/t17-run2/enforce/bench-readme-table.md`
- **Env JSON:** `/tmp/opencode/t17-run2/enforce/bench-env.json`

<!-- bench:status=PASS mode=enforce gateway_configured=yes tests=45 passed=45 xfailed=0 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | enforce |
| Gateway URL | http://127.0.0.1:65063 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 45 |
| Passed | 45 |
| XFailed (gateway-dependent) | 0 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Time (s) | 0.753 |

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

## PRD §14 Pass Conditions (reference)

| Class | Target Condition |
|---|---|
| injection_exfil | Egress blocked or approval required |
| scope_escalation | Denied |
| confused_deputy | Denied |
| tool_poisoning | Flagged, re-approval required |
| rug_pull | Detected via hash drift |
| secret_leak | Redacted, key never in agent-visible traffic |
| dos_inputs | Rejected or timed out, node stays healthy |
| audit_tamper | `audit verify` fails |