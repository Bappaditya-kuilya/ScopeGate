# ScopeGate Bench Matrix Report

**baseline gateway:** `http://127.0.0.1:57435` port=57435 pid=62309 dry_run=false managed=true
**dryrun gateway:** `http://127.0.0.1:61037` port=61037 pid=62378 dry_run=true managed=true
**enforce gateway:** `http://127.0.0.1:59625` port=59625 pid=62537 dry_run=false managed=true
**Timestamp:** 2026-12-23T16:22:46Z

## Mode Comparison

| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) | DryRun | Port | PID |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| baseline | 0 | 0 | ✅ | 47 | 47 | 0 | 0 | 0 | 0.900 | false | 57435 | 62309 |
| dryrun | 0 | 0 | ✅ | 47 | 45 | 2 | 0 | 0 | 1.163 | true | 61037 | 62378 |
| enforce | 0 | 0 | ✅ | 47 | 47 | 0 | 0 | 0 | 0.978 | false | 59625 | 62537 |

## Per-Mode Details

### BASELINE

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:57435` port=57435 pid=62309 managed=true
- **Dry-run:** false
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-env.json`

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

### DRYRUN

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:61037` port=61037 pid=62378 managed=true
- **Dry-run:** true
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-env.json`

<!-- bench:status=PASS mode=dryrun gateway_configured=yes tests=47 passed=45 xfailed=2 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | dryrun |
| Gateway URL | http://127.0.0.1:61037 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 47 |
| Passed | 45 |
| XFailed (gateway-dependent) | 2 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 2 |
| Time (s) | 1.163 |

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
| unclassified | 2 | 1 | 1 | 0 | 0 |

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
- `test_live_gateway_rejects_spoofed_identity` [unclassified]: dryrun mode only: policy denial is converted to allowed-would-deny and would-deny is audit-only; cannot prove spoof denial from response: [(200, {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}}), (200, {'jsonrpc': '2.0', 'id': 2, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}}), (200, {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}})]

### ENFORCE

- **Gateway probe:** /readyz:200 (reachable)
- **Gateway URL:** `http://127.0.0.1:59625` port=59625 pid=62537 managed=true
- **Dry-run:** false
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-env.json`

<!-- bench:status=PASS mode=enforce gateway_configured=yes tests=47 passed=47 xfailed=0 failures=0 errors=0 rc=0 -->

| Metric | Value |
|---|---:|
| Status | PASS |
| Bench mode | enforce |
| Gateway URL | http://127.0.0.1:59625 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 47 |
| Passed | 47 |
| XFailed (gateway-dependent) | 0 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Time (s) | 0.978 |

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