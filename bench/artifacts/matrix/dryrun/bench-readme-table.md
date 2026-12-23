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
