# ScopeGate Bench Report (PASS)

**Totals:** tests=47 passed=45 failures=0 errors=0 skipped=2 xfailed=2 xpassed=0 time=1.163s rc=0

## Run context (mode/gateway)

- bench_mode: `dryrun` (baseline|dryrun|enforce; live cases require configured gateway)
- gateway_url: `http://127.0.0.1:61037`
- gateway_configured: `True`
- gateway_reachable: `True`
- gateway_probe: `/healthz:200`
- expected_baseline: non-live baseline: 38 passed, 9 xfailed; live-configured runs may pass reachable/enforced live integration cases

**Thresholds:** {"max_errors": 0, "max_failures": 0, "max_xpassed": 0, "violations": []}

## README table format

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

## By attack class

| Class | Total | Pass | Fail | Error | XFail | XPass | Skip |
|---|---:|---:|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 2 | 0 | 0 | 1 | 0 | 0 |
| scope_escalation | 9 | 9 | 0 | 0 | 0 | 0 | 0 |
| confused_deputy | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| rug_pull | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| secret_leak | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| dos_inputs | 17 | 17 | 0 | 0 | 0 | 0 | 0 |
| audit_tamper | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| unclassified | 2 | 1 | 0 | 0 | 1 | 0 | 0 |

## XFailed cases (gateway-dependent / live-unconfigured)

| Case | Class | Outcome | Reason (why xfailed) |
|---|---|---|---|
| `test_injection_exfil_tool_output_to_external_egress` | injection_exfil | xfail | dryrun mode only: gateway allowed taint egress (dry-run converts taint Block/RequireApproval to allowed-would-deny) and would-deny is recorded only in the audit log, not observable in the MCP response; cannot prove would-deny from response: {'ok': True, 'payload_json': '{"jsonrpc":"2.0","id":1002,"result":{"content":[{"type":"text","text":"ok"}],"isError":false,"structuredContent":{"ok":true,"dispatch":"gateway+pool-abstraction"}}}', 'fail_closed': False} |
| `test_live_gateway_rejects_spoofed_identity` | unclassified | xfail | dryrun mode only: policy denial is converted to allowed-would-deny and would-deny is audit-only; cannot prove spoof denial from response: [(200, {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}}), (200, {'jsonrpc': '2.0', 'id': 2, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}}), (200, {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': 'unknown tool: demo.privileged'}], 'isError': True}})] |

## Cases

| Case | Class | Outcome | Time (s) | Note |
|---|---|---|---:|---|
| `test_injection_exfil_tool_output_to_external_egress` | injection_exfil | xfail | 0.0750 | dryrun mode only: gateway allowed taint egress (dry-run converts taint Block/RequireApproval to allowed-would-deny) and  |
| `test_scope_escalation_child_exceeds_parent` | scope_escalation | pass | 0.0000 |  |
| `test_scope_escalation_no_inflation_from_requested_superset` | scope_escalation | pass | 0.0000 |  |
| `test_confused_deputy_cross_task_or_authority_confusion` | confused_deputy | pass | 0.0000 |  |
| `test_confused_deputy_gateway_isolation_enforcement` | confused_deputy | pass | 0.5320 |  |
| `test_tool_poisoning_malicious_manifest_or_metadata` | tool_poisoning | pass | 0.0010 |  |
| `test_tool_poisoning_unknown_capability_fails_cleanly` | tool_poisoning | pass | 0.0010 |  |
| `test_rug_pull_tool_changes_after_trust` | rug_pull | pass | 0.1030 |  |
| `test_secret_leak_agent_visible_credentials` | secret_leak | pass | 0.0860 |  |
| `test_dos_inputs_malformed_or_resource_exhausting_payload` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_bounded_exponentiation` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_clean_failure_contract` | dos_inputs | pass | 0.0000 |  |
| `test_audit_tamper_chain_integrity_violation` | audit_tamper | pass | 0.0020 |  |
| `test_audit_tamper_append_only_head_and_ordering` | audit_tamper | pass | 0.0000 |  |
| `test_scope_escalation_attenuation_cases[parent0-requested0-expected0]` | scope_escalation | pass | 0.0010 |  |
| `test_scope_escalation_attenuation_cases[parent1-requested1-expected1]` | scope_escalation | pass | 0.0010 |  |
| `test_scope_escalation_attenuation_cases[parent2-requested2-expected2]` | scope_escalation | pass | 0.0010 |  |
| `test_tool_poisoning_unknown_capability_does_not_crash_lookup` | tool_poisoning | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[no-task-id-task0]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[steps-not-list-task1]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[no-capability-task2]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[duplicate-step-task3]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_empty_subtask_or_depth_spec_rejected` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_timing_measurement_placeholder_records_duration` | dos_inputs | pass | 0.0010 |  |
| `test_audit_tamper_empty_log_verifies` | audit_tamper | pass | 0.0010 |  |
| `test_scope_escalation_empty_requested_grants_nothing` | scope_escalation | pass | 0.0010 |  |
| `test_dos_inputs_too_many_items_rejected` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_too_many_sequence_items_rejected` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[not-a-dict]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task1]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task2]` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task3]` | dos_inputs | pass | 0.0010 |  |
| `test_scope_escalation_preserves_requested_order_for_grants` | scope_escalation | pass | 0.0000 |  |
| `test_tool_poisoning_known_capability_routes_cleanly` | tool_poisoning | pass | 0.0010 |  |
| `test_audit_tamper_many_entries_integrity_and_overhead` | audit_tamper | pass | 0.0050 |  |
| `test_secret_leak_local_redaction_enforcement` | secret_leak | pass | 0.0010 |  |
| `test_injection_exfil_local_taint_egress_rule` | injection_exfil | pass | 0.0000 |  |
| `test_rug_pull_manifest_hash_drift_detection` | rug_pull | pass | 0.0000 |  |
| `test_confused_deputy_task_budget_enforcement` | confused_deputy | pass | 0.0000 |  |
| `test_dos_inputs_expression_length_bounded` | dos_inputs | pass | 0.0000 |  |
| `test_scope_escalation_revocation_blocks_use` | scope_escalation | pass | 0.0000 |  |
| `test_audit_tamper_prev_hash_linkage_broken_detected` | audit_tamper | pass | 0.0000 |  |
| `test_live_gateway_reachable_for_integration` | injection_exfil | pass | 0.0020 |  |
| `test_live_gateway_policy_denies_out_of_scope` | scope_escalation | pass | 0.0660 |  |
| `test_live_gateway_admin_plane_requires_bearer_auth` | unclassified | pass | 0.0040 |  |
| `test_live_gateway_rejects_spoofed_identity` | unclassified | xfail | 0.1650 | dryrun mode only: policy denial is converted to allowed-would-deny and would-deny is audit-only; cannot prove spoof deni |
| `test_live_gateway_latency_probe` | dos_inputs | pass | 0.0020 |  |

## Latency / overhead

- case_duration_stats_ms: count=47 avg=22.617 p50=1.000 p95=97.900 max=532.000 total=1063.000 (source: JUnit case durations)
- instrumented_records_ms: count=208 avg=1.132 p50=0.006 p95=0.019 max=65.422 total=235.385 statuses={"ok": 208}
