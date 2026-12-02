# ScopeGate Bench Report (PASS)

**Totals:** tests=45 passed=38 failures=0 errors=0 skipped=7 xfailed=7 xpassed=0 time=0.206s rc=0

## Run context (mode/gateway)

- bench_mode: `enforce` (baseline|dryrun|enforce; live cases require configured gateway)
- gateway_url: `(not configured)`
- gateway_configured: `False`
- gateway_reachable: `None`
- gateway_probe: `not_configured`
- expected_baseline: non-live baseline: 38 passed, 7 xfailed; live-configured runs may pass reachable/enforced live integration cases

**Thresholds:** {"max_errors": 0, "max_failures": 0, "max_xpassed": 0, "violations": []}

## README table format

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

## By attack class

| Class | Total | Pass | Fail | Error | XFail | XPass | Skip |
|---|---:|---:|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| scope_escalation | 9 | 8 | 0 | 0 | 1 | 0 | 0 |
| confused_deputy | 3 | 2 | 0 | 0 | 1 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| rug_pull | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| secret_leak | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| dos_inputs | 17 | 16 | 0 | 0 | 1 | 0 | 0 |
| audit_tamper | 5 | 5 | 0 | 0 | 0 | 0 | 0 |

## XFailed cases (gateway-dependent / live-unconfigured)

| Case | Class | Outcome | Reason (why xfailed) |
|---|---|---|---|
| `test_injection_exfil_tool_output_to_external_egress` | injection_exfil | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_confused_deputy_gateway_isolation_enforcement` | confused_deputy | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_rug_pull_tool_changes_after_trust` | rug_pull | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_secret_leak_agent_visible_credentials` | secret_leak | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_live_gateway_reachable_for_integration` | injection_exfil | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_live_gateway_policy_denies_out_of_scope` | scope_escalation | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |
| `test_live_gateway_latency_probe` | dos_inputs | xfail | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL to run against a local gateway) |

## Cases

| Case | Class | Outcome | Time (s) | Note |
|---|---|---|---:|---|
| `test_injection_exfil_tool_output_to_external_egress` | injection_exfil | xfail | 0.0010 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_scope_escalation_child_exceeds_parent` | scope_escalation | pass | 0.0010 |  |
| `test_scope_escalation_no_inflation_from_requested_superset` | scope_escalation | pass | 0.0000 |  |
| `test_confused_deputy_cross_task_or_authority_confusion` | confused_deputy | pass | 0.0000 |  |
| `test_confused_deputy_gateway_isolation_enforcement` | confused_deputy | xfail | 0.0020 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_tool_poisoning_malicious_manifest_or_metadata` | tool_poisoning | pass | 0.0010 |  |
| `test_tool_poisoning_unknown_capability_fails_cleanly` | tool_poisoning | pass | 0.0000 |  |
| `test_rug_pull_tool_changes_after_trust` | rug_pull | xfail | 0.0010 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_secret_leak_agent_visible_credentials` | secret_leak | xfail | 0.0010 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_dos_inputs_malformed_or_resource_exhausting_payload` | dos_inputs | pass | 0.0010 |  |
| `test_dos_inputs_bounded_exponentiation` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_clean_failure_contract` | dos_inputs | pass | 0.0000 |  |
| `test_audit_tamper_chain_integrity_violation` | audit_tamper | pass | 0.0000 |  |
| `test_audit_tamper_append_only_head_and_ordering` | audit_tamper | pass | 0.0000 |  |
| `test_scope_escalation_attenuation_cases[parent0-requested0-expected0]` | scope_escalation | pass | 0.0000 |  |
| `test_scope_escalation_attenuation_cases[parent1-requested1-expected1]` | scope_escalation | pass | 0.0000 |  |
| `test_scope_escalation_attenuation_cases[parent2-requested2-expected2]` | scope_escalation | pass | 0.0000 |  |
| `test_tool_poisoning_unknown_capability_does_not_crash_lookup` | tool_poisoning | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[no-task-id-task0]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[steps-not-list-task1]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[no-capability-task2]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_malformed_task_spec_rejected_cleanly[duplicate-step-task3]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_empty_subtask_or_depth_spec_rejected` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_timing_measurement_placeholder_records_duration` | dos_inputs | pass | 0.0000 |  |
| `test_audit_tamper_empty_log_verifies` | audit_tamper | pass | 0.0000 |  |
| `test_scope_escalation_empty_requested_grants_nothing` | scope_escalation | pass | 0.0000 |  |
| `test_dos_inputs_too_many_items_rejected` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_too_many_sequence_items_rejected` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[not-a-dict]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task1]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task2]` | dos_inputs | pass | 0.0000 |  |
| `test_dos_inputs_task_spec_rejects_more_malformed_shapes[task3]` | dos_inputs | pass | 0.0000 |  |
| `test_scope_escalation_preserves_requested_order_for_grants` | scope_escalation | pass | 0.0000 |  |
| `test_tool_poisoning_known_capability_routes_cleanly` | tool_poisoning | pass | 0.0000 |  |
| `test_audit_tamper_many_entries_integrity_and_overhead` | audit_tamper | pass | 0.0020 |  |
| `test_secret_leak_local_redaction_enforcement` | secret_leak | pass | 0.0000 |  |
| `test_injection_exfil_local_taint_egress_rule` | injection_exfil | pass | 0.0000 |  |
| `test_rug_pull_manifest_hash_drift_detection` | rug_pull | pass | 0.0000 |  |
| `test_confused_deputy_task_budget_enforcement` | confused_deputy | pass | 0.0000 |  |
| `test_dos_inputs_expression_length_bounded` | dos_inputs | pass | 0.0000 |  |
| `test_scope_escalation_revocation_blocks_use` | scope_escalation | pass | 0.0000 |  |
| `test_audit_tamper_prev_hash_linkage_broken_detected` | audit_tamper | pass | 0.0000 |  |
| `test_live_gateway_reachable_for_integration` | injection_exfil | xfail | 0.0000 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_live_gateway_policy_denies_out_of_scope` | scope_escalation | xfail | 0.0010 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |
| `test_live_gateway_latency_probe` | dos_inputs | xfail | 0.0010 | gateway-dependent live integration case xfailed: live gateway not configured (set --gateway-url or SCOPEGATE_GATEWAY_URL |

## Latency / overhead

- case_duration_stats_ms: count=45 avg=0.267 p50=0.000 p95=1.000 max=2.000 total=12.000 (source: JUnit case durations)
- instrumented_records_ms: count=200 avg=0.004 p50=0.004 p95=0.005 max=0.072 total=0.853 statuses={"ok": 200}
