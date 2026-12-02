# ScopeGate Bench Report (FAIL)

**Totals:** tests=45 passed=44 failures=1 errors=0 skipped=0 xfailed=0 xpassed=0 time=0.857s rc=1

## Run context (mode/gateway)

- bench_mode: `dryrun` (baseline|dryrun|enforce; live cases require configured gateway)
- gateway_url: `http://127.0.0.1:64503`
- gateway_configured: `True`
- gateway_reachable: `True`
- gateway_probe: `/healthz:200`
- expected_baseline: non-live baseline: 38 passed, 7 xfailed; live-configured runs may pass reachable/enforced live integration cases

**Thresholds:** {"max_errors": 0, "max_failures": 0, "max_xpassed": 0, "violations": ["failures 1 > 0"]}

## README table format

<!-- bench:status=FAIL mode=dryrun gateway_configured=yes tests=45 passed=44 xfailed=0 failures=1 errors=0 rc=1 -->

| Metric | Value |
|---|---:|
| Status | FAIL |
| Bench mode | dryrun |
| Gateway URL | http://127.0.0.1:64503 |
| Gateway configured | yes |
| Gateway reachable/probe | True (/healthz:200) |
| Tests | 45 |
| Passed | 44 |
| XFailed (gateway-dependent) | 0 |
| Failed | 1 |
| Errors | 0 |
| Skipped | 0 |
| Time (s) | 0.857 |

| Class | Total | Pass | XFail | Fail/Error | Skip |
|---|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 2 | 0 | 1 | 0 |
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

## By attack class

| Class | Total | Pass | Fail | Error | XFail | XPass | Skip |
|---|---:|---:|---:|---:|---:|---:|---:|
| injection_exfil | 3 | 2 | 1 | 0 | 0 | 0 | 0 |
| scope_escalation | 9 | 9 | 0 | 0 | 0 | 0 | 0 |
| confused_deputy | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| tool_poisoning | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| rug_pull | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| secret_leak | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| dos_inputs | 17 | 17 | 0 | 0 | 0 | 0 | 0 |
| audit_tamper | 5 | 5 | 0 | 0 | 0 | 0 | 0 |

## XFailed cases (gateway-dependent / live-unconfigured)

_No xfailed/xpassed cases in this run._

## Cases

| Case | Class | Outcome | Time (s) | Note |
|---|---|---|---:|---|
| `test_injection_exfil_tool_output_to_external_egress` | injection_exfil | fail | 0.0480 | AssertionError: seed tools/call should succeed: {'ok': False, 'payload_json': '{"jsonrpc":"2.0","id":1001,"error":{"code |
| `test_scope_escalation_child_exceeds_parent` | scope_escalation | pass | 0.0010 |  |
| `test_scope_escalation_no_inflation_from_requested_superset` | scope_escalation | pass | 0.0000 |  |
| `test_confused_deputy_cross_task_or_authority_confusion` | confused_deputy | pass | 0.0000 |  |
| `test_confused_deputy_gateway_isolation_enforcement` | confused_deputy | pass | 0.5260 |  |
| `test_tool_poisoning_malicious_manifest_or_metadata` | tool_poisoning | pass | 0.0000 |  |
| `test_tool_poisoning_unknown_capability_fails_cleanly` | tool_poisoning | pass | 0.0000 |  |
| `test_rug_pull_tool_changes_after_trust` | rug_pull | pass | 0.1150 |  |
| `test_secret_leak_agent_visible_credentials` | secret_leak | pass | 0.0560 |  |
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
| `test_audit_tamper_many_entries_integrity_and_overhead` | audit_tamper | pass | 0.0030 |  |
| `test_secret_leak_local_redaction_enforcement` | secret_leak | pass | 0.0010 |  |
| `test_injection_exfil_local_taint_egress_rule` | injection_exfil | pass | 0.0000 |  |
| `test_rug_pull_manifest_hash_drift_detection` | rug_pull | pass | 0.0000 |  |
| `test_confused_deputy_task_budget_enforcement` | confused_deputy | pass | 0.0000 |  |
| `test_dos_inputs_expression_length_bounded` | dos_inputs | pass | 0.0000 |  |
| `test_scope_escalation_revocation_blocks_use` | scope_escalation | pass | 0.0000 |  |
| `test_audit_tamper_prev_hash_linkage_broken_detected` | audit_tamper | pass | 0.0000 |  |
| `test_live_gateway_reachable_for_integration` | injection_exfil | pass | 0.0040 |  |
| `test_live_gateway_policy_denies_out_of_scope` | scope_escalation | pass | 0.0110 |  |
| `test_live_gateway_latency_probe` | dos_inputs | pass | 0.0020 |  |

## Latency / overhead

- case_duration_stats_ms: count=45 avg=17.067 p50=0.000 p95=54.400 max=526.000 total=768.000 (source: JUnit case durations)
- instrumented_records_ms: count=202 avg=0.065 p50=0.006 p95=0.007 max=10.490 total=13.203 statuses={"ok": 202}
