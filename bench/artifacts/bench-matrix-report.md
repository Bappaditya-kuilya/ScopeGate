# ScopeGate Bench Matrix Report

**Gateway URL:** `(none)`
**Timestamp:** 2026-12-02T16:12:57Z

## Mode Comparison

| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0 | 0 | ❌ | 45 | 38 | 7 | 0 | 0 | 0.501 |
| dryrun | 0 | 0 | ❌ | 45 | 38 | 7 | 0 | 0 | 0.758 |
| enforce | 0 | 0 | ❌ | 45 | 38 | 7 | 0 | 0 | 0.235 |

## Per-Mode Details

### BASELINE

- **Gateway probe:** not_configured (unreachable)
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-env.json`

### DRYRUN

- **Gateway probe:** not_configured (unreachable)
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-env.json`

### ENFORCE

- **Gateway probe:** not_configured (unreachable)
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/enforce/bench-env.json`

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