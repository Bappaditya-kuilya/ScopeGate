# ScopeGate Bench Matrix Report

**Gateway URL:** `http://127.0.0.1:64503`
**Timestamp:** 2026-12-02T18:29:29Z

## Mode Comparison

| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0 | 0 | ✅ | 45 | 45 | 0 | 0 | 0 | 0.648 |
| dryrun | 1 | 1 | ✅ | 45 | 44 | 0 | 1 | 0 | 0.857 |
| enforce | 1 | 1 | ✅ | 45 | 44 | 0 | 1 | 0 | 0.622 |

## Per-Mode Details

### BASELINE

- **Gateway probe:** /healthz:200 (reachable)
- **Pytest exit:** 0
- **Report exit:** 0
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/baseline/bench-env.json`

### DRYRUN

- **Gateway probe:** /healthz:200 (reachable)
- **Pytest exit:** 1
- **Report exit:** 1
- **JUnit XML:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-junit.xml`
- **Latency JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-latency.json`
- **Summary JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-summary.json`
- **Report MD:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-report.md`
- **README Table:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-readme-table.md`
- **Env JSON:** `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent/bench/artifacts/matrix/dryrun/bench-env.json`

### ENFORCE

- **Gateway probe:** /healthz:200 (reachable)
- **Pytest exit:** 1
- **Report exit:** 1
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