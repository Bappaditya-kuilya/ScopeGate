# ADR-0010: OpenTelemetry traces with Prometheus metrics

## Status

Accepted (target intent; `/metrics` snapshot only, OTel not integrated)

## Date

2026-12-02

## Context

PRD requirement F11 asks for OpenTelemetry traces and Prometheus metrics (P1). §9 selects `tracing`, OpenTelemetry and Prometheus as the observability stack. §16 defines the signals: calls by decision, a decision latency histogram, approvals pending, upstream errors, audit lag and circuit state; one trace span per call covering verify, policy, approval wait, upstream and audit; structured JSON logs with the audit sequence as correlation ID; and documented alerts.

Forces:
- Latency targets in §6.2 (p50 ≤ 2 ms, p99 ≤ 10 ms added) need measurement before publication.
- Observability must not add synchronous persistence to the hot path.
- M6 covers OTel and Prometheus and is not complete in this S1 preview.

## Decision

Adopt `tracing` plus OpenTelemetry for traces and Prometheus for metrics as the target stack, with `/metrics` as the operations endpoint.

- Expose metrics for the signals listed in PRD §16 and keep logs in structured JSON correlated by audit sequence.
- Instrument one span per call with the phases named in §16.
- Current S1 implementation is narrower: `crates/gateway` serves `/metrics` from a hand-rolled Prometheus text snapshot of in-process counters (`Metrics::snapshot_prometheus` in `state.rs`). There is no OpenTelemetry dependency, exporter or trace span yet.

Out of scope: exporter/collector wiring, real trace spans, alert delivery, and published latency numbers.

## Alternatives considered

PRD §9 records no rejected observability option in its `Rejected` column. No other option is recorded for this decision.

### Option A: `tracing` + OpenTelemetry + Prometheus (chosen)
- **Pros:** standard trace and metric formats, compatible with existing dashboards and collectors.
- **Cons:** exporter and collector setup adds operational surface.
- **Why chosen:** selected in PRD §9 as the standard stack.

## Consequences

### Positive
- `/metrics` already exists in S1, so the operations endpoint is in place.
- The signal list in §16 gives the instrumentation a fixed scope.

### Negative / trade-offs
- In-process atomics do not provide histograms, exemplars or trace context; the snapshot format is bespoke.
- Metrics alone cannot show where added latency is spent.

### Gaps
- No OpenTelemetry dependency, exporter, collector or per-call spans in the current source.
- Decision latency histogram, approval queue age, audit lag and circuit-state signals from §16 are not all emitted.
- Alerts are documented intent only; latency targets are unmeasured and unpublished.

### Follow-ups
- [ ] Add the OTel dependency and exporter, then instrument the five per-call phases.
- [ ] Emit the full §16 metric set, including the latency histogram.
- [ ] Publish measured p50/p99 with methodology and wire the documented alerts.

## References

- [PRD §9 and §16](../PRD.md)
- [Status](../STATUS.md)
- [Runbook](../runbook.md)
