# Runbook: Incident Triage — Performance / Availability

## Objective

Reduce MTTR by making the first 15 minutes deterministic.

## First 15 minutes

1. Confirm impact: latency, error rate, affected workloads.
2. Stabilize:
   - stop the bleeding (throttle, pause jobs, fail over if appropriate)
3. Quick checks:
   - replication lag / cluster health
   - storage saturation / IO wait
   - lock contention / blocking
   - top queries by time and frequency
4. Communicate:
   - declare incident severity
   - update status channel/ticket
5. Capture evidence:
   - metrics snapshots
   - query samples / execution plans

## Follow-up

- Root cause analysis with an action list:
  - monitoring gaps
  - change process gaps
  - tuning actions
  - guardrails to prevent recurrence

