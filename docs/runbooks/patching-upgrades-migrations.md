# Runbook: Patching, Upgrades, and Migrations (no surprises)

## Objective

Apply patches and deliver version upgrades/migrations without production regressions.

## Steps (standard change)

1. Establish baseline:
   - key queries + latency/CPU/IO snapshots
   - replication lag and backup health
2. Validate prerequisites:
   - supported version path
   - rollback plan and decision points
3. Stage and test:
   - apply patch/upgrade in non-prod
   - run automated smoke queries and performance guardrails
4. Deploy with safety:
   - maintenance window + comms
   - canary (where possible)
   - monitor error rate and latency budgets
5. Post-change:
   - confirm backups and replication
   - document version, patch IDs, and any tuning changes

## Rollback guidance

- Prefer rollback to known-good snapshot or last stable version when canary indicates regression.
- If rollback isn’t feasible, use mitigation playbooks (feature flags, query plan fixes, index changes) with approvals.

