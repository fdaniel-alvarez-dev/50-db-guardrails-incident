# Runbook: Backup + Restore + DR Drill

## Objective

Prove backups are restorable and meet RPO/RTO targets with repeatable evidence.

## Preconditions

- Backup encryption enabled
- Offsite/secondary copy configured
- A non-production restore target exists (or isolated restore environment)

## Steps (restore drill)

1. Identify the drill scope (engine, instance, data set, target date/time).
2. Restore to an isolated target.
3. Validate integrity:
   - engine-native consistency checks
   - application smoke query set
4. Measure:
   - restore duration (RTO)
   - data freshness (RPO)
5. Record evidence:
   - backup IDs/timestamps
   - restore logs
   - verification outputs
6. Remediate gaps (missing logs, permissions, insufficient retention, slow restore path).

## Success criteria

- Restore succeeds end-to-end without manual heroics.
- RPO/RTO are inside agreed targets.
- Evidence is stored in the ticketing system or change record.

