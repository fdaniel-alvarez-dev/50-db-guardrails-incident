# Runbook: Access Review + Audit Readiness

## Objective

Keep least privilege and auditability consistent across engines.

## Steps (monthly)

1. Export principals/roles and effective permissions.
2. Flag and remediate:
   - shared accounts
   - dormant accounts
   - admin privileges assigned to apps
3. Validate audit controls:
   - auth events logged
   - privilege changes logged
   - retention meets policy
4. Record evidence in the ticketing system:
   - who reviewed
   - what changed
   - approvals

