# Architecture

## Goal

Provide a deterministic, portfolio-grade demonstration of how a Senior DBA can reduce operational risk across a multi-engine estate by:

1) enforcing **reliability/performance** guardrails around monitoring, patching, upgrades, and migrations
2) making **HA/DR** testable (backups, replication, failover drills with evidence)
3) keeping **security/compliance** consistent (least privilege, auditability, secrets hygiene)

## Components

- `src/portfolio_proof/`: stdlib-only CLI + rule engine.
- `examples/`: sanitized JSON specs (good + intentionally bad).
- `docs/runbooks/`: operational steps the report points to.
- `artifacts/` (gitignored): generated reports and machine-readable validation output.

## Data flow

1. `examples/*/environment.json` describes the estate: engines, HA, backup policy, patch cadence, access model, audit, monitoring, incident readiness.
2. `portfolio_proof` loads the spec and evaluates rules.
3. The CLI outputs:
   - Markdown report (`artifacts/report.md`) aimed at change reviews and on-call handoffs.
   - JSON summary (`artifacts/validation.json`) suitable for CI gates.

## Threat model notes (high-level)

**Assets**
- credentials and connection strings (must never be committed)
- audit logs / incident artifacts (may contain sensitive operational details)
- database integrity/availability

**Threats**
- credential leakage via repos, reports, or CI logs
- privilege creep (shared/admin accounts used by apps)
- silent DR failure (backups exist but restores don’t work)
- change-induced incidents (patching/migrations without rollback or baselines)

**Mitigations in this repo**
- secrets-aware example format (`env:` references)
- `scan-secrets` guardrail in `make lint`
- validation rules for least privilege, audit, backup/restore drills, HA tests, and change hygiene

