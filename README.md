# 50-db-guardrails-incident

Portfolio repo: production-style “guardrails + runbooks” for Senior DBA work (SQL Server + Oracle, multi-engine estates).

## Why this exists (real pain)

In enterprise/federal environments, DB work fails in predictable ways:

- **Reliability & performance regress in production** when patching, upgrades, and migrations ship without baselines, rollback paths, and SLO-aware checks.
- **HA/DR looks healthy until it’s needed** because backups, replication, and failover aren’t tested as a routine drill with evidence.
- **Security & compliance drift** when least-privilege, auditing, and secrets handling are inconsistent across engines and teams.

This repo makes those failures “boring” by validating guardrails from a sanitized environment spec and generating an interview-defensible report mapped to actionable runbooks.

## Architecture (inputs → checks → outputs → runbooks)

- **Inputs:** JSON specs under `examples/` describing a multi-engine DB estate (backups, HA, patching, access model, audit, monitoring, incident readiness).
- **Checks:** deterministic rules (stdlib-only) that surface findings by severity and map them to the top pain points.
- **Outputs:** `artifacts/report.md` + `artifacts/validation.json`.
- **Runbooks:** `docs/runbooks/*` with steps you can execute during on-call or change windows.

Details: `docs/architecture.md`.

## Quick start

```bash
make setup
make demo
```

## Demo (what you’ll see)

`make demo` generates `artifacts/report.md` with:

- Risks & recommendations tied to:
  - reliability/performance + patching/upgrades/migrations
  - HA/DR (backups, replication, failover drills)
  - security/compliance (least privilege, audit, secrets hygiene)
- Runbook pointers to operationalize the fixes
- Validation summary suitable for change reviews

To enforce guardrails in CI pipelines:

```bash
PYTHONPATH=src python3 -m portfolio_proof validate --examples examples/good
```

## Security (no secrets)

- Example inputs use `env:` references (e.g., `env:DB_APP_PASSWORD`) instead of real credentials.
- `make lint` runs a lightweight secrets scan and fails on common key/token patterns.
- `artifacts/` is gitignored (reports can include sensitive context in real orgs).

Out of scope (intentionally): connecting to live databases or cloud APIs. This is a portfolio-grade, deterministic validation/reporting tool that models the controls and the operational workflow.
