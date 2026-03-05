# Security & Compliance Controls (portfolio model)

This repo models controls a Senior DBA would enforce in a security-conscious, regulated environment.

## Secrets handling

- **Never store credentials in configs**. Use references like `env:DB_APP_PASSWORD` and load them at runtime in real systems.
- Reports are written to `artifacts/` (gitignored) to avoid accidental commits of sensitive operational context.
- `make lint` runs a lightweight repo scan for common secret patterns (private keys, GitHub tokens, AWS-style keys).

## Least privilege

- App identities must not be `SYSDBA` / `sa` / superuser equivalents.
- Separate roles for:
  - application read/write
  - migrations (time-bound elevated permissions)
  - break-glass admin (human-only, audited)
- No shared admin accounts; require MFA for admin entry points where applicable.

## Auditability

- Enable audit logging for authentication events, privilege changes, schema changes, and critical queries.
- Retain logs per policy (example uses a simple retention model).
- Ensure a defined process for periodic access reviews (runbook link below).

## Runbooks

- Access review & audit: `docs/runbooks/access-review-audit.md`
- Backup/restore DR drill: `docs/runbooks/backup-restore-drill.md`
- Patching/upgrades/migrations: `docs/runbooks/patching-upgrades-migrations.md`

