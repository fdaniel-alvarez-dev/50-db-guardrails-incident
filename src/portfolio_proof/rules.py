from __future__ import annotations

from datetime import datetime, timezone

from .findings import Finding
from .secrets import scan_object_for_inline_secrets


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def _days_since(ts: str | None, now: datetime) -> int | None:
    dt = _parse_utc(ts)
    if not dt:
        return None
    return int((now - dt).total_seconds() // 86400)


def run_all_rules(environment: dict) -> list[Finding]:
    now = datetime.now(tz=timezone.utc)

    meta = environment.get("meta", {})
    targets = environment.get("guardrail_targets", {})
    instances = environment.get("instances", [])

    min_retention = int(targets.get("min_backup_retention_days", 7))
    max_restore_test_age = int(targets.get("max_restore_test_age_days", 30))
    max_rpo = int(targets.get("max_rpo_minutes", 60))
    max_rto = int(targets.get("max_rto_minutes", 240))
    max_patch_age = int(targets.get("max_patch_age_days", 90))

    findings: list[Finding] = []

    if meta.get("ticketing_system") in (None, "", "none"):
        findings.append(
            Finding(
                id="GOV-001",
                title="No ticketing/change-record system declared",
                severity="MEDIUM",
                pain_point="security_compliance",
                rationale="DB changes without an auditable record increase operational and compliance risk, especially in regulated environments.",
                recommendation="Adopt an ITIL-aligned ticket/change process and require a change record for patching, upgrades, and migrations.",
                evidence=[f'meta.ticketing_system={meta.get("ticketing_system")!r}'],
                runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
            )
        )

    inline_secret_hits = scan_object_for_inline_secrets(environment)
    if inline_secret_hits:
        findings.append(
            Finding(
                id="SEC-001",
                title="Inline secret-like values detected in inputs",
                severity="CRITICAL",
                pain_point="security_compliance",
                rationale="Committing or circulating plaintext secrets is a common root cause of compromise and audit findings.",
                recommendation="Replace secrets with `env:` references (e.g., `env:DB_APP_PASSWORD`) and ensure CI logs never print secret values.",
                evidence=inline_secret_hits[:10],
                runbooks=["docs/runbooks/access-review-audit.md"],
            )
        )

    if not instances:
        findings.append(
            Finding(
                id="REL-000",
                title="No instances defined",
                severity="HIGH",
                pain_point="reliability_performance",
                rationale="A guardrails tool cannot evaluate reliability, HA/DR, or security controls without declared instances.",
                recommendation="Define at least one instance under `instances` in the environment spec.",
                evidence=[],
                runbooks=[],
            )
        )
        return findings

    for inst in instances:
        inst_id = inst.get("id", "<unknown>")
        engine = inst.get("engine", "unknown")
        env_name = inst.get("environment", "unknown")

        backup = inst.get("backup", {})
        ha = inst.get("ha", {})
        sec = inst.get("security", {})
        patching = inst.get("patching", {})
        monitoring = inst.get("monitoring", {})
        changes = inst.get("changes", {}).get("migration_process", {})

        # Reliability / HA / DR
        if env_name == "prod":
            if not backup.get("enabled", False):
                findings.append(
                    Finding(
                        id="DR-001",
                        title="Backups are disabled for a prod instance",
                        severity="CRITICAL",
                        pain_point="ha_dr",
                        rationale="A production database without backups cannot meet basic recovery requirements.",
                        recommendation="Enable backups immediately and validate restore paths with a DR drill.",
                        evidence=[f"instance={inst_id}", f"engine={engine}", "backup.enabled=false"],
                        runbooks=["docs/runbooks/backup-restore-drill.md"],
                    )
                )
            else:
                retention = int(backup.get("retention_days", 0) or 0)
                if retention < min_retention:
                    findings.append(
                        Finding(
                            id="DR-002",
                            title="Backup retention below target",
                            severity="HIGH",
                            pain_point="ha_dr",
                            rationale="Insufficient retention increases the chance you cannot recover to a safe point in time after delayed detection.",
                            recommendation=f"Increase retention to at least {min_retention} days and verify offsite copy + encryption.",
                            evidence=[f"instance={inst_id}", f"retention_days={retention}", f"min_target={min_retention}"],
                            runbooks=["docs/runbooks/backup-restore-drill.md"],
                        )
                    )

                restore_age = _days_since(backup.get("last_restore_test_utc"), now)
                if restore_age is None or restore_age > max_restore_test_age:
                    findings.append(
                        Finding(
                            id="DR-003",
                            title="Restore testing is stale or missing",
                            severity="HIGH",
                            pain_point="ha_dr",
                            rationale="Backups that are not regularly restored are an unproven assumption; failures surface during incidents.",
                            recommendation=f"Schedule restore drills at least every {max_restore_test_age} days and record evidence.",
                            evidence=[
                                f"instance={inst_id}",
                                f"last_restore_test_utc={backup.get('last_restore_test_utc')!r}",
                                f"max_age_days={max_restore_test_age}",
                            ],
                            runbooks=["docs/runbooks/backup-restore-drill.md"],
                        )
                    )

                if not backup.get("offsite_copy", False):
                    findings.append(
                        Finding(
                            id="DR-004",
                            title="No offsite/secondary backup copy declared",
                            severity="HIGH",
                            pain_point="ha_dr",
                            rationale="Single-location backups are vulnerable to correlated failures (region, storage domain, access issues).",
                            recommendation="Add an offsite or secondary copy and test restore from that copy during DR drills.",
                            evidence=[f"instance={inst_id}", "backup.offsite_copy=false"],
                            runbooks=["docs/runbooks/backup-restore-drill.md"],
                        )
                    )

                if str(backup.get("encryption", "")).lower() in ("none", "", "false"):
                    findings.append(
                        Finding(
                            id="SEC-010",
                            title="Backups are not encrypted",
                            severity="HIGH",
                            pain_point="security_compliance",
                            rationale="Unencrypted backups are a high-value target and commonly fall under strict data handling requirements.",
                            recommendation="Enable backup encryption and document key management responsibilities.",
                            evidence=[f"instance={inst_id}", f"backup.encryption={backup.get('encryption')!r}"],
                            runbooks=["docs/runbooks/backup-restore-drill.md"],
                        )
                    )

            mode = str(ha.get("mode", "none")).lower()
            if mode in ("none", "", "standalone"):
                findings.append(
                    Finding(
                        id="HA-001",
                        title="No HA mode declared for a prod instance",
                        severity="HIGH",
                        pain_point="ha_dr",
                        rationale="Without replication/failover, outages require manual recovery and typically exceed RTO targets.",
                        recommendation="Implement clustering or replication and schedule regular failover tests.",
                        evidence=[f"instance={inst_id}", f"ha.mode={ha.get('mode')!r}"],
                        runbooks=["docs/runbooks/backup-restore-drill.md"],
                    )
                )

            rpo = int(ha.get("rpo_minutes", 10_000) or 10_000)
            rto = int(ha.get("rto_minutes", 10_000) or 10_000)
            if rpo > max_rpo or rto > max_rto:
                findings.append(
                    Finding(
                        id="HA-002",
                        title="RPO/RTO exceed targets",
                        severity="HIGH",
                        pain_point="ha_dr",
                        rationale="Declared recovery objectives above targets indicate the platform cannot meet uptime requirements.",
                        recommendation="Improve replication/failover design and test to meet RPO/RTO targets.",
                        evidence=[
                            f"instance={inst_id}",
                            f"rpo_minutes={rpo} (max {max_rpo})",
                            f"rto_minutes={rto} (max {max_rto})",
                        ],
                        runbooks=["docs/runbooks/backup-restore-drill.md"],
                    )
                )

        # Reliability / performance / change hygiene
        patch_age = _days_since(patching.get("last_patch_utc"), now)
        if patch_age is None or patch_age > max_patch_age:
            findings.append(
                Finding(
                    id="REL-101",
                    title="Patching is stale or missing",
                    severity="MEDIUM" if env_name != "prod" else "HIGH",
                    pain_point="reliability_performance",
                    rationale="Stale patching increases the probability of outages and security incidents; it also increases change risk by accumulating diffs.",
                    recommendation=f"Adopt a predictable cadence and keep last patch within {max_patch_age} days (or document an approved exception).",
                    evidence=[
                        f"instance={inst_id}",
                        f"last_patch_utc={patching.get('last_patch_utc')!r}",
                        f"max_age_days={max_patch_age}",
                    ],
                    runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
                )
            )

        if not patching.get("documented_change_record", False):
            findings.append(
                Finding(
                    id="REL-102",
                    title="Patching/upgrades without a documented change record",
                    severity="MEDIUM",
                    pain_point="reliability_performance",
                    rationale="Lack of change traceability makes incident response slower and post-incident learning weaker.",
                    recommendation="Require a change record for patching/upgrades/migrations with baseline + rollback evidence attached.",
                    evidence=[f"instance={inst_id}", "patching.documented_change_record=false"],
                    runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
                )
            )

        preflight = changes.get("preflight_checks", [])
        if env_name == "prod" and (not isinstance(preflight, list) or len(preflight) < 2):
            findings.append(
                Finding(
                    id="REL-201",
                    title="Migration preflight checks are missing or too shallow",
                    severity="HIGH",
                    pain_point="reliability_performance",
                    rationale="Production migrations without preflight gates commonly cause avoidable incidents (backup gaps, replication lag, missing baselines).",
                    recommendation="Add preflight checks (backup recent, replication healthy, baseline captured) and make them required in CI.",
                    evidence=[f"instance={inst_id}", f"preflight_checks={preflight!r}"],
                    runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
                )
            )

        if str(changes.get("rollback_plan", "")).lower() in ("none", "", "unknown"):
            findings.append(
                Finding(
                    id="REL-202",
                    title="Rollback plan is not documented",
                    severity="HIGH" if env_name == "prod" else "MEDIUM",
                    pain_point="reliability_performance",
                    rationale="Rollback is the fastest path to recovery when a change regresses performance or correctness.",
                    recommendation="Document rollback steps and decision points; verify that backups/snapshots enable it.",
                    evidence=[f"instance={inst_id}", f"rollback_plan={changes.get('rollback_plan')!r}"],
                    runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
                )
            )

        if env_name == "prod" and not bool(changes.get("canary", False)):
            findings.append(
                Finding(
                    id="REL-203",
                    title="Change process does not use a canary strategy",
                    severity="LOW",
                    pain_point="reliability_performance",
                    rationale="Canary deployments reduce blast radius and help detect regressions early, especially for schema or index changes.",
                    recommendation="Where feasible, add a canary stage (subset of traffic/users) and explicit rollback thresholds.",
                    evidence=[f"instance={inst_id}", f"canary={changes.get('canary')!r}"],
                    runbooks=["docs/runbooks/patching-upgrades-migrations.md"],
                )
            )

        alerts = monitoring.get("alerts", [])
        if env_name == "prod" and (not isinstance(alerts, list) or len(alerts) < 2):
            findings.append(
                Finding(
                    id="INC-101",
                    title="Alert coverage appears insufficient for prod on-call",
                    severity="MEDIUM",
                    pain_point="reliability_incidents",
                    rationale="Sparse alerting increases time-to-detect and prolongs triage; incidents become people-dependent rather than process-driven.",
                    recommendation="Add alerts for backup failures, replication/cluster health, and resource saturation; tie them to runbooks.",
                    evidence=[f"instance={inst_id}", f"alerts={alerts!r}"],
                    runbooks=["docs/runbooks/incident-triage-performance.md"],
                )
            )

        # Security / compliance
        if env_name == "prod" and not sec.get("tls_required", False):
            findings.append(
                Finding(
                    id="SEC-101",
                    title="TLS is not required for a prod instance",
                    severity="HIGH",
                    pain_point="security_compliance",
                    rationale="Encryption in transit is a baseline control for regulated environments to prevent credential and data exposure.",
                    recommendation="Require TLS for client connections and document cipher policy.",
                    evidence=[f"instance={inst_id}", f"engine={engine}", "security.tls_required=false"],
                    runbooks=["docs/runbooks/access-review-audit.md"],
                )
            )

        audit = sec.get("audit", {})
        if env_name == "prod" and not audit.get("enabled", False):
            findings.append(
                Finding(
                    id="SEC-201",
                    title="Audit logging is disabled for a prod instance",
                    severity="HIGH",
                    pain_point="security_compliance",
                    rationale="Without audit logs, investigations and compliance reporting are compromised.",
                    recommendation="Enable audit logging for auth events and privilege/schema changes, and define retention.",
                    evidence=[f"instance={inst_id}", "security.audit.enabled=false"],
                    runbooks=["docs/runbooks/access-review-audit.md"],
                )
            )
        elif env_name == "prod":
            classification = str(meta.get("data_classification", "")).upper()
            retention = int(audit.get("retention_days", 0) or 0)
            if classification in {"CUI", "PHI", "PCI"} and retention < 365:
                findings.append(
                    Finding(
                        id="SEC-202",
                        title="Audit retention may be low for regulated data classification",
                        severity="LOW",
                        pain_point="security_compliance",
                        rationale="Regulated environments often require longer audit retention to support investigations and compliance evidence.",
                        recommendation="Confirm retention requirements with policy; consider 365+ days for CUI/PHI/PCI scopes.",
                        evidence=[f"instance={inst_id}", f"data_classification={classification}", f"audit.retention_days={retention}"],
                        runbooks=["docs/runbooks/access-review-audit.md"],
                    )
                )

        accounts = sec.get("accounts", [])
        if isinstance(accounts, list):
            for acct in accounts:
                if acct.get("type") == "app" and acct.get("role") in ("admin", "sysdba", "sa", "superuser"):
                    findings.append(
                        Finding(
                            id="SEC-301",
                            title="Application identity has admin-level privileges",
                            severity="CRITICAL",
                            pain_point="security_compliance",
                            rationale="Admin-level app identities are a common cause of blast-radius expansion during compromise and a frequent audit finding.",
                            recommendation="Replace with least-privilege app roles; use time-bound elevated roles for migrations only.",
                            evidence=[f"instance={inst_id}", f"account={acct.get('name')!r}", f"role={acct.get('role')!r}"],
                            runbooks=["docs/runbooks/access-review-audit.md"],
                        )
                    )

        if sec.get("shared_admin_accounts", False):
            findings.append(
                Finding(
                    id="SEC-302",
                    title="Shared admin accounts are declared",
                    severity="HIGH",
                    pain_point="security_compliance",
                    rationale="Shared accounts break accountability and create audit gaps; they also complicate incident response.",
                    recommendation="Eliminate shared admin accounts; use individual admin identities with MFA and auditable elevation.",
                    evidence=[f"instance={inst_id}", "security.shared_admin_accounts=true"],
                    runbooks=["docs/runbooks/access-review-audit.md"],
                )
            )

    if not findings:
        findings.append(
            Finding(
                id="OK-001",
                title="No high-risk gaps detected in the example spec",
                severity="INFO",
                pain_point="reliability_performance",
                rationale="The provided environment spec meets the guardrail targets for backups, HA, patching, monitoring, and security controls.",
                recommendation="Keep these controls enforced via CI, and keep DR/failover drills on a predictable schedule with evidence.",
                evidence=[],
                runbooks=[
                    "docs/runbooks/backup-restore-drill.md",
                    "docs/runbooks/patching-upgrades-migrations.md",
                    "docs/runbooks/access-review-audit.md",
                ],
            )
        )

    return findings
