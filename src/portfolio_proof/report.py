from __future__ import annotations

from datetime import datetime, timezone

from .engine import EvaluationResult


def _now_utc_iso() -> str:
    return datetime.now(tz=timezone.utc).replace(microsecond=0).isoformat()


def render_markdown_report(result: EvaluationResult) -> str:
    counts = result.summary["counts"]
    lines: list[str] = []
    lines.append("# DB Guardrails Report")
    lines.append("")
    lines.append(f"- Generated (UTC): `{_now_utc_iso()}`")
    lines.append(f"- Result: `{'PASS' if result.ok else 'FAIL'}`")
    lines.append(
        "- Severity counts: "
        + ", ".join(f"`{sev}={counts.get(sev, 0)}`" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    )
    lines.append("")
    lines.append("## Pain points covered")
    lines.append("")
    lines.append("- Reliability & performance (monitoring, patching, upgrades, migrations)")
    lines.append("- HA/DR readiness (backups, replication, failover drills, RPO/RTO)")
    lines.append("- Security & compliance (least privilege, auditability, secrets hygiene)")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not result.findings:
        lines.append("No findings. (This is unusual; double-check rule coverage.)")
        lines.append("")
        return "\n".join(lines) + "\n"

    for f in result.findings:
        lines.append(f"### [{f.severity}] {f.id} — {f.title}")
        lines.append("")
        lines.append(f"- Pain point: `{f.pain_point}`")
        if f.runbooks:
            lines.append("- Runbooks:")
            for rb in f.runbooks:
                lines.append(f"  - `{rb}`")
        if f.evidence:
            lines.append("- Evidence:")
            for e in f.evidence:
                lines.append(f"  - {e}")
        lines.append("")
        lines.append("**Rationale**")
        lines.append("")
        lines.append(f.rationale.strip())
        lines.append("")
        lines.append("**Recommendation**")
        lines.append("")
        lines.append(f.recommendation.strip())
        lines.append("")

    lines.append("## Next operational steps (runbook-driven)")
    lines.append("")
    lines.append("- Execute monthly access review: `docs/runbooks/access-review-audit.md`")
    lines.append("- Run quarterly failover/DR drills: `docs/runbooks/backup-restore-drill.md`")
    lines.append("- Gate changes with baselines + rollback: `docs/runbooks/patching-upgrades-migrations.md`")
    lines.append("- Standardize on-call triage: `docs/runbooks/incident-triage-performance.md`")
    lines.append("")
    return "\n".join(lines) + "\n"

