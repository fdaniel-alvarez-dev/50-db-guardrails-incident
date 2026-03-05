from __future__ import annotations

from dataclasses import dataclass


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    pain_point: str
    rationale: str
    recommendation: str
    evidence: list[str]
    runbooks: list[str]


def summarize_findings(findings: list[Finding]) -> dict:
    counts = {sev: 0 for sev in SEVERITIES}
    by_pain: dict[str, dict[str, int]] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        by_pain.setdefault(f.pain_point, {sev: 0 for sev in SEVERITIES})
        by_pain[f.pain_point][f.severity] = by_pain[f.pain_point].get(f.severity, 0) + 1

    return {
        "counts": counts,
        "by_pain_point": by_pain,
        "total": len(findings),
    }

