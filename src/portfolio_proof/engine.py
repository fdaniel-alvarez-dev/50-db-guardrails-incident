from __future__ import annotations

from dataclasses import dataclass

from .findings import Finding, summarize_findings
from .rules import run_all_rules


@dataclass(frozen=True)
class EvaluationResult:
    ok: bool
    summary: dict
    findings: list[Finding]


def evaluate_environment(environment: dict) -> EvaluationResult:
    findings = run_all_rules(environment)
    summary = summarize_findings(findings)
    ok = summary["counts"]["CRITICAL"] == 0 and summary["counts"]["HIGH"] == 0
    return EvaluationResult(ok=ok, summary=summary, findings=findings)

