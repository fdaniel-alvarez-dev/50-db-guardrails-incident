from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .engine import EvaluationResult, evaluate_environment
from .report import render_markdown_report
from .secrets import scan_paths_for_secrets


def _add_common_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--examples",
        type=Path,
        default=Path("examples/good"),
        help="Path to an examples folder containing environment.json (default: examples/good).",
    )


def _load_environment(examples_dir: Path) -> dict:
    env_path = examples_dir / "environment.json"
    if not env_path.exists():
        raise FileNotFoundError(f"Missing required file: {env_path}")
    with env_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _cmd_report(args: argparse.Namespace) -> int:
    environment = _load_environment(args.examples)
    result = evaluate_environment(environment)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_markdown_report(result), encoding="utf-8")

    if args.json_out:
        json_out = Path(args.json_out)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ok": result.ok,
            "summary": result.summary,
            "findings": [asdict(f) for f in result.findings],
        }
        json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if not args.quiet:
        print(str(out_path))
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    environment = _load_environment(args.examples)
    result = evaluate_environment(environment)
    if args.json_out:
        json_out = Path(args.json_out)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ok": result.ok,
            "summary": result.summary,
            "findings": [asdict(f) for f in result.findings],
        }
        json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if not result.ok and not args.quiet:
        print("Validation failed. High/critical findings detected.", file=sys.stderr)
        for finding in result.findings:
            if finding.severity in {"CRITICAL", "HIGH"}:
                print(f"- [{finding.severity}] {finding.id}: {finding.title}", file=sys.stderr)
    return 0 if result.ok else 2


def _cmd_scan_secrets(args: argparse.Namespace) -> int:
    findings = scan_paths_for_secrets([Path(p) for p in args.paths])
    if findings:
        print("Potential secrets detected:", file=sys.stderr)
        for f in findings:
            print(f"- {f}", file=sys.stderr)
        return 3
    if not args.quiet:
        print("No secrets detected.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="portfolio_proof", description="DB guardrails + runbook mapper (stdlib-only).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_report = sub.add_parser("report", help="Generate artifacts/report.md for the given examples spec.")
    _add_common_paths(p_report)
    p_report.add_argument("--out", type=str, default="artifacts/report.md", help="Markdown output path.")
    p_report.add_argument("--json-out", type=str, default="artifacts/validation.json", help="JSON output path.")
    p_report.add_argument("--quiet", action="store_true", help="Suppress stdout.")
    p_report.set_defaults(func=_cmd_report)

    p_validate = sub.add_parser("validate", help="Exit non-zero if guardrails are violated.")
    _add_common_paths(p_validate)
    p_validate.add_argument("--json-out", type=str, default="", help="Optional JSON output path.")
    p_validate.add_argument("--quiet", action="store_true", help="Suppress stderr details.")
    p_validate.set_defaults(func=_cmd_validate)

    p_secrets = sub.add_parser("scan-secrets", help="Scan the repo for common secret patterns (lightweight).")
    p_secrets.add_argument("--paths", nargs="+", default=["."], help="Paths to scan (default: .).")
    p_secrets.add_argument("--quiet", action="store_true", help="Suppress stdout.")
    p_secrets.set_defaults(func=_cmd_scan_secrets)

    args = parser.parse_args(argv)
    return int(args.func(args))

