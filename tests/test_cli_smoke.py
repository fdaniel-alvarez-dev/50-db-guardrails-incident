from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class TestCliSmoke(unittest.TestCase):
    def _run(self, *args: str, expect: int = 0) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        proc = subprocess.run(
            [os.environ.get("PYTHON", "python3"), "-m", "portfolio_proof", *args],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        if proc.returncode != expect:
            raise AssertionError(
                f"Unexpected exit code {proc.returncode} (expected {expect}).\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc

    def test_demo_report_is_generated(self) -> None:
        out_md = ROOT / "artifacts" / "test-report.md"
        out_json = ROOT / "artifacts" / "test-validation.json"
        if out_md.exists():
            out_md.unlink()
        if out_json.exists():
            out_json.unlink()

        self._run("report", "--examples", "examples/good", "--out", str(out_md), "--json-out", str(out_json), expect=0)
        self.assertTrue(out_md.exists())
        self.assertIn("# DB Guardrails Report", out_md.read_text(encoding="utf-8"))

        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertIn("ok", payload)
        self.assertIn("summary", payload)

    def test_validate_good_passes(self) -> None:
        self._run("validate", "--examples", "examples/good", "--quiet", expect=0)

    def test_validate_bad_fails(self) -> None:
        self._run("validate", "--examples", "examples/bad", "--quiet", expect=2)


if __name__ == "__main__":
    raise SystemExit(unittest.main())
