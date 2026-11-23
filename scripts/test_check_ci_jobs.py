#!/usr/bin/env python3
"""Tests for scripts/check_ci_jobs.py (CAND-R2-INF-CLI04-R3-F2-R1-L7).

Stdlib unittest only, like the checker itself (no PyYAML, no pytest):
the gate must run on any `python3` the CI runner has.

Run: python3 scripts/test_check_ci_jobs.py
  or: python3 -m unittest discover -s scripts -p "test_*.py"
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_ci_jobs


def workflow(needs_block):
    """Minimal workflow; only the `needs:` block varies ("" = absent)."""
    lines = [
        "name: probe",
        "on: [push]",
        "jobs:",
        "  cli:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - run: echo cli",
        "  cli-windows:",
        "    runs-on: windows-latest",
        "    steps:",
        "      - run: echo cli-windows",
        "  cli-gate:",
        "    if: always()",
    ]
    if needs_block:
        lines.extend(needs_block.split("\n"))
    lines.extend([
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - run: |",
        "          for result in ${{ join(needs.*.result, ' ') }}; do",
        "            if [ \"$result\" != \"success\" ]; then exit 1; fi",
        "          done",
    ])
    return "\n".join(lines) + "\n"


class CheckCiJobsTest(unittest.TestCase):
    def check_text(self, text):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "probe.yml"
            path.write_text(text, encoding="utf-8")
            return check_ci_jobs.check(path)

    def test_block_form_valid_passes(self):
        problems = self.check_text(workflow("    needs:\n      - cli\n      - cli-windows"))
        self.assertEqual(problems, [])

    def test_flow_form_valid_passes(self):
        # CAND-R2-INF-CLI04-R3-F2-R1-L7: a valid flow-style workflow must pass.
        problems = self.check_text(workflow("    needs: [cli, cli-windows]"))
        self.assertEqual(problems, [])

    def test_flow_form_spaces_quotes_comment_pass(self):
        problems = self.check_text(workflow("    needs: [ 'cli' , \"cli-windows\" ] # gate legs"))
        self.assertEqual(problems, [])

    def test_flow_form_missing_leg_fails(self):
        problems = self.check_text(workflow("    needs: [cli]"))
        self.assertTrue(any("missing `cli-windows`" in p for p in problems), problems)

    def test_flow_form_phantom_job_fails(self):
        problems = self.check_text(workflow("    needs: [cli, bogus]"))
        self.assertTrue(any("unexpected jobs `bogus`" in p for p in problems), problems)

    def test_flow_form_empty_fails(self):
        problems = self.check_text(workflow("    needs: []"))
        self.assertTrue(any("missing `cli`, `cli-windows`" in p for p in problems), problems)

    def test_flow_form_malformed_entry_fails(self):
        problems = self.check_text(workflow("    needs: [cli, !!!]"))
        self.assertTrue(any("not a job name" in p for p in problems), problems)

    def test_flow_form_extra_job_fails(self):
        problems = self.check_text(workflow("    needs: [cli, cli-windows, extra]"))
        self.assertTrue(any("unexpected jobs `extra`" in p for p in problems), problems)

    def test_no_needs_fails(self):
        problems = self.check_text(workflow(""))
        self.assertTrue(any("has no `needs:`" in p for p in problems), problems)

    def test_block_form_missing_leg_fails(self):
        problems = self.check_text(workflow("    needs:\n      - cli"))
        self.assertTrue(any("missing `cli-windows`" in p for p in problems), problems)


if __name__ == "__main__":
    unittest.main(verbosity=2)
