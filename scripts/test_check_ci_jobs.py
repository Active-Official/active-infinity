#!/usr/bin/env python3
"""Tests for scripts/check_ci_jobs.py (CAND-R2-INF-CLI04-R3-F2-R1-L7).

Stdlib unittest only, like the checker itself (no PyYAML, no pytest):
the gate must run on any `python3` the CI runner has.

Run: python3 scripts/test_check_ci_jobs.py
  or: python3 -m unittest discover -s scripts -p "test_*.py"
"""
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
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

    def test_non_utf8_file_yields_violation_and_exit_1(self):
        # CAND-R2-INF-CLI04-R3-F2-R1-L8: a non-UTF-8 file must yield a
        # violation and exit 1, not an uncaught UnicodeDecodeError.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "probe.yml"
            path.write_bytes(
                b"name: probe\njobs:\n  cli:\n    runs-on: ubuntu-latest\n"
                b"# invalid utf-8 bytes follow: \xff\xfe\xfd\n")
            problems = check_ci_jobs.check(path)
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot read", problems[0])
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = check_ci_jobs.main(["check_ci_jobs.py", str(path)])
            self.assertEqual(rc, 1)
            self.assertIn("RESULT: violations=1", buf.getvalue())

    def run_main(self, paths):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = check_ci_jobs.main(["check_ci_jobs.py"] + [str(p) for p in paths])
        return rc, buf.getvalue()

    def test_duplicate_cli_gate_rejected(self):
        # CAND-R2-INF-CLI04-R3-F2-R1-A2: a second workflow defining
        # cli-gate must be rejected -- required-check matching is by name.
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first.yml"
            second = Path(td) / "second.yml"
            valid = workflow("    needs:\n      - cli\n      - cli-windows")
            first.write_text(valid, encoding="utf-8")
            second.write_text(valid, encoding="utf-8")
            rc, out = self.run_main([first, second])
            self.assertEqual(rc, 1)
            self.assertIn("duplicate aggregate job `cli-gate`", out)
            self.assertIn(str(first), out)
            self.assertIn(str(second), out)
            self.assertIn("RESULT: violations=1", out)

    def test_no_duplicate_when_only_one_file_defines_cli_gate(self):
        # No false positive: a second workflow that does NOT define
        # cli-gate (like the real fuzz-nightly/nightly/release files)
        # must not trip the duplicate scan.
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first.yml"
            second = Path(td) / "second.yml"
            first.write_text(workflow("    needs:\n      - cli\n      - cli-windows"), encoding="utf-8")
            second.write_text(
                "name: other\non: [push]\njobs:\n"
                "  build:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo build\n",
                encoding="utf-8")
            self.assertEqual(
                check_ci_jobs.duplicate_aggregate_files([first, second]), [])

    def test_same_file_twice_is_not_a_duplicate(self):
        # The same file listed twice is one definition, not a duplicate.
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first.yml"
            first.write_text(workflow("    needs:\n      - cli\n      - cli-windows"), encoding="utf-8")
            rc, out = self.run_main([first, first])
            self.assertEqual(rc, 0)
            self.assertNotIn("duplicate", out)
            self.assertIn("RESULT: violations=0", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
