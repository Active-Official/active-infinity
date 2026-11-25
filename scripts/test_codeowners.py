#!/usr/bin/env python3
"""Pin for .github/CODEOWNERS (CAND-R2-INF-CLI04-R3-F2-R1-A1).

The ci-contract job executes scripts/check_ci_jobs.py from the checked-out
PR tree, so a same-repo contributor could weaken .github/workflows/ci.yml
and the checker in one PR. .github/CODEOWNERS routes those paths to a code
owner; this test pins the file so a future edit cannot silently drop an
entry or change the owner.

Stdlib unittest only, like the checker tests (no PyYAML, no pytest): the
pin must run on any `python3` the CI runner has.

Run: python3 scripts/test_codeowners.py
  or: python3 -m unittest discover -s scripts -p "test_*.py"

NOTE: this file alone enforces nothing. Enforcement needs "Require review
from Code Owners" in branch protection for main (Part 2, pending decision).
The pin is a tripwire against accidental drift, not a defence against a
malicious PR; the branch-protection setting is what breaks the circle.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"

# Owner decided by Bud, escalation #22 (2026-11-23): Dave's GitHub username
# (GitHub account type User, id 81124882, owns the RatioArtificiosa repos).
OWNER = "@RatioArtificiosa"

# The two paths the row pins. The workflows entry is a subtree pattern; the
# checker entry is one exact file.
WORKFLOWS_PATTERN = ".github/workflows/**"
CHECKER_PATH = "scripts/check_ci_jobs.py"


def read_entries():
    """Parse CODEOWNERS into (pattern, [owners]) pairs.

    Blank lines and `#` comments are skipped. Every other line must be a
    pattern followed by at least one `@owner` token; anything else is a
    parse failure (fail-closed: a malformed line never silently passes).
    """
    lines = CODEOWNERS.read_text(encoding="utf-8").splitlines()
    entries = []
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not all(p.startswith("@") for p in parts[1:]):
            raise AssertionError(
                f"{CODEOWNERS}:{lineno}: line is not `pattern @owner ...`: {raw!r}"
            )
        entries.append((parts[0], parts[1:]))
    return entries


def covers(pattern, relpath):
    """True when a CODEOWNERS pattern covers a repo-relative path.

    Only the two forms this file uses are understood: a trailing `/**`
    covers the whole subtree beneath the prefix, and anything else is an
    exact-path match. Any other glob form is treated as exact (fail-closed:
    it will not match, so coverage fails rather than silently passing).
    """
    if pattern.endswith("/**"):
        return relpath.startswith(pattern[:-3] + "/")
    return relpath == pattern


def owners_covering(entries, relpath):
    """Owners of every entry covering `relpath` (empty when uncovered)."""
    owners = []
    for pattern, entry_owners in entries:
        if covers(pattern, relpath):
            owners.extend(entry_owners)
    return owners


class CodeownersTest(unittest.TestCase):
    def test_codeowners_file_exists(self):
        self.assertTrue(
            CODEOWNERS.is_file(), ".github/CODEOWNERS is missing"
        )

    def test_every_line_is_pattern_plus_owner(self):
        entries = read_entries()
        self.assertGreater(len(entries), 0, "CODEOWNERS has no entries")

    def test_workflows_directory_is_covered(self):
        entries = read_entries()
        workflows = sorted((ROOT / ".github" / "workflows").iterdir())
        self.assertTrue(workflows, ".github/workflows/ has no files")
        for path in workflows:
            rel = path.relative_to(ROOT).as_posix()
            self.assertTrue(
                owners_covering(entries, rel),
                f"{rel} is not covered by any CODEOWNERS entry",
            )
        self.assertIn(
            (WORKFLOWS_PATTERN, [OWNER]),
            [(p, o) for p, o in entries],
            f"{WORKFLOWS_PATTERN} {OWNER} entry is missing",
        )

    def test_checker_script_is_covered(self):
        entries = read_entries()
        self.assertTrue(
            owners_covering(entries, CHECKER_PATH),
            f"{CHECKER_PATH} is not covered by any CODEOWNERS entry",
        )
        self.assertIn(
            (CHECKER_PATH, [OWNER]),
            [(p, o) for p, o in entries],
            f"{CHECKER_PATH} {OWNER} entry is missing",
        )

    def test_guarded_paths_owned_by_ratioartificiosa(self):
        entries = read_entries()
        for rel in [CHECKER_PATH] + [
            p.relative_to(ROOT).as_posix()
            for p in sorted((ROOT / ".github" / "workflows").iterdir())
        ]:
            self.assertEqual(
                sorted(set(owners_covering(entries, rel))),
                [OWNER],
                f"{rel} must be owned by exactly {OWNER}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
