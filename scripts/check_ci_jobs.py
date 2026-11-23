#!/usr/bin/env python3
"""CI-contract check (CAND-R2-INF-CLI04-R3-F2): fail when a CLI leg is not
named in the required aggregate.

The defect it guards: the `cli-windows` job ran the CLI suite on Windows,
but it was in no required aggregate -- the only `needs:` block in
`.github/workflows/ci.yml` was `polyglot-matrix`, which lists only the
polyglot language jobs. A Windows-only regression turned `cli-windows` red
while the Linux `cli` job stayed green, and nothing required the red job,
so the regression could merge. The job's own comment ("fails CI instead of
passing silently") was only true if the job was required.

The fix (in-tree half): the always-run aggregate job `cli-gate` needs
exactly `cli` and `cli-windows` and fails unless both report `success`;
it is the single required check branch protection must list. This script
is the in-tree guard that the aggregate cannot silently lose a leg in a
later edit. It checks the TREE ONLY: branch-protection state itself is
external, is not verifiable from the tree, and its confirmation is
PENDING (Bud to confirm in the repo settings; until `cli-gate` is listed
there as a required check, the aggregate is advisory in the same sense as
`gates-windows` is INFORMATIONAL).

Contract, per `.github/workflows/ci.yml` file checked:
  1. The aggregate job `cli-gate` exists.
  2. It runs always (`if: always()`), so a failed or skipped leg still
     produces a verdict instead of a skipped check.
  3. Its `needs:` names exactly `cli` and `cli-windows` -- no leg missing,
     and no extra job silently widening the required gate. Any widening
     must update REQUIRED below, deliberately, in review.
  4. Its steps enforce the verdict: a run step that inspects
     `needs.*.result` (via `join(needs.*.result, ...)`) and fails on any
     result other than `success` (`!= "success"`).
  5. `cli` and `cli-windows` are both defined jobs in the same file, so
     the aggregate cannot reference a phantom.
  6. `cli-gate` is defined in exactly one workflow file. Required-check
     matching is by name, so a second workflow defining `cli-gate` would
     spoof the required check (GitHub itself warns that reusing a job name
     across workflows gives ambiguous status-check results). A duplicate
     is a property of the file set, so this check runs in main(), not in
     the per-file check(): with no arguments the scan covers every
     `.github/workflows/*.yml` file, while the full contract above still
     runs only on ci.yml; with explicit arguments it scans exactly the
     files given.

Parsing is stdlib-only regex over the raw text, like
`scripts/check_action_pins.py` -- no PyYAML dependency, so the gate runs
on any `python3` the CI runner has. Both the block form (`needs:` followed
by `- <job>` lines) and the flow form (`needs: [cli, cli-windows]`) are
accepted; a malformed flow entry fails closed with its own violation.

Usage: check_ci_jobs.py [<ci.yml> ...]
Default: <repo-root>/.github/workflows/ci.yml (repo root resolved from
this file). Exit 0 with `RESULT: ...` when the contract holds, exit 1
with `RESULT: ...` naming every violation when it does not.
"""
import re
import sys
from pathlib import Path

AGGREGATE = "cli-gate"
REQUIRED = ("cli", "cli-windows")

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):")
NEEDS = re.compile(r"^\s+needs:\s*$")
NEEDS_FLOW = re.compile(r"^\s+needs:\s*\[(.*)\]\s*(?:#.*)?$")
MEMBER = re.compile(r"^\s+-\s+([A-Za-z0-9_-]+)")
FLOW_ITEM = re.compile(r"^[A-Za-z0-9_-]+$")
ALWAYS = re.compile(r"^\s+if:\s*always\(\)")
ENFORCE_JOIN = "join(needs.*.result"
ENFORCE_COMPARE = re.compile(r"!=\s*[\"']success[\"']")


def parse_jobs(text):
    """Return {job-name: [block lines]} for the jobs in one workflow file."""
    lines = text.splitlines()
    jobs_at = None
    for i, line in enumerate(lines):
        if line == "jobs:":
            jobs_at = i
            break
    if jobs_at is None:
        return {}
    jobs = {}
    current = None
    for line in lines[jobs_at + 1:]:
        m = JOB.match(line)
        if m:
            current = m.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return jobs


def parse_flow_needs(inner):
    """Parse the inside of `needs: [...]`; return (names, problem).

    Split on commas (the flow form), tolerating spaces, single/double
    quotes around a name, and an empty list. A malformed entry is a
    fail-closed problem, not silently skipped: the caller reports it
    instead of the missing/extra checks.
    """
    if not inner.strip():
        return [], None
    names = []
    for raw in inner.split(","):
        item = raw.strip()
        if len(item) >= 2 and item[0] == item[-1] and item[0] in ("'", '"'):
            item = item[1:-1]
        if not FLOW_ITEM.match(item):
            return [], f"needs: has an entry `{raw.strip()}` that is not a job name"
        names.append(item)
    return names, None


def check(path):
    """Return a list of violation strings (empty when the contract holds)."""
    problems = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{path}: cannot read ci.yml ({exc})"]
    jobs = parse_jobs(text)
    if AGGREGATE not in jobs:
        problems.append(
            f"{path}: aggregate job `{AGGREGATE}` is missing -- "
            f"`cli` and `cli-windows` are in no required aggregate")
        # Without the aggregate there is nothing else to check.
        for leg in REQUIRED:
            if leg not in jobs:
                problems.append(f"{path}: job `{leg}` is not defined")
        return problems
    block = jobs[AGGREGATE]
    if not any(ALWAYS.match(line) for line in block):
        problems.append(
            f"{path}: `{AGGREGATE}` does not run always "
            f"(`if: always()` missing) -- a failed leg could skip the verdict")
    needs = None
    flow_problem = None
    for i, line in enumerate(block):
        m_flow = NEEDS_FLOW.match(line)
        if m_flow:
            needs, flow_problem = parse_flow_needs(m_flow.group(1))
            break
        if NEEDS.match(line):
            needs = []
            for follow in block[i + 1:]:
                m = MEMBER.match(follow)
                if not m:
                    break
                needs.append(m.group(1))
            break
    if flow_problem:
        problems.append(
            f"{path}: `{AGGREGATE}` {flow_problem}")
    elif needs is None:
        problems.append(
            f"{path}: `{AGGREGATE}` has no `needs:` -- "
            f"neither `{REQUIRED[0]}` nor `{REQUIRED[1]}` is required")
    else:
        missing = [leg for leg in REQUIRED if leg not in needs]
        extra = [job for job in needs if job not in REQUIRED]
        if missing:
            problems.append(
                f"{path}: `{AGGREGATE}` needs is missing "
                f"{', '.join('`' + leg + '`' for leg in missing)} "
                f"(needs: {needs})")
        if extra:
            problems.append(
                f"{path}: `{AGGREGATE}` needs has unexpected jobs "
                f"{', '.join('`' + job + '`' for job in extra)} "
                f"(needs: {needs}) -- update REQUIRED in "
                f"scripts/check_ci_jobs.py deliberately, in review, to widen")
    joined = "\n".join(block)
    if ENFORCE_JOIN not in joined:
        problems.append(
            f"{path}: `{AGGREGATE}` has no step inspecting "
            f"`needs.*.result` -- the aggregate would pass with a red leg")
    elif not ENFORCE_COMPARE.search(joined):
        problems.append(
            f"{path}: `{AGGREGATE}` inspects `needs.*.result` but never "
            f"fails on a result other than `success`")
    for leg in REQUIRED:
        if leg not in jobs:
            problems.append(f"{path}: job `{leg}` is not defined")
    return problems


def duplicate_aggregate_files(files):
    """Return the files defining AGGREGATE, when more than one does.

    A duplicate is a property of the file set, not of one file, so this
    runs in main() over the scanned set. Files that cannot be read are
    skipped here: check() already reports them when they are contract
    files, and an unreadable file must not be double-reported as a
    duplicate. The same file listed twice is counted once.
    """
    defining = []
    for f in dict.fromkeys(str(p) for p in files):
        try:
            text = Path(f).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if AGGREGATE in parse_jobs(text):
            defining.append(f)
    return defining if len(defining) > 1 else []


def main(argv):
    root = Path(__file__).resolve().parent.parent
    if argv[1:]:
        files = [Path(a) for a in argv[1:]]
        scan_files = files
    else:
        files = [root / ".github" / "workflows" / "ci.yml"]
        scan_files = sorted((root / ".github" / "workflows").glob("*.yml"))
    all_problems = []
    for f in files:
        problems = check(f)
        all_problems.extend(problems)
        print(f"== {f} ==")
        if problems:
            for p in problems:
                print(f"  FAIL {p}")
        else:
            print(f"  ok: `{AGGREGATE}` needs exactly "
                  f"{', '.join('`' + leg + '`' for leg in REQUIRED)}, "
                  f"runs always, enforces success")
    duplicates = duplicate_aggregate_files(scan_files)
    if duplicates:
        message = (
            f"duplicate aggregate job `{AGGREGATE}` defined in "
            f"{', '.join(duplicates)} -- required-check matching is by "
            f"name, so a second `{AGGREGATE}` spoofs the required check")
        all_problems.append(message)
        print(f"  FAIL {message}")
    print()
    print(f"RESULT: violations={len(all_problems)}")
    if all_problems:
        print("CI-CONTRACT CHECK FAILED: the CLI legs are not all named in "
              "the required aggregate -- see scripts/check_ci_jobs.py for "
              "the contract, and branch protection must list `cli-gate`.")
        return 1
    print("clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
