#!/usr/bin/env python3
"""Check the published CLI crate's test suite runs downstream.

The `active-infinity-cli` crate is published (REGISTRY.md), has no
`exclude`/`include` in its manifest, so `cargo package` ships
`tests/cli_tests.rs`. The suite reads the man page
(`the_man_page_matches_the_command_surface`), so the man page must
ship inside the crate as well: it lives at
`cli/active-infinity-cli/docs/man/active-infinity-cli.1` and the test
reads it via `CARGO_MANIFEST_DIR`.

History: the L6 fix moved the man-page pin from the root `doc_gate`
into this crate's suite, but the test still read the man page from the
repo root (`../..`), which is outside the package. A downstream
`cargo test` on the unpacked `.crate` then panicked at
`.expect("man page")` while `cargo publish --dry-run` (verify build
only, no tests) stayed green. This script is the gate that would have
caught that: it runs `cargo package --locked --allow-dirty` in
`cli/active-infinity-cli`, unpacks the `.crate`, and runs `cargo test`
in the unpacked tree, exactly as a downstream packager or auditor
would. (CAND-R2-INF-CLI03-R3-F3-R1-L6-R1-M1, row 1270.)

`--allow-dirty`: `cargo package` refuses a tree whose packaged
files have uncommitted changes. This leg tests the WORKING tree (a
fix under development, controls that revert it), so the flag is
required locally; on a clean CI checkout it is a no-op. It changes
nothing about the gate itself -- the verify build still runs, and
`cargo publish` still enforces cleanliness at release time. The row's
literal command is `cargo package --locked`; the flag is the
documented deviation, forced by the dirty-tree refusal (row 1270,
N1-rerun: the rerun failed 0/2 on the refusal before the flag existed).

Why ship the man page instead of excluding the tests (the smaller
alternative, `exclude = ["tests/**"]`)? Excluding the tests would hide
the shipped suite from downstream instead of making it runnable --
packagers and auditors still could not run it. Shipping the page keeps
the property "a downstream cargo test on the packaged crate no longer
panics" true.

Usage: python3 scripts/check_packaged_cli_tests.py [--keep]
from the repository root. Exit 0 iff all 8 checks pass. The unpacked
tree is deleted afterwards (it is regenerable from the `.crate`);
--keep retains it for inspection. The unpacked `cargo test` runs
without --locked, as a downstream consumer would run it; if the
`.crate` ships a Cargo.lock (binary crates do), cargo uses it
automatically. Each check prints PASS/FAIL and the script prints
`PACKAGED-CLI: passed=X failed=Y total=8` at the end.

CI wiring: run this script as a step in the `package` job
(`.github/workflows/ci.yml`), after the existing "Packaged crate
tests" step (which covers the root crate only). That wiring is a
workflow change and is NOT made by this script.
"""
import glob
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "cli" / "active-infinity-cli"

# Pinned assertion (N2 control mutates this): the man page's path
# inside the packaged CLI crate, relative to the crate root.
EXPECTED_MAN_PAGE = "docs/man/active-infinity-cli.1"
MAN_TEST = "the_man_page_matches_the_command_surface"

passed = 0
failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"PASS: {name} {detail}")
    else:
        failed += 1
        print(f"FAIL: {name} {detail}")


def main():
    keep = "--keep" in sys.argv
    print(f"repo: {REPO}")
    print(f"cli crate: {CLI}")
    # Freshness: remove any .crate left by an earlier run, so the
    # listing below always reflects the CURRENT tree (a failed verify
    # leaves no .crate, and a stale one would test the wrong tree).
    stale = sorted(glob.glob(str(CLI / "target" / "package" / "active-infinity-cli-*.crate")))
    for old in stale:
        Path(old).unlink()
    print(f"removed {len(stale)} stale .crate file(s) from target/package")

    proc = subprocess.run(["cargo", "package", "--locked", "--allow-dirty"], cwd=str(CLI),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True)
    print(proc.stdout[-3000:] if len(proc.stdout) > 3000 else proc.stdout)
    check("cargo package --locked exits 0", proc.returncode == 0,
          f"(exit={proc.returncode})")

    crates = sorted(glob.glob(str(CLI / "target" / "package" / "active-infinity-cli-*.crate")))
    check("exactly one .crate in target/package", len(crates) == 1, f"({crates})")
    if len(crates) != 1:
        print(f"PACKAGED-CLI: passed={passed} failed={failed} total={passed + failed}")
        return 1
    crate = Path(crates[0])
    print(f"crate: {crate} ({crate.stat().st_size} bytes)")
    with tarfile.open(crate, "r:gz") as tf:
        members = tf.getnames()
    top = crate.name[: -len(".crate")]
    print(f"crate top dir: {top}; members: {len(members)}")
    check("the .crate ships tests/cli_tests.rs",
          f"{top}/tests/cli_tests.rs" in members)
    check("the .crate ships the man page at the pinned path",
          f"{top}/{EXPECTED_MAN_PAGE}" in members,
          f"(expected {top}/{EXPECTED_MAN_PAGE})")

    tmp = Path(tempfile.mkdtemp(prefix="packaged-cli-"))
    print(f"unpack dir: {tmp}")
    with tarfile.open(crate, "r:gz") as tf:
        tf.extractall(tmp, filter="data")
    unpacked = tmp / top
    assert unpacked.is_dir(), f"unpacked dir missing: {unpacked}"
    man = unpacked / EXPECTED_MAN_PAGE
    check("the unpacked tree has the man page at the pinned path", man.is_file(),
          f"(expected {man})")
    lock = unpacked / "Cargo.lock"
    print(f"unpacked Cargo.lock shipped: {lock.is_file()} "
          f"(cargo test below uses it automatically when present)")
    proc2 = subprocess.run(["cargo", "test"], cwd=str(unpacked),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True)
    out = proc2.stdout
    print("--- unpacked cargo test tail (last 25 lines) ---")
    for line in out.split("\n")[-25:]:
        print(f"  {line}")
    check("unpacked cargo test exits 0", proc2.returncode == 0,
          f"(exit={proc2.returncode})")
    check("the man-page test ran and passed in the unpacked suite",
          f"test {MAN_TEST} ... ok" in out)
    results = [ln for ln in out.split("\n") if ln.startswith("test result:")]
    ok_results = [ln for ln in results if ln.startswith("test result: ok.")]
    total_passed = 0
    for ln in ok_results:
        try:
            total_passed += int(ln.split("passed")[0].split()[-1])
        except (ValueError, IndexError):
            pass
    check("the unpacked suite is clean (every test-result line ok, >0 passed)",
          bool(results) and len(ok_results) == len(results) and total_passed > 0,
          f"(result lines: {len(results)}, ok: {len(ok_results)}, passed: {total_passed})")
    if not keep:
        shutil.rmtree(tmp, ignore_errors=True)
        print(f"unpack dir removed: {tmp}")
    else:
        print(f"unpack dir KEPT (--keep): {tmp}")
    print(f"PACKAGED-CLI: passed={passed} failed={failed} total={passed + failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
