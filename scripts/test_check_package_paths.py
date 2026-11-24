#!/usr/bin/env python3
"""Tests for scripts/check_package_paths.py (CAND-R2-INF-CLI03-R3-F3-R1-L6-R1-M2).

Stdlib unittest only, like the checker itself (no PyYAML, no pytest):
the gate must run on any `python3` the CI runner has.

Run: python3 scripts/test_check_package_paths.py
  or: python3 -m unittest discover -s scripts -p "test_*.py"

The synthetic repos are built in a temp dir: `files` maps a
repo-relative path to its content, `shipped` is the `cargo package
--list` set. The live tests at the bottom pin the checker to the real
tree: the five polyglot lanes must be extracted from the real
`tests/conformance_tests.rs`, and the live missing set must be exactly
the thirteen paths the record names (fourteen FAIL lines -- fuzz/corpus
is read from two files). That live test MUST be updated when the
follow-ups land (L6-A1 shipping the fuzz paths, or the polyglot lanes
shipping) -- it pins today's state on purpose, so a packaging fix that
changes the set fails loudly instead of silently.
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_package_paths as chk

REPO = Path(__file__).resolve().parent.parent

POLYGLOT_LANES = [
    "polyglot/python/test_conformance.py",
    "polyglot/julia/conformance.jl",
    "polyglot/r/test_conformance.R",
    "polyglot/fortran/conformance.f90",
    "polyglot/cobol/conformance.cob",
]

# The thirteen distinct missing paths on the dispatch base (row 1271):
# the five polyglot lanes, the fuzz reads, the fuzz helper include, and
# the redteam battery's cli/ + fuzz/corpus reads. The checker reports
# fourteen FAIL lines: fuzz/corpus is read from two files
# (fuzz_manifest_tests.rs:99 and redteam_battery.rs:507).
LIVE_MISSING = {
    "polyglot/python/test_conformance.py",
    "polyglot/julia/conformance.jl",
    "polyglot/r/test_conformance.R",
    "polyglot/fortran/conformance.f90",
    "polyglot/cobol/conformance.cob",
    "fuzz/Cargo.toml",
    "fuzz/README.md",
    "fuzz/corpus",
    "fuzz/corpus/fuzz_signed_image/valid-envelope",
    "fuzz/corpus/fuzz_proof_sidecar/valid-proof.json",
    "fuzz/corpus/fuzz_schema/schema.ainf",
    "fuzz/fuzz_targets/common.rs",
    "cli/active-infinity-cli/src",
}

CONFORMANCE_EXCERPT = '''use std::path::Path;
use std::fs;

fn vectors_dir(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(kind)
}

fn parse_index(kind: &str) -> Vec<Entry> {
    let path = vectors_dir(kind).join("index.txt");
    let text = fs::read_to_string(&path).unwrap();
    vec![]
}

#[test]
fn polyglot_lane_pins_match_manifest() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let lanes: &[(&str, &[String])] = &[
        (
            "polyglot/python/test_conformance.py",
            &[format!("\\"valid\\": 1")],
        ),
        (
            "polyglot/julia/conformance.jl",
            &[format!("length(cases) == 1")],
        ),
        (
            "polyglot/r/test_conformance.R",
            &[format!("length(blocks) != 1")],
        ),
        (
            "polyglot/fortran/conformance.f90",
            &[format!("checked /= 1")],
        ),
        (
            "polyglot/cobol/conformance.cob",
            &[format!("ws-total not = 1")],
        ),
    ];
    for (rel, needles) in lanes {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let lane = fs::read_to_string(&path).unwrap();
    }
}
'''

FUZZ_EXCERPT = '''use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path.as_ref()).unwrap()
}

fn cargo_targets() -> BTreeSet<String> {
    let manifest = read(root().join("fuzz/Cargo.toml"));
    BTreeSet::new()
}

#[test]
fn the_docs_cover_every_target() {
    for document in ["fuzz/README.md", "docs/hardening/CORPUS.md"] {
        let text = read(root().join(document));
    }
    for target in ["a", "b"] {
        let corpus = root().join("fuzz/corpus").join(target);
        let seeds = fs::read_dir(&corpus).map(|e| e.count()).unwrap_or(0);
    }
    let envelope = fs::read(root().join("fuzz/corpus/fuzz_signed_image/valid-envelope")).expect("envelope seed");
    let proof = fs::read_to_string(root().join("fuzz/corpus/fuzz_proof_sidecar/valid-proof.json")).expect("proof seed");
    let schema = fs::read(root().join("fuzz/corpus/fuzz_schema/schema.ainf")).expect("schema seed");
}
'''

FUZZ_HELPER_EXCERPT = '''//! Host tests for the fuzz helpers.
#[path = "../fuzz/fuzz_targets/common.rs"]
mod common;

use active_infinity::{decode, encode};
'''


def make_repo(files):
    """Create a temp repo with `files` {rel_path: content}; return it.

    `files` is the whole repo: unshipped paths the tests read must be
    present on disk as files (empty content is fine), exactly as on
    the real tree, where `polyglot/` and `fuzz/` exist on disk but are
    excluded from the package. A fixture that omits them would make
    the root-entry oracle blind to those first segments.
    """
    tmp = Path(tempfile.mkdtemp(prefix="pkgpaths-"))
    for rel, text in files.items():
        path = tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp


# Unshipped files present on disk in the synthetic repos (mirrors the
# real tree: excluded from the package, present in the checkout).
POLYGLOT_FILES = {lane: "" for lane in POLYGLOT_LANES}
FUZZ_FILES = {
    "fuzz/Cargo.toml": "",
    "fuzz/README.md": "",
    "fuzz/corpus/fuzz_signed_image/valid-envelope": "",
    "fuzz/corpus/fuzz_proof_sidecar/valid-proof.json": "",
    "fuzz/corpus/fuzz_schema/schema.ainf": "",
    "fuzz/fuzz_targets/common.rs": "",
    "docs/hardening/CORPUS.md": "",
    "scripts/fuzz_docker.py": "",
}


def run_check(files, shipped):
    """check_repo on a synthetic repo; `shipped` is a set of paths."""
    repo = make_repo(files)
    return chk.check_repo(repo, set(shipped))


def failed_paths(result):
    return {r.path for r in result["failed"]}


def passed_paths(result):
    return {r.path for r in result["passed"]}


class PolyglotTests(unittest.TestCase):
    def test_polyglot_lanes_are_missing_when_unshipped(self):
        """The M2 defect: five lanes read, none shipped -> all five fail."""
        files = {"tests/conformance_tests.rs": CONFORMANCE_EXCERPT,
                 "conformance/manifest.json": "{}",
                 "tests/vectors/proof/index.txt": "",
                 **POLYGLOT_FILES}
        result = run_check(
            files,
            {"conformance/manifest.json", "tests/vectors/proof/index.txt"})
        self.assertEqual(failed_paths(result),
                         set(POLYGLOT_LANES))
        self.assertEqual(result["unresolved"], [])

    def test_polyglot_lanes_pass_when_shipped(self):
        """No false positive: shipping the lanes clears the same reads."""
        files = {"tests/conformance_tests.rs": CONFORMANCE_EXCERPT,
                 "conformance/manifest.json": "{}",
                 "tests/vectors/proof/index.txt": "",
                 **POLYGLOT_FILES}
        result = run_check(
            files,
            {"conformance/manifest.json", "tests/vectors/proof/index.txt",
             *POLYGLOT_LANES})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertTrue(set(POLYGLOT_LANES) <= passed_paths(result))

    def test_plain_join_scan_would_miss_the_lanes(self):
        """Control: without the array rule the lanes are invisible.

        The lanes are string literals in an array, joined only via
        `.join(rel)`. A checker that looks at `.join("literal")` alone
        finds the manifest read and nothing else -- that is the hole
        this row closes. (Proved by the extraction below: the array
        rule is the only origin that yields the lane paths.)
        """
        repo = make_repo({"tests/conformance_tests.rs": CONFORMANCE_EXCERPT,
                          "conformance/manifest.json": "{}",
                          "tests/vectors/proof/index.txt": "",
                          **POLYGLOT_FILES})
        reads = chk.extract_reads(
            "tests/conformance_tests.rs", CONFORMANCE_EXCERPT, repo,
            set(os.listdir(repo)))
        origins = {r.path: r.origin for r in reads}
        for lane in POLYGLOT_LANES:
            self.assertEqual(origins.get(lane), "array-element")


class FuzzTests(unittest.TestCase):
    def test_fuzz_reads_are_missing_when_unshipped(self):
        """The ci.yml comment's inventory: fuzz/Cargo.toml, README,
        the corpus dir and the three positive seeds are all missing."""
        result = run_check(
            {"tests/fuzz_manifest_tests.rs": FUZZ_EXCERPT,
             "tests/fuzz_helper_tests.rs": FUZZ_HELPER_EXCERPT,
             **FUZZ_FILES},
            {"docs/hardening/CORPUS.md", "scripts/fuzz_docker.py"})
        self.assertEqual(failed_paths(result), {
            "fuzz/Cargo.toml",
            "fuzz/README.md",
            "fuzz/corpus",
            "fuzz/corpus/fuzz_signed_image/valid-envelope",
            "fuzz/corpus/fuzz_proof_sidecar/valid-proof.json",
            "fuzz/corpus/fuzz_schema/schema.ainf",
            "fuzz/fuzz_targets/common.rs",
        })
        self.assertEqual(result["unresolved"], [])

    def test_fuzz_helper_path_attr_resolves_through_parent(self):
        """`#[path = "../fuzz/..."]` resolves against tests/, not root."""
        repo = make_repo({"tests/fuzz_helper_tests.rs": FUZZ_HELPER_EXCERPT})
        reads = chk.extract_reads(
            "tests/fuzz_helper_tests.rs", FUZZ_HELPER_EXCERPT, repo,
            set(os.listdir(repo)))
        self.assertEqual(
            [(r.path, r.origin) for r in reads],
            [("fuzz/fuzz_targets/common.rs", "path-attr")])

    def test_clean_tree_passes(self):
        """Every fuzz read shipped -> zero failures, zero unresolved."""
        shipped = {
            "fuzz/Cargo.toml", "fuzz/README.md",
            "docs/hardening/CORPUS.md", "scripts/fuzz_docker.py",
            "fuzz/corpus/fuzz_signed_image/valid-envelope",
            "fuzz/corpus/fuzz_proof_sidecar/valid-proof.json",
            "fuzz/corpus/fuzz_schema/schema.ainf",
            "fuzz/fuzz_targets/common.rs",
        }
        result = run_check(
            {"tests/fuzz_manifest_tests.rs": FUZZ_EXCERPT,
             "tests/fuzz_helper_tests.rs": FUZZ_HELPER_EXCERPT,
             **FUZZ_FILES},
            shipped)
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(result["skipped"], [])


class ShapeTests(unittest.TestCase):
    def test_single_segment_chain_resolves(self):
        """`root().join("tests").join("vectors")` is one dir read."""
        src = '''use std::path::PathBuf;
fn root() -> PathBuf { PathBuf::from(env!("CARGO_MANIFEST_DIR")) }
fn vector(directory: &str, name: &str) -> Vec<u8> {
    std::fs::read(root().join("tests").join("vectors").join(directory).join(name)).unwrap()
}
'''
        result = run_check({"tests/redteam_battery.rs": src},
                           {"tests/vectors/good.ainf"})
        self.assertEqual(passed_paths(result), {"tests/vectors"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])

    def test_helper_base_with_dynamic_tail_is_dir_level(self):
        """`vectors_dir(kind).join("index.txt")` checks tests/vectors
        as a directory: the exact leaf has a dynamic segment."""
        result = run_check(
            {"tests/conformance_tests.rs": CONFORMANCE_EXCERPT},
            {"conformance/manifest.json", "tests/vectors/proof/index.txt"})
        by_path = {r.path: r for r in result["passed"]}
        self.assertIn("tests/vectors", by_path)
        self.assertEqual(by_path["tests/vectors"].kind, "dir")

    def test_let_binding_resolves_later_joins(self):
        """`let dir = repo_path("docs/adr"); dir.join("README.md")`."""
        src = '''use std::fs;
use std::path::Path;
fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}
#[test]
fn adr_index_lists_every_adr_file() {
    let dir = repo_path("docs/adr");
    let index = fs::read_to_string(dir.join("README.md")).expect("ADR index exists");
}
'''
        result = run_check({"tests/doc_gate.rs": src},
                           {"docs/adr/README.md"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertIn("docs/adr/README.md", passed_paths(result))

    def test_repo_path_ident_links_array(self):
        """`for relative in [...]` + `repo_path(relative)` reads exactly
        the listed files -- the doc_gate shape, not an unresolved hole."""
        src = '''use std::fs;
use std::path::Path;
fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}
#[test]
fn prose_sites() {
    for relative in ["src/layout.rs", "src/ir.rs"] {
        let source = fs::read_to_string(repo_path(relative)).expect("source exists");
    }
    for relative in ["docs/spec/layout.md", "src/layout.rs"] {
        let text = fs::read_to_string(repo_path(relative)).expect("source exists");
    }
}
'''
        result = run_check({"tests/doc_gate.rs": src},
                           {"src/layout.rs", "src/ir.rs",
                            "docs/spec/layout.md"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(passed_paths(result),
                         {"src/layout.rs", "src/ir.rs",
                          "docs/spec/layout.md"})

    def test_temp_dir_join_is_not_a_read(self):
        """`std::env::temp_dir().join(format!(...))` builds a per-run
        store dir under /tmp, not a packaged read."""
        src = '''#[test]
fn store() {
    let root = std::env::temp_dir().join(format!(
        "inf-store-{}-{}",
        std::process::id(),
        0
    ));
    let store = Store::open(&root).expect("store");
}
'''
        repo = make_repo({"tests/store_tests.rs": src})
        reads = chk.extract_reads("tests/store_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(reads, [])

    def test_redteam_cli_chain_is_a_missing_read(self):
        """`root().join("cli").join("active-infinity-cli").join("src")`
        reads an excluded path. The test tolerates the absence (its doc
        comment says so), so this is inventory, not a panic -- but the
        widen work must know the read exists."""
        src = '''use std::path::PathBuf;
fn root() -> PathBuf { PathBuf::from(env!("CARGO_MANIFEST_DIR")) }
fn h2_33_cfg_audit() -> Result<(), String> {
    let mut files = Vec::new();
    source_files(&root().join("src"), &mut files);
    source_files(
        &root().join("cli").join("active-infinity-cli").join("src"),
        &mut files,
    );
    Ok(())
}
'''
        result = run_check({"tests/redteam_battery.rs": src},
                           {"src/lib.rs"})
        self.assertEqual(failed_paths(result),
                         {"cli/active-infinity-cli/src"})
        self.assertEqual(result["unresolved"], [])

    def test_format_template_contributes_static_prefix(self):
        """`repo_path(&format!("docs/hardening/{doc}"))` reads the dir."""
        src = '''use std::path::Path;
fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}
#[test]
fn hardening_documents_exist() {
    for doc in ["REVIEW-SCOPE.md", "RELEASE.md"] {
        let path = repo_path(&format!("docs/hardening/{doc}"));
        assert!(path.exists());
    }
}
'''
        result = run_check({"tests/doc_gate.rs": src},
                           {"docs/hardening/RELEASE.md"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(passed_paths(result), {"docs/hardening"})

    def test_target_read_is_skipped_not_failed(self):
        """`manifest.join("target")` is build output, regenerated by
        cargo in the unpacked tree -- skipped, and printed. The
        closed-array rule covers `target.join(profile)` for
        `profile` in `["debug", "release"]`: exactly target/debug
        and target/release, both skipped the same way."""
        src = '''use std::path::PathBuf;
fn example_binary() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("target"));
    let stem = if cfg!(target_os = "windows") {
        "inf06_probe.exe"
    } else {
        "inf06_probe"
    };
    for profile in ["debug", "release"] {
        let candidate = target.join(profile).join("examples").join(stem);
        if candidate.exists() {
            return candidate;
        }
    }
    panic!("INF-06 probe binary not found");
}
'''
        result = run_check({"tests/working_budget_tests.rs": src}, set())
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertEqual({r.path for r in result["skipped"]},
                         {"target", "target/debug", "target/release"})

    def test_include_resolves_relative_to_the_file(self):
        src = '''#![cfg(feature = "json")]
#[test]
fn dialect_versions() {
    let a = include_bytes!("fixtures/dialect-1_0.ainf");
    let b = include_str!("../proto/active/infinity/v1/module.proto");
}
'''
        result = run_check(
            {"tests/dialect_version_tests.rs": src},
            {"tests/fixtures/dialect-1_0.ainf",
             "proto/active/infinity/v1/module.proto"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(
            passed_paths(result),
            {"tests/fixtures/dialect-1_0.ainf",
             "proto/active/infinity/v1/module.proto"})

    def test_index_driven_join_is_dir_level(self):
        """`dir.join(&row[1])` names a leaf from index.txt: the read
        is the receiver base directory, not a guessed filename."""
        src = '''use std::fs;
use std::path::PathBuf;
fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}
#[test]
fn proof_vectors() {
    let dir = vectors().join("proof");
    let rows = vec![vec!["a".to_string(), "good.ainf".to_string()]];
    for row in rows {
        let image = fs::read(dir.join(&row[1])).expect("image");
    }
}
'''
        result = run_check({"tests/feature_vectors_tests.rs": src},
                           {"tests/vectors/proof/good.ainf"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(result["unresolved"], [])
        self.assertIn("tests/vectors/proof", passed_paths(result))


class NonReadTests(unittest.TestCase):
    def test_error_code_strings_are_not_reads(self):
        """`"infinity/not-canonical"` and MIME types are needles, not
        paths: no `/`-literal is a read without a join anchor."""
        src = '''#[test]
fn codes() {
    let codes = ["infinity/not-canonical", "infinity/depth"];
    let mime = "application/octet-stream";
    assert!(codes.contains(&"infinity/depth"));
}
'''
        repo = make_repo({"tests/codes_tests.rs": src})
        reads = chk.extract_reads("tests/codes_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(reads, [])

    def test_string_and_slice_joins_are_not_reads(self):
        """`.join("\\n")` on a Vec, `.join(" ")` after collect, and
        `path.join(".")` on a `&[&str]` are string joins."""
        src = '''#[test]
fn joins() {
    let offenders: Vec<String> = vec![];
    let joined = offenders.join("\\n");
    let flat = "a b".split_whitespace().collect::<Vec<_>>().join(" ");
    let frag = ["a", "b"].join(";");
}
fn str_at(path: &[&str]) -> String {
    path.join(".")
}
'''
        repo = make_repo({"tests/joins_tests.rs": src})
        reads = chk.extract_reads("tests/joins_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(reads, [])

    def test_tempdir_and_thread_joins_are_not_reads(self):
        src = '''#[test]
fn tempdir_joins() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("never-created");
    let victim = directory.path().join("victim.txt");
    let handle = std::thread::spawn(|| 1);
    let ok = handle.join().expect("thread");
}
'''
        repo = make_repo({"tests/temp_tests.rs": src})
        reads = chk.extract_reads("tests/temp_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(reads, [])

    def test_comment_with_fake_join_is_ignored(self):
        src = '''// root().join("polyglot/evil.py") would be a read, but this is prose.
/* Block comment:
   repo_path("fuzz/evil.toml")
*/
#[test]
fn real() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
}
'''
        result = run_check({"tests/comment_tests.rs": src},
                           {"conformance/manifest.json"})
        self.assertEqual(failed_paths(result), set())
        self.assertEqual(passed_paths(result), {"conformance/manifest.json"})

    def test_url_string_does_not_truncate_the_line(self):
        """A `//` inside `"http://..."` must not hide the join after it
        on the same line (comment stripping is string-aware)."""
        src = '''#[test]
fn url() {
    let url = "http://example.com/a"; let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let _ = url;
}
'''
        result = run_check({"tests/url_tests.rs": src},
                           {"conformance/manifest.json"})
        self.assertIn("conformance/manifest.json", passed_paths(result))

    def test_repo_path_helper_plumbing_is_not_a_read(self):
        """`.join(relative)` inside `fn repo_path` joins the parameter
        the caller supplies; the read is checked at call sites."""
        src = '''use std::path::Path;
fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}
'''
        repo = make_repo({"tests/doc_gate.rs": src})
        reads = chk.extract_reads("tests/doc_gate.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(reads, [])


class UnresolvedTests(unittest.TestCase):
    def test_unknown_receiver_with_path_literal_is_unresolved(self):
        """Fail closed: a path-like join on a call the scanner cannot
        type is unresolved, not silently passed."""
        src = '''#[test]
fn unknown() {
    let p = some_helper().join("docs/spec/layout.md");
}
'''
        repo = make_repo({"tests/unknown_tests.rs": src})
        reads = chk.extract_reads("tests/unknown_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(len(reads), 1)
        self.assertEqual(reads[0].kind, "unresolved")

    def test_dynamic_join_without_array_linkage_is_unresolved(self):
        src = '''#[test]
fn dynamic() {
    let name = get_name();
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
}
'''
        repo = make_repo({"tests/dynamic_tests.rs": src})
        reads = chk.extract_reads("tests/dynamic_tests.rs", src, repo,
                                  set(os.listdir(repo)))
        self.assertEqual(len(reads), 1)
        self.assertEqual(reads[0].kind, "unresolved")

    def test_main_exits_1_on_missing_and_0_on_clean(self):
        repo = make_repo({"tests/conformance_tests.rs": CONFORMANCE_EXCERPT,
                          "conformance/manifest.json": "{}",
                          "tests/vectors/proof/index.txt": "",
                          **POLYGLOT_FILES})
        list_file = repo / "list.txt"
        list_file.write_text("conformance/manifest.json\n"
                             "tests/vectors/proof/index.txt\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = chk.main(["--repo", str(repo),
                             "--list-file", str(list_file)])
        self.assertEqual(code, 1)
        self.assertIn("PACKAGE-PATHS: passed=", buf.getvalue())
        self.assertIn("failed=5", buf.getvalue())
        list_file.write_text("conformance/manifest.json\n"
                             "tests/vectors/proof/index.txt\n" +
                             "\n".join(POLYGLOT_LANES) + "\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = chk.main(["--repo", str(repo),
                             "--list-file", str(list_file)])
        self.assertEqual(code, 0)
        self.assertIn("failed=0", buf.getvalue())


class LiveTreeTests(unittest.TestCase):
    def test_live_conformance_extraction_finds_all_five_lanes(self):
        """The M2 detection, pinned to the live file: the extractor
        must yield all five polyglot lanes from the real
        `tests/conformance_tests.rs`, whatever else changes."""
        text = (REPO / "tests/conformance_tests.rs").read_text(
            encoding="utf-8")
        reads = chk.extract_reads("tests/conformance_tests.rs", text,
                                  REPO, set(os.listdir(REPO)))
        found = {r.path for r in reads}
        for lane in POLYGLOT_LANES:
            self.assertIn(lane, found, f"missing lane: {lane}")
        self.assertEqual(
            [r for r in reads if r.kind == "unresolved"], [])

    def test_live_missing_set_is_exactly_the_thirteen(self):
        """The live cross-check on the dispatch base: exactly the
        thirteen missing paths (fourteen FAIL lines -- fuzz/corpus is
        read from two files), zero unresolved, four skipped (the
        target/ reads). Update this set when the follow-ups land
        (L6-A1 shipping the fuzz paths, or the polyglot lanes
        shipping) -- see the module docstring."""
        shipped = chk.load_shipped(REPO)
        result = chk.check_repo(REPO, shipped)
        self.assertEqual(failed_paths(result), LIVE_MISSING)
        self.assertEqual(len(result["failed"]), 14)
        self.assertEqual(result["unresolved"], [])
        self.assertEqual({r.path for r in result["skipped"]},
                         {"target", "target/debug", "target/release",
                          "target/debug/examples"})


if __name__ == "__main__":
    unittest.main()
