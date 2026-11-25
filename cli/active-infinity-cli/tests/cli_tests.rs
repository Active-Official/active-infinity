//! End-to-end tests for the CLI surface: exit codes, the dictionary helpers,
//! the microbench, the store and the conformance scorecard.

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use active_infinity::interop::from_active_source;
use active_infinity::{decode, encode};

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_active-infinity-cli"));
    // CAND-R2-INF-CLI03-R3-F1-R1-L4: the test environment is hermetic.
    // `Command` inherits the parent environment, so a developer or CI
    // shell with `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` set would arm
    // the seam for every child: every `write_output(..., None)` command
    // (encode, proof issue, dict train, dict apply) would fail with the
    // seam error, and the "unarmed control" in the armed-success test
    // would not be unarmed.
    // CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F2: the strip was not hermetic
    // -- a second ambient input leaked through. `signing_seed`
    // (cli/active-infinity-cli/src/lib.rs:1763) reads
    // `ACTIVE_INFINITY_SIGN_SEED` unconditionally for every `store put`
    // (call at lib.rs:348): a parent exporting an empty seed made
    // every plain put fail with exit 2, and a valid parent seed
    // silently signed every plain put. The fix clears the whole child
    // environment instead of removing one variable at a time: the CLI
    // needs no ambient environment at all -- its only environment
    // reads are the two `ACTIVE_INFINITY_*` variables (the seam at
    // lib.rs:1320 and the seed at lib.rs:1826), program lookup uses
    // the absolute `CARGO_BIN_EXE_*` path rather than the child `PATH`,
    // and the only subprocess spawn (`cmd` for `mklink`) and the only
    // `temp_dir` call live in the lib's `#[cfg(test)]` module, not in
    // the shipped binary -- so nothing the child legitimately needs
    // is lost. `run_env` still arms a child by setting a variable
    // after this clear (`Command::env` adds to the cleared
    // environment -- pinned by
    // `unarmed_commands_succeed_when_the_parent_shell_arms_the_seam`
    // (`tests/parent_shell_seam.rs`) and by
    // `a_parent_sign_seed_does_not_sign_or_break_a_plain_store_put`
    // (`tests/parent_sign_seed.rs`).
    command.env_clear();
    command
}

/// A scratch directory under `%TEMP%` that deletes itself when the test
/// ends, so a CLI suite run leaves no `active-infinity-cli-*` dirs behind
/// (NF-POLY05-01: the old helper returned a bare `PathBuf` and never
/// deleted the dir — ~2.2 GiB leaked per suite run, which drove C: to
/// 376 MB free on 2026-11-09).
///
/// The path is unique per call, not just per name: two tests used the same
/// name (`conformance-escape`) and shared one directory under the same
/// process id, so in parallel runs one test's setup deleted the other's
/// manifest mid-test (flaky `a_conformance_case_*` failures: 43 passed /
/// 2 failed once, 45 passed / 0 failed the next run, each passing alone).
/// A per-call counter makes a collision structurally impossible.
/// Derefs to `Path`, so every call site keeps working unchanged.
struct Sandbox {
    path: PathBuf,
}

impl Sandbox {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Sandbox {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for Sandbox {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Best effort: a test that already failed must not fail again here,
        // and a sandbox on a locked path must not panic the run.
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sandbox(name: &str) -> Sandbox {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "active-infinity-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("sandbox");
    Sandbox { path: dir }
}

/// Mark a file sparse before it is extended with `set_len`, so a ceiling
/// fixture costs holes instead of real disk.
///
/// On Windows a file is sparse only when explicitly marked: `File::set_len`
/// alone extends with real zero-filled clusters, so the old ceiling tests
/// paid ~1 GiB + 2 x 600 MiB of real disk per suite run (NF-POLY05-01).
/// `fsutil` is a Windows built-in, like the `icacls` used for seed
/// permissions below; no new dependency and no `unsafe` (this codebase
/// forbids it). On Unix `set_len` (`ftruncate`) already creates holes,
/// so there is nothing to mark.
#[cfg(windows)]
fn mark_sparse(path: &Path) {
    let output = Command::new("fsutil")
        .arg("sparse")
        .arg("setflag")
        .arg(path)
        .output()
        .expect("spawn fsutil");
    assert!(
        output.status.success(),
        "fsutil sparse setflag failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Extend a file to `len` bytes without paying real disk for the gap.
/// The declared length is what the CLI's ceiling check reads
/// (`read_capped` refuses on `metadata.len()` before reading), so the
/// refusal under test is unchanged — only the disk cost goes away.
fn extend_sparse(file: &fs::File, path: &Path, len: u64) {
    #[cfg(windows)]
    mark_sparse(path);
    #[cfg(not(windows))]
    let _ = path;
    file.set_len(len).expect("set len");
}

fn run(args: &[&str]) -> Output {
    cli().args(args).output().expect("spawn cli")
}

/// Like `run`, but with extra environment variables on the child process
/// only (CAND-R2-INF-CLI03-R3-F1): the parent test process's environment
/// is untouched, so arming a test seam for one invocation cannot leak
/// into any other test.
fn run_env(args: &[&str], vars: &[(&str, &str)]) -> Output {
    let mut command = cli();
    command.args(args);
    for (key, value) in vars {
        command.env(key, value);
    }
    command.output().expect("spawn cli")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn image(seed: usize) -> Vec<u8> {
    let source = format!(
        "[app]\nname = \"service-{seed}\"\nhost = \"node-{seed}.internal\"\nport = {}\nratio = {}%\n",
        8000 + seed,
        seed + 5
    );
    let module = from_active_source(&source, "test.active").expect("parse");
    encode(&module).expect("encode")
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write");
}

/// Create a directory link pointing at `target`: a symlink on Unix, a
/// junction on Windows. Junctions need no privilege (`mklink /J` is a
/// Windows built-in, like the `fsutil`/`icacls` this suite already shells
/// out to); a directory symlink would need `SeCreateSymbolicLinkPrivilege`.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink dir");
    #[cfg(windows)]
    {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link.to_str().expect("link path"),
                target.to_str().expect("target path"),
            ])
            .status()
            .expect("spawn mklink");
        assert!(status.success(), "mklink /J failed");
    }
}

/// Create a file link pointing at `target`: a symlink on both platforms
/// (a file has no junction equivalent on Windows).
fn link_file(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink file");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).expect("symlink file");
}

/// Grant Everyone read on a seed file (Windows only). Uses the SID form
/// (`*S-1-1-0`), which is locale-independent — the account name
/// "Everyone" is localized (e.g. "Todos" on a Spanish install).
#[cfg(windows)]
fn grant_everyone_read(path: &Path) {
    let output = Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg("*S-1-1-0:R")
        .output()
        .expect("spawn icacls");
    assert!(
        output.status.success(),
        "icacls grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn help_lists_every_command_with_examples() {
    let output = run(&["help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    for command in [
        "encode",
        "decode",
        "validate",
        "hash",
        "stream",
        "store",
        "dict",
        "bench",
        "conformance",
        "doctor",
    ] {
        assert!(text.contains(command), "help is missing {command}");
    }
    assert!(text.contains("Examples:"), "help must show examples");
    assert!(
        text.contains("Exit codes:"),
        "help must document exit codes"
    );
}

#[test]
fn unknown_command_exits_with_the_usage_code() {
    let output = run(&["nonsense"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("usage:"));
}

#[test]
fn validate_hash_and_decode_agree() {
    let dir = sandbox("validate");
    let path = dir.join("image.ainf");
    let bytes = image(1);
    write(&path, &bytes);
    let path = path.to_str().expect("utf8");

    let validated = run(&["validate", path]);
    assert!(validated.status.success(), "{}", stderr(&validated));
    assert!(stdout(&validated).contains("ok nodes="));

    let hash = run(&["hash", path]);
    assert!(hash.status.success());
    let printed = stdout(&hash).trim().to_string();
    assert_eq!(printed.len(), 64);
    assert_eq!(
        printed,
        active_infinity::content_hash_hex(&bytes).expect("hash")
    );

    let decoded = run(&["decode", path]);
    assert!(decoded.status.success(), "{}", stderr(&decoded));
    let json: serde_json::Value = serde_json::from_str(&stdout(&decoded)).expect("json");
    assert!(json.is_object());
    assert!(!stdout(&decoded).contains("CANARY_SECRET_"));
}

#[test]
fn invalid_image_fails_closed_with_exit_one() {
    let dir = sandbox("invalid");
    let path = dir.join("broken.ainf");
    write(&path, b"not an image");
    let output = run(&["validate", path.to_str().expect("utf8")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("infinity/"));
}

#[test]
fn dict_train_and_apply_round_trip() {
    let dir = sandbox("dict");
    let mut samples = Vec::new();
    for seed in 0..12 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    let dictionary = dir.join("corpus.dict");
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dictionary.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    args.extend(samples.iter().cloned());
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let trained = run(&reference);
    assert!(trained.status.success(), "{}", stderr(&trained));
    let dictionary_bytes = fs::read(&dictionary).expect("dictionary");
    assert_eq!(dictionary_bytes.len(), 512);

    let input = dir.join("sample-0.ainf");
    let compressed = dir.join("sample-0.zst");
    let restored = dir.join("sample-0.back");
    let applied = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--output",
        compressed.to_str().expect("utf8"),
        input.to_str().expect("utf8"),
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));
    assert!(
        fs::metadata(&compressed).expect("compressed").len()
            < fs::metadata(&input).expect("input").len(),
        "compression should shrink a small image with a matching dictionary"
    );

    let restored_output = run(&[
        "dict",
        "apply",
        "--decompress",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--output",
        restored.to_str().expect("utf8"),
        compressed.to_str().expect("utf8"),
    ]);
    assert!(
        restored_output.status.success(),
        "{}",
        stderr(&restored_output)
    );
    assert_eq!(
        fs::read(&restored).expect("restored"),
        fs::read(&input).expect("input")
    );
}

#[test]
fn dict_train_refuses_a_dictionary_larger_than_the_corpus() {
    let dir = sandbox("dict-small");
    let mut samples = Vec::new();
    for seed in 0..2 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dir.join("too-big.dict").to_string_lossy().into_owned(),
        "--size".to_string(),
        "1048576".to_string(),
    ];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("too large"));
}

#[test]
fn bench_prints_ordered_percentiles() {
    let dir = sandbox("bench");
    let path = dir.join("image.ainf");
    write(&path, &image(2));
    for op in ["validate", "hash", "encode", "decode"] {
        let output = run(&[
            "bench",
            op,
            path.to_str().expect("utf8"),
            "--iterations",
            "5",
        ]);
        assert!(output.status.success(), "{op}: {}", stderr(&output));
        let text = stdout(&output);
        let numbers: Vec<u64> = ["p50_ns=", "p95_ns=", "p99_ns="]
            .iter()
            .map(|key| {
                let start = text.find(key).unwrap_or_else(|| panic!("{key} in {text}")) + key.len();
                text[start..]
                    .split_whitespace()
                    .next()
                    .expect("value")
                    .parse()
                    .expect("number")
            })
            .collect();
        assert!(
            numbers[0] <= numbers[1] && numbers[1] <= numbers[2],
            "{op}: {numbers:?}"
        );
    }
}

#[test]
fn store_put_and_get_round_trip() {
    let dir = sandbox("store");
    let path = dir.join("image.ainf");
    let bytes = image(3);
    write(&path, &bytes);
    let root = dir.join("store");
    let put = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);

    let out = dir.join("restored.ainf");
    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        root.to_str().expect("utf8"),
        "--output",
        out.to_str().expect("utf8"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(&out).expect("restored"), bytes);
    // The stored image still decodes.
    decode(&bytes).expect("decode");
}

/// R2-INF-CLI-03: `store get --output` naming a file inside the store root
/// is refused (exit 2) instead of silently overwriting a signature
/// envelope or another stored object, and the store stays intact.
#[test]
fn store_get_refuses_output_inside_the_store_root() {
    let dir = sandbox("store-get-output");
    let image_path = dir.join("image.ainf");
    let bytes = image(80);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let seed = "01".repeat(32);
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
        "--sign",
        &seed,
        "--i-accept-argv-key-leak",
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let other_path = dir.join("other.ainf");
    let other_bytes = image(81);
    write(&other_path, &other_bytes);
    let other = run(&[
        "store",
        "put",
        other_path.to_str().expect("other path"),
        "--root",
        store_arg,
    ]);
    assert!(other.status.success(), "{}", stderr(&other));
    let other_hash = stdout(&other).trim().to_string();

    // --output naming the signature envelope is refused, not overwritten.
    let envelope = store.join(format!("{hash}.sig"));
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        envelope.to_str().expect("envelope path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // --output naming another stored object is refused the same way.
    let other_object = store.join(format!("{other_hash}.ainf"));
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        other_object.to_str().expect("other object path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // The store is intact: the envelope still verifies and the other
    // object still reads back byte-identical.
    let verified = run(&["store", "get", &hash, "--root", store_arg, "--verify"]);
    // R2-INF-CLI-02-F3: unpinned --verify exits 3, not 0 -- the image
    // is still delivered byte-identical (asserted next), and the note
    // is still printed on stderr.
    assert_eq!(verified.status.code(), Some(3), "{}", stderr(&verified));
    assert_eq!(verified.stdout.as_slice(), bytes.as_slice());
    let out = dir.join("restored.ainf");
    let get = run(&[
        "store",
        "get",
        &other_hash,
        "--root",
        store_arg,
        "--output",
        out.to_str().expect("out path"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(&out).expect("restored"), other_bytes);
}

/// R2-INF-CLI-03: the containment check resolves paths, it does not match
/// strings -- a sibling directory that only shares a name prefix with the
/// root, and a `..` that escapes the root, are both outside it and still
/// work, while a not-yet-existing subdirectory of the root is inside it
/// and is refused. A refusal happens before `Store::open`, so it creates
/// no store directory.
#[test]
fn store_get_output_path_resolution_edges() {
    let dir = sandbox("store-get-output-edges");
    let image_path = dir.join("image.ainf");
    let bytes = image(82);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    // A sibling directory that only shares a name prefix is outside.
    let sibling = dir.join("store-backup");
    fs::create_dir_all(&sibling).expect("sibling dir");
    let out = sibling.join("restored.ainf");
    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        out.to_str().expect("out path"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(&out).expect("restored"), bytes);

    // A `..` that escapes the root is outside it.
    let escaped = store.join("..").join("escaped.ainf");
    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        escaped.to_str().expect("escaped path"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(dir.join("escaped.ainf")).expect("escaped"), bytes);

    // A not-yet-existing subdirectory of the root is still inside it.
    let nested = store.join("sub").join("nested.ainf");
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        nested.to_str().expect("nested path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // A refusal before `Store::open` creates no store directory.
    let fresh_root = dir.join("never-created");
    let refused = run(&[
        "store",
        "get",
        &"00".repeat(32),
        "--root",
        fresh_root.to_str().expect("fresh root"),
        "--output",
        fresh_root.join("x.ainf").to_str().expect("fresh output"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        !fresh_root.exists(),
        "a refused get must not create the store directory"
    );
}

/// R2-INF-CLI-03 rework 1 (F2): the symlink guarantee is now pinned -- an
/// `--output` reached through a symlink or junction into the store root is
/// refused (exit 2), and the stored object is left byte-identical. Before
/// this test, a refactor to `cwd.join` plus a lexical compare would have
/// passed the whole suite.
#[test]
fn store_get_refuses_output_through_a_link_into_the_store_root() {
    let dir = sandbox("store-get-output-link");
    let image_path = dir.join("image.ainf");
    let bytes = image(83);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let export = dir.join("export");
    fs::create_dir_all(&export).expect("export dir");
    link_dir(&store, &export.join("link"));
    let out = export.join("link").join("restored.ainf");
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        out.to_str().expect("out path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // The object is byte-identical, and still reads back through the CLI.
    assert_eq!(
        fs::read(store.join(format!("{hash}.ainf"))).expect("stored object"),
        bytes
    );
    let restored = dir.join("restored.ainf");
    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        restored.to_str().expect("restored path"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);
}

/// R2-INF-CLI-03 rework 1 (F2): an `--output` that IS an existing symlink
/// file pointing at a stored object is refused (exit 2) -- the check
/// canonicalizes the final component, so the link cannot smuggle the write
/// into the store -- and the object is left byte-identical.
#[test]
fn store_get_refuses_output_that_is_a_link_to_a_stored_object() {
    let dir = sandbox("store-get-output-link-file");
    let image_path = dir.join("image.ainf");
    let bytes = image(84);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let object = store.join(format!("{hash}.ainf"));
    let link = dir.join("out.ainf");
    link_file(&object, &link);
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        link.to_str().expect("link path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // The refusal replaced nothing: the link still points at the object,
    // and the object is byte-identical.
    assert!(
        fs::symlink_metadata(&link)
            .expect("link metadata")
            .file_type()
            .is_symlink(),
        "refusal must not replace the link"
    );
    assert_eq!(fs::read(&object).expect("stored object"), bytes);
}

/// R2-INF-CLI-03 rework 2 (F2): a `store get --output` under a
/// case-variant spelling of the root is refused (exit 2) and writes
/// nothing. The refusal contract holds for case-variant spellings, not
/// just exact ones: `--root <dir>/NewStore` with
/// `--output <dir>/newstore/restored.ainf`.
///
/// Which layer refuses it, stated honestly: the PRE-check catches this
/// spelling today. `resolve_output_path` canonicalizes the longest
/// existing ancestor, and the root exists by the time `get` runs, so the
/// case is repaired before the comparison -- the re-check-neutered
/// control in the checks log still refuses with exit 2. This test
/// therefore pins the refusal contract for case-variant spellings, not
/// the re-check; the re-check pin is the `store_get_output` unit test
/// in `src/lib.rs`, which fails if the helper stops passing the root or
/// the re-check is removed. (The review's `..` twin does not exist as a
/// deterministic re-check test on either platform: `create_dir_all`
/// collapses `a/b/../c` to `a/c` -- probed, checks-log runs 02/05c --
/// so a `get` that can reach the write already has its root
/// canonicalized at the pre-check; the re-check's remaining value is
/// anti-race, which no deterministic test can pin.)
#[test]
#[cfg(windows)]
fn store_get_refuses_case_variant_output_into_the_store_root() {
    let dir = sandbox("store-get-output-case");
    let image_path = dir.join("image.ainf");
    let bytes = image(85);
    write(&image_path, &bytes);
    let store = dir.join("NewStore");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    // A fresh name under the case-variant spelling of the root. The
    // name is fresh so nothing on disk pre-repairs the case at the
    // file level; the directory itself exists (it IS the store, seen
    // case-insensitively), so the pre-check's canonicalization of the
    // longest existing ancestor repairs the case and refuses.
    let out = dir.join("newstore").join("restored.ainf");
    let refused = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        out.to_str().expect("out path"),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr(&refused).contains("must not be inside the store root"),
        "{}",
        stderr(&refused)
    );

    // Nothing was written: the fresh name does not exist, and the store
    // still holds the object byte-identical.
    assert!(
        !out.exists(),
        "the refused write must not create the output file"
    );
    assert_eq!(
        fs::read(store.join(format!("{hash}.ainf"))).expect("stored object"),
        bytes
    );

    // Control: the same bytes to a genuinely outside path succeed.
    let restored = dir.join("restored.ainf");
    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        restored.to_str().expect("restored path"),
    ]);
    assert!(get.status.success(), "{}", stderr(&get));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);
}

/// CAND-R2-INF-CLI03-R3-F1: a `store get --output` through the
/// production path carries the store root into `write_output`.
///
/// The rework-2 claim that the root was "structurally forced" into the
/// re-check is false: the probe (checks-log runs 03/05/06) dropped the
/// root at the `get` arm and the whole suite still passed. What pins the
/// wiring is this test plus the seam it arms: with
/// `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` set to the store root,
/// `write_output` refuses any call whose forbidden root is missing or
/// does not resolve to that root, so a `store get` that passes `None` --
/// or bypasses `store_get_output` with a wrong root -- fails this test
/// at the success assertion instead of silently writing. The same `get`
/// without the variable is the control: it must succeed too, which
/// proves the seam changes nothing when it is not armed. (R1-L2: the
/// seam used to pin only `Some(_)`, so this test armed it with `"1"` and
/// a wrong root still passed; the variable now carries the expected root,
/// and the armed negative control next door pins the mismatch refusal.)
/// The release-profile case is
/// `store_get_seam_refuses_a_mismatched_root_in_release_builds` below
/// (CAND-R2-INF-CLI03-R3-F1-R1-L3; row 1265 removed its
/// `#[cfg(not(debug_assertions))]`, so it now runs in both profiles),
/// and the mismatch arm is the one that detects a vacuous pin
/// -- this success test passes whether the seam is consulted or not.
///
/// What this test does NOT pin, stated honestly: the re-check's refusal
/// itself (that is the `store_get_output` unit test in `src/lib.rs`),
/// and no deterministic reproduction of a post-precheck destination
/// swap -- the swap is a race, and no deterministic test can pin it (see
/// the case-variant test above). It pins the wiring: the root reaches
/// `write_output` on the production path.
#[test]
fn store_get_carries_the_store_root_into_write_output_when_the_seam_is_armed() {
    let dir = sandbox("store-get-output-require-root");
    let image_path = dir.join("image.ainf");
    let bytes = image(86);
    write(&image_path, &bytes);
    let store = dir.join("Store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let restored = dir.join("restored.ainf");
    let get_args: [&str; 7] = [
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        restored.to_str().expect("restored path"),
    ];
    // Control: the same get with the seam not armed succeeds.
    let unarmed = run(&get_args);
    assert!(unarmed.status.success(), "{}", stderr(&unarmed));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);

    // The pin: the same get with the seam armed succeeds only because
    // the call site passes the root into `write_output` -- and the root
    // it passes is the store the seam names (R1-L2: arming with `"1"`
    // pinned only `Some(_)`, so a wrong root still passed).
    let _ = fs::remove_file(&restored);
    let armed = run_env(
        &get_args,
        &[("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", store_arg)],
    );
    assert!(armed.status.success(), "{}", stderr(&armed));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L2: arming the seam with a root that is
/// not the store refuses the `store get` -- the seam pins the root, not
/// `Some(_)`. The production path always passes the true root, so the
/// wrong root is injected through the seam itself: the variable names an
/// unrelated directory (and, in the second arm, `"."` -- the crate root,
/// the child process's working directory), the call site passes the real
/// store root, the two do not resolve to the same directory, and
/// `write_output` refuses before writing anything. The armed success
/// next door (the same get with the variable set to the real store root)
/// is the control: the seam refuses a mismatch, not every armed call.
/// An empty variable is NOT a third arm: empty means unarmed by design
/// (the pre-existing non-empty rule), so it would succeed; the empty
/// forbidden-root case is pinned at unit level instead, in
/// `forbidden_root_matches_expected_pins_the_store_root`.
#[test]
fn store_get_refuses_when_the_seam_expects_a_different_root() {
    let dir = sandbox("store-get-output-wrong-expected-root");
    let image_path = dir.join("image.ainf");
    let bytes = image(87);
    write(&image_path, &bytes);
    let store = dir.join("Store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let restored = dir.join("restored.ainf");
    let get_args: [&str; 7] = [
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        restored.to_str().expect("restored path"),
    ];
    // Arm 1: the seam names an unrelated directory that is not the store.
    let unrelated = dir.join("unrelated");
    let refused = run_env(
        &get_args,
        &[(
            "ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT",
            unrelated.to_str().expect("unrelated path"),
        )],
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("does not match the expected store root"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !restored.exists(),
        "the refused write must not create the output file"
    );
    assert_eq!(
        fs::read(store.join(format!("{hash}.ainf"))).expect("stored object"),
        bytes
    );

    // Arm 2: the seam names "." -- the crate root, the child process's
    // working directory -- which is not the store either. This is the
    // `Some(".")` case from the finding, seen from the seam's side.
    let refused_dot = run_env(
        &get_args,
        &[("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", ".")],
    );
    assert_eq!(refused_dot.status.code(), Some(1));
    assert!(
        stderr(&refused_dot).contains("does not match the expected store root"),
        "{}",
        stderr(&refused_dot)
    );
    assert!(
        !restored.exists(),
        "the refused write must not create the output file"
    );
    assert_eq!(
        fs::read(store.join(format!("{hash}.ainf"))).expect("stored object"),
        bytes
    );
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L3-R1-F3 (row 1265): the release-profile
/// case for the store-root seam. It used to exist only in release test
/// binaries (`#[cfg(not(debug_assertions))]`): under `cargo test`
/// (debug) it did not compile in, so a bare exact-name run in debug
/// exited 0 with "0 passed" while running nothing, and the release leg
/// was enforced only by convention -- `scripts/check_ci_jobs.py`
/// checked the `cli-gate` aggregate, not the steps. The cfg is deleted
/// (row 1265, reviewer option (a)): the test now runs in both profiles,
/// and the script requires a `cargo test --release --locked` step in
/// both `cli` and `cli-windows` (contract item 8). The same scenario is
/// also covered by `store_get_refuses_when_the_seam_expects_a_different_root`,
/// which carries the same mismatch arm plus the `"."` arm and fails on a
/// vacuous seam in release (probe: checks-log legs P1c/P1d of this row);
/// this test is kept as the dedicated named release pin -- not deleted --
/// so the `ci.yml` release-leg comments that name it stay accurate.
/// The name still describes the scenario it pins (the release-builds
/// seam behaviour), even though the test now also runs in debug.
///
/// Why keep a dedicated release pin, and why the mismatch arm is the
/// detecting one: the seam used to be consulted only in debug builds
/// (`cfg!(debug_assertions)` at the call site in `write_output`), so a
/// release binary ignored the variable entirely. The armed-success test
/// cannot detect that -- a `store get` succeeds whether the seam is
/// consulted or not, so it passes in release even with the root dropped
/// (probe: checks-log legs P1a/P1c). Only the mismatch arm detects it:
/// armed with a root that is not the store, a release binary that
/// ignores the seam lets the get succeed, and this test fails at the
/// exit-code assertion (probe: leg P1b). With the seam unconditional,
/// the mismatch arm refuses in release exactly as in debug. The
/// correct-root arm is the control: the seam refuses a mismatch, not
/// every armed call. The `.` arm from the debug test is not repeated
/// here: after the fix the check is profile-independent, so one
/// mismatch arm proves the release path is consulted. The CI CLI jobs
/// run the suite under `--release` too, so this test is gated, not
/// just runnable; `scripts/check_ci_jobs.py` (contract item 8) requires
/// the `--release` step in both `cli` and `cli-windows`, so the leg
/// cannot silently drop out of the workflow.
#[test]
fn store_get_seam_refuses_a_mismatched_root_in_release_builds() {
    let dir = sandbox("store-get-output-release-seam");
    let image_path = dir.join("image.ainf");
    let bytes = image(88);
    write(&image_path, &bytes);
    let store = dir.join("Store");
    let store_arg = store.to_str().expect("store path");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let restored = dir.join("restored.ainf");
    let get_args: [&str; 7] = [
        "store",
        "get",
        &hash,
        "--root",
        store_arg,
        "--output",
        restored.to_str().expect("restored path"),
    ];
    // The detecting arm: the seam names an unrelated directory that is
    // not the store, so `write_output` must refuse before writing
    // anything -- in a release binary that ignored the seam, this get
    // would succeed and the test would fail at the exit-code assertion.
    let unrelated = dir.join("unrelated");
    let refused = run_env(
        &get_args,
        &[(
            "ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT",
            unrelated.to_str().expect("unrelated path"),
        )],
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("does not match the expected store root"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !restored.exists(),
        "the refused write must not create the output file"
    );
    assert_eq!(
        fs::read(store.join(format!("{hash}.ainf"))).expect("stored object"),
        bytes
    );

    // The control: the same get with the seam armed with the real store
    // root succeeds, which proves the seam refuses a mismatch, not
    // every armed call.
    let armed = run_env(
        &get_args,
        &[("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", store_arg)],
    );
    assert!(armed.status.success(), "{}", stderr(&armed));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);
}

#[test]
fn proof_issue_and_verify_round_trip() {
    let dir = sandbox("proof");
    let image = dir.join("image.ainf");
    write(&image, &image_bytes_for_proof());
    let proof = dir.join("proof.json");
    let issued = run(&[
        "proof",
        "issue",
        image.to_str().expect("utf8"),
        "--output",
        proof.to_str().expect("utf8"),
    ]);
    assert!(issued.status.success(), "{}", stderr(&issued));
    let text = fs::read_to_string(&proof).expect("sidecar");
    assert!(text.contains("active-infinity/proof/1"), "{text}");

    let verified = run(&[
        "proof",
        "verify",
        image.to_str().expect("utf8"),
        proof.to_str().expect("utf8"),
    ]);
    assert!(verified.status.success(), "{}", stderr(&verified));
    assert!(stdout(&verified).contains("ok hash="));

    // A sidecar whose hash was edited must be refused.
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
    value["content_hash"] = serde_json::Value::String("00".repeat(32));
    fs::write(&proof, value.to_string()).expect("tamper");
    let refused = run(&[
        "proof",
        "verify",
        image.to_str().expect("utf8"),
        proof.to_str().expect("utf8"),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("infinity/proof"),
        "{}",
        stderr(&refused)
    );
}

fn image_bytes_for_proof() -> Vec<u8> {
    image(9)
}

#[test]
fn proof_verify_without_a_sidecar_is_a_usage_error() {
    let output = run(&["proof", "verify"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn version_prints_the_cli_and_library() {
    for flag in ["version", "--version", "-V"] {
        let output = run(&[flag]);
        assert!(output.status.success(), "{flag}: {}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains(concat!("active-infinity-cli ", env!("CARGO_PKG_VERSION"))),
            "{text}"
        );
        assert!(text.contains("(active-infinity "), "{text}");
    }
}

/// The store's authenticity path end to end: sign on put, verify on get, pin
/// the key, and every refusal exits non-zero with `infinity/signature`.
#[test]
fn store_signs_and_refuses_unsigned_or_foreign_objects() {
    let dir = sandbox("signed-store");
    let image_path = dir.join("image.ainf");
    let bytes = image(70);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let seed = "01".repeat(32);

    let output = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
        "--sign",
        &seed,
        "--i-accept-argv-key-leak",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let hash = stdout(&output).trim().to_string();
    assert_eq!(hash.len(), 64);

    let verified = run(&["store", "get", &hash, "--root", store_arg, "--verify"]);
    // R2-INF-CLI-02-F3: unpinned --verify exits 3, not 0 -- the image
    // is still delivered byte-identical (asserted next), and the note
    // is still printed on stderr (asserted just below).
    assert_eq!(verified.status.code(), Some(3), "{}", stderr(&verified));
    assert_eq!(verified.stdout.as_slice(), bytes.as_slice());
    // R2-INF-CLI-02-F3: the unpinned path exits 3 (not 0) and must still
    // say on stderr that the signer is not pinned, so neither a gate
    // checking `$?` nor an operator reading stderr mistakes it for a
    // pinned-key authenticity check.
    assert!(
        stderr(&verified).contains("signer NOT pinned"),
        "unpinned --verify must warn the signer is not pinned: {}",
        stderr(&verified)
    );

    let signature = run(&["store", "signature", &hash, "--root", store_arg]);
    assert!(signature.status.success(), "{}", stderr(&signature));
    let text = stdout(&signature);
    assert!(text.contains("key "), "{text}");
    assert!(text.contains(&hash), "{text}");
    let key = text
        .lines()
        .find_map(|line| line.strip_prefix("key "))
        .expect("key line")
        .to_string();

    // The same key on the explicit path verifies.
    let pinned = run(&[
        "store", "get", &hash, "--root", store_arg, "--verify", "--key", &key,
    ]);
    assert!(pinned.status.success(), "{}", stderr(&pinned));
    assert!(
        !stderr(&pinned).contains("signer NOT pinned"),
        "pinned --verify must not warn about an unpinned signer: {}",
        stderr(&pinned)
    );

    // An unsigned object is refused on the authenticity path and reports the
    // signature class.
    let plain_path = dir.join("plain.ainf");
    write(&plain_path, &image(71));
    let plain = run(&[
        "store",
        "put",
        plain_path.to_str().expect("plain path"),
        "--root",
        store_arg,
    ]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let plain_hash = stdout(&plain).trim().to_string();
    let refused = run(&["store", "get", &plain_hash, "--root", store_arg, "--verify"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("infinity/signature"),
        "{}",
        stderr(&refused)
    );

    // A different key does not verify the first object.
    let other_path = dir.join("other.ainf");
    write(&other_path, &image(72));
    let other = run(&[
        "store",
        "put",
        other_path.to_str().expect("other path"),
        "--root",
        store_arg,
        "--sign",
        &"02".repeat(32),
        "--i-accept-argv-key-leak",
    ]);
    assert!(other.status.success(), "{}", stderr(&other));
    let other_hash = stdout(&other).trim().to_string();
    let other_signature = run(&["store", "signature", &other_hash, "--root", store_arg]);
    let other_key = stdout(&other_signature)
        .lines()
        .find_map(|line| line.strip_prefix("key "))
        .expect("other key")
        .to_string();
    assert_ne!(key, other_key);
    let wrong = run(&[
        "store", "get", &hash, "--root", store_arg, "--verify", "--key", &other_key,
    ]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stderr(&wrong).contains("another key"), "{}", stderr(&wrong));

    // --key without --verify is a usage error.
    let usage = run(&["store", "get", &hash, "--root", store_arg, "--key", &key]);
    assert_eq!(usage.status.code(), Some(2));

    // A tampered envelope is refused rather than accepted.
    let sig_path = store.join(format!("{hash}.sig"));
    let mut envelope = fs::read(&sig_path).expect("read envelope");
    envelope[40] ^= 0x01;
    fs::write(&sig_path, &envelope).expect("tamper envelope");
    let tampered = run(&["store", "get", &hash, "--root", store_arg, "--verify"]);
    assert_eq!(tampered.status.code(), Some(1));
    assert!(
        stderr(&tampered).contains("infinity/signature"),
        "{}",
        stderr(&tampered)
    );
}

/// R2-INF-CLI-02-F3: the three exit states of `store get --verify` are
/// pinned to the exit code, not just to stderr text -- a gate checking
/// only `$?` must be able to tell them apart:
///   pinned verification -> 0, image on stdout, no unpinned note;
///   unpinned verification -> 3, image on stdout, note on stderr;
///   failed verification -> 1, `infinity/signature` on stderr.
#[test]
fn store_verify_exit_codes_distinguish_pinned_unpinned_and_failed() {
    let dir = sandbox("store-verify-exit-codes");
    let image_path = dir.join("image.ainf");
    let bytes = image(73);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path");
    let seed = "01".repeat(32);

    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
        "--sign",
        &seed,
        "--i-accept-argv-key-leak",
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);

    // The signer the envelope was made with, for the pinned leg.
    let signature = run(&["store", "signature", &hash, "--root", store_arg]);
    assert!(signature.status.success(), "{}", stderr(&signature));
    let key = stdout(&signature)
        .lines()
        .find_map(|line| line.strip_prefix("key "))
        .expect("key line")
        .to_string();

    // (a) Pinned verification: exit 0, image on stdout, no unpinned note.
    let pinned = run(&[
        "store", "get", &hash, "--root", store_arg, "--verify", "--key", &key,
    ]);
    assert_eq!(pinned.status.code(), Some(0), "{}", stderr(&pinned));
    assert_eq!(pinned.stdout.as_slice(), bytes.as_slice());
    assert!(
        !stderr(&pinned).contains("signer NOT pinned"),
        "pinned --verify must not warn about an unpinned signer: {}",
        stderr(&pinned)
    );

    // (b) Unpinned verification: exit 3 (not 0), image still delivered,
    // note present on stderr.
    let unpinned = run(&["store", "get", &hash, "--root", store_arg, "--verify"]);
    assert_eq!(unpinned.status.code(), Some(3), "{}", stderr(&unpinned));
    assert_eq!(unpinned.stdout.as_slice(), bytes.as_slice());
    assert!(
        stderr(&unpinned).contains("signer NOT pinned"),
        "unpinned --verify must warn the signer is not pinned: {}",
        stderr(&unpinned)
    );

    // (c) Failed verification: an unsigned object under --verify exits 1
    // with `infinity/signature` (the pre-existing failure code, unchanged).
    let plain_path = dir.join("plain.ainf");
    write(&plain_path, &image(74));
    let plain = run(&[
        "store",
        "put",
        plain_path.to_str().expect("plain path"),
        "--root",
        store_arg,
    ]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let plain_hash = stdout(&plain).trim().to_string();
    let failed = run(&["store", "get", &plain_hash, "--root", store_arg, "--verify"]);
    assert_eq!(failed.status.code(), Some(1), "{}", stderr(&failed));
    assert!(
        stderr(&failed).contains("infinity/signature"),
        "{}",
        stderr(&failed)
    );

    // And a foreign key fails the same way: exit 1, not 0 or 3.
    let other_path = dir.join("other.ainf");
    write(&other_path, &image(75));
    let other = run(&[
        "store",
        "put",
        other_path.to_str().expect("other path"),
        "--root",
        store_arg,
        "--sign",
        &"02".repeat(32),
        "--i-accept-argv-key-leak",
    ]);
    assert!(other.status.success(), "{}", stderr(&other));
    let other_hash = stdout(&other).trim().to_string();
    let other_signature = run(&["store", "signature", &other_hash, "--root", store_arg]);
    let other_key = stdout(&other_signature)
        .lines()
        .find_map(|line| line.strip_prefix("key "))
        .expect("other key")
        .to_string();
    assert_ne!(key, other_key);
    let wrong = run(&[
        "store", "get", &hash, "--root", store_arg, "--verify", "--key", &other_key,
    ]);
    assert_eq!(wrong.status.code(), Some(1), "{}", stderr(&wrong));
}

#[test]
fn dict_train_refuses_a_size_whose_bound_would_wrap() {
    let dir = sandbox("dict-overflow");
    let mut samples = Vec::new();
    for seed in 0..2 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    // 4 * this value is zero modulo 2^64, so an unchecked multiply lets the
    // corpus guard pass and hands zstd an impossible allocation.
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dir.join("overflow.dict").to_string_lossy().into_owned(),
        "--size".to_string(),
        "4611686018427387904".to_string(),
    ];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("usage:"), "{}", stderr(&output));
}

#[test]
fn dict_apply_refuses_an_impossible_level_and_ceiling() {
    let dir = sandbox("dict-flags");
    let input = dir.join("input.bin");
    write(&input, b"payload bytes");
    let dictionary = dir.join("corpus.dict");
    write(&dictionary, &image(0));

    // 2^40 truncates to 0 as an i32; a silent truncation would accept it.
    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--level",
        "1099511627776",
        input.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("usage:"), "{}", stderr(&output));

    // A decode ceiling above the codec ceiling asks zstd for an allocation no
    // valid image could justify.
    let output = run(&[
        "dict",
        "apply",
        "--decompress",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--max-bytes",
        "18446744073709551615",
        input.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("usage:"), "{}", stderr(&output));
}

#[test]
fn an_input_above_the_ceiling_is_refused_before_it_is_read() {
    let dir = sandbox("input-ceiling");
    let huge = dir.join("huge.bin");
    // Sparse (NF-POLY05-01): the declared length must exceed the 1 GiB
    // ceiling, but the fixture must not cost 1 GiB of real disk.
    let file = fs::File::create(&huge).expect("create");
    extend_sparse(&file, &huge, (1u64 << 30) + 8192);
    drop(file);
    let dictionary = dir.join("corpus.dict");
    write(&dictionary, &image(0));

    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        huge.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("input ceiling"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn stream_reassembles_a_valid_stream() {
    let dir = sandbox("stream");
    let image = image(0);
    let module = decode(&image).expect("decode");
    let mut bytes = Vec::new();
    for frame in active_infinity::stream::encode_stream(&module, 4096).expect("stream") {
        bytes.extend_from_slice(&frame.to_bytes());
    }
    let path = dir.join("s.ains");
    write(&path, &bytes);

    let output = run(&["stream", path.to_str().expect("utf8")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("ok bytes="), "{}", stdout(&output));

    // A missing path is a usage error, not a panic or a silent success.
    let usage = run(&["stream"]);
    assert_eq!(usage.status.code(), Some(2), "{}", stderr(&usage));
}

#[test]
fn a_signing_seed_can_come_from_a_file() {
    let dir = sandbox("sign-file");
    let store = dir.join("store");
    let image_path = dir.join("image.ainf");
    write(&image_path, &image(0));
    let seed_path = dir.join("seed.txt");
    write(&seed_path, &"09".repeat(32).into_bytes());
    // The CLI refuses a seed file that group or other can read, and a file
    // created under a 022 umask is 0644 (audit AI-02).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).expect("mode");
    }

    // On Windows the CLI cannot verify a seed file's permissions, so
    // signing from a file needs the explicit --allow-insecure-seed flag
    // (INF-CLI-02). The refusal itself is covered by
    // `a_world_readable_seed_file_is_refused_on_windows`.
    let argv: Vec<&str> = vec![
        "store",
        "put",
        image_path.to_str().expect("utf8"),
        "--root",
        store.to_str().expect("utf8"),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
    ];
    // The extra flag exists only on Windows (INF-CLI-02): the `mut` is
    // needed there but unused on Linux, where `-D warnings` fails the
    // `Clippy (CLI lint)` CI job. Rebind as mutable on Windows only.
    #[cfg(windows)]
    let mut argv = argv;
    #[cfg(windows)]
    argv.push("--allow-insecure-seed");
    let put = run(&argv);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store.to_str().expect("utf8"),
        "--verify",
    ]);
    // R2-INF-CLI-02-F3: unpinned --verify exits 3, not 0.
    assert_eq!(get.status.code(), Some(3), "{}", stderr(&get));

    // Two seed sources at once are ambiguous.
    let both = run(&[
        "store",
        "put",
        image_path.to_str().expect("utf8"),
        "--root",
        store.to_str().expect("utf8"),
        "--sign",
        &"09".repeat(32),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
    ]);
    assert_eq!(both.status.code(), Some(2), "{}", stderr(&both));
}

#[test]
fn a_signed_object_is_flagged_when_verification_is_not_requested() {
    let dir = sandbox("signed-note");
    let store = dir.join("store");
    let image_path = dir.join("image.ainf");
    write(&image_path, &image(0));
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("utf8"),
        "--root",
        store.to_str().expect("utf8"),
        "--sign",
        &"09".repeat(32),
        "--i-accept-argv-key-leak",
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let plain = run(&[
        "store",
        "get",
        &hash,
        "--root",
        store.to_str().expect("utf8"),
    ]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    assert!(
        stderr(&plain).contains("pass --verify"),
        "the integrity-only path must point at --verify: {}",
        stderr(&plain)
    );
}

#[test]
fn strict_arguments_are_usage_errors() {
    let dir = sandbox("strict");
    let image_path = dir.join("image.ainf");
    write(&image_path, &image(0));
    let path = image_path.to_str().expect("utf8");

    for args in [
        vec!["validate", path, "extra"],
        vec!["hash", path, "extra"],
        vec!["validate", path, "--nope"],
        vec!["encode", path, "--name"],
        vec!["bench", "validate", path, "--iterations", "0"],
        vec!["bench", "validate", path, "--iterations", "999999999999"],
    ] {
        let reference: Vec<&str> = args.clone();
        let output = run(&reference);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn an_output_that_names_the_input_is_refused() {
    let dir = sandbox("same-path");
    let source = dir.join("source.active");
    write(&source, b"port = 8080\n");
    let output = run(&[
        "encode",
        source.to_str().expect("utf8"),
        "--output",
        source.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

#[test]
fn conformance_uses_the_manifest_directory_as_its_base() {
    let dir = sandbox("conformance-base");
    write(&dir.join("case.ainf"), &image(0));
    let manifest = dir.join("manifest.json");
    write(
        &manifest,
        br#"{"format":"active-conformance/1","version":"test","cases":[{"name":"case","kind":"valid","path":"case.ainf","content_hash":""}]}"#,
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    // The case fails on the deliberately empty hash, but it is *found*: the
    // base is the manifest's own directory.
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let scorecard: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("scorecard");
    let detail = scorecard["cases"][0]["detail"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !detail.contains("cannot read") && !detail.contains("No such file"),
        "the case was not found: {detail}"
    );
}

#[test]
fn a_conformance_case_cannot_escape_the_manifest_directory() {
    let dir = sandbox("conformance-escape");
    let manifest = dir.join("manifest.json");
    write(
        &manifest,
        br#"{"format":"active-conformance/1","version":"test","cases":[{"name":"escape","kind":"valid","path":"../../etc/passwd"}]}"#,
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("escapes the manifest directory"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_man_page_matches_the_command_surface() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let man = fs::read_to_string(root.join("docs/man/active-infinity-cli.1")).expect("man page");
    for command in [
        "encode",
        "decode",
        "validate",
        "hash",
        "stream",
        "store",
        "dict",
        "proof",
        "bench",
        "conformance",
        "doctor",
        "help",
    ] {
        assert!(man.contains(command), "the man page omits {command}");
    }
    assert!(
        man.contains(env!("CARGO_PKG_VERSION")),
        "the man page must carry the CLI version {}",
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        man.contains("--verify"),
        "the man page must document --verify"
    );
    assert!(
        man.contains("--sign-file"),
        "the man page must document --sign-file"
    );
}

#[test]
fn dict_apply_accepts_a_negative_level_and_refuses_one_below_the_range() {
    let dir = sandbox("dict-negative-level");
    let input = dir.join("input.bin");
    write(&input, b"payload bytes that compress at a negative level");
    let dictionary = dir.join("corpus.dict");
    write(&dictionary, &image(0));
    let output_path = dir.join("out.zst");

    // zstd's fast levels are negative; parsing the flag as an unsigned number
    // made half the advertised range unreachable from the CLI.
    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--level",
        "-1",
        "--output",
        output_path.to_str().expect("utf8"),
        input.to_str().expect("utf8"),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let compressed = fs::read(&output_path).expect("read output");
    assert!(!compressed.is_empty());

    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--level",
        "-1000000",
        input.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--level must be between"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dict_train_refuses_samples_over_the_input_ceiling_before_reading_them() {
    let dir = sandbox("dict-sample-total");
    let mut samples = Vec::new();
    // Sparse files (NF-POLY05-01): the declared length is over the ceiling
    // while the disk cost is holes, not clusters — on Windows only because
    // the file is marked sparse first; a plain `set_len` would allocate
    // real zero-filled clusters. A per-file read would commit 600 MiB each.
    for seed in 0..2 {
        let path = dir.join(format!("sparse-{seed}.ainf"));
        let file = fs::File::create(&path).expect("create");
        extend_sparse(&file, &path, 600u64 << 20);
        drop(file);
        samples.push(path.to_string_lossy().into_owned());
    }
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dir.join("over.dict").to_string_lossy().into_owned(),
    ];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("input ceiling"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dict_train_refuses_a_size_above_the_dictionary_ceiling() {
    // INF-COMPRESS-02: one byte past the 112,640-byte dictionary cap is
    // refused with the cap named. The corpus guard would also refuse this
    // size against such small samples, but the cap check runs first, so the
    // asserted message proves it is the cap that fired.
    let dir = sandbox("dict-size-cap");
    let mut samples = Vec::new();
    for seed in 0..12 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dir.join("capped.dict").to_string_lossy().into_owned(),
        "--size".to_string(),
        "112641".to_string(),
    ];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("capped at 112640"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dict_train_refuses_samples_above_the_training_sample_ceiling() {
    // INF-COMPRESS-02: two sparse 6 MiB samples total 12,582,912 bytes,
    // above the 11,264,000-byte training-sample cap (100x the dictionary
    // cap), and the refusal happens before any byte is read — the disk
    // cost here is holes, not clusters, exactly as in the input-ceiling
    // test above.
    let dir = sandbox("dict-sample-cap");
    let mut samples = Vec::new();
    for seed in 0..2 {
        let path = dir.join(format!("sparse-{seed}.ainf"));
        let file = fs::File::create(&path).expect("create");
        extend_sparse(&file, &path, 6u64 << 20);
        drop(file);
        samples.push(path.to_string_lossy().into_owned());
    }
    let mut args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dir.join("over.dict").to_string_lossy().into_owned(),
    ];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("11264000"), "{}", stderr(&output));
}

#[test]
fn dict_apply_refuses_a_flag_that_the_mode_cannot_use() {
    let dir = sandbox("dict-mode-flags");
    let input = dir.join("input.bin");
    write(&input, b"payload bytes");
    let dictionary = dir.join("corpus.dict");
    write(&dictionary, &image(0));
    let dictionary = dictionary.to_str().expect("utf8");
    let input = input.to_str().expect("utf8");

    // A level on a decode is accepted nowhere; a ceiling on a compress is
    // accepted nowhere either. Both used to be ignored silently.
    let output = run(&[
        "dict",
        "apply",
        "--decompress",
        "--dictionary",
        dictionary,
        "--level",
        "3",
        input,
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--level applies to compression only"),
        "{}",
        stderr(&output)
    );

    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary,
        "--max-bytes",
        "1024",
        input,
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--max-bytes applies to --decompress only"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn dict_apply_refuses_output_equal_to_the_dictionary() {
    let dir = sandbox("dict-output-clash");
    let input = dir.join("input.bin");
    write(&input, b"payload bytes");
    let dictionary = dir.join("corpus.dict");
    write(&dictionary, &image(0));
    let before = fs::read(&dictionary).expect("read dictionary");

    // Overwriting the dictionary would silently replace it with data output;
    // every later run would compress under a "dictionary" that is not one.
    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        "--output",
        dictionary.to_str().expect("utf8"),
        input.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("usage:"), "{}", stderr(&output));
    assert_eq!(fs::read(&dictionary).expect("read dictionary"), before);
}

#[test]
fn dict_train_needs_an_output_path() {
    let dir = sandbox("dict-no-output");
    let mut samples = Vec::new();
    for seed in 0..2 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    let mut args = vec!["dict".to_string(), "train".to_string()];
    args.extend(samples);
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&reference);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("needs --output"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty(), "no dictionary on stdout");
}

#[test]
fn dict_apply_refuses_an_empty_dictionary() {
    let dir = sandbox("dict-empty");
    let input = dir.join("input.bin");
    write(&input, b"payload bytes");
    let dictionary = dir.join("empty.dict");
    write(&dictionary, b"");

    // An empty dictionary is not a dictionary; zstd would silently compress
    // without one while the command claims otherwise.
    let output = run(&[
        "dict",
        "apply",
        "--dictionary",
        dictionary.to_str().expect("utf8"),
        input.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("must not be empty"),
        "{}",
        stderr(&output)
    );
}

/// A set-but-empty `--key` is a variable that did not expand; treating it as
/// absent would drop the pinned signer and accept any self-consistent envelope.
#[test]
fn store_get_refuses_an_empty_key_and_root() {
    let dir = sandbox("store-empty-flags");
    let path = dir.join("image.ainf");
    write(&path, &image(4));
    let root = dir.join("store");
    let put = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();

    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        root.to_str().expect("utf8"),
        "--verify",
        "--key",
        "",
    ]);
    assert_eq!(get.status.code(), Some(2), "{}", stderr(&get));
    assert!(stderr(&get).contains("usage:"), "{}", stderr(&get));

    let get = run(&[
        "store",
        "get",
        &hash,
        "--root",
        root.to_str().expect("utf8"),
        "--key",
        "",
    ]);
    assert_eq!(get.status.code(), Some(2), "{}", stderr(&get));

    let get = run(&["store", "get", &hash, "--root", ""]);
    assert_eq!(get.status.code(), Some(2), "{}", stderr(&get));
}

/// A usage error must not create a store directory: `.active-store` in a repo
/// root can be committed later.
#[test]
fn a_usage_error_does_not_create_the_store() {
    let dir = sandbox("store-not-created");
    let root = dir.join("never");
    let output = run(&["store", "bogus", "--root", root.to_str().expect("utf8")]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        !root.exists(),
        "the store root was created by a usage error"
    );
}

/// An empty `--schema` would silently disable schema validation.
#[test]
fn proof_refuses_an_empty_schema() {
    let dir = sandbox("proof-empty-schema");
    let image = dir.join("image.ainf");
    write(&image, &image_bytes_for_proof());
    let proof = dir.join("proof.json");
    let issued = run(&[
        "proof",
        "issue",
        image.to_str().expect("utf8"),
        "--schema",
        "",
        "--output",
        proof.to_str().expect("utf8"),
    ]);
    assert_eq!(issued.status.code(), Some(2), "{}", stderr(&issued));
    assert!(stderr(&issued).contains("--schema"), "{}", stderr(&issued));
}

/// An empty `--name` is not a request for the default name.
#[test]
fn encode_refuses_an_empty_name() {
    let dir = sandbox("encode-empty-name");
    let source = dir.join("input.active");
    write(&source, b"port = 8080\n");
    let output = run(&[
        "encode",
        source.to_str().expect("utf8"),
        "--name",
        "",
        "--output",
        dir.join("out.ainf").to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

/// `Path::push` replaces the base for a rooted or prefixed path, so containment
/// must be proved on the canonical result, not on the spelling.
#[test]
fn a_conformance_case_outside_the_base_is_refused() {
    let dir = sandbox("conformance-escape");
    let manifest = dir.join("manifest.json");
    // A rooted path without a prefix is not `is_absolute` on Windows.
    let escape = if cfg!(windows) {
        "\\Windows\\win.ini"
    } else {
        "/etc/passwd"
    };
    write(
        &manifest,
        format!(
            "{{\"format\":\"active-conformance/1\",\"version\":\"test\",\"cases\":[{{\"kind\":\"valid\",\"name\":\"escape\",\"path\":\"{}\",\"expected_code\":\"\",\"sha256\":\"\",\"size\":0}}]}}",
            escape.replace('\\', "\\\\")
        )
        .as_bytes(),
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let scorecard = stdout(&output);
    assert!(
        scorecard.contains("escapes the manifest directory"),
        "{scorecard}"
    );
}

/// A megabyte manifest can name millions of cases; the run is bounded.
#[test]
fn a_conformance_manifest_over_the_case_cap_is_refused() {
    let dir = sandbox("conformance-cases");
    let manifest = dir.join("manifest.json");
    let cases: Vec<String> = (0..4097)
        .map(|index| {
            format!(
                "{{\"kind\":\"valid\",\"name\":\"c{index}\",\"path\":\"c{index}.ainf\",\"expected_code\":\"\",\"sha256\":\"\",\"size\":0}}"
            )
        })
        .collect();
    write(
        &manifest,
        format!(
            "{{\"format\":\"active-conformance/1\",\"version\":\"test\",\"cases\":[{}]}}",
            cases.join(",")
        )
        .as_bytes(),
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("at most"), "{}", stderr(&output));
}

/// A bench invocation is bounded by the bytes it processes.
#[test]
fn bench_refuses_more_work_than_the_budget() {
    let dir = sandbox("bench-budget");
    let input = dir.join("input.bin");
    // A 1 MiB image: the iteration count stays under the iteration cap while
    // the product clears the 8 GiB work budget.
    let source = format!("name = \"{}\"\n", "x".repeat(1 << 20));
    let module = from_active_source(&source, "bench.active").expect("parse");
    let bytes = encode(&module).expect("encode");
    write(&input, &bytes);
    let bytes = bytes.len() as u64;
    // Pick an iteration count whose product clears 8 GiB.
    let iterations = (8u64 << 30) / bytes + 2;
    let output = run(&[
        "bench",
        "validate",
        input.to_str().expect("utf8"),
        "--iterations",
        &iterations.to_string(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("exceed"), "{}", stderr(&output));
}

/// The base is a second root: an absolute base would discard the manifest's
/// own directory.
#[test]
fn a_conformance_manifest_with_an_absolute_base_is_refused() {
    let dir = sandbox("conformance-abs-base");
    let manifest = dir.join("manifest.json");
    let base = if cfg!(windows) {
        "C:\\\\Windows"
    } else {
        "/etc"
    };
    write(
        &manifest,
        format!(
            "{{\"format\":\"active-conformance/1\",\"version\":\"t\",\"base\":\"{}\",\"cases\":[{{\"name\":\"x\",\"kind\":\"invalid\",\"path\":\"passwd\"}}]}}",
            base.replace('\\', "\\\\")
        )
        .as_bytes(),
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("base"), "{}", stderr(&output));
}

/// An emptied case list must not pass a release gate having verified nothing.
#[test]
fn a_conformance_manifest_with_no_cases_is_refused() {
    let dir = sandbox("conformance-empty");
    let manifest = dir.join("manifest.json");
    write(
        &manifest,
        br#"{"format":"active-conformance/1","version":"t","cases":[]}"#,
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("no cases"), "{}", stderr(&output));
}

/// Every case is pinned by size and sha256: a substituted vector that still
/// yields the declared error code must fail.
#[test]
fn a_conformance_case_must_match_its_pin() {
    let dir = sandbox("conformance-pin");
    write(&dir.join("case.ainf"), b"not the pinned bytes");
    let manifest = dir.join("manifest.json");
    write(
        &manifest,
        br#"{"format":"active-conformance/1","version":"t","cases":[{"name":"pin","kind":"invalid","path":"case.ainf","expected_code":"infinity/magic","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":20}]}"#,
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let scorecard = stdout(&output);
    assert!(scorecard.contains("declared sha256"), "{scorecard}");
    assert!(
        !scorecard.contains(dir.to_str().expect("utf8")),
        "the scorecard leaked the runner's path: {scorecard}"
    );
}

/// A bad seed and an empty sign-file path are usage errors and must not create
/// the store directory.
#[test]
fn store_put_validates_the_seed_before_opening_the_store() {
    let dir = sandbox("store-seed-order");
    let path = dir.join("image.ainf");
    write(&path, &image(6));
    let root = dir.join("never");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign",
        "zz",
        "--i-accept-argv-key-leak",
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(!root.exists(), "a bad seed created the store root");

    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign-file",
        "",
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(!root.exists(), "an empty sign-file created the store root");
}

/// CAND-R2-INF-CLI02-R1-F5-R1-F1: a set-but-non-Unicode
/// `ACTIVE_INFINITY_SIGN_SEED` is a usage error, not "unset".
/// `std::env::var` returns `VarError::NotUnicode` for a value that is not
/// valid UTF-8 (Unix) / valid Unicode (Windows); the old wildcard `Err(_)`
/// treated it exactly like "not set", so `store put` exited 0 and stored
/// an unsigned object. The fix matches `NotPresent` and `NotUnicode`
/// separately in `signing_seed`, which runs before the image is read or
/// the store is opened -- so the refusal must exit 2 and the store root
/// must not be created. The bad value is 63 hex chars plus one
/// non-Unicode unit: a seed that would be a valid 64-hex seed if it were
/// Unicode.
#[test]
fn a_non_unicode_sign_seed_env_is_refused_before_opening_the_store() {
    let dir = sandbox("store-non-unicode-seed");
    let path = dir.join("image.ainf");
    write(&path, &image(6));
    let root = dir.join("never");
    #[cfg(unix)]
    let bad_seed: OsString = {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = vec![b'0'; 63];
        bytes.push(0x80);
        OsString::from_vec(bytes)
    };
    #[cfg(windows)]
    let bad_seed: OsString = {
        use std::os::windows::ffi::OsStringExt;
        let mut wide: Vec<u16> = vec![0x0030; 63];
        wide.push(0xD800);
        OsString::from_wide(&wide)
    };
    let output = cli()
        .args([
            "store",
            "put",
            path.to_str().expect("utf8"),
            "--root",
            root.to_str().expect("utf8"),
        ])
        .env("ACTIVE_INFINITY_SIGN_SEED", &bad_seed)
        .output()
        .expect("spawn cli");
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("is set but is not valid Unicode"),
        "the refusal must name the non-Unicode value, got: {}",
        stderr(&output)
    );
    assert!(!root.exists(), "a non-Unicode seed created the store root");
}

/// CAND-R2-INF-CLI02-R1-F5-R1-F1 (positive leg): a valid Unicode seed in
/// `ACTIVE_INFINITY_SIGN_SEED` signs, and `store signature` proves it.
/// The env legs added by the F5 fix only assert "object stored", which an
/// unsigned put also satisfies; this test asserts `store signature <hash>`
/// exits 0 and prints the signer key, so a silent unsigned store cannot
/// pass it.
#[test]
fn a_valid_env_seed_signs_and_store_signature_exits_zero() {
    let dir = sandbox("store-env-seed-signs");
    let path = dir.join("image.ainf");
    write(&path, &image(6));
    let root = dir.join("store");
    let root_arg = root.to_str().expect("utf8").to_string();
    let seed = "01".repeat(32);
    let put = run_env(
        &[
            "store",
            "put",
            path.to_str().expect("utf8"),
            "--root",
            root_arg.as_str(),
        ],
        &[("ACTIVE_INFINITY_SIGN_SEED", seed.as_str())],
    );
    assert_eq!(put.status.code(), Some(0), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    let signature = run(&["store", "signature", &hash, "--root", root_arg.as_str()]);
    assert!(
        signature.status.success(),
        "store signature must exit 0 for an env-signed object, got {}: {}",
        signature.status,
        stderr(&signature)
    );
    assert!(
        stdout(&signature).starts_with("key "),
        "store signature must print the signer key, got: {}",
        stdout(&signature)
    );
}

/// CAND-R2-INF-CLI02-R1-F5-R1-L2: an invalid env seed must not print a
/// note claiming a completed signature. The env-seed note in `signing_seed`
/// was emitted before `parse_seed`, so with
/// `ACTIVE_INFINITY_SIGN_SEED=zz` the command exited 2 while stderr said
/// it signed. The fix emits the note only after the seed parses. The test
/// asserts exit 2, the 64-hex usage error, and that stderr contains no
/// completed-signature claim -- neither the env note nor any other
/// "signed with" text -- and that no store root is created.
#[test]
fn an_invalid_env_seed_exits_two_without_claiming_a_signature() {
    let dir = sandbox("store-invalid-env-seed-note");
    let path = dir.join("image.ainf");
    write(&path, &image(6));
    let root = dir.join("never");
    let output = run_env(
        &[
            "store",
            "put",
            path.to_str().expect("utf8"),
            "--root",
            root.to_str().expect("utf8"),
        ],
        &[("ACTIVE_INFINITY_SIGN_SEED", "zz")],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("signing seed must be 64 hex characters"),
        "the failure must be the seed-parse usage error, got: {}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("signed with"),
        "stderr must not claim a completed signature, got: {}",
        stderr(&output)
    );
    assert!(!root.exists(), "an invalid env seed created the store root");
}

/// A seed on argv is refused unless the leak is acknowledged, and the refusal
/// happens before the store exists (audit AI-02).
#[test]
fn a_seed_on_argv_needs_the_leak_acknowledgement() {
    let dir = sandbox("argv-seed-gate");
    let path = dir.join("image.ainf");
    write(&path, &image(9));
    let root = dir.join("never");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign",
        &"01".repeat(32),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--sign-file"),
        "the refusal must point at --sign-file: {}",
        stderr(&output)
    );
    assert!(!root.exists(), "the refusal created the store root");
}

/// A signing seed file readable by other users is refused (audit AI-02).
#[cfg(unix)]
#[test]
fn a_world_readable_seed_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = sandbox("seed-mode");
    let path = dir.join("image.ainf");
    write(&path, &image(10));
    let seed_path = dir.join("seed.txt");
    write(&seed_path, &("02".repeat(32).into_bytes()));
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644)).expect("mode");
    let root = dir.join("store");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("readable"), "{}", stderr(&output));
    assert!(!root.exists(), "the refusal created the store root");

    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).expect("mode");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
}

/// A signing seed file readable by other users is refused on Windows too
/// (INF-CLI-02 / XPL-INF-04). The Unix mode check has no Windows
/// equivalent — Rust's std exposes no ACL API and this codebase forbids
/// unsafe code — so the CLI refuses `--sign-file` unless
/// `--allow-insecure-seed` is passed.
#[cfg(windows)]
#[test]
fn a_world_readable_seed_file_is_refused_on_windows() {
    let dir = sandbox("seed-acl");
    let path = dir.join("image.ainf");
    write(&path, &image(10));
    let seed_path = dir.join("seed.txt");
    write(&seed_path, &("02".repeat(32).into_bytes()));
    grant_everyone_read(&seed_path);
    let root = dir.join("store");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("readable"), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--allow-insecure-seed"),
        "the refusal must name the escape hatch: {}",
        stderr(&output)
    );
    assert!(!root.exists(), "the refusal created the store root");
}

/// `--allow-insecure-seed` is the explicit escape hatch: a world-readable
/// seed file signs when the caller accepts the exposure (INF-CLI-02).
#[test]
fn an_insecure_seed_flag_allows_a_world_readable_seed() {
    let dir = sandbox("seed-flag");
    let path = dir.join("image.ainf");
    write(&path, &image(11));
    let seed_path = dir.join("seed.txt");
    write(&seed_path, &("03".repeat(32).into_bytes()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644)).expect("mode");
    }
    #[cfg(windows)]
    grant_everyone_read(&seed_path);
    let root = dir.join("store");
    let output = run(&[
        "store",
        "put",
        path.to_str().expect("utf8"),
        "--root",
        root.to_str().expect("utf8"),
        "--sign-file",
        seed_path.to_str().expect("utf8"),
        "--allow-insecure-seed",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("allow-insecure-seed"),
        "the escape hatch must be announced on stderr: {}",
        stderr(&output)
    );
}

/// A hash is hex only: `from_str_radix` accepts a leading `+`.
#[test]
fn a_hash_with_a_sign_is_refused() {
    let dir = sandbox("hash-sign");
    let root = dir.join("store");
    let mut hash = "+0".repeat(32);
    hash.truncate(64);
    let output = run(&[
        "store",
        "get",
        &hash,
        "--root",
        root.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

/// A manifest with another format string is not a conformance pack.
#[test]
fn a_conformance_manifest_with_another_format_is_refused() {
    let dir = sandbox("conformance-format");
    let manifest = dir.join("manifest.json");
    write(
        &manifest,
        br#"{"format":"not-conformance","version":"t","cases":[{"name":"x","kind":"valid","path":"x.ainf"}]}"#,
    );
    let output = run(&[
        "conformance",
        "run",
        "--manifest",
        manifest.to_str().expect("utf8"),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

/// NF-POLY05-01: a sandbox deletes itself when the test ends, and two
/// sandboxes with the same name never share a path.
#[test]
fn sandbox_deletes_its_directory_and_names_are_unique() {
    let first_path;
    let second_path;
    {
        let first = sandbox("regression-guard");
        let second = sandbox("regression-guard");
        assert_ne!(
            first.path(),
            second.path(),
            "two live sandboxes with the same name must not share a path"
        );
        assert!(first.path().exists());
        assert!(second.path().exists());
        first_path = first.path().to_path_buf();
        second_path = second.path().to_path_buf();
        write(&first.join("scratch.txt"), b"scratch");
        assert!(first.join("scratch.txt").exists());
        // Both guards drop at the end of this block.
    }
    assert!(
        !first_path.exists(),
        "a dropped sandbox must delete its directory"
    );
    assert!(
        !second_path.exists(),
        "a dropped sandbox must delete its directory"
    );
}

/// NF-POLY05-01: a ceiling fixture is sparse on Windows — its declared
/// length exceeds the ceiling while its disk cost is ~nothing. (On Unix
/// `set_len` already creates holes, so there is no flag to check; the
/// `fsutil` query below is Windows-only.)
#[test]
#[cfg(windows)]
fn ceiling_fixture_is_sparse_and_still_over_the_ceiling() {
    let dir = sandbox("regression-sparse");
    let huge = dir.join("huge.bin");
    let file = fs::File::create(&huge).expect("create");
    extend_sparse(&file, &huge, (1u64 << 30) + 8192);
    drop(file);
    assert_eq!(
        fs::metadata(&huge).expect("metadata").len(),
        (1u64 << 30) + 8192,
        "the ceiling check reads the declared length, which must stay over the ceiling"
    );
    let flag = Command::new("fsutil")
        .arg("sparse")
        .arg("queryflag")
        .arg(&huge)
        .output()
        .expect("spawn fsutil");
    let flag = String::from_utf8_lossy(&flag.stdout);
    assert!(
        flag.contains("set as sparse"),
        "the fixture must be marked sparse on Windows, got: {flag}"
    );
}

/// R2-INF-CLI-04: a consumer that closes the pipe early (`decode x | head -c 20`)
/// must exit 0 with no panic on stderr. Before the fix `println!` panicked
/// (exit 101, `failed printing to stdout: Broken pipe`). The decode output
/// here is ~329 KiB, far over the 64 KiB pipe buffer, so the close always
/// lands mid-write: this test is deterministic, not a race.
#[test]
fn closed_stdout_decode_exits_zero_without_panic() {
    let dir = sandbox("closed-stdout-decode");
    let mut source = String::new();
    for i in 0..3000 {
        source.push_str(&format!(
            "[item{i}]\nname = \"service{i}\"\nhost = \"node{i}.internal\"\nport = {}\nratio = {}%\n",
            8000 + (i % 1000),
            i % 97
        ));
    }
    let module = from_active_source(&source, "big.active").expect("parse");
    let bytes = encode(&module).expect("encode");
    assert!(bytes.len() > 1_000_000, "fixture must stay big");
    let path = dir.join("big.ainf");
    write(&path, &bytes);
    let mut child = cli()
        .args(["decode", path.to_str().expect("utf8 path")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cli");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut head = [0u8; 20];
    stdout.read_exact(&mut head).expect("read head");
    drop(stdout);
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "decode with closed stdout must exit 0, got {} (stderr: {})",
        output.status,
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        !err.contains("panicked"),
        "stderr must not contain a panic: {err}"
    );
    assert!(
        !err.contains("Broken pipe"),
        "stderr must not mention Broken pipe: {err}"
    );
}

/// R2-INF-CLI-04, binary-stdout leg: `encode` with no `--output` writes the
/// image bytes to stdout through `write_output`, which mapped a closed pipe
/// to exit 1 (`error: ... Broken pipe`) instead of a quiet exit 0. Same
/// shape as the decode test: the image is ~1.1 MiB, so the close always
/// lands mid-write.
#[test]
fn closed_stdout_encode_binary_exits_zero_without_panic() {
    let dir = sandbox("closed-stdout-encode");
    let mut source = String::new();
    for i in 0..3000 {
        source.push_str(&format!(
            "[item{i}]\nname = \"service{i}\"\nhost = \"node{i}.internal\"\nport = {}\nratio = {}%\n",
            8000 + (i % 1000),
            i % 97
        ));
    }
    let path = dir.join("big.active");
    write(&path, source.as_bytes());
    let mut child = cli()
        .args(["encode", path.to_str().expect("utf8 path")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cli");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut head = [0u8; 20];
    stdout.read_exact(&mut head).expect("read head");
    drop(stdout);
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "encode with closed stdout must exit 0, got {} (stderr: {})",
        output.status,
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        !err.contains("panicked"),
        "stderr must not contain a panic: {err}"
    );
    assert!(
        !err.contains("Broken pipe"),
        "stderr must not mention Broken pipe: {err}"
    );
}

/// R2-INF-CLI-04, small-output leg: `validate | true` panicked the same way
/// (exit 101) when the reader closed before the one-line write. A small
/// write is a race -- it can land before the close -- so this repeats the
/// spawn up to 25 times and fails on ANY panic or non-zero exit: on fixed
/// code every attempt exits 0 (write lands, or EPIPE is swallowed); on
/// broken code the attempts that hit EPIPE exit 101, and the probe showed
/// that outcome is the common one, not a rarity.
#[test]
fn closed_stdout_validate_exits_zero_without_panic() {
    let dir = sandbox("closed-stdout-validate");
    let path = dir.join("canon.ainf");
    write(&path, &image(0));
    for _ in 0..25 {
        let mut child = cli()
            .args(["validate", path.to_str().expect("utf8 path")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cli");
        drop(child.stdout.take().expect("piped stdout"));
        let output = child.wait_with_output().expect("wait");
        assert!(
            output.status.success(),
            "validate with closed stdout must exit 0, got {} (stderr: {})",
            output.status,
            stderr(&output)
        );
        let err = stderr(&output);
        assert!(
            !err.contains("panicked"),
            "stderr must not contain a panic: {err}"
        );
    }
}

/// R2-INF-CLI-04 rework 1 (CAND-R2-INF-CLI04-R1-F3): only EPIPE is a quiet
/// success -- any other stdout write error is still reported. `/dev/full`
/// fails every write with ENOSPC ("No space left on device"), so `validate`
/// must exit 1 with no panic. A fail-open `Err(_) => Ok(())` in `write_stdout`
/// (lib.rs:70) would exit 0 here and this test would catch it, while the
/// three EPIPE tests above would stay green under that edit -- this test is
/// the pin for the fail-closed half of the helper.
///
/// Unix-only: `/dev/full` does not exist on Windows, and the test is
/// verified on a Linux leg (see the rework record), not on this host. The
/// device must be opened for *writing*: a read-only open would fail writes
/// with EBADF instead of ENOSPC and pin the wrong error -- for the ENOSPC
/// claim this test makes. That is not a ban on read-only handles: the
/// portable `read_only_stdout_exits_one_without_panic` test below hands the
/// child a read-only file on purpose, because there the property under test
/// is "any non-EPIPE error is reported", and on Windows ERROR_ACCESS_DENIED
/// is exactly such an error (R2-INF-CLI-04 rework 2, F2). On Unix the same
/// handle pins nothing -- std swallows EBADF on the stdout path -- so that
/// test is Windows-only; the `/dev/full` legs pin the property on Linux.
#[cfg(unix)]
#[test]
fn validate_to_full_stdout_exits_one_without_panic() {
    let dir = sandbox("validate-dev-full");
    let path = dir.join("canon.ainf");
    write(&path, &image(0));
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full for writing");
    let output = cli()
        .args(["validate", path.to_str().expect("utf8 path")])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn cli");
    assert_eq!(
        output.status.code(),
        Some(1),
        "validate to /dev/full must exit 1, got {} (stderr: {})",
        output.status,
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        !err.contains("panicked"),
        "stderr must not contain a panic: {err}"
    );
    assert!(
        err.contains("No space left on device"),
        "stderr must report the write error, got: {err}"
    );
}

/// R2-INF-CLI-04 rework 2 (CAND-R2-INF-CLI04-R2-F1): the sibling fail-closed
/// path in `write_output` is pinned the same way as `print_line`. `encode`
/// with no `--output` writes the image bytes to stdout through `write_output`
/// (via the shared `write_stdout` helper); `/dev/full` fails every write with
/// ENOSPC, so it must exit 1 with no panic. A fail-open `Err(_) => Ok(())`
/// in the shared helper would exit 0 here and this test would catch it, while
/// the three EPIPE tests above would stay green under that edit -- this test
/// is the pin for the fail-closed half of the binary-output path.
///
/// Unix-only: `/dev/full` does not exist on Windows, and the test is
/// verified on a Linux leg (see the rework record), not on this host. The
/// device must be opened for *writing*: a read-only open would fail writes
/// with EBADF instead of ENOSPC and pin the wrong error for the ENOSPC claim.
#[cfg(unix)]
#[test]
fn encode_to_full_stdout_exits_one_without_panic() {
    let dir = sandbox("encode-dev-full");
    let path = dir.join("small.active");
    let source =
        "[app]\nname = \"service-full\"\nhost = \"node-full.internal\"\nport = 8002\nratio = 7%\n";
    write(&path, source.as_bytes());
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full for writing");
    let output = cli()
        .args(["encode", path.to_str().expect("utf8 path")])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn cli");
    assert_eq!(
        output.status.code(),
        Some(1),
        "encode to /dev/full must exit 1, got {} (stderr: {})",
        output.status,
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        !err.contains("panicked"),
        "stderr must not contain a panic: {err}"
    );
    assert!(
        err.contains("No space left on device"),
        "stderr must report the write error, got: {err}"
    );
}

/// R2-INF-CLI-04 rework 2 (CAND-R2-INF-CLI04-R2-F2): the fail-closed pin
/// must exist off Linux too. On Windows a read-only file handed to the child
/// as stdout fails every write with ERROR_ACCESS_DENIED, so both `validate`
/// (the `print_line` path) and `encode` (the `write_output` path) must exit
/// 1 with no panic. This pins the property under test ("any non-EPIPE
/// stdout write error is reported") on Windows, where the error surfaces
/// (AGENTS.md: "Do not disable invariant tests" -- keep an equivalent gate
/// in CI; the `cli-windows` job runs this test).
///
/// Windows-only, deliberately -- NOT a portable leg, and the rework record
/// proves why the review's portable leg cannot exist: on Unix the same
/// read-only handle does NOT fail. Rust std swallows EBADF on the stdout
/// path (`io::stdout().lock().write_all(..).and_then(flush)` returns Ok
/// for a read-only fd 1, while a raw-fd write fails EBADF and `echo` to the
/// same fd fails EBADF), so the child exits 0 and no test through std
/// stdout can observe the error. The `/dev/full` legs above pin the same
/// property on Linux with ENOSPC, which std does report. See the rework
/// record for the probe transcripts (linux-probe-rust-stdout-2/4).
#[cfg(windows)]
#[test]
fn read_only_stdout_exits_one_without_panic() {
    let dir = sandbox("read-only-stdout");
    let path = dir.join("canon.ainf");
    write(&path, &image(0));
    let source_path = dir.join("small.active");
    let source =
        "[app]\nname = \"service-ro\"\nhost = \"node-ro.internal\"\nport = 8001\nratio = 5%\n";
    write(&source_path, source.as_bytes());
    let readable = dir.join("readable.txt");
    write(&readable, b"readable");
    for args in [
        ["validate", path.to_str().expect("utf8 path")],
        ["encode", source_path.to_str().expect("utf8 path")],
    ] {
        let stdout_file = std::fs::File::open(&readable).expect("open readable for reading");
        let output = cli()
            .args(args)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::piped())
            .output()
            .expect("spawn cli");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{} with a read-only stdout must exit 1, got {} (stderr: {})",
            args[0],
            output.status,
            stderr(&output)
        );
        let err = stderr(&output);
        assert!(
            !err.contains("panicked"),
            "stderr must not contain a panic: {err}"
        );
        assert!(
            err.contains("error:"),
            "stderr must report the write error, got: {err}"
        );
        // The os-error code proves the exit 1 comes from the read-only
        // stdout write itself, not from a setup failure (a parse error
        // would also exit 1 with an `error:` line, but never with
        // ERROR_ACCESS_DENIED).
        assert!(
            err.contains("(os error 5)"),
            "stderr must report ERROR_ACCESS_DENIED, got: {err}"
        );
    }
}

/// Shared fixture for the rework-1 stderr tests: one signed object (seed
/// `01` x 32) and one unsigned object in one store, mirroring
/// `store_verify_exit_codes_distinguish_pinned_unpinned_and_failed` (which
/// uses `image(73)` / `image(74)`). Returns the sandbox, the signed image
/// bytes, the signed hash, the signer key, and the unsigned hash.
fn verify_stderr_fixture() -> (Sandbox, Vec<u8>, String, String, String) {
    let dir = sandbox("verify-stderr");
    let image_path = dir.join("image.ainf");
    let bytes = image(73);
    write(&image_path, &bytes);
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path").to_string();
    let seed = "01".repeat(32);
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        &store_arg,
        "--sign",
        &seed,
        "--i-accept-argv-key-leak",
    ]);
    assert!(put.status.success(), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    let signature = run(&["store", "signature", &hash, "--root", &store_arg]);
    assert!(signature.status.success(), "{}", stderr(&signature));
    let key = stdout(&signature)
        .lines()
        .find_map(|line| line.strip_prefix("key "))
        .expect("key line")
        .to_string();
    let plain_path = dir.join("plain.ainf");
    write(&plain_path, &image(74));
    let plain = run(&[
        "store",
        "put",
        plain_path.to_str().expect("plain path"),
        "--root",
        &store_arg,
    ]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let plain_hash = stdout(&plain).trim().to_string();
    (dir, bytes, hash, key, plain_hash)
}

/// R2-INF-CLI-02-F3 rework 1 (CAND-R2-INF-CLI02-F3-R1-F1): the `store get`
/// notes must not panic on an unwritable stderr. Mirrors
/// `read_only_stdout_exits_one_without_panic`: the child gets a read-only
/// file as stderr, so every `eprintln!` in the path would panic (exit 101,
/// 0 bytes on stdout). Post-fix the notes are best-effort (`note_stderr`):
/// unpinned -> 3 + image on stdout, pinned -> 0, plain `store get` of a
/// signed object -> 0, failed verification -> 1 with empty stdout (the
/// `main.rs` error line is swallowed, not panicked). The exit codes ARE the
/// no-panic pin: a panic exits 101, and stderr cannot be read back (it is
/// the read-only file, not a pipe). The unchanged `readable.txt` content
/// proves the handle really rejected the writes -- without it, a writable
/// handle would let the test pass pre-fix too.
///
/// Windows-only: on Unix, std swallows EBADF on the stderr path (probed in
/// the rework record: a read-only fd 2 gives the correct codes pre-fix), so
/// only /dev/full (ENOSPC) can pin the property there -- see the Unix test
/// below.
#[cfg(windows)]
#[test]
fn read_only_stderr_keeps_verify_exit_codes_without_panic() {
    let (dir, bytes, hash, key, plain_hash) = verify_stderr_fixture();
    let store_arg = dir.join("store").to_str().expect("store path").to_string();
    let readable = dir.join("readable.txt");
    write(&readable, b"readable");
    // (a) Unpinned verification: exit 3 (not 101), image still delivered.
    let ro = std::fs::File::open(&readable).expect("open readable for reading");
    let unpinned = cli()
        .args([
            "store",
            "get",
            hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro))
        .output()
        .expect("spawn cli");
    assert_eq!(
        unpinned.status.code(),
        Some(3),
        "unpinned --verify with a read-only stderr must exit 3, got {}",
        unpinned.status
    );
    assert_eq!(unpinned.stdout.as_slice(), bytes.as_slice());
    // (b) Pinned verification: exit 0, image on stdout (no note is printed).
    let ro = std::fs::File::open(&readable).expect("open readable for reading");
    let pinned = cli()
        .args([
            "store",
            "get",
            hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
            "--key",
            key.as_str(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro))
        .output()
        .expect("spawn cli");
    assert_eq!(
        pinned.status.code(),
        Some(0),
        "pinned --verify with a read-only stderr must exit 0, got {}",
        pinned.status
    );
    assert_eq!(pinned.stdout.as_slice(), bytes.as_slice());
    // (c) Plain `store get` of a signed object: exit 0, image on stdout
    // (the :371 signature note is swallowed, not panicked).
    let ro = std::fs::File::open(&readable).expect("open readable for reading");
    let plain = cli()
        .args(["store", "get", hash.as_str(), "--root", store_arg.as_str()])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro))
        .output()
        .expect("spawn cli");
    assert_eq!(
        plain.status.code(),
        Some(0),
        "plain store get with a read-only stderr must exit 0, got {}",
        plain.status
    );
    assert_eq!(plain.stdout.as_slice(), bytes.as_slice());
    // (d) Failed verification: exit 1 with empty stdout (the `main.rs`
    // error line is swallowed, not panicked).
    let ro = std::fs::File::open(&readable).expect("open readable for reading");
    let failed = cli()
        .args([
            "store",
            "get",
            plain_hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro))
        .output()
        .expect("spawn cli");
    assert_eq!(
        failed.status.code(),
        Some(1),
        "failed --verify with a read-only stderr must exit 1, got {}",
        failed.status
    );
    assert!(
        failed.stdout.is_empty(),
        "failed --verify must deliver nothing, got {} bytes",
        failed.stdout.len()
    );
    // The handle really rejected the writes: nothing landed in the file.
    assert_eq!(
        fs::read(&readable).expect("read back"),
        b"readable",
        "the read-only stderr file must be unchanged"
    );
}

/// R2-INF-CLI-02-F3 rework 1 (CAND-R2-INF-CLI02-F3-R1-F1): the same property
/// on Unix, via /dev/full. Every write fails with ENOSPC ("No space left on
/// device"), so the pre-fix `eprintln!` panics (exit 101, 0 bytes on stdout)
/// and the post-fix helper discards the failure: unpinned -> 3 + image,
/// pinned -> 0, plain `store get` -> 0, failed verification -> 1 with empty
/// stdout. A read-only fd 2 cannot pin this on Unix -- std swallows EBADF
/// on the stderr path (probed in the rework record), so the pre-fix binary
/// already exits 3/0/0/1 there. The device must be opened for *writing*: a
/// read-only open would fail writes with EBADF and pin nothing. Stderr is
/// /dev/full, not a pipe, so no stderr text is asserted here; the note text
/// is pinned by `store_verify_exit_codes_distinguish_pinned_unpinned_and_failed`.
///
/// Unix-only: /dev/full does not exist on Windows, and the read-only-handle
/// leg above pins the property there instead.
#[cfg(unix)]
#[test]
fn full_stderr_keeps_verify_exit_codes_without_panic() {
    let (dir, bytes, hash, key, plain_hash) = verify_stderr_fixture();
    let store_arg = dir.join("store").to_str().expect("store path").to_string();
    let full = || {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full for writing")
    };
    // (a) Unpinned verification: exit 3 (not 101), image still delivered.
    let unpinned = cli()
        .args([
            "store",
            "get",
            hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        unpinned.status.code(),
        Some(3),
        "unpinned --verify with a full stderr must exit 3, got {}",
        unpinned.status
    );
    assert_eq!(unpinned.stdout.as_slice(), bytes.as_slice());
    // (b) Pinned verification: exit 0, image on stdout (no note is printed).
    let pinned = cli()
        .args([
            "store",
            "get",
            hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
            "--key",
            key.as_str(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        pinned.status.code(),
        Some(0),
        "pinned --verify with a full stderr must exit 0, got {}",
        pinned.status
    );
    assert_eq!(pinned.stdout.as_slice(), bytes.as_slice());
    // (c) Plain `store get` of a signed object: exit 0, image on stdout.
    let plain = cli()
        .args(["store", "get", hash.as_str(), "--root", store_arg.as_str()])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        plain.status.code(),
        Some(0),
        "plain store get with a full stderr must exit 0, got {}",
        plain.status
    );
    assert_eq!(plain.stdout.as_slice(), bytes.as_slice());
    // (d) Failed verification: exit 1 with empty stdout.
    let failed = cli()
        .args([
            "store",
            "get",
            plain_hash.as_str(),
            "--root",
            store_arg.as_str(),
            "--verify",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        failed.status.code(),
        Some(1),
        "failed --verify with a full stderr must exit 1, got {}",
        failed.status
    );
    assert!(
        failed.stdout.is_empty(),
        "failed --verify must deliver nothing, got {} bytes",
        failed.stdout.len()
    );
}
/// Shared fixture for the CAND-R2-INF-CLI02-R1-F5 stderr tests: one encoded
/// image, twelve trainable sample images, a broken image, and a seed file.
/// Mirrors `verify_stderr_fixture` (which covers `store get`) and
/// `dict_train_and_apply_round_trip` (twelve `image(seed)` samples,
/// `--size 512`). Returns the sandbox, the image bytes, the sample paths,
/// and the seed (`01` x 32); the other paths are fixed names under the
/// sandbox (`app.active`, `app.ainf`, `broken.ainf`, `seed.txt`, `store`).
fn stderr_note_paths_fixture() -> (Sandbox, Vec<u8>, Vec<String>, String) {
    let dir = sandbox("stderr-note-paths");
    let source_path = dir.join("app.active");
    write(
        &source_path,
        b"[app]\nname = \"service-note\"\nhost = \"node-note.internal\"\nport = 8001\nratio = 6%\n",
    );
    let image_path = dir.join("app.ainf");
    let encoded = run(&[
        "encode",
        source_path.to_str().expect("utf8 path"),
        "--name",
        "app.active",
        "--output",
        image_path.to_str().expect("utf8 path"),
    ]);
    assert!(encoded.status.success(), "{}", stderr(&encoded));
    let bytes = fs::read(&image_path).expect("image");
    let mut samples = Vec::new();
    for seed in 0..12 {
        let path = dir.join(format!("sample-{seed}.ainf"));
        write(&path, &image(seed));
        samples.push(path.to_string_lossy().into_owned());
    }
    let broken = dir.join("broken.ainf");
    write(&broken, b"not an infinity image at all, just garbage bytes");
    let seed = "01".repeat(32);
    let seed_file = dir.join("seed.txt");
    let seed_text = format!("{seed}\n");
    write(&seed_file, seed_text.as_bytes());
    (dir, bytes, samples, seed)
}

/// CAND-R2-INF-CLI02-R1-F5: the remaining `eprintln!` sites must not panic
/// on an unwritable stderr. Mirrors
/// `read_only_stderr_keeps_verify_exit_codes_without_panic`: the child gets
/// a read-only file as stderr, so every `eprintln!` in the path would panic
/// (exit 101). Post-fix the notes are best-effort (`note_stderr`):
/// (a) encode --output -> 0, file written and byte-identical to the control
///     image (the note prints AFTER the rename -- a committed side effect
///     that a `set -e` gate must not report as failure);
/// (b) dict train --output -> 0, dictionary written and byte-identical to
///     the control train (the same committed-side-effect shape);
/// (c) bench validate -> 0, result line on stdout (the note prints after it);
/// (d) store put --sign (argv seed) -> 0, object stored (the warning prints
///     in `signing_seed`, before signing -- pre-fix the put failed closed
///     with 101 and stored nothing);
/// (e) store put with ACTIVE_INFINITY_SIGN_SEED -> 0, object stored;
/// (f) store put --sign-file --allow-insecure-seed -> 0, object stored;
/// (g) validate a broken image -> 1 (the diagnostic goes through the
///     binary's best-effort error line since CLI-02-F3 rework 1; pinned here
///     as this finding's validate claim);
/// (h) validate a missing file -> 1.
/// The exit codes ARE the no-panic pin: a panic exits 101, and stderr cannot
/// be read back (it is the read-only file, not a pipe). The unchanged
/// `readable.txt` content proves the handle really rejected the writes --
/// without it, a writable handle would let the test pass pre-fix too.
///
/// Windows-only: on Unix, std swallows EBADF on the stderr path (probed in
/// the F3 rework-1 record: a read-only fd 2 gives the correct codes
/// pre-fix), so only /dev/full (ENOSPC) can pin the property there -- see
/// the Unix test below.
#[cfg(windows)]
#[test]
fn read_only_stderr_keeps_note_paths_without_panic() {
    let (dir, bytes, samples, seed) = stderr_note_paths_fixture();
    let image_path = dir.join("app.ainf");
    let source_path = dir.join("app.active");
    let broken = dir.join("broken.ainf");
    let seed_file = dir.join("seed.txt");
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path").to_string();
    let readable = dir.join("readable.txt");
    write(&readable, b"readable");
    let ro = || std::fs::File::open(&readable).expect("open readable for reading");
    let stored = |hash: &str| {
        let got = run(&["store", "get", hash, "--root", store_arg.as_str()]);
        got.status.success() && got.stdout.as_slice() == bytes.as_slice()
    };
    // Control train (normal stderr): the dictionary the read-only-stderr
    // train must match byte for byte.
    let control_dict = dir.join("control.dict");
    let mut control_args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        control_dict.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    control_args.extend(samples.iter().cloned());
    let control_ref: Vec<&str> = control_args.iter().map(String::as_str).collect();
    let control = run(&control_ref);
    assert!(control.status.success(), "{}", stderr(&control));
    let control_bytes = fs::read(&control_dict).expect("control dict");
    // (a) encode --output with a read-only stderr: exit 0, file present.
    let out2 = dir.join("app2.ainf");
    let encoded = cli()
        .args([
            "encode",
            source_path.to_str().expect("utf8 path"),
            "--name",
            "app.active",
            "--output",
            out2.to_str().expect("utf8 path"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        encoded.status.code(),
        Some(0),
        "encode --output with a read-only stderr must exit 0, got {}",
        encoded.status
    );
    assert_eq!(fs::read(&out2).expect("output image"), bytes);
    // (b) dict train with a read-only stderr: exit 0, dictionary present.
    let dict2 = dir.join("dict2.bin");
    let mut train_args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dict2.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    train_args.extend(samples.iter().cloned());
    let train_ref: Vec<&str> = train_args.iter().map(String::as_str).collect();
    let trained = cli()
        .args(train_ref)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        trained.status.code(),
        Some(0),
        "dict train with a read-only stderr must exit 0, got {}",
        trained.status
    );
    assert_eq!(fs::read(&dict2).expect("dictionary"), control_bytes);
    // (c) bench with a read-only stderr: exit 0, result line on stdout.
    let benched = cli()
        .args([
            "bench",
            "validate",
            image_path.to_str().expect("utf8 path"),
            "--iterations",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        benched.status.code(),
        Some(0),
        "bench with a read-only stderr must exit 0, got {}",
        benched.status
    );
    assert!(
        stdout(&benched).starts_with("op=validate"),
        "bench must print its result line, got: {}",
        stdout(&benched)
    );
    // (d) store put --sign (argv seed) with a read-only stderr: exit 0,
    // object stored.
    let put = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
            "--sign",
            seed.as_str(),
            "--i-accept-argv-key-leak",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put.status.code(),
        Some(0),
        "signed store put with a read-only stderr must exit 0, got {}",
        put.status
    );
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    assert!(stored(&hash), "argv-seed put must store the object");
    // (e) store put with the env seed with a read-only stderr: exit 0,
    // object stored.
    let put_env = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
        ])
        .env("ACTIVE_INFINITY_SIGN_SEED", seed.as_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put_env.status.code(),
        Some(0),
        "env-seed store put with a read-only stderr must exit 0, got {}",
        put_env.status
    );
    let hash_env = stdout(&put_env).trim().to_string();
    assert_eq!(hash_env.len(), 64);
    assert!(stored(&hash_env), "env-seed put must store the object");
    // (f) store put --sign-file --allow-insecure-seed with a read-only
    // stderr: exit 0, object stored.
    let put_file = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
            "--sign-file",
            seed_file.to_str().expect("utf8 path"),
            "--allow-insecure-seed",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put_file.status.code(),
        Some(0),
        "sign-file store put with a read-only stderr must exit 0, got {}",
        put_file.status
    );
    let hash_file = stdout(&put_file).trim().to_string();
    assert_eq!(hash_file.len(), 64);
    assert!(stored(&hash_file), "sign-file put must store the object");
    // (g) validate a broken image with a read-only stderr: exit 1.
    let bad = cli()
        .args(["validate", broken.to_str().expect("utf8 path")])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        bad.status.code(),
        Some(1),
        "validate of a broken image with a read-only stderr must exit 1, got {}",
        bad.status
    );
    // (h) validate a missing file with a read-only stderr: exit 1.
    let missing = cli()
        .args([
            "validate",
            dir.join("no-such-file.ainf").to_str().expect("utf8 path"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(ro()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        missing.status.code(),
        Some(1),
        "validate of a missing file with a read-only stderr must exit 1, got {}",
        missing.status
    );
    // The handle really rejected the writes: nothing landed in the file.
    assert_eq!(
        fs::read(&readable).expect("read back"),
        b"readable",
        "the read-only stderr file must be unchanged"
    );
}

/// CAND-R2-INF-CLI02-R1-F5: the same property on Unix, via /dev/full.
/// Every write fails with ENOSPC ("No space left on device"), so the
/// pre-fix `eprintln!` panics (exit 101) and the post-fix helper discards
/// the failure: encode --output -> 0 + file, dict train -> 0 + file, bench
/// -> 0, signed store puts -> 0 + stored, validate broken/missing -> 1. A
/// read-only fd 2 cannot pin this on Unix -- std swallows EBADF on the
/// stderr path (probed in the F3 rework-1 record), so the pre-fix binary
/// already exits 0/0/0/1 there. The device must be opened for *writing*: a
/// read-only open would fail writes with EBADF and pin nothing. Stderr is
/// /dev/full, not a pipe, so no stderr text is asserted here; the note text
/// is pinned by `stderr_notes_are_pinned_on_a_normal_handle`, which reads
/// stderr on a normal handle (CAND-R2-INF-CLI02-R1-F5-R1-L4).
///
/// Unix-only: /dev/full does not exist on Windows, and the read-only-handle
/// leg above pins the property there instead.
#[cfg(unix)]
#[test]
fn full_stderr_keeps_note_paths_without_panic() {
    let (dir, bytes, samples, seed) = stderr_note_paths_fixture();
    let image_path = dir.join("app.ainf");
    let source_path = dir.join("app.active");
    let broken = dir.join("broken.ainf");
    let seed_file = dir.join("seed.txt");
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path").to_string();
    let full = || {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full for writing")
    };
    let stored = |hash: &str| {
        let got = run(&["store", "get", hash, "--root", store_arg.as_str()]);
        got.status.success() && got.stdout.as_slice() == bytes.as_slice()
    };
    // Control train (normal stderr): the dictionary the full-stderr train
    // must match byte for byte.
    let control_dict = dir.join("control.dict");
    let mut control_args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        control_dict.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    control_args.extend(samples.iter().cloned());
    let control_ref: Vec<&str> = control_args.iter().map(String::as_str).collect();
    let control = run(&control_ref);
    assert!(control.status.success(), "{}", stderr(&control));
    let control_bytes = fs::read(&control_dict).expect("control dict");
    // (a) encode --output with a full stderr: exit 0, file present.
    let out2 = dir.join("app2.ainf");
    let encoded = cli()
        .args([
            "encode",
            source_path.to_str().expect("utf8 path"),
            "--name",
            "app.active",
            "--output",
            out2.to_str().expect("utf8 path"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        encoded.status.code(),
        Some(0),
        "encode --output with a full stderr must exit 0, got {}",
        encoded.status
    );
    assert_eq!(fs::read(&out2).expect("output image"), bytes);
    // (b) dict train with a full stderr: exit 0, dictionary present.
    let dict2 = dir.join("dict2.bin");
    let mut train_args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dict2.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    train_args.extend(samples.iter().cloned());
    let train_ref: Vec<&str> = train_args.iter().map(String::as_str).collect();
    let trained = cli()
        .args(train_ref)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        trained.status.code(),
        Some(0),
        "dict train with a full stderr must exit 0, got {}",
        trained.status
    );
    assert_eq!(fs::read(&dict2).expect("dictionary"), control_bytes);
    // (c) bench with a full stderr: exit 0, result line on stdout.
    let benched = cli()
        .args([
            "bench",
            "validate",
            image_path.to_str().expect("utf8 path"),
            "--iterations",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        benched.status.code(),
        Some(0),
        "bench with a full stderr must exit 0, got {}",
        benched.status
    );
    assert!(
        stdout(&benched).starts_with("op=validate"),
        "bench must print its result line, got: {}",
        stdout(&benched)
    );
    // (d) store put --sign (argv seed) with a full stderr: exit 0, stored.
    let put = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
            "--sign",
            seed.as_str(),
            "--i-accept-argv-key-leak",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put.status.code(),
        Some(0),
        "signed store put with a full stderr must exit 0, got {}",
        put.status
    );
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    assert!(stored(&hash), "argv-seed put must store the object");
    // (e) store put with the env seed with a full stderr: exit 0, stored.
    let put_env = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
        ])
        .env("ACTIVE_INFINITY_SIGN_SEED", seed.as_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put_env.status.code(),
        Some(0),
        "env-seed store put with a full stderr must exit 0, got {}",
        put_env.status
    );
    let hash_env = stdout(&put_env).trim().to_string();
    assert_eq!(hash_env.len(), 64);
    assert!(stored(&hash_env), "env-seed put must store the object");
    // (f) store put --sign-file --allow-insecure-seed with a full stderr:
    // exit 0, object stored.
    let put_file = cli()
        .args([
            "store",
            "put",
            image_path.to_str().expect("utf8 path"),
            "--root",
            store_arg.as_str(),
            "--sign-file",
            seed_file.to_str().expect("utf8 path"),
            "--allow-insecure-seed",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        put_file.status.code(),
        Some(0),
        "sign-file store put with a full stderr must exit 0, got {}",
        put_file.status
    );
    let hash_file = stdout(&put_file).trim().to_string();
    assert_eq!(hash_file.len(), 64);
    assert!(stored(&hash_file), "sign-file put must store the object");
    // (g) validate a broken image with a full stderr: exit 1.
    let bad = cli()
        .args(["validate", broken.to_str().expect("utf8 path")])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        bad.status.code(),
        Some(1),
        "validate of a broken image with a full stderr must exit 1, got {}",
        bad.status
    );
    // (h) validate a missing file with a full stderr: exit 1.
    let missing = cli()
        .args([
            "validate",
            dir.join("no-such-file.ainf").to_str().expect("utf8 path"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full()))
        .output()
        .expect("spawn cli");
    assert_eq!(
        missing.status.code(),
        Some(1),
        "validate of a missing file with a full stderr must exit 1, got {}",
        missing.status
    );
}

/// CAND-R2-INF-CLI02-R1-F5-R1-L4: the notes converted by the F5 fix are
/// text-pinned on a normal stderr handle. The F5 tests only observe exit
/// codes under an unwritable stderr, and the comment above
/// `full_stderr_keeps_note_paths_without_panic` claimed the note text was
/// pinned by the tests that read stderr on a normal handle -- true for the
/// `store get` notes and the `--allow-insecure-seed` warning, but not for
/// the notes this commit converted, so a regression deleting or rewording
/// one of them passed both suites. This test runs each path with a normal
/// (piped) stderr and asserts the exact note text:
/// (a) encode --output -> `wrote {output} ({n} bytes)`;
/// (b) dict train --output -> `trained {n} bytes from 12 samples`;
/// (c) bench validate -> `benched {path}`;
/// (d) store put --sign (argv seed) -> the argv warning;
/// (e) store put with ACTIVE_INFINITY_SIGN_SEED -> the env note;
/// (f) plain `store get` of a signed object whose envelope was replaced
///     with garbage -> the unreadable-signature warning (lib.rs:395), exit
///     0, the image delivered, and NOT the `pass --verify to require it`
///     note (which would mean the readable-signature arm fired instead).
/// The fixture is `stderr_note_paths_fixture`, shared with the F5 tests.
#[test]
fn stderr_notes_are_pinned_on_a_normal_handle() {
    let (dir, bytes, samples, seed) = stderr_note_paths_fixture();
    let image_path = dir.join("app.ainf");
    let image_str = image_path.to_str().expect("utf8 path");
    let source_path = dir.join("app.active");
    let store = dir.join("store");
    let store_arg = store.to_str().expect("store path").to_string();
    let stored = |hash: &str| {
        let got = run(&["store", "get", hash, "--root", store_arg.as_str()]);
        got.status.success() && got.stdout.as_slice() == bytes.as_slice()
    };
    // (a) encode --output: exit 0, file written, exact wrote note.
    let out2 = dir.join("app2.ainf");
    let out2_str = out2.to_str().expect("utf8 path");
    let encoded = run(&[
        "encode",
        source_path.to_str().expect("utf8 path"),
        "--name",
        "app.active",
        "--output",
        out2_str,
    ]);
    assert_eq!(encoded.status.code(), Some(0), "{}", stderr(&encoded));
    assert_eq!(fs::read(&out2).expect("output image"), bytes);
    assert!(
        stderr(&encoded).contains(&format!("wrote {out2_str} ({} bytes)", bytes.len())),
        "encode must print the wrote note, got: {}",
        stderr(&encoded)
    );
    // (b) dict train --output: exit 0, dictionary written, exact trained note.
    let dict2 = dir.join("dict2.bin");
    let mut train_args = vec![
        "dict".to_string(),
        "train".to_string(),
        "--output".to_string(),
        dict2.to_string_lossy().into_owned(),
        "--size".to_string(),
        "512".to_string(),
    ];
    train_args.extend(samples.iter().cloned());
    let train_ref: Vec<&str> = train_args.iter().map(String::as_str).collect();
    let trained = run(&train_ref);
    assert_eq!(trained.status.code(), Some(0), "{}", stderr(&trained));
    let dict_len = fs::read(&dict2).expect("dictionary").len();
    assert!(
        stderr(&trained).contains(&format!(
            "trained {dict_len} bytes from {} samples",
            samples.len()
        )),
        "dict train must print the trained note, got: {}",
        stderr(&trained)
    );
    // (c) bench validate: exit 0, result line on stdout, exact benched note.
    let benched = run(&["bench", "validate", image_str, "--iterations", "1"]);
    assert_eq!(benched.status.code(), Some(0), "{}", stderr(&benched));
    assert!(
        stdout(&benched).starts_with("op=validate"),
        "bench must print its result line, got: {}",
        stdout(&benched)
    );
    assert!(
        stderr(&benched).contains(&format!("benched {image_str}")),
        "bench must print the benched note, got: {}",
        stderr(&benched)
    );
    // (d) store put --sign (argv seed): exit 0, object stored, argv warning.
    let put = run(&[
        "store",
        "put",
        image_str,
        "--root",
        store_arg.as_str(),
        "--sign",
        seed.as_str(),
        "--i-accept-argv-key-leak",
    ]);
    assert_eq!(put.status.code(), Some(0), "{}", stderr(&put));
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    assert!(stored(&hash), "argv-seed put must store the object");
    assert!(
        stderr(&put).contains(
            "warning: the signing seed was passed on argv and may be visible to other users"
        ),
        "argv-seed put must print the argv warning, got: {}",
        stderr(&put)
    );
    // (e) store put with the env seed: exit 0, object stored, env note.
    let put_env = run_env(
        &["store", "put", image_str, "--root", store_arg.as_str()],
        &[("ACTIVE_INFINITY_SIGN_SEED", seed.as_str())],
    );
    assert_eq!(put_env.status.code(), Some(0), "{}", stderr(&put_env));
    let hash_env = stdout(&put_env).trim().to_string();
    assert_eq!(hash_env.len(), 64);
    assert!(stored(&hash_env), "env-seed put must store the object");
    assert!(
        stderr(&put_env).contains("note: signed with the seed from ACTIVE_INFINITY_SIGN_SEED"),
        "env-seed put must print the env note, got: {}",
        stderr(&put_env)
    );
    // (f) plain `store get` of a signed object whose envelope is unreadable:
    // exit 0, image delivered, the lib.rs:395 warning -- and not the
    // readable-signature note, which would mean the wrong arm fired. The
    // warning is asserted in two halves so neither source line is long.
    let sig_path = store.join(format!("{hash}.sig"));
    write(&sig_path, b"not a signature envelope, just garbage bytes");
    let plain = run(&["store", "get", &hash, "--root", store_arg.as_str()]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert_eq!(plain.stdout.as_slice(), bytes.as_slice());
    assert!(
        stderr(&plain).contains("warning: a stored signature for this object cannot be read"),
        "plain store get with an unreadable signature must warn, got: {}",
        stderr(&plain)
    );
    assert!(
        stderr(&plain).contains("pass --verify to check it"),
        "the warning must point at --verify, got: {}",
        stderr(&plain)
    );
    assert!(
        !stderr(&plain).contains("pass --verify to require it"),
        "the unreadable-signature warning must not be the readable-signature note, got: {}",
        stderr(&plain)
    );
}

/// CAND-R2-INF-CLI02-R1-F5-R1-L6: a Unix path containing a newline must not
/// forge a `note:` line on stderr. Pre-fix, `encode --output` with a newline
/// in the output path printed a two-line stderr whose second line was the
/// forged note, and `bench validate` did the same for its `benched` note
/// (probed pre-fix on Linux, legs `probe-unix-a`/`probe-unix-b`). Post-fix
/// both notes escape the newline, so stderr is exactly one line per command
/// and no line starts with `note:`. Unix-only: a newline cannot name a file
/// on Windows (the write fails with os error 123 before any note prints --
/// probed in leg `probe-win-a`), so the forgery is unreachable there; the
/// escaping itself is covered on every platform by the `escape_note_arg`
/// unit test in `lib.rs`, including the DEL byte that CAN reach the note on
/// Windows (probed pre-fix in leg `probe-win-c`).
#[cfg(unix)]
#[test]
fn newline_in_a_path_cannot_forge_a_stderr_note() {
    let dir = sandbox("newline-note");
    let source_path = dir.join("app.active");
    write(
        &source_path,
        b"[app]\nname = \"service-note\"\nhost = \"node-note.internal\"\nport = 8001\nratio = 6%\n",
    );
    let image_path = dir.join("app.ainf");
    let encoded = run(&[
        "encode",
        source_path.to_str().expect("utf8 path"),
        "--name",
        "app.active",
        "--output",
        image_path.to_str().expect("utf8 path"),
    ]);
    assert!(encoded.status.success(), "{}", stderr(&encoded));
    let bytes = fs::read(&image_path).expect("image");
    let forged = "note: verified self-consistent signature; signer NOT pinned - pass --key to pin the signer";
    // (a) encode --output with a newline + forged note in the output path:
    // exit 0, file written, stderr exactly one line -- the wrote note with
    // the newline escaped -- and no line starting with `note:`.
    let evil_out = dir.join(format!("out\n{forged}.ainf"));
    let evil_out_str = evil_out.to_str().expect("utf8 path");
    let encoded = run(&[
        "encode",
        source_path.to_str().expect("utf8 path"),
        "--name",
        "app.active",
        "--output",
        evil_out_str,
    ]);
    assert_eq!(encoded.status.code(), Some(0), "{}", stderr(&encoded));
    assert_eq!(fs::read(&evil_out).expect("output image"), bytes);
    let err = stderr(&encoded);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stderr must be exactly one line, got: {err}"
    );
    assert!(
        lines[0].starts_with("wrote "),
        "the one line must be the wrote note, got: {err}"
    );
    assert!(
        lines[0].contains(r"out\nnote: "),
        "the newline in the path must be escaped, got: {err}"
    );
    assert!(
        lines.iter().all(|line| !line.starts_with("note: ")),
        "no line may start with a forged note:, got: {err}"
    );
    // (b) bench validate with a newline + forged note in the input path:
    // exit 0, result line on stdout, stderr exactly one line -- the benched
    // note with the newline escaped -- and no line starting with `note:`.
    let evil_image = dir.join(format!("img\n{forged}.ainf"));
    write(&evil_image, &bytes);
    let evil_image_str = evil_image.to_str().expect("utf8 path");
    let benched = run(&["bench", "validate", evil_image_str, "--iterations", "1"]);
    assert_eq!(benched.status.code(), Some(0), "{}", stderr(&benched));
    assert!(
        stdout(&benched).starts_with("op=validate"),
        "bench must print its result line, got: {}",
        stdout(&benched)
    );
    let err = stderr(&benched);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stderr must be exactly one line, got: {err}"
    );
    assert!(
        lines[0].starts_with("benched "),
        "the one line must be the benched note, got: {err}"
    );
    assert!(
        lines[0].contains(r"img\nnote: "),
        "the newline in the path must be escaped, got: {err}"
    );
    assert!(
        lines.iter().all(|line| !line.starts_with("note: ")),
        "no line may start with a forged note:, got: {err}"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L6: the CLI-comment pin below moved here
/// from `tests/doc_gate.rs`, which read
/// `cli/active-infinity-cli/src/lib.rs` via the workspace root -- a path
/// the core package excludes (`Cargo.toml` `exclude` lists `cli/**`), so a
/// downstream `cargo test` on the packaged crate panicked at
/// `.expect("cli lib.rs exists")`. The CLI crate ships its own sources,
/// so the pin reads the lib source relative to this crate's manifest
/// (`CARGO_MANIFEST_DIR`), and the negative gate below moves with it.
/// CAND-R2-INF-CLI03-R3-F3-R1-L5: the negative gate below was vacuous on a
/// CRLF checkout. The needle contains a literal `\n`, so on CRLF text the
/// reverted two-line fragment (`rwx` / `/// passes it)`) never matched and
/// the gate passed without checking. Normalize CRLF to LF first -- exactly
/// that, no broader rewrite -- so the check reads the same text on every
/// checkout.
fn cli_comment_has_no_inverted_posix_acl_example(lib: &str) -> bool {
    let normalized = lib.replace("\r\n", "\n");
    !normalized.contains("`rwx`\n/// passes it)")
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the L7 distinction itself was
/// unpinned on the CLI side too -- the pre-L7 comment's "(the test is
/// `cfg(unix)`)" attribution passed every gate. The two pins below read
/// the comment with `///` continuation lines joined, because the live
/// comment wraps "blind" / "to ACLs" across two lines and the pre-L7
/// comment wrapped "(the test is" / "`cfg(unix)`" the same way: a
/// literal `lib.contains("(the test is `cfg(unix)`)")` is vacuous on
/// the pre-L7 text (it matches neither half), and a literal
/// `lib.contains("blind to ACLs")` is false on the live text. The
/// negative needle is the core "(the test is `cfg(unix)`" (no closing
/// paren): the pre-L7 comment carries a comma after the backtick
/// ("(the test is `cfg(unix)`, so macOS runs the same mode-bit test)"),
/// so even the joined text never contains the reviewer's paren-closed
/// needle. The join is exactly the L5 CRLF normalization plus the
/// `/// ` join -- no broader rewrite -- so the check reads the same
/// text on every checkout. Any `///`-line-break reflow of the comment
/// still joins to the same text, so only a genuine rewording (not a
/// reflow) can evade the negative pin; that is the documented limit.
fn cli_comment_states_the_acl_blindness(lib: &str) -> bool {
    let joined = lib.replace("\r\n", "\n").replace("\n/// ", " ");
    !joined.contains("(the test is `cfg(unix)`") && joined.contains("blind to ACLs")
}

/// CAND-R2-INF-CLI03-R3-F3: the `lib.rs` comment said the POSIX-ACL
/// example backwards (a `0755` root with a POSIX ACL granting another user
/// `rwx` is refused on Linux: the grant forces the mask to `rwx`, `stat`
/// shows `0775`) and claimed it "closes the window on Unix". The mode-bit
/// test cannot see non-POSIX ACLs (macOS, NFSv4/SMB) or a writable
/// destination parent. This gate pins the corrected wording on the CLI
/// side: the comment states the corrected POSIX rule. The spec side lives
/// in `tests/doc_gate.rs`
/// (`store_spec_states_the_non_posix_acl_residual`); the macOS execution
/// pin lives in `tests/marathon_store_tests.rs`
/// (`a_group_or_world_writable_root_is_refused`, macOS arm).
/// (CAND-R2-INF-CLI03-R3-F3-R1-L6: moved here from `tests/doc_gate.rs`,
/// which read this file via the workspace root -- a path the core package
/// excludes (`cli/**`), so a downstream `cargo test` on the packaged
/// crate panicked at `.expect("cli lib.rs exists")`. This crate ships its
/// own sources, so the pin reads `src/lib.rs` relative to this crate's
/// own manifest.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1: the macOS grant needle
/// changed -- `everyone allow write` is a non-directory permission, so
/// it is inert on a directory and no longer counts as the broadening
/// example. The pin now requires the directory permissions
/// (`list,search,add_file,add_subdirectory,delete_child`) and forbids
/// the inert grant.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2: the re-check attribution
/// changed -- the comment used to credit the re-check with closing the
/// post-creation swap on Linux ("closes the window on Linux"); the
/// re-check catches only pre-creation swaps, and the Linux closure was
/// then credited to the root's mode-bit refusal. The pin then required
/// both wordings and forbade the false closure claim.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: the Linux-closure
/// attribution changed again -- the comment used to credit the root's
/// mode-bit refusal alone with closing the post-creation swap on Linux;
/// a planted temp name is refused by the pre-rename identity check
/// regardless of the root's mode, so the remaining Unix residual is
/// only the check-then-rename race. The pin now requires the narrowed
/// wording and still forbids the false closure claims.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the L7 distinction itself was
/// unpinned on the CLI side too -- the pre-L7 comment's "(the test is
/// `cfg(unix)`)" attribution passed every gate. The pin now requires
/// the "blind to ACLs" wording and forbids the `cfg(unix)` attribution,
/// read on the `///`-joined text (see `cli_comment_states_the_acl_blindness`):
/// the live comment wraps "blind" / "to ACLs" across two lines and the
/// pre-L7 comment wrapped "(the test is" / "`cfg(unix)`" the same way,
/// so a literal contains is vacuous on the pre-L7 text and false on the
/// live text. The negative needle is the core "(the test is `cfg(unix)`"
/// (no closing paren), because the pre-L7 comment carries a comma, not
/// a paren, after the backtick.)
#[test]
fn cli_comment_states_the_non_posix_acl_residual() {
    let lib = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
        .expect("cli lib.rs exists");
    assert!(
        lib.contains("is refused on Linux, not passed"),
        "cli comment must state the corrected POSIX-ACL rule (rwx grant is refused, not passed)"
    );
    assert!(
        lib.contains("non-POSIX ACLs"),
        "cli comment must name non-POSIX ACLs as the mode-bit blind spot"
    );
    assert!(
        lib.contains(
            "chmod +a \"everyone allow list,search,add_file,add_subdirectory,delete_child\"",
        ),
        "cli comment must name the macOS directory-permission ACL grant that leaves 0755"
    );
    assert!(
        !lib.contains("everyone allow write"),
        "cli comment must not keep the inert macOS 'everyone allow write' grant"
    );
    assert!(
        !lib.contains("That closes the window on Unix"),
        "cli comment must not keep the false 'closes the window on Unix' claim"
    );
    assert!(
        lib.contains("catches only a swap that happened before"),
        "cli comment must state that the re-check catches only pre-creation swaps"
    );
    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: the narrowed residual --
    // the root's mode-bit refusal is one layer, not the sole block: a
    // planted temp name is refused by the pre-rename identity check
    // regardless of the root's mode, and the remaining Unix residual is
    // only the check-then-rename race.
    assert!(
        lib.contains("root's mode-bit refusal"),
        "cli comment must still name the root's mode-bit refusal as one layer of the Linux post-creation defence, not the sole block (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        lib.contains("regardless of the root's mode"),
        "cli comment must state that a planted temp name is refused by the identity check regardless of the root's mode (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        lib.contains("only the check-then-rename race"),
        "cli comment must state that the remaining Unix residual is only the check-then-rename race (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        !lib.contains("The re-check closes the window on Linux"),
        "cli comment must not keep the false 're-check closes the window on Linux' claim"
    );
    assert!(
        cli_comment_has_no_inverted_posix_acl_example(&lib),
        "cli comment must not keep the inverted POSIX-ACL example"
    );
    assert!(
        cli_comment_states_the_acl_blindness(&lib),
        "cli comment must blame macOS acceptance on ACL blindness, not on cfg(unix)"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L5: the negative gate above was vacuous on
/// a CRLF checkout -- the needle's `\n` never matched `\r\n` text, so a
/// reverted comment passed the gate on Windows. This test feeds a CRLF
/// variant of the reverted two-line fragment through the gate and asserts
/// refusal. The CRLF input is built in memory (LF literal with `\n`
/// replaced by `\r\n`); no source file is touched.
#[test]
fn inverted_posix_acl_example_is_refused_on_crlf_text() {
    let reverted_lf =
        "/// POSIX ACL granting another user `rwx`\n/// passes it) -- the rework-2 comment had this backwards";
    let reverted_crlf = reverted_lf.replace('\n', "\r\n");
    assert!(
        !cli_comment_has_no_inverted_posix_acl_example(&reverted_crlf),
        "negative gate must refuse the reverted POSIX-ACL example even when the text is CRLF"
    );
    assert!(
        !cli_comment_has_no_inverted_posix_acl_example(reverted_lf),
        "negative gate must refuse the reverted POSIX-ACL example in LF text"
    );
    let corrected_lf = "/// POSIX ACL granting another user `rwx` is refused on Linux, not passed\n/// (the grant forces the mask to `rwx`, `stat` shows `0775`)";
    assert!(
        cli_comment_has_no_inverted_posix_acl_example(corrected_lf),
        "negative gate must accept the corrected POSIX-ACL wording in LF text"
    );
    let corrected_crlf = corrected_lf.replace('\n', "\r\n");
    assert!(
        cli_comment_has_no_inverted_posix_acl_example(&corrected_crlf),
        "negative gate must accept the corrected POSIX-ACL wording in CRLF text"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the ACL-blindness pin above
/// must refuse the pre-L7 wording and a rewording that drops it, and
/// accept the live wording, in LF and CRLF text. The pre-L7 fragment
/// is the verbatim pre-L7 comment (`git show 3b5dfa5~1:cli/.../src/lib.rs`);
/// the literal reviewer's-form (paren-closed) pin is asserted vacuous on
/// it twice over -- the phrase wraps across lines, and the pre-L7
/// phrasing carries a comma, not a paren, after the backtick -- which
/// is why the pin reads the joined text with the core needle.
#[test]
fn cli_comment_acl_blindness_pin_catches_the_pre_l7_wording() {
    let pre_l7 = "/// destination. On macOS `Store::open` accepts such a root (the test is\n/// `cfg(unix)`, so macOS runs the same mode-bit test), and the";
    // The literal form is vacuous on the wrapped pre-L7 text: neither
    // half matches the contiguous needle -- and the phrasing carries a
    // comma, so even the joined text lacks the paren-closed needle.
    assert!(
        !pre_l7.contains("(the test is `cfg(unix)`)"),
        "probe setup: the literal pin must be vacuous on the wrapped pre-L7 fragment"
    );
    assert!(
        !cli_comment_states_the_acl_blindness(pre_l7),
        "ACL-blindness pin must refuse the pre-L7 wording"
    );
    let pre_l7_crlf = pre_l7.replace('\n', "\r\n");
    assert!(
        !cli_comment_states_the_acl_blindness(&pre_l7_crlf),
        "ACL-blindness pin must refuse the pre-L7 wording in CRLF text"
    );
    // A rewording that drops "blind to ACLs" while keeping the rest.
    let dropped = "/// mode-bit test refuses a mode-writable root, but on macOS it cannot\n/// see ACLs, so an ACL-broadened `0755` root is accepted, and the";
    assert!(
        !cli_comment_states_the_acl_blindness(dropped),
        "ACL-blindness pin must refuse a rewording that drops 'blind to ACLs'"
    );
    // The live wording passes.
    let live = "/// mode-bit test refuses a mode-writable root, but on macOS it is blind\n/// to ACLs, so an ACL-broadened `0755` root is accepted, and the";
    assert!(
        cli_comment_states_the_acl_blindness(live),
        "ACL-blindness pin must accept the live wording"
    );
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L5 (row 1266): the H2.33 audit in
/// `tests/redteam_battery.rs` (`h2_33_cfg_audit`) used to scan only the
/// core crate's `src/`, so the CLI crate's environment-variable reads
/// were invisible to it -- the shipped CLI had env-var-controlled
/// behaviour (the `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` test seam)
/// the audit could not see. This test is the mirror of that audit for
/// the CLI crate's own sources: it enforces the same two rules here --
/// no `debug_assert!` / `cfg!(debug_assertions)` outside `//` comments,
/// and no runtime environment-variable read outside the allowlist below.
/// It lives here (not only in the red-team battery) because the core
/// package excludes `cli/**`: on a packaged crate the battery silently
/// skips the absent CLI directory, while this crate ships its own
/// sources, so this test always runs here. The allowlist is duplicated
/// from `h2_33_cfg_audit`; update both copies together.
const H2_33_ALLOWED_ENV_VARS: [&str; 2] = [
    "ACTIVE_INFINITY_SIGN_SEED",
    "ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT",
];

/// The mirror of `h2_33_cfg_audit` for one source line: the debug
/// patterns match only outside `//` comments (the `lib.rs` doc comments
/// narrate the seam's debug-only history in prose), and an env read
/// whose name is not a string literal fails closed.
fn h2_33_cli_line_is_clean(file: &std::path::Path, line: &str) -> Result<(), String> {
    let code = line.split_once("//").map_or(line, |(code, _)| code);
    if code.contains("debug_assert!") || code.contains("cfg!(debug_assertions)") {
        return Err(format!(
            "{} contains a debug-only assertion or branch",
            file.display()
        ));
    }
    for marker in ["env::var(\"", "env::var_os(\""] {
        let mut rest = code;
        while let Some(at) = rest.find(marker) {
            let after = &rest[at + marker.len()..];
            let Some(end) = after.find('"') else {
                return Err(format!(
                    "{} has an environment-variable read whose name is not a string literal",
                    file.display()
                ));
            };
            let name = &after[..end];
            if !H2_33_ALLOWED_ENV_VARS.contains(&name) {
                return Err(format!(
                    "{} reads environment variable `{}` outside the H2.33 allowlist",
                    file.display(),
                    name
                ));
            }
            rest = &after[end + 1..];
        }
    }
    Ok(())
}

#[test]
fn cli_sources_pass_the_h2_33_audit() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("cli src exists").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                files.push(path);
            }
        }
    }
    assert!(!files.is_empty(), "no CLI source files found");
    for file in files {
        let text = fs::read_to_string(&file).expect("cli source reads");
        for line in text.lines() {
            h2_33_cli_line_is_clean(&file, line).unwrap_or_else(|error| panic!("{error}"));
        }
    }
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F3: process-environment mutation is
/// confined to the two single-test targets
/// (`tests/parent_shell_seam.rs`, `tests/parent_sign_seed.rs`). The guards
/// there mutate the process environment, which is not thread-safe (see the
/// target headers for the mechanism); the shared `cli_tests` binary runs its
/// ~70 tests concurrently, so no mutation may live here. This pin scans
/// every `.rs` file under this crate's `tests/` for the mutation calls and
/// requires the hit set to be exactly the two single-test targets; it also
/// requires each target to hold exactly one test, the expected test, and the
/// confinement + edition-2024 notes. A doc-gate pin in the root crate cannot
/// do this: the root package excludes `cli/**`, so a root test reading these
/// files would panic on a packaged crate (the L6 move precedent).
/// The needles are assembled from parts, never written as one literal: this
/// test's own source is one of the scanned files, and a literal needle here
/// would trip the scan it runs.
fn process_env_mutation_needles() -> [String; 2] {
    [
        ["std::env::set_", "var("].concat(),
        ["std::env::remove_", "var("].concat(),
    ]
}

#[test]
fn process_env_mutation_is_confined_to_the_single_test_targets() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let needles = process_env_mutation_needles();
    let mut hits: Vec<String> = Vec::new();
    let mut stack = vec![tests.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("cli tests dir exists").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).expect("cli test source reads");
                if needles.iter().any(|needle| text.contains(needle.as_str())) {
                    hits.push(
                        path.strip_prefix(&tests)
                            .expect("scanned file is under tests")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
    }
    hits.sort();
    assert_eq!(
        hits,
        vec![
            "parent_shell_seam.rs".to_string(),
            "parent_sign_seed.rs".to_string(),
        ],
        "process-env mutation must live only in the two single-test targets, found in: {hits:?}"
    );
    for (file, test_fn) in [
        (
            "parent_shell_seam.rs",
            "unarmed_commands_succeed_when_the_parent_shell_arms_the_seam",
        ),
        (
            "parent_sign_seed.rs",
            "a_parent_sign_seed_does_not_sign_or_break_a_plain_store_put",
        ),
    ] {
        let text = fs::read_to_string(tests.join(file)).expect("single-test target exists");
        assert_eq!(
            text.matches("#[test]").count(),
            1,
            "{file} must hold exactly one test"
        );
        assert!(
            text.contains(&format!("fn {test_fn}")),
            "{file} must hold {test_fn}"
        );
        assert!(
            text.contains("process-env mutation is confined"),
            "{file} must carry the confinement note"
        );
        assert!(
            text.contains("edition 2024"),
            "{file} must carry the edition-2024 note"
        );
    }
}
