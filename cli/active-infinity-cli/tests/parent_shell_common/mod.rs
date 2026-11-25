//! Shared helpers for the two single-test parent-environment targets
//! (`tests/parent_shell_seam.rs`, `tests/parent_sign_seed.rs`).
//!
//! This module is NOT a test target: it lives in a subdirectory, so cargo
//! does not auto-discover it (only `tests/*.rs` and `tests/*/main.rs`
//! become targets). Each single-test target includes it with
//! `mod parent_shell_common;` and imports the helpers with
//! `use parent_shell_common::*;`.
//!
//! The helpers are copied verbatim from
//! `cli/active-infinity-cli/tests/cli_tests.rs` (same bodies, same
//! comments), so the moved tests behave exactly as they did in the shared
//! binary. The visibility changed (`fn` -> `pub fn`) because a glob import
//! from the parent can only see public items. `run_env` is NOT here: only
//! the seam target uses it, so it lives in `tests/parent_shell_seam.rs`
//! (a shared-but-unused helper would trip `-D warnings` in the seed
//! target). The `Sandbox::path` accessor is omitted for the same reason:
//! the moved tests never call it (they use `Deref`/`AsRef`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use active_infinity::encode;
use active_infinity::interop::from_active_source;

pub fn cli() -> Command {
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

pub struct Sandbox {
    path: PathBuf,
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

pub fn sandbox(name: &str) -> Sandbox {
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

pub fn run(args: &[&str]) -> Output {
    cli().args(args).output().expect("spawn cli")
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn image(seed: usize) -> Vec<u8> {
    let source = format!(
        "[app]\nname = \"service-{seed}\"\nhost = \"node-{seed}.internal\"\nport = {}\nratio = {}%\n",
        8000 + seed,
        seed + 5
    );
    let module = from_active_source(&source, "test.active").expect("parse");
    encode(&module).expect("encode")
}

pub fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write");
}
