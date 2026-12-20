//! CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F3: the parent-shell seam test, alone
//! in its own integration target.
//!
//! This file is one of the two targets where process-env mutation is confined
//! (the other is `tests/parent_sign_seed.rs`): its `ParentSeamVar` guard sets
//! the process environment, which is not thread-safe -- on Unix `setenv` can
//! realloc `environ` while another thread's spawn walks it, a use-after-free
//! crash of the whole test binary, not a red test. In the shared `cli_tests`
//! binary this test ran alongside ~70 other tests spawning children, so the
//! mutation was live next to concurrent readers. Here the test is the
//! binary's ONLY test: libtest runs it on one thread, no other test thread
//! spawns a child while the guard holds the variable, and cargo runs each
//! test binary as its own process, so a mutation in this process cannot reach
//! any other binary's environment. (The row said cargo runs test binaries
//! sequentially; it may in fact run them concurrently, but as separate
//! processes -- the safety property holds either way.)
//!
//! The confinement is pinned by
//! `process_env_mutation_is_confined_to_the_single_test_targets` in
//! `cli/active-infinity-cli/tests/cli_tests.rs`, which scans every `.rs`
//! file under that crate's `tests/` and requires the mutation to appear in
//! exactly these two targets.
//!
//! NOTE (edition 2024): `set_var` / `remove_var` become `unsafe` in edition
//! 2024; after an edition bump this guard needs `unsafe` blocks. The crate
//! is edition 2021 today, so the calls compile as safe.

mod parent_shell_common;

use parent_shell_common::*;
use std::fs;
use std::process::Output;

/// Restores `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` in the test
/// process when dropped (CAND-R2-INF-CLI03-R3-F1-R1-L4): the hermeticity
/// test sets the variable process-wide, and the previous value -- if
/// any -- must come back, so a developer shell that already had it set
/// (the scenario under test) is not disturbed for the rest of the run.
/// NOTE (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F3): the snapshot uses
/// `std::env::var_os`, not `var(...).ok()`: a prior non-Unicode value is
/// restored exactly instead of being removed on drop. NOTE (edition
/// 2024): `set_var` / `remove_var` become `unsafe` in edition 2024;
/// after an edition bump this guard needs `unsafe` blocks.
struct ParentSeamVar(Option<std::ffi::OsString>);

impl ParentSeamVar {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT");
        std::env::set_var("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", value);
        Self(previous)
    }
}

impl Drop for ParentSeamVar {
    fn drop(&mut self) {
        match self.0.take() {
            Some(value) => {
                std::env::set_var("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", value);
            }
            None => std::env::remove_var("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT"),
        }
    }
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

/// CAND-R2-INF-CLI03-R3-F1-R1-L4: the test environment is hermetic.
///
/// `cli()` strips `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` from every
/// child it spawns, so a developer or CI shell that has the variable set
/// cannot break unarmed commands: with the variable set in the parent
/// (test) process's environment, an unarmed `encode` -- which reaches
/// `write_output` with no forbidden root -- still succeeds. The armed
/// child is the other half of the control: the same `encode` armed
/// through `run_env` still refuses, which proves the strip does not
/// prevent arming (`run_env` sets the variable after `cli()` removes
/// it, and `Command::env` wins over the earlier `env_remove`). The
/// store-get arm is the positive control from finding 1: the same `get`
/// armed with the real store root succeeds even though the parent shell
/// names an unrelated directory, so arming overrides both the inherited
/// value and the strip on the production path. Without the strip this
/// test fails at the first assertion: the unarmed `encode` is refused
/// with the seam error (probe: checks-log legs P1a/P1b).
///
/// The variable is set process-wide for the duration of this test, so
/// it is restored by a guard on drop (its previous value, if any --
/// including the case where the developer shell already had it set, which
/// is the scenario under test). The strip in `cli()` makes the CHILD
/// outcome deterministic, but it does NOT make the process-wide mutation
/// safe while other tests run in parallel: a parallel test's `run()`
/// spawns a child while this test's guard mutates the shared environment,
/// and `set_var` is not thread-safe. Nor is every child spawned through
/// `cli()`: `mark_sparse` shells out to `fsutil`, `link_dir` to `cmd`,
/// and `grant_everyone_read` to `icacls`, all inheriting the parent
/// environment. The safety here comes from the move, not the strip: this
/// test is alone in its binary (see the file header), so no other test
/// thread spawns a child while the guard holds the variable. The seam
/// itself lives in the CLI binary, not in the linked `active_infinity`
/// library, so no test calls `write_output` in-process.
#[test]
fn unarmed_commands_succeed_when_the_parent_shell_arms_the_seam() {
    let dir = sandbox("parent-shell-seam");
    let source = dir.join("app.active");
    write(
        &source,
        b"[app]\nname = \"service\"\nhost = \"node.internal\"\nport = 8000\nratio = 5%\n",
    );
    let unrelated = dir.join("unrelated");
    let _restore = ParentSeamVar::set(unrelated.to_str().expect("unrelated path"));

    // Arm 1: the unarmed `encode` (to stdout, so `write_output` is
    // reached with no forbidden root) succeeds even though the parent
    // shell has the seam armed. Without the strip in `cli()` this fails
    // at this assertion with the seam error.
    let encoded = run(&["encode", source.to_str().expect("source path")]);
    assert!(encoded.status.success(), "{}", stderr(&encoded));
    assert!(
        !stdout(&encoded).is_empty(),
        "encode must write the image to stdout"
    );

    // Arm 2: the same `encode` armed through `run_env` still refuses --
    // the strip does not prevent arming. The refusal must name the
    // seam, not `store get`: this is an encode, and the error is generic
    // since L4.
    let refused = run_env(
        &["encode", source.to_str().expect("source path")],
        &[(
            "ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT",
            unrelated.to_str().expect("unrelated path"),
        )],
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("without the store root"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !stderr(&refused).contains("store get"),
        "the seam error must not blame store get for an encode: {}",
        stderr(&refused)
    );

    // Arm 3 (the positive control from finding 1): a `store get` armed
    // with the real store root succeeds even though the parent shell
    // names an unrelated directory -- arming overrides both the
    // inherited value and the strip. `store put` needs no arming: it
    // never reaches `write_output`, so it runs unarmed here.
    let image_path = dir.join("image.ainf");
    let bytes = image(89);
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
    let armed = run_env(
        &get_args,
        &[("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", store_arg)],
    );
    assert!(armed.status.success(), "{}", stderr(&armed));
    assert_eq!(fs::read(&restored).expect("restored"), bytes);
}
