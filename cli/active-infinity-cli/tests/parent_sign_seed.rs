//! CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F3: the parent-sign-seed test, alone
//! in its own integration target.
//!
//! This file is one of the two targets where process-env mutation is confined
//! (the other is `tests/parent_shell_seam.rs`): its `ParentSignSeedVar` guard
//! sets the process environment, which is not thread-safe -- on Unix `setenv`
//! can realloc `environ` while another thread's spawn walks it, a
//! use-after-free crash of the whole test binary, not a red test. In the
//! shared `cli_tests` binary this test ran alongside ~70 other tests spawning
//! children, so the mutation was live next to concurrent readers. Here the
//! test is the binary's ONLY test: libtest runs it on one thread, no other
//! test thread spawns a child while the guard holds the variable, and cargo
//! runs each test binary as its own process, so a mutation in this process
//! cannot reach any other binary's environment. (The row said cargo runs test
//! binaries sequentially; it may in fact run them concurrently, but as
//! separate processes -- the safety property holds either way.)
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

/// Restores `ACTIVE_INFINITY_SIGN_SEED` in the test process when dropped
/// (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F2): the hermeticity test sets the
/// variable process-wide, and the previous value -- if any -- must come
/// back, so a developer shell that already had it set (the scenario
/// under test) is not disturbed for the rest of the run. The mirror of
/// `ParentSeamVar` above, for the seed rather than the seam.
/// NOTE (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F3): the snapshot uses
/// `std::env::var_os`, not `var(...).ok()`: a prior non-Unicode value is
/// restored exactly instead of being removed on drop. NOTE (edition
/// 2024): `set_var` / `remove_var` become `unsafe` in edition 2024;
/// after an edition bump this guard needs `unsafe` blocks.
struct ParentSignSeedVar(Option<std::ffi::OsString>);

impl ParentSignSeedVar {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("ACTIVE_INFINITY_SIGN_SEED");
        std::env::set_var("ACTIVE_INFINITY_SIGN_SEED", value);
        Self(previous)
    }
}

impl Drop for ParentSignSeedVar {
    fn drop(&mut self) {
        match self.0.take() {
            Some(value) => {
                std::env::set_var("ACTIVE_INFINITY_SIGN_SEED", value);
            }
            None => std::env::remove_var("ACTIVE_INFINITY_SIGN_SEED"),
        }
    }
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F2: a parent shell exporting
/// `ACTIVE_INFINITY_SIGN_SEED` must neither break nor sign a plain
/// `store put`. The seed is read unconditionally by `signing_seed` for
/// every `store put`, so before the `env_clear` in `cli()` an empty
/// parent seed made every plain put fail with exit 2, and a valid parent
/// seed silently signed every plain put (a signature-negative
/// expectation -- "no .sig", `store signature` fails -- went
/// ambient-dependent). Both arms set the variable process-wide, exactly
/// as a parent shell would, and restore it on drop; the child starts
/// from the cleared environment, so it must see neither value. Arm 1
/// (empty seed): the put succeeds and the object is unsigned. Arm 2
/// (valid seed): the put succeeds, stays unsigned, and stderr carries
/// no "signed with the seed" note -- the seed never reached the child.
/// The arms run in one test, like the three arms of
/// `unarmed_commands_succeed_when_the_parent_shell_arms_the_seam`: two
/// tests setting the same process-wide variable in parallel could hand
/// each other's child the wrong value.
#[test]
fn a_parent_sign_seed_does_not_sign_or_break_a_plain_store_put() {
    let dir = sandbox("parent-sign-seed");
    let image_path = dir.join("image.ainf");
    write(&image_path, &image(6));
    let seed = "01".repeat(32);

    // Arm 1: an empty parent seed. Without the strip the put fails
    // with exit 2 ("is set but empty") and no object is stored.
    let store = dir.join("store-empty");
    let store_arg = store.to_str().expect("store path");
    let _restore_empty = ParentSignSeedVar::set("");
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert_eq!(put.status.code(), Some(0), "{}", stderr(&put));
    assert!(
        !stderr(&put).contains("is set but empty"),
        "stderr must not name an empty seed the child never saw: {}",
        stderr(&put)
    );
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    let signature = run(&["store", "signature", &hash, "--root", store_arg]);
    assert!(
        !signature.status.success(),
        "store signature must fail for an unsigned object, got {}: {}",
        signature.status,
        stderr(&signature)
    );
    drop(_restore_empty);

    // Arm 2: a valid parent seed. Without the strip the put signs the
    // object: `store signature` would exit 0 and print the signer key,
    // and stderr would carry the "signed with the seed" note. A
    // separate store keeps the arms independent.
    let store = dir.join("store-valid");
    let store_arg = store.to_str().expect("store path");
    let _restore_valid = ParentSignSeedVar::set(seed.as_str());
    let put = run(&[
        "store",
        "put",
        image_path.to_str().expect("image path"),
        "--root",
        store_arg,
    ]);
    assert_eq!(put.status.code(), Some(0), "{}", stderr(&put));
    assert!(
        !stderr(&put).contains("signed with the seed from ACTIVE_INFINITY_SIGN_SEED"),
        "stderr must not claim a signature from a seed the child never saw: {}",
        stderr(&put)
    );
    let hash = stdout(&put).trim().to_string();
    assert_eq!(hash.len(), 64);
    let signature = run(&["store", "signature", &hash, "--root", store_arg]);
    assert!(
        !signature.status.success(),
        "store signature must fail: the parent seed must not sign a plain put, got {}: {}",
        signature.status,
        stderr(&signature)
    );
    drop(_restore_valid);
}
