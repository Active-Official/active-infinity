//! R2-INF-STORE-01: the store root's writability is re-checked on every
//! write (`ensure_root`), and the create path re-validates the root it
//! just created.
//!
//! Part (a) of the audit's recommended fix — re-validating the created
//! root after creation — landed in main as `ccbf308` ("CAND-R2-INF-
//! CLI03-R3-F3-R1-A1: re-validate a created store root after creation")
//! and is pinned here by two deterministic pre-planted tests: opening
//! on a stably-planted symlink root refuses, and opening on a
//! stably-planted 0777 root refuses. No race, no attacker thread. (The
//! racy negative-form adaptations of the audit probes P1a/P1b were
//! drafted first and then dropped: both probes check the path AFTER
//! `Store::open` returns, so a swap landing between the return and the
//! check records a false "hit" even though the code is correct —
//! coordinator adjudication, TAKEOVER 180. The P1a/P1b probe runs stay
//! as handover evidence, not repo tests.)
//!
//! Part (b) — the `ensure_root` writability re-check — is the fix this
//! suite was written for: `post_open_root_chmodded_world_writable_is_
//! refused_on_write` fails on the tree without it (the `put` succeeds
//! into the chmod-0777 root) and passes with it. The pre-commit
//! re-check is pinned separately by the hook unit test
//! `a_root_chmodded_world_writable_before_commit_is_refused_at_commit`
//! in `src/store.rs` (`store_bytes_root_swap_tests`).

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
use active_infinity::{encode, InfinityModule, Inode, Store};

#[cfg(unix)]
fn module_with(label: &str) -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(label.into()));
    module.set_root(Some(root));
    module
}

/// The object files (`.ainf`) under `root`: a refused write must publish
/// none, so the count pins "nothing landed" without needing a hash.
#[cfg(unix)]
fn object_files(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ainf"))
        .collect()
}

/// Restores the store root to 0700 when dropped, so the tempdir can be
/// cleaned up and a later `put` observes the restored root even if an
/// assertion above panics.
#[cfg(unix)]
struct RestoreRootMode<'a> {
    root: &'a Path,
}

#[cfg(unix)]
impl Drop for RestoreRootMode<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(self.root, fs::Permissions::from_mode(0o700));
    }
}

/// R2-INF-STORE-01 (b): a root that becomes group/world-writable AFTER
/// open is refused on the next write, and the handle is not poisoned:
/// restoring 0700 lets the same `put` succeed. Unix only: the policy is
/// a mode-bit check (`is_group_or_world_writable` is a stub off Unix,
/// matching the open-path check).
#[cfg(unix)]
#[test]
fn post_open_root_chmodded_world_writable_is_refused_on_write() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    let store = Store::open(&root).expect("store");
    let first = encode(&module_with("r2-store-01-first")).expect("encode first");
    let hash_first = store
        .put(&first)
        .expect("first put succeeds on the 0700 root");
    assert_eq!(store.get(&hash_first).expect("get first"), first);

    // The root becomes world-writable after open: the next write must
    // refuse with the same message the open-path check uses.
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod 0777");
    let restore = RestoreRootMode { root: &root };
    let second = encode(&module_with("r2-store-01-second")).expect("encode second");
    let error = store
        .put(&second)
        .expect_err("a put into a world-writable root is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("store root is group- or world-writable"),
        "{error}"
    );
    assert_eq!(
        object_files(&root).len(),
        1,
        "the refused write must publish no object into the widened root"
    );
    // The check is per-write: restoring 0700 lets the same put succeed.
    drop(restore);
    let hash_second = store
        .put(&second)
        .expect("the same put succeeds once 0700 is restored");
    assert_eq!(store.get(&hash_second).expect("get second"), second);
}

/// R2-INF-STORE-01 (a), deterministic form: a symlink root planted
/// BEFORE open is refused. No race, no attacker thread: the root is
/// stably a symlink when `Store::open` runs, and the open-path check
/// (`validate_root_metadata` on `symlink_metadata`, which never
/// follows links) refuses it.
#[cfg(unix)]
#[test]
fn create_path_refuses_a_preplanted_symlink_root() {
    let base = tempfile::tempdir().expect("tempdir");
    let victim = base.path().join("victim");
    fs::create_dir(&victim).expect("victim dir");
    let root = base.path().join("store");
    std::os::unix::fs::symlink(&victim, &root).expect("plant symlink root");
    let error = Store::open(&root).expect_err("a symlinked root is refused at open");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("store root is a symbolic link"),
        "{error}"
    );
}

/// R2-INF-STORE-01 (a), deterministic form: a group/world-writable
/// root planted BEFORE open is refused. No race, no attacker thread:
/// the root is stably mode 0777 when `Store::open` runs, and the
/// open-path check refuses it with the same message the (b) write-path
/// check uses.
#[cfg(unix)]
#[test]
fn create_path_refuses_a_preplanted_world_writable_root() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    fs::create_dir(&root).expect("plant dir");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod 0777");
    let _restore = RestoreRootMode { root: &root };
    let error = Store::open(&root).expect_err("a world-writable root is refused at open");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("store root is group- or world-writable"),
        "{error}"
    );
}
