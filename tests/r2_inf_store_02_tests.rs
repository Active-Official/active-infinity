//! R2-INF-STORE-02: `Store::open` checks permission bits, never ownership.
//!
//! A root owned by another uid is accepted when its mode is `0755`: the
//! writability check assumes the directory's owner is the caller, but the
//! owner is the one with write permission, so a foreign-owned `0755` root
//! lets a stranger plant, replace, or delete objects. The fix compares the
//! root's owner uid against the process euid at open (and in `ensure_root`)
//! and refuses a foreign-owned root for a writable store; deliberate shared
//! reads move to `Store::open_read_only`.
//!
//! Phase A (fail-before) file: the two Unix tests below compile on the
//! UNFIXED tree. `open_refuses_a_foreign_owned_root` MUST fail there
//! (open accepts the foreign root); `open_accepts_own_0755_root` MUST pass
//! (the marathon blessing for an own `0755` directory). The read-only
//! tests are added with the fix (Phase B): they call `open_read_only`,
//! which does not exist on the unfixed tree.
//!
//! Fixture: a foreign-owned root is a directory whose owner uid differs
//! from the process euid and whose mode has no group/world-writable bit,
//! so the ownership check is the ONLY thing that can refuse it. The path
//! comes from `R2_FOREIGN_ROOT` when set (the audit probe P2 protocol: a
//! harness that plants such a root points the test at it); otherwise
//! `/root` is used when it qualifies (root-owned `0700` on WSL Ubuntu,
//! stat-able by an unprivileged user). When neither qualifies the test
//! SKIPS with a message instead of failing: it cannot plant a
//! foreign-owned directory without root, and a vacuous failure would be
//! an environment complaint, not a code verdict. The skip is loud
//! (`eprintln!` + `cargo test -- --nocapture` shows it) and the WSL
//! evidence runs show the test exercising the real fixture.
//!
//! Read-only tests: `Store::open_read_only` accepts a foreign-owned root
//! for reads and fails every write method closed. The write-method
//! enumeration is complete for the public API: `put`, `put_module`
//! (which delegates to `put`), and `put_signed` (signatures feature,
//! separate test). The private write path (`store_bytes`/`commit`) is
//! reachable only through those three, and `ensure_root` repeats the
//! refusal, so gating the three public entries closes every write.
//! `open_read_only` also creates no directory, sweeps no stale scratch
//! files, and writes no pin file: opening it has no write side effect.

use std::fs;
use std::path::PathBuf;

use active_infinity::{encode, InfinityModule, Inode, Limits, Store};

#[cfg(feature = "signatures")]
use active_infinity::SignedImage;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;

fn module_with(label: &str) -> InfinityModule {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str(label.to_string()));
    module.set_root(Some(value));
    module
}

fn image(label: &str) -> Vec<u8> {
    encode(&module_with(label)).expect("encode")
}

/// The object files (`.ainf`) under `root`: a refused write must publish
/// none, so the count pins "nothing landed" without needing a hash.
fn object_files(root: &std::path::Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ainf"))
        .collect()
}

/// The process euid, without a `libc` edge in the test: a file this
/// process creates on a local filesystem is owned by its euid.
#[cfg(unix)]
fn own_uid(probe_dir: &Path) -> u32 {
    let probe = probe_dir.join(".store02-euid-probe");
    fs::write(&probe, b"euid probe").expect("write euid probe");
    let uid = fs::metadata(&probe).expect("probe metadata").uid();
    let _ = fs::remove_file(&probe);
    uid
}

/// A foreign-owned root for this test run, or `None` when no such root is
/// available. `R2_FOREIGN_ROOT`, when set, MUST qualify (the harness
/// promised a fixture); `/root` is the fallback when it qualifies.
#[cfg(unix)]
fn foreign_root_fixture() -> Option<PathBuf> {
    let base = tempfile::tempdir().expect("tempdir");
    let euid = own_uid(base.path());
    let qualifies = |path: &Path| -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        if meta.mode() & 0o022 != 0 {
            return false;
        }
        meta.uid() != euid
    };
    if let Ok(env_root) = std::env::var("R2_FOREIGN_ROOT") {
        let path = PathBuf::from(&env_root);
        assert!(
            qualifies(&path),
            "R2_FOREIGN_ROOT={env_root} does not qualify as a foreign-owned \
             non-writable root (missing, a link, not a directory, writable, \
             or owned by euid {euid})"
        );
        return Some(path);
    }
    let root = Path::new("/root");
    if qualifies(root) {
        return Some(root.to_path_buf());
    }
    eprintln!(
        "SKIP: no foreign-owned non-writable root available \
         (R2_FOREIGN_ROOT unset, /root does not qualify for euid {euid})"
    );
    None
}

/// R2-INF-STORE-02: opening a writable store on a stably-planted
/// foreign-owned `0755`-class root is refused. Deterministic, no race:
/// the root is foreign-owned before `Store::open` runs, and the only
/// check that can refuse it is the ownership comparison.
#[cfg(unix)]
#[test]
fn open_refuses_a_foreign_owned_root() {
    let Some(root) = foreign_root_fixture() else {
        return;
    };
    let meta = fs::symlink_metadata(&root).expect("fixture metadata");
    eprintln!(
        "opening root {} owned by uid {} mode {:o}",
        root.display(),
        meta.uid(),
        meta.mode() & 0o7777
    );
    let error = Store::open(&root).expect_err("a foreign-owned root is refused at open");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("store root is owned by another user"),
        "{error}"
    );
}

/// R2-INF-STORE-02 control: an OWN `0755` root is still accepted. The
/// marathon test `a_group_or_world_writable_root_is_refused` blesses
/// `0755` for an own directory; the ownership fix must not break it.
#[cfg(unix)]
#[test]
fn open_accepts_own_0755_root() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    fs::create_dir(&root).expect("create");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    let store = Store::open(&root).expect("an own 0755 root is accepted");
    let bytes = image("r2-store-02-own-0755");
    let hash = store.put(&bytes).expect("put into an own 0755 root");
    assert_eq!(store.get(&hash).expect("get"), bytes);
}

/// R2-INF-STORE-02: the read-only constructor accepts a foreign-owned
/// root for reads. Same fixture as the refusal test; here the open must
/// succeed, reads run, and the write fails closed.
#[cfg(unix)]
#[test]
fn open_read_only_accepts_a_foreign_owned_root_for_reads() {
    let Some(root) = foreign_root_fixture() else {
        return;
    };
    let store = Store::open_read_only(&root).expect("a read-only open accepts a foreign root");
    assert_eq!(store.len(), 0, "the foreign root holds no objects");
    let absent = [0x42u8; 32];
    let error = store
        .get(&absent)
        .expect_err("a get on an empty read-only store fails");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("object is absent or unreadable"),
        "{error}"
    );
    let error = store
        .put(&image("r2-store-02-read-only-foreign"))
        .expect_err("a put on a read-only store fails closed");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(format!("{error}").contains("store is read-only"), "{error}");
    assert_eq!(
        object_files(&root).len(),
        0,
        "the refused write must publish no object into the foreign root"
    );
}

/// The read-only refusal every write test below asserts: one store code
/// and the read-only message, so a write on a read-only handle is
/// distinguishable from a root or object refusal.
fn assert_read_only(error: &active_infinity::Error) {
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(format!("{error}").contains("store is read-only"), "{error}");
}

/// R2-INF-STORE-02: every write method on a read-only handle fails
/// closed, while reads keep working. The store is seeded through a
/// writable handle first, so the read assertions prove the objects are
/// really there to read. Runs on every platform: the read-only flag is
/// not a Unix check.
#[test]
fn open_read_only_refuses_every_write_method() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    let writer = Store::open(&root).expect("seed store");
    let first = image("r2-store-02-read-only-first");
    let hash_first = writer.put(&first).expect("seed put");
    assert_eq!(writer.get(&hash_first).expect("seed get"), first);
    drop(writer);

    let reader = Store::open_read_only(&root).expect("read-only open");
    assert_eq!(reader.get(&hash_first).expect("read-only get"), first);
    assert!(reader.contains(&hash_first), "read-only contains");
    assert_eq!(reader.len(), 1, "read-only len");

    let second = image("r2-store-02-read-only-second");
    assert_read_only(
        &reader
            .put(&second)
            .expect_err("a put on a read-only store fails closed"),
    );
    assert_read_only(
        &reader
            .put_module(&module_with("r2-store-02-read-only-module"))
            .expect_err("a put_module on a read-only store fails closed"),
    );
    assert_eq!(
        object_files(&root).len(),
        1,
        "the refused writes must publish no object"
    );

    // `with_limits` preserves the flag: the re-opened handle still
    // accepts the (own) root, still reads, and still refuses writes.
    let strict = reader
        .with_limits(Limits::default())
        .expect("with_limits on a read-only handle");
    assert_eq!(
        strict.get(&hash_first).expect("strict read-only get"),
        first
    );
    assert_read_only(
        &strict
            .put(&second)
            .expect_err("a put on a re-limited read-only store fails closed"),
    );
    assert_eq!(
        object_files(&root).len(),
        1,
        "the refused write must publish no object"
    );

    // The root is undamaged: a writable handle still writes into it.
    let writer = Store::open(&root).expect("reopen writable");
    let hash_second = writer.put(&second).expect("put after read-only use");
    assert_eq!(writer.get(&hash_second).expect("get second"), second);
    assert_eq!(writer.len(), 2);
}

/// R2-INF-STORE-02: `put_signed` on a read-only handle fails closed
/// before the envelope is verified or written. The envelope is valid
/// (signed over the second image), so only the read-only gate can
/// refuse it.
#[cfg(feature = "signatures")]
#[test]
fn open_read_only_refuses_put_signed() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    let writer = Store::open(&root).expect("seed store");
    let first = image("r2-store-02-read-only-signed-first");
    let hash_first = writer.put(&first).expect("seed put");
    drop(writer);

    let reader = Store::open_read_only(&root).expect("read-only open");
    assert_eq!(reader.get(&hash_first).expect("read-only get"), first);
    let signed =
        SignedImage::sign_with_seed(image("r2-store-02-read-only-signed-second"), &[9u8; 32])
            .expect("sign");
    assert_read_only(
        &reader
            .put_signed(&signed)
            .expect_err("a put_signed on a read-only store fails closed"),
    );
    assert_eq!(
        object_files(&root).len(),
        1,
        "the refused write must publish no object and no envelope"
    );
    assert!(
        reader
            .get_signature(&hash_first)
            .expect("read-only get_signature")
            .is_none(),
        "no envelope was ever stored"
    );
}

/// R2-INF-STORE-02: a read-only open never creates a missing root.
/// Opening it has no write side effect on the directory.
#[test]
fn open_read_only_does_not_create_a_missing_root() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("missing-store");
    assert!(!root.exists(), "fixture: the root does not exist yet");
    let error = Store::open_read_only(&root).expect_err("a read-only open of a missing root fails");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        !root.exists(),
        "the failed read-only open must not create the root"
    );
}

/// R2-INF-STORE-02: a read-only open never sweeps stale scratch files.
/// A scratch file backdated past the 24-hour staleness horizon survives
/// the read-only open, and the control proves it was stale enough to
/// sweep: a writable open on the same root removes it.
#[test]
fn open_read_only_does_not_sweep_stale_scratch() {
    use std::time::{Duration, SystemTime};

    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    let _writer = Store::open(&root).expect("seed store");
    // A scratch name the store itself would create:
    // `.<64 hex>.ainf.tmp.<pid>.<slot>`.
    let scratch = root.join(format!(
        ".{}.ainf.tmp.{}.0",
        "a".repeat(64),
        std::process::id()
    ));
    fs::write(&scratch, b"stale scratch bytes").expect("plant scratch");
    let stale = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
    // Write access, not a read-only open: on Windows `set_modified`
    // needs FILE_WRITE_ATTRIBUTES, which a read-only handle does not
    // have (the read-only open failed with PermissionDenied there).
    fs::OpenOptions::new()
        .write(true)
        .open(&scratch)
        .expect("open scratch")
        .set_modified(stale)
        .expect("backdate scratch");

    let _reader = Store::open_read_only(&root).expect("read-only open");
    assert!(
        scratch.exists(),
        "a read-only open must not sweep a stale scratch file"
    );

    let _writer = Store::open(&root).expect("writable open (control)");
    assert!(
        !scratch.exists(),
        "control: a writable open sweeps the same stale scratch file"
    );
}
