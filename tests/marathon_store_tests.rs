//! Marathon I-08: the local store's write, commit, read and inventory paths.
//!
//! Each case pins one property the store promises and the pre-hardening code
//! did not hold: canonical-only reads, bounded reads, no write through a
//! planted path, one envelope per object, and an inventory that counts objects
//! rather than file names.

use std::fs;
use std::path::Path;

use active_infinity::{encode, InfinityModule, Inode, Store};

fn module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("stored".into()));
    let secret = module.push(Inode::Secret(active_infinity::SecretBytes::from(
        "store-canary",
    )));
    let root = module.push(Inode::Table {
        fields: vec![("name".into(), name), ("secret".into(), secret)],
    });
    module.set_root(Some(root));
    module
}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Blake3 over the image with the header hash field zeroed, matching the
/// encoder: an image can be re-hashed after a deliberate header change so the
/// reader's first check (integrity) passes and a later one (canonical form) is
/// the one under test.
fn image_hash(image: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&image[..16]);
    hasher.update(&[0u8; 32]);
    hasher.update(&image[48..]);
    *hasher.finalize().as_bytes()
}

fn object_path(root: &Path, hash: &[u8; 32]) -> std::path::PathBuf {
    root.join(format!("{}.ainf", hex(hash)))
}

#[test]
fn get_refuses_a_non_canonical_image_planted_at_its_hash() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let mut doctored = image.clone();
    // Clear the canonical flag. The bytes stay structurally valid and their
    // stored hash can be made to agree, so only a canonical proof refuses it.
    doctored[8] &= !1;
    assert_ne!(doctored, image);
    let hash = image_hash(&doctored);
    doctored[16..48].copy_from_slice(&hash);
    assert_eq!(image_hash(&doctored), hash);
    fs::write(object_path(directory.path(), &hash), &doctored).expect("plant");

    let error = store
        .get(&hash)
        .expect_err("a non-canonical object is refused");
    // One code for every planted or absent object: the name comes from the
    // caller's hash, so a validation code would be an existence oracle
    // (pass 2, #9).
    assert_eq!(error.code(), "infinity/store", "{error}");
}

#[test]
fn get_refuses_an_object_larger_than_the_read_limit() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let hash = [0x11u8; 32];
    let path = object_path(directory.path(), &hash);
    let file = fs::File::create(&path).expect("create");
    // One byte past the default image ceiling. Sparse, so this is cheap; the
    // point is that the store must refuse it from the file size alone rather
    // than allocate and read a gigabyte.
    file.set_len((1u64 << 30) + 8).expect("set len");
    drop(file);

    let error = store
        .get(&hash)
        .expect_err("an oversized object is refused");
    // One answer for "no such object": an over-sized planted file must not be
    // distinguishable from an absent one (cross-cutting pass 1, #9).
    let absent = Store::open(directory.path())
        .expect("store")
        .get(&[0x22u8; 32])
        .expect_err("an absent object is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert_eq!(error.code(), absent.code(), "the two answers differ");
    assert!(
        store.contains(&hash),
        "the file exists; the read is what fails"
    );
}

/// CAND-R2-INF-CLI03-R3-F4-R1-A2: `contains` is a name-presence snapshot,
/// not a validity check. A planted file that is not a valid image still
/// answers `true`; only `get` proves the bytes. (The oversized planted file
/// above pins the same presence semantics for a file `get` refuses on size;
/// this pins it for small garbage bytes.)
#[test]
fn contains_reports_a_planted_non_image() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let hash = [0x33u8; 32];
    fs::write(
        object_path(directory.path(), &hash),
        b"planted garbage, not an image",
    )
    .expect("plant");
    assert!(
        store.contains(&hash),
        "contains answers from the name alone; a planted non-image is present"
    );
    let error = store
        .get(&hash)
        .expect_err("get must refuse planted garbage");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        !store.contains(&[0x44u8; 32]),
        "an absent name still answers false"
    );
}

/// CAND-R2-INF-CLI03-R3-F4-R1-A3: the metadata-to-open swap check in
/// `read_bounded` is Unix-only, so on Windows a file swapped under a name
/// is read, not refused -- but `get` still bounds what it returns. A valid
/// image swapped under another hash's name fails the content-hash check and
/// `get` answers with the one message; the worst case is a failed `get`,
/// never a wrong `get`. (The swap itself is a race; this pins the
/// deterministic bound that makes the inert check safe.)
#[test]
fn get_refuses_a_valid_image_swapped_under_another_hash() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let first = encode(&module()).expect("encode first");
    let first_hash = store.put(&first).expect("put first");
    // A second, distinct valid image: the same shape with a different name.
    let mut swapped = InfinityModule::new();
    let name = swapped.push(Inode::Str("swapped".into()));
    let secret = swapped.push(Inode::Secret(active_infinity::SecretBytes::from(
        "store-canary",
    )));
    let root = swapped.push(Inode::Table {
        fields: vec![("name".into(), name), ("secret".into(), secret)],
    });
    swapped.set_root(Some(root));
    let second = encode(&swapped).expect("encode second");
    assert_ne!(second, first, "the swapped image must differ");
    // The swap: the second image's bytes now sit at the first image's name.
    fs::write(object_path(directory.path(), &first_hash), &second).expect("swap object");
    assert!(
        store.contains(&first_hash),
        "the swapped file is still a regular file at the name"
    );
    let error = store
        .get(&first_hash)
        .expect_err("a swapped object must fail get");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert_eq!(
        error.to_string(),
        "store failed: object is absent or unreadable",
        "a swapped object must answer with the one generic message, got: {error}"
    );
}

#[test]
fn put_refuses_an_oversized_occupant_with_the_store_code() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let hash = image_hash(&image);
    let path = object_path(directory.path(), &hash);
    let file = fs::File::create(&path).expect("create");
    file.set_len((1u64 << 30) + 8).expect("set len");
    drop(file);

    // The occupant is store state, not the caller's input: one store code for
    // absent, oversized and mismatched objects. The read is still bounded (this
    // returns immediately instead of pulling a gigabyte into memory).
    let error = store
        .put(&image)
        .expect_err("an oversized occupant is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
}

#[test]
fn get_refuses_a_symlinked_object() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let hash = store.put(&image).expect("put");
    let path = object_path(directory.path(), &hash);
    let elsewhere = directory.path().join("elsewhere.bin");
    fs::rename(&path, &elsewhere).expect("move");
    // XPL-INF-07: the test exists on every platform. On Windows a symlink
    // needs Developer Mode or the SeCreateSymbolicLinkPrivilege privilege;
    // without it a directory at the object path exercises the same refusal
    // (`read_bounded` refuses any non-regular file) — the symlink leg runs
    // wherever it can be created.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");
        assert!(fs::symlink_metadata(&path)
            .expect("link")
            .file_type()
            .is_symlink());
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(&elsewhere, &path).is_err() {
            fs::create_dir(&path).expect("directory fixture");
        }
    }
    #[cfg(not(any(unix, windows)))]
    fs::create_dir(&path).expect("directory fixture");

    let error = store.get(&hash).expect_err("a symlinked object is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        !store.contains(&hash),
        "contains reports regular files only"
    );
}

/// Plant something at a path the store might otherwise write through. A
/// symlink is the sharper case (a write lands in the victim file); creating one
/// needs a privilege on Windows, where a hard link is the portable equivalent
/// because a truncating write still reaches the victim's inode.
fn plant_link(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    fs::hard_link(target, link).expect("hard link");
}

/// SIDs that grant access to anyone beyond the owner, SYSTEM and
/// Administrators: Everyone, BUILTIN\Users, Authenticated Users. SIDs are
/// locale-independent — the account name "Everyone" is localized (e.g.
/// "Todos" on a Spanish install), so the ACL is always read in SID form
/// (XPL-INF-07).
#[cfg(windows)]
const BROAD_SIDS: [&str; 3] = ["S-1-1-0", "S-1-5-32-545", "S-1-5-11"];

/// The SIDs holding an ACE on `path`, via PowerShell (XPL-INF-07). Panics
/// when PowerShell cannot run or the query fails: a test that cannot inspect
/// the ACL must fail closed, not pass vacuously.
///
/// The spawned `powershell` (Windows PowerShell 5.1) runs with
/// `PSModulePath` REMOVED from its environment. CI-FIX-INF-15: without this,
/// the child inherits the ambient `PSModulePath`, and on the GitHub runner
/// that ambient path is the one built by the `pwsh` (PowerShell 7) session
/// the `run: cargo test` step executes under -- it lists the PowerShell 7
/// modules directory first. Windows PowerShell 5.1 module autoload then
/// finds `Microsoft.PowerShell.Security` 7.0.0.0 (the PowerShell 7 edition)
/// before its own 3.0.0.0 edition and fails to load it into 5.1
/// (`CouldNotAutoloadMatchingModule`), so both ACL tests panic at the
/// `Get-Acl failed` assert below -- while the same tests pass from `cmd`,
/// whose `PSModulePath` holds only the 5.1 directories. An explicit
/// `Import-Module Microsoft.PowerShell.Security` does NOT fix it (it fails
/// the same way: the 7.x `Security.types.ps1xml` cannot load into 5.1,
/// `FormatXmlUpdateException`, and `Get-Acl` still fails afterwards).
/// With `PSModulePath` absent, 5.1 rebuilds its default module path (user
/// modules, `Program Files\WindowsPowerShell\Modules`, and its own system
/// directory), which holds only the 3.0.0.0 edition -- so `Get-Acl` loads
/// regardless of which shell spawned `cargo test`. The property pinned here
/// is unchanged: the SIDs are still read through `Get-Acl`, in SID form.
#[cfg(windows)]
fn acl_sids(path: &Path) -> Vec<String> {
    let script = format!(
        "(Get-Acl -LiteralPath '{}').Access | ForEach-Object {{ $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }}",
        path.display()
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .env_remove("PSModulePath")
        .output()
        .expect("spawn powershell");
    assert!(
        output.status.success(),
        "Get-Acl failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// No ACE on `path` may grant access to anyone beyond the owner, SYSTEM and
/// Administrators: the Windows equivalent of the Unix 0700/0600 modes
/// (XPL-INF-07).
#[cfg(windows)]
fn assert_no_broad_ace(path: &Path) {
    for sid in acl_sids(path) {
        assert!(
            !BROAD_SIDS.contains(&sid.as_str()),
            "{} grants access to {sid}; the store must be owner-only",
            path.display()
        );
    }
}

/// Grant Everyone directory-write access on `path` (macOS only), via
/// `chmod +a`. The grant is the directory permissions
/// `list,search,add_file,add_subdirectory,delete_child`: on macOS the
/// `read`/`write`/`append`/`execute` permissions are non-directory
/// permissions (`chmod(1)`), so the old `everyone allow write` grant
/// was inert on a directory -- it stored an ACE and left the mode at
/// `0755`, but granted no other user anything. The ACE lives in a layer
/// separate from the POSIX mode bits, so the mode stays `0755`
/// (CAND-R2-INF-CLI03-R3-F3). Panics when `chmod` cannot run or the
/// grant fails: a test that cannot broaden the root must fail closed,
/// not pass vacuously.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1: the grant changed from the
/// inert `write` to the directory permissions.)
#[cfg(target_os = "macos")]
fn grant_everyone_write_macos(path: &Path) {
    let output = std::process::Command::new("chmod")
        .arg("+a")
        .arg("everyone allow list,search,add_file,add_subdirectory,delete_child")
        .arg(path)
        .output()
        .expect("spawn chmod");
    assert!(
        output.status.success(),
        "chmod +a grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Grant Everyone plain `write` access on `path` (macOS only), via
/// `chmod +a` -- the pre-fix grant, kept ONLY as the negative control
/// for `an_inert_write_ace_does_not_count_as_broadening` below. On a
/// directory `write` is a non-directory permission (`chmod(1)`), so
/// this ACE is inert: it is stored and printed by `ls -le`, the mode
/// stays `0755`, and no other user gains anything. It must never be
/// used as the broadening fixture (see `grant_everyone_write_macos`).
/// Panics when `chmod` cannot run or the grant fails, like the real
/// grant: a control whose grant did not land would be vacuous.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1.)
#[cfg(target_os = "macos")]
fn grant_everyone_inert_write_macos(path: &Path) {
    let output = std::process::Command::new("chmod")
        .arg("+a")
        .arg("everyone allow write")
        .arg(path)
        .output()
        .expect("spawn chmod");
    assert!(
        output.status.success(),
        "chmod +a inert grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The ACL entries on `path`, via `ls -le` (macOS only): one `N: ...`
/// line per ACE, e.g. `0: group:everyone allow
/// list,search,add_file,add_subdirectory,delete_child`. The tripwire in
/// the test matches on the `add_file` substring, which is present in
/// either rendering (`everyone` or `group:everyone`) and absent from
/// the inert `everyone allow write` ACE, which carries no directory
/// permission. Panics when `ls` cannot run or the query fails: a test
/// that cannot inspect the ACL must fail closed, not pass vacuously.
#[cfg(target_os = "macos")]
fn acl_entries_macos(path: &Path) -> String {
    let output = std::process::Command::new("ls")
        .arg("-le")
        .arg(path)
        .output()
        .expect("spawn ls");
    assert!(
        output.status.success(),
        "ls -le failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Whether an `ls -le` listing shows a directory-write grant (macOS).
///
/// A directory ACE must carry one of the directory permissions
/// (`list`, `search`, `add_file`, `add_subdirectory`, `delete_child`):
/// `read`/`write`/`append`/`execute` are non-directory permissions
/// (macOS `chmod(1)`), so a bare `everyone allow write` ACE on a
/// directory is inert -- it grants no other user anything on that
/// directory. The tripwire is therefore the `add_file` substring: it
/// is present in the real directory-write rendering (`group:everyone
/// allow list,search,add_file,add_subdirectory,delete_child`) and
/// absent from the inert one. Pure function, so the discrimination is
/// unit-testable on every platform
/// (`directory_write_tripwire_rejects_the_inert_write_ace` below); the
/// macOS arm and the negative control below both call it.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1.)
fn ace_grants_directory_write(entries: &str) -> bool {
    entries.contains("add_file")
}

/// Whether a `getfacl` listing shows an effective group-write grant (Linux).
///
/// The tripwire is the access `group::` entry, capped by the `mask::`
/// entry when one is printed: an entry grants only what the mask
/// allows, so effective group write needs `w` in both. The mask line
/// is often ABSENT -- the kernel drops it when it equals the group
/// entry -- so an absent mask means no cap, not no grant: `group::rwx`
/// with no mask line is an effective grant, `group::---` with no mask
/// line is none. A `group::rwx #effective:---` line is the same fact
/// rendered per-entry; the mask line beside it says the same thing,
/// so the parser reads the entry and the mask and ignores the comment.
/// `default:` lines are the inherited default ACL, not the access
/// ACL, and are never read here. Named group entries (`group:<name>:`)
/// are not read either: the fixture grants only the owning group.
/// Pure function, so the discrimination is unit-testable on every
/// platform (`posix_default_acl_tripwire_reads_the_group_entry_not_the_mask`
/// below); the Linux control below calls it on live `getfacl` output.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5.)
fn posix_acl_effective_group_write(entries: &str) -> bool {
    let mut group: Option<&str> = None;
    let mut mask: Option<&str> = None;
    for line in entries.lines() {
        // Strip a "#effective:..." comment, if any: the entry text
        // before it is what the mask caps.
        let bare = line.split(" #").next().unwrap_or(line);
        if let Some(perms) = bare.strip_prefix("group::") {
            group = Some(perms.trim());
        } else if let Some(perms) = bare.strip_prefix("mask::") {
            mask = Some(perms.trim());
        }
    }
    let group = group.unwrap_or("---");
    let mask = mask.unwrap_or("rwx");
    group.contains('w') && mask.contains('w')
}

/// Prove the ACE on `path` grants effective directory-write access to
/// a second identity (macOS only): `sudo -u nobody touch path/probe`
/// must succeed, i.e. a user who is not the owner can create a file in
/// the directory -- the `add_file` the tripwire asserts is real, not
/// just ACE text. The probe file is removed again before returning, so
/// the store never sees it. The ancestors of `path` are made
/// traversable (`o+x`) first, because the test temp dir sits under a
/// `0700` per-user `$TMPDIR` and `nobody` could otherwise not reach
/// `path` at all; only ancestors the current user owns can be changed,
/// and a directory that is already world-traversable is left alone.
/// Changed ancestors are restored to their old mode before the
/// assertions run, so a failure does not leave the temp tree
/// traversable. `sudo -n` (non-interactive) is used: if the machine
/// cannot run passwordless `sudo`, the test fails closed with a message
/// saying so instead of hanging on a password prompt or passing
/// vacuously. (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1.)
#[cfg(target_os = "macos")]
fn assert_writable_by_nobody_macos(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    // Make every ancestor traversable by others, recording what changed
    // so it can be restored: an ancestor the current user does not own
    // (or that is already traversable) is left as it is, and the touch
    // below is the arbiter -- it fails closed if `nobody` still cannot
    // reach the directory.
    let mut changed: Vec<(std::path::PathBuf, u32)> = Vec::new();
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if let Ok(metadata) = fs::metadata(dir) {
            let mode = metadata.permissions().mode();
            if (mode & 0o001) == 0
                && fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o001)).is_ok()
            {
                changed.push((dir.to_path_buf(), mode));
            }
        }
        ancestor = dir.parent();
    }
    let probe = path.join(".nobody-probe");
    let status = std::process::Command::new("sudo")
        .arg("-n")
        .arg("-u")
        .arg("nobody")
        .arg("touch")
        .arg(&probe)
        .status()
        .expect("spawn sudo");
    // Restore the ancestors before asserting, so a failure does not
    // leave the temp tree traversable.
    for (dir, mode) in &changed {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(*mode));
    }
    assert!(
        status.success(),
        "sudo -n -u nobody touch failed with {status}: the directory-write ACE is not effective for a second identity (this needs passwordless sudo on the macOS runner; see the fix record)"
    );
    assert!(
        probe.exists(),
        "the nobody probe file was not created; the touch reported success but the file is absent"
    );
    fs::remove_file(&probe).expect("remove the nobody probe file");
}

/// Grant Everyone write access on `path` with inheritance (macOS only),
/// via `chmod +a`: the ACE is copied to every directory and file created
/// under `path` (`file_inherit`/`directory_inherit`). Panics when `chmod`
/// cannot run or the grant fails: a test that cannot broaden the parent
/// must fail closed, not pass vacuously.
#[cfg(target_os = "macos")]
fn grant_everyone_write_inheritable_macos(path: &Path) {
    let output = std::process::Command::new("chmod")
        .arg("+a")
        .arg("everyone allow add_file,add_subdirectory,file_inherit,directory_inherit")
        .arg(path)
        .output()
        .expect("spawn chmod");
    assert!(
        output.status.success(),
        "chmod +a inheritable grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The ACL entries on the directory `path` itself (macOS only), via
/// `ls -led`: `-d` lists the directory, not its contents — plain `ls -le`
/// on a directory lists the entries inside it, so an empty root shows no
/// ACE lines at all (CAND-R2-INF-CLI03-R3-F3 finding 1). Panics when `ls`
/// cannot run or the query fails: a test that cannot inspect the ACL must
/// fail closed, not pass vacuously.
#[cfg(target_os = "macos")]
fn acl_entries_of_dir_macos(path: &Path) -> String {
    let output = std::process::Command::new("ls")
        .arg("-led")
        .arg(path)
        .output()
        .expect("spawn ls");
    assert!(
        output.status.success(),
        "ls -led failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Set a POSIX default ACL on `path` granting the owning group write
/// (Linux only), via `setfacl`: the ACL is inherited by every directory
/// and file created under `path`. Panics when `setfacl` cannot run or
/// the grant fails: a test that cannot broaden the parent must fail
/// closed, not pass vacuously.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5.)
#[cfg(target_os = "linux")]
fn grant_group_write_default_acl_linux(path: &Path) {
    let output = std::process::Command::new("setfacl")
        .arg("-d")
        .arg("-m")
        .arg("g::rwx")
        .arg(path)
        .output()
        .expect("spawn setfacl");
    assert!(
        output.status.success(),
        "setfacl default grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The ACL entries on `path`, via `getfacl` (Linux only). Panics when
/// `getfacl` cannot run or the query fails: a test that cannot inspect
/// the ACL must fail closed, not pass vacuously.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5.)
#[cfg(target_os = "linux")]
fn acl_entries_linux(path: &Path) -> String {
    let output = std::process::Command::new("getfacl")
        .arg(path)
        .output()
        .expect("spawn getfacl");
    assert!(
        output.status.success(),
        "getfacl failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Grant Everyone full control on `path` (Windows only). SID form, as in
/// the CLI tests' `grant_everyone_read` (XPL-INF-07).
#[cfg(windows)]
fn grant_everyone_full_control(path: &Path) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg("*S-1-1-0:F")
        .output()
        .expect("spawn icacls");
    assert!(
        output.status.success(),
        "icacls grant failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn len_counts_objects_not_file_names() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    store.put(&image).expect("put");

    fs::write(directory.path().join("garbage.ainf"), b"not an object").expect("garbage");
    fs::write(directory.path().join("short.ainf"), b"not an object").expect("short");
    fs::write(
        directory.path().join(format!("{}.AINF", hex(&[0xab; 32]))),
        b"uppercase",
    )
    .expect("uppercase");
    fs::create_dir(directory.path().join(format!("{}.ainf", hex(&[0xcd; 32])))).expect("directory");
    fs::write(directory.path().join(".hidden.ainf"), b"hidden").expect("hidden");

    assert_eq!(store.len(), 1);
}

#[cfg(feature = "signatures")]
#[test]
fn put_signed_accepts_the_same_envelope_twice() {
    use active_infinity::SignedImage;

    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let signed = SignedImage::sign_with_seed(image, &[21u8; 32]).expect("sign");
    let first = store.put_signed(&signed).expect("first put");
    let second = store
        .put_signed(&signed)
        .expect("a duplicate envelope is a no-op");
    assert_eq!(first, second);
    assert_eq!(store.len(), 1);
}

#[cfg(feature = "signatures")]
#[test]
fn put_signed_refuses_a_second_envelope_for_the_same_image() {
    use active_infinity::SignedImage;

    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let first = SignedImage::sign_with_seed(image.clone(), &[31u8; 32]).expect("sign");
    let hash = store.put_signed(&first).expect("first put");

    let second = SignedImage::sign_with_seed(image, &[32u8; 32]).expect("sign");
    let error = store
        .put_signed(&second)
        .expect_err("one object has one envelope");
    assert_eq!(error.code(), "infinity/store", "{error}");

    // The trusted envelope is still the first one.
    let stored = store
        .get_signature(&hash)
        .expect("signature")
        .expect("present");
    assert_eq!(stored.public_key, first.public_key);
}

#[test]
fn put_does_not_write_through_a_planted_scratch_path() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = Store::open(directory.path()).expect("store");
    let image = encode(&module()).expect("encode");
    let hash = image_hash(&image);
    let victim = directory.path().join("victim.txt");
    fs::write(&victim, b"victim bytes").expect("victim");
    // The first scratch slot of this store instance is guessable, so an
    // attacker can occupy it. An exclusive create must step over it instead of
    // writing through it.
    let planted =
        directory
            .path()
            .join(format!(".{}.ainf.tmp.{}.0", hex(&hash), std::process::id()));
    plant_link(&victim, &planted);

    let stored = store.put(&image).expect("put");
    assert_eq!(stored, hash);
    assert_eq!(fs::read(&victim).expect("victim"), b"victim bytes");
    assert_eq!(store.get(&hash).expect("get"), image);
}

#[test]
fn store_objects_and_directory_are_private() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("private");
    let store = Store::open(&root).expect("store");
    let image = encode(&module()).expect("encode");
    let hash = store.put(&image).expect("put");

    // XPL-INF-07: the test exists on every platform. Unix asserts the mode
    // bits; Windows asserts the equivalent — no ACE grants access to
    // anyone beyond the owner, SYSTEM and Administrators.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let directory_mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(directory_mode, 0o700, "store directory is owner-only");
        let object_mode = fs::metadata(object_path(&root, &hash))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(object_mode, 0o600, "objects are owner-only");
    }
    #[cfg(windows)]
    {
        assert_no_broad_ace(&root);
        assert_no_broad_ace(&object_path(&root, &hash));
    }
    #[cfg(not(any(unix, windows)))]
    {
        // No permission model visible to std on this platform; the store
        // still creates the directory and the object as regular files.
        assert!(root.is_dir(), "store directory exists");
        assert!(object_path(&root, &hash).is_file(), "object exists");
    }
}

#[test]
fn open_refuses_a_symlinked_root() {
    let directory = tempfile::tempdir().expect("tempdir");
    let victim = directory.path().join("victim");
    fs::create_dir(&victim).expect("victim dir");
    let root = directory.path().join("store");
    // XPL-INF-07: the test exists on every platform. On Windows a symlink
    // needs Developer Mode or the privilege; without it a file at the root
    // path exercises the same refusal (`open` refuses any root that is not
    // a directory) — the symlink leg runs wherever it can be created.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &root).expect("symlink root");
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(&victim, &root).is_err() {
            fs::write(&root, b"not a directory").expect("file fixture");
        }
    }
    #[cfg(not(any(unix, windows)))]
    fs::write(&root, b"not a directory").expect("file fixture");

    let error = Store::open(&root).expect_err("a symlinked root is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(fs::read_dir(&victim)
        .expect("victim then read")
        .next()
        .is_none());
}
/// CAND-R2-INF-CLI03-R3-F3-R1-A4: a Windows junction at the store root is
/// refused, and nothing is written through it into the target. The standard
/// library reports a junction as a symbolic link on Windows, so
/// `Store::open` refuses it with `infinity/store`. `mklink /J` needs no
/// privilege, so this runs on every Windows machine, unlike the symlink leg
/// above, which falls back to a plain file without Developer Mode.
#[cfg(windows)]
#[test]
fn open_refuses_a_junction_root() {
    let directory = tempfile::tempdir().expect("tempdir");
    let victim = directory.path().join("victim");
    fs::create_dir(&victim).expect("victim dir");
    let root = directory.path().join("store");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&root)
        .arg(&victim)
        .status()
        .expect("mklink runs");
    assert!(status.success(), "mklink /J failed: {status}");

    let error = Store::open(&root).expect_err("a junction root is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(
        format!("{error}").contains("store root is a symbolic link"),
        "{error}"
    );
    assert!(fs::read_dir(&victim)
        .expect("victim then read")
        .next()
        .is_none());
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1: the directory-write tripwire
/// (`ace_grants_directory_write`, used by the macOS arm below) must
/// accept the real directory-write ACE text and reject the inert
/// `everyone allow write` ACE text. The tripwire is a pure function
/// over `ls -le` output, so this discrimination is unit-testable on
/// every platform -- including this Windows lab, where the macOS arm
/// itself cannot run. The renderings are the ones `ls -le` prints
/// (`N: group:everyone allow ...`).
#[test]
fn directory_write_tripwire_rejects_the_inert_write_ace() {
    let inert = "0: group:everyone allow write\n";
    assert!(
        !ace_grants_directory_write(inert),
        "the tripwire must reject the inert write ACE"
    );
    let broadened = "0: group:everyone allow list,search,add_file,add_subdirectory,delete_child\n";
    assert!(
        ace_grants_directory_write(broadened),
        "the tripwire must accept the directory-write ACE"
    );
    let plain_everyone = "0: everyone allow list,search,add_file,add_subdirectory,delete_child\n";
    assert!(
        ace_grants_directory_write(plain_everyone),
        "the tripwire must accept the directory-write ACE without the group: prefix"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5: the POSIX default-ACL tripwire
/// (`posix_acl_effective_group_write`) must read the access `group::`
/// entry capped by the `mask::` entry -- not the mask alone, and not
/// the entry alone. The renderings are the ones `getfacl` prints: the
/// 0700-child and 0777-child listings below are verbatim from the
/// Docker rust:1.99 probe (P-posix-probe3), the masked listings are
/// the man-page shape (a named entry forces a mask line). Pure
/// function, so this runs on every platform -- including this Windows
/// lab, where the Linux control itself cannot run.
#[test]
fn posix_default_acl_tripwire_reads_the_group_entry_not_the_mask() {
    let child_0700 = "# file: tmp/aclprobe-f5/parent/child\n# owner: root\n# group: root\nuser::rwx\ngroup::---\nother::---\ndefault:user::rwx\ndefault:group::rwx\ndefault:other::r-x\n";
    assert!(
        !posix_acl_effective_group_write(child_0700),
        "the 0700 child (group::---, no mask) must not count as broadened"
    );
    let child_0777 = "# file: tmp/aclprobe-f5/parent/child2\n# owner: root\n# group: root\nuser::rwx\ngroup::rwx\nother::r-x\ndefault:user::rwx\ndefault:group::rwx\ndefault:other::r-x\n";
    assert!(
        posix_acl_effective_group_write(child_0777),
        "the 0777 child (group::rwx, no mask) must count as broadened"
    );
    let masked = "user::rwx\ngroup::rwx\nmask::---\nother::---\n";
    assert!(
        !posix_acl_effective_group_write(masked),
        "a mask::--- must cap a group::rwx entry"
    );
    let masked_read = "user::rwx\ngroup::rwx\nmask::r-x\nother::---\n";
    assert!(
        !posix_acl_effective_group_write(masked_read),
        "a mask::r-x must cap a group::rwx entry"
    );
    let masked_write = "user::rwx\ngroup::rwx\nmask::rwx\nother::---\n";
    assert!(
        posix_acl_effective_group_write(masked_write),
        "a mask::rwx must not cap a group::rwx entry"
    );
    let effective_comment = "user::rwx\ngroup::rwx #effective:---\nmask::---\nother::---\n";
    assert!(
        !posix_acl_effective_group_write(effective_comment),
        "the #effective comment must not fool the tripwire when the mask caps the entry"
    );
    let no_acl = "user::rwx\ngroup::---\nother::---\n";
    assert!(
        !posix_acl_effective_group_write(no_acl),
        "a listing with no ACL entries at all must not count as broadened"
    );
}

#[test]
fn a_group_or_world_writable_root_is_refused() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("shared");
    fs::create_dir(&root).expect("create");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod");
        let error = Store::open(&root).expect_err("a writable-by-others root is refused");
        assert_eq!(error.code(), "infinity/store", "{error}");

        // Readable by others is allowed (the at-rest exposure is documented); only
        // writability lets another user plant or replace objects.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
        Store::open(&root).expect("a 0755 root is accepted");
    }
    #[cfg(target_os = "macos")]
    {
        // CAND-R2-INF-CLI03-R3-F3: macOS ACLs are not visible to the
        // mode-bit test -- `chmod +a "everyone allow
        // list,search,add_file,add_subdirectory,delete_child"` leaves
        // the mode at `0755`, so `Store::open` accepts the broadened
        // root (the mode-bit test is blind to ACLs). This arm pins that
        // boundary the way the Windows arm pins its own. The root
        // really is broadened this time: the ACE grants the directory
        // permissions (see `grant_everyone_write_macos`), the
        // `add_file` tripwire below proves the ACE landed, and
        // `assert_writable_by_nobody_macos` proves the grant is
        // effective for a second identity -- ACE text alone is not
        // effective directory-write (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1:
        // the pre-fix arm granted the inert `everyone allow write`,
        // which is a non-directory permission, so it proved only that
        // `Store::open` accepts an ordinary `0755` root). If a
        // DACL-style check ever lands this test must flip to assert the
        // refusal. Compile-verified only: no Mac exists in the lab, so
        // this arm has never executed (see the fix record); the
        // gates-macos CI job runs it on every push.
        use std::os::unix::fs::PermissionsExt;
        grant_everyone_write_macos(&root);
        assert!(
            ace_grants_directory_write(&acl_entries_macos(&root)),
            "the chmod +a grant did not land a directory-write ACE; the tripwire is vacuous"
        );
        let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "a macOS ACL grant leaves the mode bits at 0755"
        );
        assert_writable_by_nobody_macos(&root);
        let store = Store::open(&root).expect("a broadened root is accepted on macOS");
        let image = encode(&module()).expect("encode");
        let hash = store.put(&image).expect("put");
        assert_eq!(store.get(&hash).expect("get"), image);
    }
    #[cfg(windows)]
    {
        // XPL-INF-07: Windows has no std-visible writability check — the
        // store accepts the root by design, and Windows ACL enforcement is
        // tracked separately (XPL-INF-02). This arm pins that boundary so
        // the gap cannot drift silently: the root really is broadened
        // (Everyone holds full control, verified in SID form), the store
        // still opens and round-trips, and if XPL-INF-02 ever adds the
        // refusal this test must flip to assert it.
        grant_everyone_full_control(&root);
        assert!(
            acl_sids(&root).iter().any(|sid| sid == "S-1-1-0"),
            "the icacls grant did not land; the tripwire is vacuous"
        );
        let store = Store::open(&root).expect("a broadened root is accepted on Windows");
        let image = encode(&module()).expect("encode");
        let hash = store.put(&image).expect("put");
        assert_eq!(store.get(&hash).expect("get"), image);
    }
    #[cfg(not(any(unix, windows)))]
    {
        // No writability model visible to std on this platform; the store
        // still opens and round-trips.
        let store = Store::open(&root).expect("open");
        let image = encode(&module()).expect("encode");
        let hash = store.put(&image).expect("put");
        assert_eq!(store.get(&hash).expect("get"), image);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn an_inert_write_ace_does_not_count_as_broadening() {
    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1 (negative control for the
    // macOS arm above): the pre-fix fixture granted `everyone allow
    // write`, which is a non-directory permission, so the ACE was
    // inert -- stored and printed by `ls -le`, mode still `0755`,
    // but no other user gained anything on the directory. This test
    // grants exactly that ACE and asserts the new tripwire rejects
    // it: the ACE text is present (the grant landed -- the control is
    // not vacuous), `add_file` is absent, and the mode is still
    // `0755`. If the tripwire ever degenerated to matching on
    // `write`, this test would fail. Compile-verified only, like the
    // arm: the gates-macos CI job runs it on every push.
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("shared");
    fs::create_dir(&root).expect("create");
    grant_everyone_inert_write_macos(&root);
    let entries = acl_entries_macos(&root);
    assert!(
        entries.contains("everyone allow write"),
        "the inert grant did not land; the control is vacuous"
    );
    assert!(
        !ace_grants_directory_write(&entries),
        "the inert write ACE must not count as directory-write broadening"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o755,
        "an inert macOS ACE leaves the mode bits at 0755"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_created_root_under_a_directory_inherit_parent_is_accepted_with_the_inherited_ace() {
    // CAND-R2-INF-CLI03-R3-F3-R1-A1 (macOS half): a parent carrying an
    // inheritable directory-write ACE broadens every root created under
    // it, but the ACL is invisible to the mode-bit test, so the
    // post-creation re-validation still accepts the root. This pins that
    // documented acceptance (not a refusal): the created root really is
    // broadened (the inherited ACE is verified via `ls -led`), its mode
    // bits are still `0700`, the store opens and round-trips, and if a
    // DACL-style check ever lands this test must flip to assert the
    // refusal. Compile-verified only: no Mac exists in the lab, so this
    // arm has never executed (see the fix record); the gates-macos CI job
    // runs it on every push.
    let directory = tempfile::tempdir().expect("tempdir");
    let parent = directory.path().join("shared");
    fs::create_dir(&parent).expect("create parent");
    grant_everyone_write_inheritable_macos(&parent);
    let root = parent.join("store");
    let store = Store::open(&root).expect(
        "a created root under an inheritable-ACL parent is accepted (the mode-bit check is ACL-blind)",
    );
    assert!(
        acl_entries_of_dir_macos(&root).contains("everyone allow add_file"),
        "the inheritable ACE did not reach the created root; the tripwire is vacuous"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "an inherited macOS ACE leaves the mode bits at 0700"
    );
    let image = encode(&module()).expect("encode");
    let hash = store.put(&image).expect("put");
    assert_eq!(store.get(&hash).expect("get"), image);
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5 (Linux control): a POSIX
/// default ACL on the parent does NOT broaden a `0700` child. The
/// requested mode is what keeps the child unbroadened: the default
/// ACL's entries are ANDed with the requested mode, so a `0700`
/// request leaves `group::---` while the inherited
/// `default:group::rwx` is still present on the child -- the child
/// really is under the default ACL, and the control is not vacuous.
/// `Store::open` creates the root under such a parent, the mode bits
/// are still `0700`, and the store opens and round-trips. (If a
/// default ACL ever did broaden the child, the created root's mode
/// bits would carry the group write and the create-branch
/// re-validation would refuse the open, so the test would fail at the
/// open, not at the tripwire.) Linux only: it needs `setfacl`/
/// `getfacl` (Docker rust:1.99 here; the gates-linux CI job on every
/// push). If either tool is absent the test fails closed with a
/// message saying so, instead of passing vacuously.
#[cfg(target_os = "linux")]
#[test]
fn a_posix_default_acl_does_not_broaden_a_created_0700_root() {
    let directory = tempfile::tempdir().expect("tempdir");
    let parent = directory.path().join("shared");
    fs::create_dir(&parent).expect("create parent");
    grant_group_write_default_acl_linux(&parent);
    let root = parent.join("store");
    let store = Store::open(&root).expect("a store under a default-ACL parent opens");
    let entries = acl_entries_linux(&root);
    assert!(
        entries.contains("default:group::rwx"),
        "the parent default ACL did not reach the created root; the control is vacuous: {entries}"
    );
    assert!(
        !posix_acl_effective_group_write(&entries),
        "a POSIX default ACL broadened the created 0700 root: {entries}"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "a POSIX default ACL leaves the created root at 0700"
    );
    let image = encode(&module()).expect("encode");
    let hash = store.put(&image).expect("put");
    assert_eq!(store.get(&hash).expect("get"), image);
}

#[test]
fn a_root_swapped_for_a_symlink_is_refused_on_write() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("store");
    let store = Store::open(&root).expect("store");
    let image = encode(&module()).expect("encode");
    store.put(&image).expect("first put");

    // Replace the validated directory with a symlink to another directory.
    let moved = directory.path().join("moved");
    fs::rename(&root, &moved).expect("move");
    let elsewhere = directory.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("elsewhere");
    // XPL-INF-07: the test exists on every platform. On Windows a symlink
    // needs Developer Mode or the privilege; without it a fresh directory
    // at the path exercises the same `ensure_root` refusal — via the root
    // pin on Windows (XPL-INF-03), via the device/inode pair on Unix.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&elsewhere, &root).expect("symlink");
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(&elsewhere, &root).is_err() {
            fs::create_dir(&root).expect("fresh directory fixture");
        }
    }
    #[cfg(not(any(unix, windows)))]
    fs::create_dir(&root).expect("fresh directory fixture");

    let second = encode(&{
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(7));
        module.set_root(Some(root));
        module
    })
    .expect("encode second");
    let error = store.put(&second).expect_err("a swapped root is refused");
    assert_eq!(error.code(), "infinity/store", "{error}");
    assert!(fs::read_dir(&elsewhere)
        .expect("elsewhere")
        .next()
        .is_none());
}
