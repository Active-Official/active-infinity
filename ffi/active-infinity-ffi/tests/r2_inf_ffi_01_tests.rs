//! R2-INF-FFI-01 (Medium): the FFI `last_error` pointer must survive a
//! successful call.
//!
//! The crate doc promises the pointer "stays valid until the next failing
//! call on that thread", but every status-bearing call -- including a
//! SUCCESS -- used to call `set_error`, which replaced the thread-local
//! `CString` and freed the buffer the previously returned pointer named.
//! The fix removes the 7 success-path `set_error("infinity/ok")` calls, so
//! the slot is replaced only on a failing call.
//!
//! Probe measurements (temporary probe `r2_ffi01_probe.rs`, deleted after
//! verification; this suite makes its assertions permanent):
//! - PRE-fix (unfixed tree at 7964368): 3 passed / 2 failed. The reencode
//!   core failed at the pointer-identity assertion (saved 0x2176d9ae830 vs
//!   current 0x2176d9aea30) and the validate core likewise (saved
//!   0x2176d9ae4d0 vs current 0x2176d9ae950). All 3 controls passed.
//! - POST-fix: 5 passed / 0 failed (probe re-run on the fixed tree; see
//!   the checks log `f1-ffi01-probe-post.log`). The reencode core now reads
//!   saved == current 0x1cd399151d0 and the validate core saved == current
//!   0x1cd39915010; all 3 controls passed. Rebuild proven by the
//!   `Compiling active-infinity-ffi` line in the post log.
//!
//! HARDENING: no test here reads a saved pointer with an unbounded CStr
//! scan, ever. The audit's prior probe did (`CStr::from_ptr(p)`) and
//! ABORTED the test process once (SIGABRT via Rust's
//! `copy_nonoverlapping` UB check when the recycled chunk's bytes let the
//! NUL scan run away). Every saved-pointer read below is a BOUNDED 14-byte
//! raw read (`"infinity/magic"` is 14 bytes) via `copy_nonoverlapping`
//! into a fixed buffer.

use std::os::raw::c_char;

use active_infinity_ffi::{
    active_infinity_content_hash, active_infinity_last_error, active_infinity_reencode,
    active_infinity_validate,
};

fn vector(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/valid")
        .join(name);
    std::fs::read(path).expect("vector")
}

fn last_error() -> String {
    // SAFETY: the pointer returned for THIS thread's current code is a
    // valid NUL-terminated string -- this helper is only ever called on a
    // live pointer (immediately after a call, or on a fresh thread).
    unsafe { std::ffi::CStr::from_ptr(active_infinity_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// Bounded raw read of exactly `N` bytes at `ptr`. Never scans for a NUL.
fn read_bounded<const N: usize>(ptr: *const c_char) -> [u8; N] {
    let mut buf = [0u8; N];
    // SAFETY: the caller guarantees `ptr` names at least `N` readable
    // bytes when the slot is live; when the slot has been replaced the
    // chunk is freed-but-mapped heap, so a bounded read cannot fault or
    // run away -- it can only return recycled bytes.
    unsafe { std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), buf.as_mut_ptr(), N) };
    buf
}

/// Fail with junk, return the saved failure pointer.
fn fail_with_junk() -> *const c_char {
    let junk = [0xffu8; 8];
    // SAFETY: junk is readable.
    let status = unsafe { active_infinity_validate(junk.as_ptr(), junk.len()) };
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/magic");
    active_infinity_last_error()
}

/// (a) The failure code survives a `reencode` success: the pointer is
/// identical afterwards and still names `"infinity/magic"`.
#[test]
fn failure_code_survives_a_reencode_success() {
    let saved = fail_with_junk();
    let good = vector("empty.ainf");
    let mut out = vec![0u8; good.len()];
    let mut out_len = out.len();
    // SAFETY: buffers follow the calling convention.
    let status = unsafe {
        active_infinity_reencode(good.as_ptr(), good.len(), out.as_mut_ptr(), &mut out_len)
    };
    assert_eq!(status, 0, "{}", last_error());
    assert_eq!(
        active_infinity_last_error(),
        saved,
        "a successful reencode must not replace the last_error pointer"
    );
    assert_eq!(
        read_bounded::<14>(saved),
        *b"infinity/magic",
        "the saved pointer must still name the failure code"
    );
}

/// (b) The failure code survives a `validate` success.
#[test]
fn failure_code_survives_a_validate_success() {
    let saved = fail_with_junk();
    let good = vector("empty.ainf");
    // SAFETY: the vector is readable.
    let status = unsafe { active_infinity_validate(good.as_ptr(), good.len()) };
    assert_eq!(status, 0, "{}", last_error());
    assert_eq!(
        active_infinity_last_error(),
        saved,
        "a successful validate must not replace the last_error pointer"
    );
    assert_eq!(
        read_bounded::<14>(saved),
        *b"infinity/magic",
        "the saved pointer must still name the failure code"
    );
}

/// (c) A second failing call DOES replace the pointer and the code -- the
/// fix must not freeze the slot. (`set_error` builds the replacement
/// `CString` before assigning it, while the old buffer is still live, so
/// the new allocation cannot reuse the old address: the pointers must
/// differ, deterministically.)
#[test]
fn a_second_failing_call_replaces_the_pointer_and_the_code() {
    let first = fail_with_junk();
    let bytes = vector("non_canonical.ainf");
    // SAFETY: the vector is readable.
    let status = unsafe { active_infinity_validate(bytes.as_ptr(), bytes.len()) };
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/not-canonical");
    let second = active_infinity_last_error();
    assert_ne!(
        second, first,
        "a second failing call must replace the pointer"
    );
    assert_eq!(
        read_bounded::<14>(second),
        *b"infinity/not-c",
        "the new pointer must name the new failure code"
    );
}

/// (d) On a fresh thread, `last_error()` is `"infinity/ok"` before any
/// failing call. Run on a thread this test spawns, so the assertion does
/// not depend on how the harness schedules test threads.
#[test]
fn initial_state_is_ok_before_any_failing_call() {
    let code = std::thread::spawn(last_error).join().expect("fresh thread");
    assert_eq!(code, "infinity/ok");
}

/// (e) The failure code survives a `content_hash` success. Mirrors the
/// updated `alloc_and_free_do_not_change_the_last_error` test, but with a
/// fresh failure and the pointer-identity assertion, not just the string
/// comparison.
#[test]
fn failure_code_survives_a_content_hash_success() {
    let saved = fail_with_junk();
    let good = vector("empty.ainf");
    let mut hash = [0u8; 32];
    // SAFETY: the buffer is readable and `hash` is 32 writable bytes.
    let status =
        unsafe { active_infinity_content_hash(good.as_ptr(), good.len(), hash.as_mut_ptr()) };
    assert_eq!(status, 0, "{}", last_error());
    assert_eq!(
        active_infinity_last_error(),
        saved,
        "a successful content_hash must not replace the last_error pointer"
    );
    assert_eq!(
        read_bounded::<14>(saved),
        *b"infinity/magic",
        "the saved pointer must still name the failure code"
    );
}
