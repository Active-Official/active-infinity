//! R2-INF-FFI-02 (Medium): `bounded_name` over-reads past a short
//! unterminated name; segfault at a page edge.
//!
//! `active_infinity_from_active` takes a NUL-terminated `name`, and its
//! `bounded_name` helper scans at most `MAX_NAME_BYTES` (4096) bytes for
//! the NUL. The cap bounds the SCAN, not the caller's allocation: an
//! unterminated name in a short buffer is read up to 4096 bytes past its
//! end before being refused. If the buffer ends at a page boundary, the
//! 4th byte read is in unmapped memory and the process segfaults -- a
//! crash from merely-malformed input, in a shim whose whole purpose is to
//! never let a hostile caller crash the host.
//!
//! The fix is ADDITIVE: a new symbol,
//! `active_infinity_from_active_with_name_len`, takes the name length and
//! never reads past `name_len` (an over-long name is refused by
//! comparison, not by scanning). The old symbol stays as a documented
//! NUL-terminated-only wrapper; it still calls `bounded_name`, which
//! cannot be made safe without a length, and its doc now says so.
//!
//! Probe measurements (guard-page C probe, forked child only -- the crash
//! runs in a child process, never in the test harness; the probe source
//! is the audit's `guard_page.c` ported to Win32 as `guard_page_win.c`
//! because the POSIX probe does not compile under MinGW gcc on this PC --
//! see the checks log `f1-ffi02-probe-literal-compile.log`):
//! - PRE-fix (unfixed tree at 0632aa0e, old symbol, release cdylib):
//!   `CHILD: crashed (ACCESS_VIOLATION 0xC0000005) reading past a
//!   3-byte unterminated name`; CONTROL-1 (zero-padded, same name):
//!   status=0; CONTROL-2 (NUL-terminated at page edge): status=0;
//!   `R2-INF-FFI-02 DEMONSTRATED` (log `f1-ffi02-probe-pre.log`).
//! - POST-fix (new symbol, same cdylib rebuilt with the fix): the child
//!   returns NORMALLY with status=-1 (no over-read); both controls still
//!   status=0; `R2-INF-FFI-02 NOT PRESENT (child refused without reading
//!   past)` (log `f1-ffi02-probe-post.log`).
//!
//! HARDENING: no test here calls the OLD symbol with a short
//! unterminated name, ever -- that segfaults the runner. The
//! short-unterminated case is tested ONLY via the new symbol (safe,
//! in-process, test (c) below) and via the forked C probe above.

use std::ffi::CString;
use std::os::raw::c_char;

use active_infinity_ffi::{
    active_infinity_from_active, active_infinity_from_active_with_name_len,
    active_infinity_last_error, MAX_NAME_BYTES,
};

fn last_error() -> String {
    // SAFETY: the pointer returned for THIS thread's current code is a
    // valid NUL-terminated string -- this helper is only ever called on a
    // live pointer (immediately after a call, or on a fresh thread).
    unsafe { std::ffi::CStr::from_ptr(active_infinity_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// Compile `source` under `name` via the NEW symbol, returning
/// (status, image bytes written).
fn compile_with_len(source: &[u8], name: *const c_char, name_len: usize) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; 64 * 1024];
    let mut out_len = out.len();
    // SAFETY: `name` points to `name_len` readable bytes and both buffers
    // are live for the call; the new symbol never reads past `name_len`.
    let status = unsafe {
        active_infinity_from_active_with_name_len(
            source.as_ptr(),
            source.len(),
            name,
            name_len,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    out.truncate(out_len);
    (status, out)
}

/// Compile `source` under a NUL-terminated `name` via the OLD symbol.
fn compile_old(source: &[u8], name: &CString) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; 64 * 1024];
    let mut out_len = out.len();
    // SAFETY: the name is NUL-terminated and both buffers are live.
    let status = unsafe {
        active_infinity_from_active(
            source.as_ptr(),
            source.len(),
            name.as_ptr(),
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    out.truncate(out_len);
    (status, out)
}

/// (a) New symbol, valid NUL-terminated name + len -> status 0.
#[test]
fn new_symbol_accepts_a_valid_name_with_its_length() {
    let source = b"port = 1\n";
    let name = CString::new("demo.active").expect("name");
    let name_len = name.as_bytes_with_nul().len();
    let (status, image) = compile_with_len(source, name.as_ptr(), name_len);
    assert_eq!(status, 0, "{}", last_error());
    assert!(!image.is_empty(), "a successful compile writes an image");
}

/// (b) New symbol, `name_len` over the limit (4097) -> -1 +
/// `infinity/name-too-long`, refused by comparison before any read.
#[test]
fn new_symbol_refuses_a_name_len_over_the_limit() {
    let source = b"port = 1\n";
    let name = vec![b'a'; MAX_NAME_BYTES + 1];
    let (status, _) = compile_with_len(source, name.as_ptr().cast(), name.len());
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/name-too-long");
}

/// (c) New symbol, short unterminated name (`"abc"`, len 3, no NUL) ->
/// -1 + `infinity/name-too-long`, returns normally, no crash. THIS is
/// the regression test for the finding: the old symbol segfaults on
/// this input at a page edge (see the probe note above), so it is
/// tested ONLY via the new symbol in-process.
#[test]
fn new_symbol_refuses_a_short_unterminated_name_without_crashing() {
    let source = b"port = 1\n";
    let name = b"abc";
    let (status, _) = compile_with_len(source, name.as_ptr().cast(), name.len());
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/name-too-long");
}

/// (d) New symbol, NUL at index `k` with trailing garbage after the NUL
/// within `name_len` -> the name is the prefix, status 0.
#[test]
fn new_symbol_ignores_bytes_after_the_nul_within_name_len() {
    let source = b"port = 1\n";
    let plain = CString::new("demo.active").expect("name");
    let (_, plain_image) = compile_old(source, &plain);
    let mut name = b"demo.active".to_vec();
    name.push(0);
    name.extend_from_slice(b"GARBAGE-GARBAGE");
    let name_len = name.len();
    let (status, image) = compile_with_len(source, name.as_ptr().cast(), name_len);
    assert_eq!(status, 0, "{}", last_error());
    assert_eq!(
        image, plain_image,
        "bytes after the NUL must not change the compiled image"
    );
}

/// (e) New symbol, empty name (len 1, `name[0] == 0`) behaves as the old
/// empty-name path; and len 0 -> -1 + `infinity/name-too-long`.
#[test]
fn new_symbol_empty_name_matches_the_old_empty_name_path() {
    let source = b"port = 1\n";
    let empty = CString::new("").expect("empty name");
    let (old_status, old_image) = compile_old(source, &empty);
    let zero = [0u8; 1];
    let (status, image) = compile_with_len(source, zero.as_ptr().cast(), zero.len());
    assert_eq!(
        status, old_status,
        "an empty name via len 1 must behave as the old empty-name path"
    );
    assert_eq!(image, old_image);
}

/// (e, continued) New symbol, len 0 -> no NUL within the length ->
/// -1 + `infinity/name-too-long`.
#[test]
fn new_symbol_zero_name_len_is_refused() {
    let source = b"port = 1\n";
    let name = b"abc";
    let (status, _) = compile_with_len(source, name.as_ptr().cast(), 0);
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/name-too-long");
}

/// (f) New symbol, non-UTF8 bytes within len -> -1 + `infinity/utf8`.
#[test]
fn new_symbol_refuses_non_utf8_name_bytes() {
    let source = b"port = 1\n";
    let name = [0xffu8, 0xfe, 0];
    let (status, _) = compile_with_len(source, name.as_ptr().cast(), name.len());
    assert_eq!(status, -1);
    assert_eq!(last_error(), "infinity/utf8");
}

/// (g) Old symbol, valid NUL-terminated name -> status 0 (the wrapper
/// still works).
#[test]
fn old_symbol_still_accepts_a_valid_name() {
    let source = b"port = 1\n";
    let name = CString::new("demo.active").expect("name");
    let (status, image) = compile_old(source, &name);
    assert_eq!(status, 0, "{}", last_error());
    assert!(!image.is_empty(), "a successful compile writes an image");
}

/// (h) Name never affects the hash: the same source compiled via the new
/// symbol with name `"demo.active"` and via the old symbol with the same
/// name produces byte-identical images (the name reaches only parse
/// diagnostics).
#[test]
fn new_and_old_symbols_produce_byte_identical_images() {
    let source = b"port = 1\n";
    let name = CString::new("demo.active").expect("name");
    let name_len = name.as_bytes_with_nul().len();
    let (new_status, new_image) = compile_with_len(source, name.as_ptr(), name_len);
    let (old_status, old_image) = compile_old(source, &name);
    assert_eq!(new_status, 0, "{}", last_error());
    assert_eq!(old_status, 0, "{}", last_error());
    assert_eq!(
        new_image, old_image,
        "the name must not affect the compiled image"
    );
}
