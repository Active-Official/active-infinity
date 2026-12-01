//! R2-INF-PB-01 round 1 regression tests.
//!
//! The 64 MiB copy-work ceiling (`MAX_PROTOBUF_WORK`) was charged inside
//! `message()` *after* each body was fully materialised, so a projection the
//! ceiling refuses still transiently allocated ~its full body first. The fix
//! pre-charges the ceiling against the remaining work budget *before* the
//! body is built (see `src/protobuf.rs`). These tests prove the peak, not
//! just the refusal:
//!
//! * the root shape (one 40 MB string shared by 3 table fields) must still
//!   refuse with `Error::Limit { kind: "protobuf work bytes" }`, but the
//!   transient peak during the refused call must stay well under the 64 MiB
//!   ceiling (`PB01_PEAK_CEILING_KIB`);
//! * the extension preamble is covered by a peak test: a tiny root plus two
//!   40 MB extensions (different tags) must refuse with
//!   `Error::Limit { kind: "protobuf work bytes" }` without the ~3x
//!   canonicalisation-preamble transient — the follow-up early-walk
//!   extension pre-charge refuses before `canonical_redacted` runs. The
//!   audit's literal 100 MB shape stays unreachable since R2-INF-LAY-01
//!   gave `encode()` 64 MiB per-payload and aggregate extension ceilings,
//!   and the cumulative-work shape's peak is set during the root phase and
//!   the canonicalisation inside `to_protobuf` before the extension loop
//!   runs (measured: the literal fix leaves its delta unchanged, 234,624 KiB
//!   fail-before vs 234,628 KiB pass-after), so no extension peak test can
//!   isolate the extension Vec's contribution under the ceiling on that
//!   tree — see the note above the extension tests. The extension
//!   pre-charges are implemented at both sites (same mechanism, same
//!   error); the behavioural tests pin the observable half (cumulative
//!   refusal kind, and that a legal extension still encodes);
//! * a small legal module must still encode cleanly (the fix must not
//!   refuse legal small projections);
//! * the over-ceiling refusal must keep its kind: the 1 GiB
//!   `protobuf projection bytes` pre-check is a different ceiling and must
//!   not be confused with the work ceiling.
//!
//! # How the peak is measured (D-measure)
//!
//! The audit's proof is Linux VmHWM (`/proc/self/status`), which does not
//! exist on this Windows PC, and the `rust:1.100.0` Docker image the audit
//! used is not present locally, so the Linux leg is unavailable (per the
//! brief: report, do not pull). The peak here is the Windows analogue:
//! `PeakWorkingSetSize` from `GetProcessMemoryInfo` (psapi.dll) — the
//! process high-water mark of resident pages, the same quantity VmHWM
//! reports on Linux: pages the process touched and has not returned, so a
//! transient ~120 MB body shows up as ~120 MB of peak growth even after
//! the buffers are freed. On Linux the same tests read VmHWM directly, so
//! the file also runs the audit's original measurement there. On any other
//! platform the peak tests skip with a printed note (no peak API here);
//! the refusal/control tests still run everywhere.
//!
//! # Why the peak tests run in a child process (D-tests, item v)
//!
//! Both peaks are process-monotonic high-water marks: two peak probes in
//! one process contaminate each other (the second probe's delta is
//! measured against a watermark the first probe already raised). Each peak
//! test therefore spawns its own test binary as a child (`--exact` +
//! `R2_PB01_CHILD_SHAPE`) and the child runs the probe inline in a fresh
//! process, prints one `PB01_PEAK <shape> <delta_kib>` line, and exits.
//! The parent parses that line and asserts on it. The child also asserts
//! the refusal itself (code + message), so a child failure fails the
//! parent with the child's full output attached.

use active_infinity::{encode, to_protobuf, InfinityModule, Inode};

/// Peak delta a refused projection may transiently allocate, in KiB.
///
/// `MAX_PROTOBUF_WORK` is 64 MiB = 65_536 KiB. The fixed refusal must stay
/// well under it: the audit's fail-before deltas were 117_356 KiB (root)
/// and 97_548 KiB (extension), both above the 70_000 KiB threshold that
/// marks "the ceiling was defeated".
///
/// The ceiling is tightened to 16 MiB (16_384 KiB), a quarter of the work
/// ceiling: the measured pass-after delta is 0 KiB on every run (the
/// early walk refuses before the canonicalisation preamble, so the
/// refused call allocates nothing measurable), and 16 MiB still leaves
/// four orders of magnitude of headroom over that while catching any
/// reintroduced transient of 16 MiB or more. This test asserts the fixed
/// behaviour stays under the ceiling itself; the exact measured deltas
/// are printed by the child probe and recorded in the handover.
const PB01_PEAK_CEILING_KIB: u64 = 16_384;

/// Fail-before threshold (audit): a delta above this proves the body was
/// materialised before the charge. Only used in the failure messages, to
/// name the number the fixed code must stay under.
const PB01_FAIL_BEFORE_THRESHOLD_KIB: u64 = 70_000;

// ---------------------------------------------------------------------------
// peak measurement (platform-specific)
// ---------------------------------------------------------------------------

/// Peak resident set of this process, in KiB.
///
/// Windows: `PeakWorkingSetSize` via `GetProcessMemoryInfo` (psapi.dll).
/// Linux: VmHWM from `/proc/self/status` (the audit's measurement).
#[cfg(windows)]
fn peak_kib() -> u64 {
    // PROCESS_MEMORY_COUNTERS_EX, 64-bit layout: two DWORDs then nine
    // SIZE_T fields. `PeakWorkingSetSize` is the high-water mark of
    // resident pages — the Windows analogue of Linux VmHWM.
    #[repr(C)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }

    unsafe {
        let mut counters = std::mem::zeroed::<ProcessMemoryCountersEx>();
        counters.cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
        let ok = GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb);
        assert!(ok != 0, "GetProcessMemoryInfo failed");
        (counters.peak_working_set_size / 1024) as u64
    }
}

/// Peak resident set of this process, in KiB (Linux VmHWM).
#[cfg(target_os = "linux")]
fn peak_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
            return num.parse().expect("parse VmHWM");
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

/// No peak API on this platform; the peak tests skip (see `peak_supported`).
#[cfg(not(any(windows, target_os = "linux")))]
fn peak_kib() -> u64 {
    panic!("no peak-resident-set API on this platform");
}

/// Whether this platform can measure a peak at all.
#[cfg(any(windows, target_os = "linux"))]
const PEAK_SUPPORTED: bool = true;

/// Whether this platform can measure a peak at all.
#[cfg(not(any(windows, target_os = "linux")))]
const PEAK_SUPPORTED: bool = false;

// ---------------------------------------------------------------------------
// child-process harness (peak tests run in a fresh process each)
// ---------------------------------------------------------------------------

/// Run this test binary as a child, selecting exactly `test_name`, with
/// `R2_PB01_CHILD_SHAPE` set, and return the `PB01_PEAK` delta it prints.
fn run_peak_in_child(test_name: &str, shape: &str) -> u64 {
    let exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(exe)
        .args(["--exact", test_name, "--nocapture"])
        .env("R2_PB01_CHILD_SHAPE", shape)
        .output()
        .expect("spawn the peak-probe child process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("--- PB01 child ({shape}) stdout ---\n{stdout}--- PB01 child ({shape}) stderr ---\n{stderr}--- end child output ---");
    assert!(
        output.status.success(),
        "peak-probe child for {shape} failed; see the child output above"
    );
    for line in stdout.lines().chain(stderr.lines()) {
        if let Some(rest) = line.trim().strip_prefix("PB01_PEAK ") {
            let mut parts = rest.split_whitespace();
            let got_shape = parts.next().unwrap_or("");
            let delta: u64 = parts
                .next()
                .unwrap_or("")
                .parse()
                .expect("parse the PB01_PEAK delta");
            assert_eq!(got_shape, shape, "child reported the wrong shape");
            return delta;
        }
    }
    panic!("no PB01_PEAK line in the child output for {shape}");
}

/// The child branch of a peak test: run `probe` inline in this fresh
/// process, print the one machine-readable line, and return. The probe
/// itself asserts the refusal (code + message).
fn run_probe_as_child(shape: &str, probe: fn() -> u64) {
    let delta = probe();
    println!("PB01_PEAK {shape} {delta}");
}

// ---------------------------------------------------------------------------
// probes (run inside the child process)
// ---------------------------------------------------------------------------

/// Root shape (audit probe `r2_pb_work_root.rs`): one 40 MB string shared
/// by 3 table fields. The heap stays 40 MB (under the 64 MiB string-heap
/// ceiling) but the projected tree + body expand to ~120 MB, past the
/// 64 MiB work ceiling. Returns the peak delta in KiB.
fn probe_root_peak() -> u64 {
    // A single string cannot exceed the 64 MiB work ceiling: the default
    // Limits cap the whole string heap at 64 MiB, so decode() inside
    // to_protobuf refuses a >64 MiB string first — an encode/decode ceiling
    // asymmetry, out of scope here. The work-ceiling shape is reachable
    // through DAG expansion instead.
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let root = module.push(Inode::Table {
        fields: vec![("a".into(), text), ("b".into(), text), ("c".into(), text)],
    });
    module.set_root(Some(root));
    // Pay the encode cost up front so the peak delta below is to_protobuf's
    // own.
    let image = encode(&module).expect("encode a module with a shared 40 MB string");
    drop(image);
    let before = peak_kib();
    let error = to_protobuf(&module).expect_err("120 MB body exceeds the 64 MiB work ceiling");
    let after = peak_kib();
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        error.to_string().contains("protobuf work bytes"),
        "the refusal must come from the work ceiling, got {error}"
    );
    let delta = after.saturating_sub(before);
    eprintln!(
        "shared-string refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    delta
}

/// Extension-preamble shape (follow-up): a tiny root plus two 40 MB
/// extensions (different tags). The 80 MB aggregate exceeds the 64 MiB
/// work ceiling, but neither extension alone does — so only an early-walk
/// pre-charge that ACCUMULATES the extension payloads can refuse before
/// the canonicalisation preamble (~3x transient) runs. No up-front
/// `encode()` here: the 80 MB aggregate would refuse with kind
/// "extension bytes" at the up-front encode (LAY-01 aggregate cap,
/// `canonical.rs:1519-1539`) before reaching `to_protobuf`. The payloads
/// are built before `before` is read, so they do not count in the delta
/// — same as the root probe's payload construction. Returns the peak
/// delta in KiB.
fn probe_ext_preamble_peak() -> u64 {
    let mut module = InfinityModule::new();
    let tiny_root = module.push(Inode::Int(1));
    module.set_root(Some(tiny_root));
    module.add_extension(7, vec![b'y'; 40_000_000]);
    module.add_extension(8, vec![b'z'; 40_000_000]);
    let before = peak_kib();
    let error =
        to_protobuf(&module).expect_err("80 MB of extensions exceeds the 64 MiB work ceiling");
    let after = peak_kib();
    let delta = after.saturating_sub(before);
    // Printed BEFORE the kind assertions below, so a fail-before run
    // (unmodified tree) still records the exact delta and the refusal
    // kind it actually produced — the fail-before kind is recorded, not
    // asserted (on the unmodified tree it is "extension bytes" from
    // `encode()`'s aggregate cap inside the preamble, or work-bytes).
    eprintln!(
        "ext-preamble refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    assert_eq!(error.code(), "infinity/limit");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(
                kind, "protobuf work bytes",
                "refusal kind must be the work ceiling"
            );
            assert_eq!(limit, 64 << 20, "work ceiling limit must stay 64 MiB");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
    delta
}

// ---------------------------------------------------------------------------
// (ii) extension site: behavioural coverage, plus one peak test.
//
// Round 1 deliberately had no extension peak test, and the reason was
// measured, not assumed. The audit's literal shape (a 100 MB extension
// payload with a tiny root, `r2_pb_work_ext.rs`) is unreachable on main
// `7a3b275`: R2-INF-LAY-01 (merged) gave `encode()` the same two extension
// ceilings as the decoder — one payload past 64 MiB, or the sum past 64 MiB,
// is refused with kind "extension bytes" (`canonical.rs`
// `check_prepared_limits`, `Limits::default`: `max_extension_payload_bytes`
// = `max_extension_bytes` = 64 << 20) — so a 100 MB extension never reaches
// `to_protobuf`'s extension loop: `encode()` inside `to_protobuf` refuses
// it first (verified live: the literal probe fails at its up-front
// `encode()` with `Limit { kind: "extension bytes", limit: 67108864 }`).
//
// The nearest equivalent that reaches the loop is the cumulative-work
// shape: a root that has already spent part of the 64 MiB work budget, plus
// an extension that fits `encode`'s ceilings on its own but pushes the
// total past the work ceiling (here a 40 MB string root plus a 40 MB
// extension). Its fail-before peak delta reproduces (234,624 KiB, above the
// 70,000 KiB threshold) — but the delta is set during the root phase and
// the canonicalisation inside `to_protobuf` (redact + encode + decode of
// an 80 MB module) before the extension loop runs, so the extension
// pre-charge cannot move it: the literal fix leaves the delta unchanged
// (234,624 KiB fail-before vs 234,628 KiB pass-after, measured). No
// extension shape can isolate the extension Vec's contribution under the
// 65,536 KiB threshold on this tree, because any module large enough to
// trip the work ceiling via extensions already carries a canonicalisation
// transient past the threshold. A peak test here would therefore be
// vacuous (it would pass or fail identically with the fix reverted) or
// unpassable, so it is replaced by these behavioural tests, which pin the
// observable half: the cumulative refusal keeps the work-ceiling kind and
// limit, and a legal extension still encodes. The extension pre-charge
// itself (refuse before the Vec is built, identical error) stays in
// `src/protobuf.rs`, same mechanism as the root and binding sites, whose
// peak effect IS proven by the root peak test above.
//
// The follow-up (R2-INF-PB-01 round-1 completion) adds the peak test the
// round-1 reasoning left open: `pb01_ext_preamble_peak_is_bounded`
// below. Its shape — a tiny root plus two 40 MB extensions — has no root
// phase to set the peak and no up-front `encode()` (which would refuse
// the 80 MB aggregate with "extension bytes" before reaching
// `to_protobuf`), so the delta it measures is the canonicalisation
// preamble alone, and the early-walk extension pre-charge is the only
// thing that can bound it. See the test for the full reasoning.
// ---------------------------------------------------------------------------

#[test]
fn pb01_extension_cumulative_work_refuses_with_work_bytes() {
    // Root: one 40 MB string (work ~40 MB after its copy charge).
    // Extension: a 40 MB payload, legal on its own under encode's ceilings
    // (per-payload and aggregate both 64 MiB) but 40 + 40 past the work
    // ceiling. The refusal must come from the work ceiling, with its kind
    // and limit unchanged.
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(payload));
    module.set_root(Some(root));
    module.add_extension(7, vec![b'y'; 40_000_000]);
    let error =
        to_protobuf(&module).expect_err("root + extension work exceeds the 64 MiB work ceiling");
    assert_eq!(error.code(), "infinity/limit");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(
                kind, "protobuf work bytes",
                "refusal kind must be the work ceiling"
            );
            assert_eq!(limit, 64 << 20, "work ceiling limit must stay 64 MiB");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
}

#[test]
fn pb01_extension_under_ceiling_still_encodes() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.add_extension(7, vec![b'y'; 40_000_000]);
    let bytes =
        to_protobuf(&module).expect("a 40 MB extension under the work ceiling must project");
    assert!(!bytes.is_empty(), "a projection must produce bytes");
}

// ---------------------------------------------------------------------------
// (i) root shape: the refusal must fire without the transient ~120 MB body
// ---------------------------------------------------------------------------

#[test]
fn pb01_root_shared_string_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("root") {
        run_probe_as_child("root", probe_root_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child("pb01_root_shared_string_peak_is_bounded", "root");
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused root projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before deltas were above {PB01_FAIL_BEFORE_THRESHOLD_KIB} KiB (audit: 117_356 KiB)"
    );
}

// ---------------------------------------------------------------------------
// Extension preamble: the early walk must bound the extension payloads
// before the canonicalisation preamble runs (follow-up).
//
// Shape: tiny root + two 40 MB extensions (different tags, 7 and 8).
// Neither extension alone exceeds the 64 MiB work ceiling, so the
// pre-charge must accumulate them (80 MB + overhead) — a per-extension
// check against the whole budget would pass both and the preamble would
// still pay the ~3x transient. There is no up-front `encode()` in this
// probe: the 80 MB aggregate would refuse with kind "extension bytes"
// at the up-front encode (LAY-01 aggregate cap) before reaching
// `to_protobuf`, so the peak is measured around `to_protobuf` directly.
// The payloads are built before `before` is read, so they do not count
// in the delta — same as the root probe.
// ---------------------------------------------------------------------------

#[test]
fn pb01_ext_preamble_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("ext-preamble") {
        run_probe_as_child("ext-preamble", probe_ext_preamble_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child("pb01_ext_preamble_peak_is_bounded", "ext-preamble");
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused extension-heavy projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before deltas were above {PB01_FAIL_BEFORE_THRESHOLD_KIB} KiB"
    );
}

// ---------------------------------------------------------------------------
// (iii) control: a small legal module must still encode cleanly
// ---------------------------------------------------------------------------

#[test]
fn pb01_small_module_still_encodes() {
    use active_infinity::ir::{AnnotationKind, Provenance};

    let mut module = InfinityModule::new();
    let greeting = module.push(Inode::Str("hello".to_string()));
    let number = module.push(Inode::Int(7));
    let root = module.push(Inode::Table {
        fields: vec![("greeting".into(), greeting), ("n".into(), number)],
    });
    module.set_root(Some(root));
    let binding_value = module.push(Inode::Str("bound".to_string()));
    module.bind("label", binding_value);
    module.set_provenance(Some(Provenance {
        producer: Some("pb01-control".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: vec![],
    }));
    module.annotate(root, AnnotationKind::Intent("root note".to_string()));
    let bytes = to_protobuf(&module).expect("a small legal module must project");
    assert!(!bytes.is_empty(), "a projection must produce bytes");
}

// ---------------------------------------------------------------------------
// (iv) the over-ceiling refusal keeps its kind: work bytes, not the 1 GiB
// bytes ceiling. Nearest equivalent (see note): a genuine
// `protobuf projection bytes` refusal is NOT constructible through the
// public API, so this test pins the distinction instead of the unreachable
// path. Proof: the bytes pre-check fires only when a single projected
// value's `projected_size` exceeds 512 MiB, but projected text is capped
// by PROJECTION_BYTES (256 MiB, shared across the whole projection) and
// non-text nodes contribute at most 16 bytes each under
// PROJECTION_NODE_BUDGET (100_000) — so a single value's projected size
// tops out near ~258 MiB, and the work ceiling (64 MiB) always fires
// first. The accumulation completes the proof: the work ceiling bounds
// the total output too, not just each body — every nested body is charged
// once per level into the single shared `work` counter, so the finished
// output is at most the work ceiling plus the small uncharged top-level
// writes (the content_hash / total_size / format_version fields and one
// tag+length prefix per top-level field, ~3 bytes each), far under 1 GiB.
// `check_size`'s 1 GiB refusal can therefore never fire through this path
// either: no construction through the public API can reach a genuine
// `protobuf projection bytes` refusal. The 1 GiB check is therefore
// defense in depth, and its code path
// is preserved byte-for-byte by this fix (see the diff); this test asserts
// the observable half: an over-ceiling root refuses with the work-ceiling
// kind/limit, never the bytes-ceiling kind.
// ---------------------------------------------------------------------------

#[test]
fn pb01_over_ceiling_refusal_is_work_bytes_not_projection_bytes() {
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let root = module.push(Inode::Table {
        fields: vec![("a".into(), text), ("b".into(), text), ("c".into(), text)],
    });
    module.set_root(Some(root));
    let error = to_protobuf(&module).expect_err("120 MB body exceeds the 64 MiB work ceiling");
    assert_eq!(error.code(), "infinity/limit");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(
                kind, "protobuf work bytes",
                "refusal kind must be the work ceiling"
            );
            assert_eq!(limit, 64 << 20, "work ceiling limit must stay 64 MiB");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
    assert!(
        !error.to_string().contains("protobuf projection bytes"),
        "the refusal must not come from the 1 GiB bytes ceiling, got {error}"
    );
}

// ---------------------------------------------------------------------------
// Binding path: one binding whose projected value alone exceeds the work
// ceiling must refuse with the work-ceiling kind (the binding pre-charge
// site), without the fix changing the refusal.
// ---------------------------------------------------------------------------

#[test]
fn pb01_binding_over_ceiling_refuses_with_work_bytes() {
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let value = module.push(Inode::Table {
        fields: vec![("a".into(), text), ("b".into(), text), ("c".into(), text)],
    });
    let tiny_root = module.push(Inode::Int(1));
    module.set_root(Some(tiny_root));
    module.bind("big", value);
    let error = to_protobuf(&module).expect_err("a 120 MB binding exceeds the 64 MiB work ceiling");
    assert_eq!(error.code(), "infinity/limit");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(
                kind, "protobuf work bytes",
                "refusal kind must be the work ceiling"
            );
            assert_eq!(limit, 64 << 20, "work ceiling limit must stay 64 MiB");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
}
