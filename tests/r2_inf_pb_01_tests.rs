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
//!   gave `encode()` 64 MiB per-payload and aggregate extension ceilings.
//!   The cumulative-work shape (a 40 MB root plus a 40 MB extension) is
//!   covered by a peak test too since round 3 M1: the early walk now
//!   accumulates the extension total into the root/binding pre-charges, so
//!   it refuses before the canonicalisation preamble runs (fail-before
//!   delta 469,992 KiB, pass-after under the 16 MiB ceiling). The round-1
//!   note that no peak test could isolate the extension contribution was
//!   about the layer-2 loop pre-charge, which runs after canonicalisation;
//!   the early walk runs before it — see the note above the extension
//!   tests;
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

use active_infinity::ir::{InterpPart, SecretBytes};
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

/// Cumulative-work shape (round 3 M1): a 40 MB string root plus a 40 MB
/// extension (tag 7). Neither site alone exceeds the 64 MiB work ceiling
/// (root cumulative ~40 MB, extension wire length ~40 MB), but together
/// they are ~80 MB — so only an early walk that ACCUMULATES the extension
/// total into the root pre-charge can refuse before the canonicalisation
/// preamble runs. The payloads are built before `before` is read, so they
/// do not count in the delta — same as the other probes. No up-front
/// `encode()` here: the shape encodes fine up front (40 MB string heap,
/// 40 MB extension aggregate, both under `encode()`'s 64 MiB ceilings),
/// so the delta below is the refused call's full transient.
fn probe_ext_cumulative_peak() -> u64 {
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(payload));
    module.set_root(Some(root));
    module.add_extension(7, vec![b'y'; 40_000_000]);
    let before = peak_kib();
    let error =
        to_protobuf(&module).expect_err("root + extension work exceeds the 64 MiB work ceiling");
    let after = peak_kib();
    let delta = after.saturating_sub(before);
    // Printed BEFORE the kind assertions below, so a fail-before run still
    // records the exact delta and the refusal kind it actually produced.
    eprintln!(
        "ext-cumulative refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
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
// an 80 MB module) before the extension loop runs, so the LAYER-2
// extension-loop pre-charge cannot move it: the literal fix leaves the
// delta unchanged (234,624 KiB fail-before vs 234,628 KiB pass-after,
// measured). That reasoning is about the layer-2 site only, and it is
// superseded for the cumulative shape by round 3 M1 (official R2 Alert 1):
// the EARLY walk now accumulates the extension total into the root
// pre-charge, so it refuses before the canonicalisation preamble runs at
// all, and the peak test below IS non-vacuous — it fails with the fix
// reverted (delta 469,992 KiB) and passes with it (delta under the 16 MiB
// ceiling). The adjudication is the test: the round-2 comment's claim
// ("the extension pre-charge cannot move that delta") was about the
// layer-2 loop pre-charge, while the round-3 fix is in the early walk,
// which runs before canonicalisation. The behavioural half (cumulative
// refusal kind and limit) is still pinned — now inside the child probe,
// which asserts the refusal before measuring the peak — and a legal
// extension still encodes (`pb01_extension_under_ceiling_still_encodes`
// below).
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

// ---------------------------------------------------------------------------
// (ii) extension site, cumulative shape: the early walk must accumulate
// the extension total into the root pre-charge (round 3 M1).
//
// This test replaces `pb01_extension_cumulative_work_refuses_with_work_bytes`
// (same shape, same refusal kind/limit — now asserted inside the child
// probe): a 40 MB string root plus a 40 MB extension. Each site alone fits
// the 64 MiB work ceiling; together they are ~80 MB. The round-2 walk
// pre-charged each site against a fresh 0, so it passed both and the
// canonicalisation preamble paid the ~459 MiB transient before the layer-2
// loop refused (fail-before delta 469,992 KiB). The round-3 walk carries
// one accumulator from the extension total through the root (and bindings),
// so it refuses before the preamble runs.
// ---------------------------------------------------------------------------

#[test]
fn pb01_extension_cumulative_work_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("ext-cumulative") {
        run_probe_as_child("ext-cumulative", probe_ext_cumulative_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child(
        "pb01_extension_cumulative_work_peak_is_bounded",
        "ext-cumulative",
    );
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused root+extension projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before delta was 469_992 KiB (round-2 walk passed each site against a fresh 0; the round-2 note's 234_624 KiB was measured with an up-front encode, which raises the baseline high-water mark and hides part of the transient)"
    );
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

// ---------------------------------------------------------------------------
// R2 rework (round 2 of 3): the four Mediums from the official R1 verdict
// (3 official + 1 coordinator-confirmed).
//
// M1 (official Alert 1): the pre-charge estimated final body size, not the
// cumulative nested-`message()` copy work. New peak test: a single-field
// `Table { "k": Str(40 MB) }` (final body ~40 MB, cumulative work ~160 MB).
// Guards: a single 40 MB string root (cumulative == 40 MB) and a 1500-deep
// single-field chain (~27 MB cumulative) must still encode — the cumulative
// model is exact, not allowance slack multiplied by depth.
//
// M2 (official Alert 2): the early walk built the secret table before any
// refusal. New peak tests, both shapes: (a) shared-string root x3 plus a
// 40 MB reachable secret, (b) extension-only (tiny root + two 40 MB
// extensions + a large reachable secret). The secret is a `SecretRef`
// whose locator is a second 40 MB string; no up-front `encode()` in either
// probe (the two 40 MB strings total 80 MB of string heap, past
// `encode()`'s 64 MiB cap).
//
// M3 (official Alert 3): the interpolation estimate ignored expression
// taint and whole-value redaction. Tests: a 30 MB secret-tainted
// interpolation shared by 3 fields still encodes as 3 markers (see the
// DEVIATION note on the 40 MB literal below); a secret split across
// adjacent literal parts encodes as the marker; a tiny tainted
// interpolation encodes as the marker. The estimate-vs-`projected_size`
// comparison itself is pinned by unit tests in `src/protobuf.rs`
// (white-box: the 12-byte gap is not observable behaviourally at any
// feasible sharing count).
//
// M4 (coordinator-confirmed, not in the official verdict): a non-tainted
// Blob whose 30 MB media type contains a reachable secret was refused
// (~90 MB estimate) though canonical redaction shrinks it to the marker.
// Test: the §339 shape encodes with a small output whose media type is
// the marker.
//
// DEVIATION (M3 test 2, 40 MB literal — documented, not silent): the
// verdict's test 2 specifies a 40 MB literal, but a 40 MB literal with
// any secret in scope cannot reach the projection at all: the
// `canonical_redacted` preamble redacts each interpolation literal with
// `redacted_value_within`, whose scan cost is
// `secrets x text x 8` = 320 MB for one secret, past the 256 MiB
// `PROJECTION_REDACTION_BUDGET` — verified live on the round-1 code with
// a single (unshared) 40 MB tainted interpolation as root:
// `infinity/limit` "projection redaction scan bytes limit 268435456
// exceeded", while the same shape at 30 MB encodes (57 bytes). The bound
// is in `interop.rs` (out of scope for this rework: only `src/protobuf.rs`
// + this file). The test below therefore uses the largest round size that
// can encode, 30 MB (fail-before on round-1 code: refused with
// `protobuf work bytes`, estimate 90 MB), and the 40 MB boundary is pinned
// by `pb01_tainted_interpolation_40mb_literal_hits_preamble_redaction_budget`,
// which asserts the preamble refusal kind on the fixed code. The estimate
// fix itself is unchanged and is exercised at 30 MB.
// ---------------------------------------------------------------------------

/// The secret marker, `***SECRET***` (`crate::canonical::SECRET_MARKER`).
const PB01_MARKER: &[u8] = b"***SECRET***";

/// Whether `bytes` contains the secret marker.
fn pb01_contains_marker(bytes: &[u8]) -> bool {
    bytes.windows(PB01_MARKER.len()).any(|w| w == PB01_MARKER)
}

// ---------------------------------------------------------------------------
// M1 probe: single-field record `Table { "k": Str(40 MB) }`
// (official R1 Alert 1 sketch). Final body ~40 MB, cumulative work ~160 MB.
// ---------------------------------------------------------------------------

fn probe_root_single_field_peak() -> u64 {
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let root = module.push(Inode::Table {
        fields: vec![("k".into(), text)],
    });
    module.set_root(Some(root));
    // No up-front `encode()`: the delta below is the refused call's full
    // transient (coordinator section 342: 313,816 KiB). An up-front encode
    // would raise the baseline HWM to ~239 MB and hide most of it
    // (measured 117,604 KiB with it).
    let before = peak_kib();
    let error =
        to_protobuf(&module).expect_err("160 MB cumulative work exceeds the 64 MiB work ceiling");
    let after = peak_kib();
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        error.to_string().contains("protobuf work bytes"),
        "the refusal must come from the work ceiling, got {error}"
    );
    let delta = after.saturating_sub(before);
    eprintln!(
        "single-field refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    delta
}

// ---------------------------------------------------------------------------
// M2 probe (a): shared 40 MB string root x3 plus a 40 MB reachable secret
// (a `SecretRef` whose locator is a second 40 MB string, as a fourth
// table field). No up-front `encode()`: the two 40 MB strings total
// 80 MB of string heap, past `encode()`'s 64 MiB cap.
// ---------------------------------------------------------------------------

fn probe_secret_root_peak() -> u64 {
    let payload = "x".repeat(40_000_000);
    let secret_text = "s".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let locator = module.push(Inode::Str(secret_text));
    let secret = module.push(Inode::SecretRef { locator });
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".into(), text),
            ("b".into(), text),
            ("c".into(), text),
            ("d".into(), secret),
        ],
    });
    module.set_root(Some(root));
    let before = peak_kib();
    let error =
        to_protobuf(&module).expect_err("120 MB root + 40 MB secret exceeds the work ceiling");
    let after = peak_kib();
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        error.to_string().contains("protobuf work bytes"),
        "the refusal must come from the work ceiling, got {error}"
    );
    let delta = after.saturating_sub(before);
    eprintln!(
        "secret-root refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    delta
}

// ---------------------------------------------------------------------------
// M2 probe (b): extension-only — tiny root plus two 40 MB extensions plus
// a large reachable secret. No up-front `encode()`: the 80 MB aggregate
// would refuse with "extension bytes" there.
// ---------------------------------------------------------------------------

fn probe_secret_ext_peak() -> u64 {
    let secret_text = "s".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let locator = module.push(Inode::Str(secret_text));
    let secret = module.push(Inode::SecretRef { locator });
    let root = module.push(Inode::Table {
        fields: vec![("s".into(), secret)],
    });
    module.set_root(Some(root));
    module.add_extension(7, vec![b'y'; 40_000_000]);
    module.add_extension(8, vec![b'z'; 40_000_000]);
    let before = peak_kib();
    let error =
        to_protobuf(&module).expect_err("80 MB of extensions exceeds the 64 MiB work ceiling");
    let after = peak_kib();
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        error.to_string().contains("protobuf work bytes"),
        "the refusal must come from the work ceiling, got {error}"
    );
    let delta = after.saturating_sub(before);
    eprintln!(
        "secret-ext refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    delta
}

// ---------------------------------------------------------------------------
// M1: the single-field refusal must fire without the ~306 MiB transient
// ---------------------------------------------------------------------------

#[test]
fn pb01_root_single_field_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("root-single") {
        run_probe_as_child("root-single", probe_root_single_field_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child("pb01_root_single_field_peak_is_bounded", "root-single");
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused single-field projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before delta was above {PB01_FAIL_BEFORE_THRESHOLD_KIB} KiB (coordinator: 313_816 KiB)"
    );
}

// ---------------------------------------------------------------------------
// M2: the early refusal must not build the secret table first — both shapes
// ---------------------------------------------------------------------------

#[test]
fn pb01_early_refusal_shared_root_with_big_secret_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("secret-root") {
        run_probe_as_child("secret-root", probe_secret_root_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child(
        "pb01_early_refusal_shared_root_with_big_secret_peak_is_bounded",
        "secret-root",
    );
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused secret-root projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before delta was above {PB01_FAIL_BEFORE_THRESHOLD_KIB} KiB (coordinator: 78_284 KiB)"
    );
}

#[test]
fn pb01_early_refusal_extension_only_with_big_secret_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("secret-ext") {
        run_probe_as_child("secret-ext", probe_secret_ext_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child(
        "pb01_early_refusal_extension_only_with_big_secret_peak_is_bounded",
        "secret-ext",
    );
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused secret-ext projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before delta was above {PB01_FAIL_BEFORE_THRESHOLD_KIB} KiB (the ~78 MiB secret-table transient)"
    );
}

// ---------------------------------------------------------------------------
// M1 guards: legal projections whose cumulative work is under the ceiling
// must still encode (the cumulative model is exact, not allowance slack
// multiplied by depth)
// ---------------------------------------------------------------------------

#[test]
fn pb01_single_string_root_still_encodes() {
    // A single 40 MB string root has cumulative work == its 40 MB encoding
    // (one copy, no nesting multiplier), under the 64 MiB ceiling.
    let payload = "x".repeat(40_000_000);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(payload));
    module.set_root(Some(root));
    let bytes = to_protobuf(&module)
        .expect("a single 40 MB string root is 40 MB of cumulative work, under the ceiling");
    assert!(!bytes.is_empty(), "a projection must produce bytes");
}

#[test]
fn pb01_deep_chain_still_encodes() {
    // A 1500-deep single-field chain has cumulative work ~27 MB (each level
    // copies only its child's ~8-bytes-larger encoding): under the ceiling,
    // and a guard against allowance slack multiplying by depth — an
    // allowance-based cumulative model would estimate ~81 MB here and
    // falsely refuse it.
    let mut module = InfinityModule::new();
    let mut current = module.push(Inode::Int(1));
    for _ in 0..1500 {
        current = module.push(Inode::Table {
            fields: vec![("f".into(), current)],
        });
    }
    module.set_root(Some(current));
    let bytes = to_protobuf(&module)
        .expect("a 1500-deep single-field chain is ~27 MB of cumulative work, under the ceiling");
    assert!(!bytes.is_empty(), "a projection must produce bytes");
}

// ---------------------------------------------------------------------------
// M3: tainted interpolations project to markers, not to their literal text
// ---------------------------------------------------------------------------

#[test]
fn pb01_tainted_interpolation_30mb_literal_encodes_as_markers() {
    // 30 MB is the largest round size that can encode: see the DEVIATION
    // note at the top of this section (a 40 MB literal is refused by the
    // preamble's redaction scan budget before the projection runs). Three
    // references to the interpolation: the round-1 estimate was ~90 MB
    // (refused); the fixed estimate is 3 markers.
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter2-secret".to_vec())));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("x".repeat(30_000_000)),
            InterpPart::Expr(secret),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".into(), interp),
            ("b".into(), interp),
            ("c".into(), interp),
        ],
    });
    module.set_root(Some(root));
    let bytes = to_protobuf(&module)
        .expect("three references to a secret-tainted interpolation must encode as markers");
    assert!(
        bytes.len() < 10_000,
        "a 3-marker projection must be small, got {} bytes",
        bytes.len()
    );
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the secret marker"
    );
}

#[test]
fn pb01_tainted_interpolation_40mb_literal_hits_preamble_redaction_budget() {
    // Boundary pin, not a fix test: a 40 MB tainted-interpolation literal
    // never reaches the projection — `canonical_redacted` refuses it first
    // with "projection redaction scan bytes" (scan cost 1 secret x 40 MB x
    // 8 passes = 320 MB > the 256 MiB `PROJECTION_REDACTION_BUDGET` in
    // `interop.rs`, out of scope for this rework). On the round-1 code this
    // test FAILS: the early walk refuses first with "protobuf work bytes".
    // If the preamble budget is ever revisited, this test names the exact
    // kind that must change.
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter2-secret".to_vec())));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("x".repeat(40_000_000)),
            InterpPart::Expr(secret),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".into(), interp),
            ("b".into(), interp),
            ("c".into(), interp),
        ],
    });
    module.set_root(Some(root));
    let error = to_protobuf(&module).expect_err(
        "a 40 MB tainted-interpolation literal is refused by the preamble redaction budget",
    );
    assert_eq!(error.code(), "infinity/limit");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(
                kind, "projection redaction scan bytes",
                "the refusal must come from the preamble redaction budget, got {kind}"
            );
            assert_eq!(limit, 256 << 20, "redaction budget limit must stay 256 MiB");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
}

#[test]
fn pb01_split_secret_interpolation_encodes_as_marker() {
    // Secret "hunter" split across adjacent literal parts "hun" + "ter":
    // the whole concatenation contains the secret, so the projection is
    // the marker, not the 6 raw bytes.
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter".to_vec())));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hun".to_string()),
            InterpPart::Literal("ter".to_string()),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![("i".into(), interp), ("s".into(), secret)],
    });
    module.set_root(Some(root));
    let bytes =
        to_protobuf(&module).expect("a split-secret interpolation must encode as the marker");
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the secret marker, got {} bytes",
        bytes.len()
    );
    assert!(
        !bytes.windows(b"hunter".len()).any(|w| w == b"hunter"),
        "the projection must not leak the split secret"
    );
}

#[test]
fn pb01_tiny_tainted_interpolation_encodes_as_marker() {
    // A tainted interpolation with no literals projects to the 12-byte
    // marker (the round-1 estimate said 8 bytes; the estimate-vs-size
    // comparison is pinned by the unit test in `src/protobuf.rs`).
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter2-secret".to_vec())));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Expr(secret)],
    });
    module.set_root(Some(interp));
    let bytes =
        to_protobuf(&module).expect("a tiny tainted interpolation must encode as the marker");
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the secret marker"
    );
}

// ---------------------------------------------------------------------------
// M4: a secret-bearing media type redacts to the marker (coordinator §339)
// ---------------------------------------------------------------------------

#[test]
fn pb01_secret_media_type_blob_encodes_small() {
    // One non-tainted Blob whose 30 MB media type contains the reachable
    // secret "hunter2-secret", aliased by 3 table fields, plus the secret
    // node. Canonical redaction replaces the whole media type with the
    // marker, so the projection is tiny; the round-1 estimate was ~90 MB
    // and refused it with "protobuf work bytes".
    let mut media_type = "m".repeat(15_000_000);
    media_type.push_str("hunter2-secret");
    media_type.push_str(&"m".repeat(15_000_000));
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter2-secret".to_vec())));
    let blob = module.push(Inode::Blob {
        hash: [0u8; 32],
        size: 0,
        tainted: false,
        media_type,
        payload: None,
    });
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".into(), blob),
            ("b".into(), blob),
            ("c".into(), blob),
            ("s".into(), secret),
        ],
    });
    module.set_root(Some(root));
    let bytes = to_protobuf(&module)
        .expect("a secret-bearing media type redacts to the marker and must encode");
    assert!(
        bytes.len() < 1_000,
        "a 3-blob projection with marker media types must be small, got {} bytes",
        bytes.len()
    );
    assert!(
        pb01_contains_marker(&bytes),
        "the media type in the output must be the secret marker"
    );
}

// ---------------------------------------------------------------------------
// R2-INF-PB-01 round 3 (of 3): the four Mediums from the official R2
// verdict. The R2 LOW (depth refusal pre-empted by the extension
// pre-charge) is filed as registry row 1584 and is NOT reworked here.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// M2 (round 3): a non-UTF-8 secret must not cost a lossy copy before the
// early walk can refuse. Probe: a 30 MB string shared by 3 table fields
// (~90 MB cumulative work) plus a reachable 16 MiB invalid-UTF-8 secret
// (0xff bytes) as a fourth field. Before the fix, `borrowed_secrets`
// built a 48 MiB owned lossy `String` for the secret (every invalid byte
// becomes the 3-byte replacement character) before the early walk ran, so
// the peak delta was ~48 MiB; after the fix the secret stays a borrowed
// byte slice and the early walk refuses with no 48 MiB transient. The
// payloads are built before `before` is read, so they do not count in the
// delta — same as the other probes.
// ---------------------------------------------------------------------------

fn probe_invalid_secret_peak() -> u64 {
    let payload = "x".repeat(30_000_000);
    let invalid = vec![0xffu8; 16_000_000];
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let secret = module.push(Inode::Secret(SecretBytes::new(invalid)));
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".into(), text),
            ("b".into(), text),
            ("c".into(), text),
            ("d".into(), secret),
        ],
    });
    module.set_root(Some(root));
    let before = peak_kib();
    let error = to_protobuf(&module)
        .expect_err("90 MB root + 16 MiB invalid secret exceeds the work ceiling");
    let after = peak_kib();
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        error.to_string().contains("protobuf work bytes"),
        "the refusal must come from the work ceiling, got {error}"
    );
    let delta = after.saturating_sub(before);
    eprintln!(
        "invalid-secret refused: code={} message={error} peak before={before} KiB after={after} KiB delta={delta} KiB",
        error.code(),
    );
    delta
}

#[test]
fn pb01_invalid_utf8_secret_peak_is_bounded() {
    if std::env::var("R2_PB01_CHILD_SHAPE").as_deref() == Ok("invalid-secret") {
        run_probe_as_child("invalid-secret", probe_invalid_secret_peak);
        return;
    }
    if !PEAK_SUPPORTED {
        eprintln!("PB01 peak measurement unsupported on this platform; skipped");
        return;
    }
    let delta = run_peak_in_child("pb01_invalid_utf8_secret_peak_is_bounded", "invalid-secret");
    assert!(
        delta < PB01_PEAK_CEILING_KIB,
        "refused invalid-secret projection transiently allocated {delta} KiB, over the tightened 16 MiB ceiling ({PB01_PEAK_CEILING_KIB} KiB; work ceiling is 65_536 KiB); fail-before delta was 62_612 KiB (the ~48 MiB lossy copy of the 16 MiB invalid secret plus allocator slack)"
    );
}

// ---------------------------------------------------------------------------
// M3 (round 3): the interpolation scan fallback falsely refused legal
// projections. Reviewer sketch: secret "a"*999 + "b"; 250 literal parts
// of "a"*1000, then a 20 MB part beginning with "b"; the secret in a
// sibling field. The secret spans the junction between the last "a"*1000
// part and the 20 MB part, so the whole interpolation redacts to the
// 12-byte marker and the projection is tiny. The round-2 estimator spent
// 269,001,000 scan units on the quadratic boundary search (over the
// 268,435,456 budget) and fell back to the 20.25 MB raw length, estimating
// ~81 MB of cumulative work for one field and falsely refusing with
// "protobuf work bytes" (fail-before, verified by probe). The round-3 fix
// aborts the estimate on scan exhaustion instead of treating the raw
// length as exact, and the linear streaming matcher completes the check,
// so the legal projection encodes. The estimate-vs-`projected_size`
// comparison for this shape is pinned by the unit test
// `sketch_interpolation_estimate_matches_projected_size` in
// `src/protobuf.rs`.
// ---------------------------------------------------------------------------

#[test]
fn pb01_scan_exhausted_interpolation_encodes_as_markers() {
    let secret_text = format!("{}b", "a".repeat(999));
    let secret_bytes = secret_text.clone().into_bytes();
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(secret_text.into_bytes())));
    let mut parts: Vec<InterpPart> = Vec::new();
    for _ in 0..250 {
        parts.push(InterpPart::Literal("a".repeat(1000)));
    }
    let mut big = String::from("b");
    big.push_str(&"c".repeat(20_000_000 - 1));
    parts.push(InterpPart::Literal(big));
    let interp = module.push(Inode::Interpolate { parts });
    let root = module.push(Inode::Table {
        fields: vec![("i".into(), interp), ("s".into(), secret)],
    });
    module.set_root(Some(root));
    let bytes =
        to_protobuf(&module).expect("an interpolation that redacts to the marker must encode");
    assert!(
        bytes.len() < 10_000,
        "a 2-marker projection must be small, got {} bytes",
        bytes.len()
    );
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the secret marker"
    );
    assert!(
        !bytes
            .windows(secret_bytes.len())
            .any(|w| w == secret_bytes.as_slice()),
        "the projection must not leak the spanning secret"
    );
}

// ---------------------------------------------------------------------------
// M4 (round 3): the binding pre-charge must be exact at the 64 MiB
// boundary. Rootless module, binding "x" to a Str(n): the true binding
// copy work is 2n + 18 — the encoded value (n + 5: 1 tag byte + 4 varint
// bytes + n payload bytes) charged once into the binding message and once
// as the binding message into the output, plus the 3-byte name field and
// the 5-byte field-2 framing around the encoded value inside the binding
// message: (n + 5) + (3 + (n + 10)) = 2n + 18. At n = 33,554,423 the work
// is exactly 64 MiB (67,108,864) and the projection succeeds; at n + 1 it
// is 67,108,866 and the work ceiling refuses. The round-1 allowance
// (exact + name.len() + 16 = 2n + 27) falsely refused at n = 33,554,419
// and above.
//
// BOUNDARY CORRECTION (probe evidence, scratch/pb01-r3-probe-m4.log): the
// brief said the true work is 2n + 13 with success at n = 33,554,425.
// The live probe shows 2n + 18: the binding message length is
// field_len(name) + field_len(exact), not field_len(name) + exact — the
// field-2 tag+length (5 bytes) around the encoded value was missing from
// the 2n + 13 figure. The probe's per-n outcome (Ok at 33,554,418 on the
// round-2 code, where the 2n + 27 allowance is the binding constraint,
// and the exact out_len 33,554,477 there) confirms the encoding model
// byte for byte. The boundary below is the probed one, and the fixed
// estimate charges exactly it.
// ---------------------------------------------------------------------------

#[test]
fn pb01_binding_work_boundary_is_exact() {
    // Success at the boundary: work is exactly the 64 MiB ceiling, and
    // `message()` refuses only past it.
    let n = 33_554_423usize;
    let payload = "x".repeat(n);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    module.bind("x", text);
    let bytes = to_protobuf(&module)
        .expect("a binding at exactly 64 MiB of copy work (2n + 18 = 67,108,864) must encode");
    assert_eq!(
        bytes.len(),
        33_554_482,
        "the boundary projection must have the exact expected length"
    );
    // Refusal one byte past it: work is 67,108,866, past the ceiling.
    let payload = "x".repeat(n + 1);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    module.bind("x", text);
    let error =
        to_protobuf(&module).expect_err("a binding one byte past 64 MiB of copy work must refuse");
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
// ---------------------------------------------------------------------------
// R2 rework (round 4 of 3, Bud-authorized exception to the round cap): the
// two findings from the official R3 verdict.
//
// R4-Medium (official R3 finding 2): the caller-side (early-walk) binding
// charge used the ORIGINAL binding name length, but canonical redaction
// shrinks a secret-containing name to the marker before anything is
// encoded, so a legal projection was falsely refused. Sketch: 30 MB secret
// root + binding name equal to that secret + 40 MB extension pre-charges
// 70,000,032 > 64 MiB, while the actual work is ~40,000,041. Test: the
// sketch module must encode and emit the redacted binding name.
// Fail-before on round-3 code: refused with `protobuf work bytes`.
//
// DEVIATION (documented, not silent): the literal sketch is unencodable —
// the encoder caps TOTAL secret bytes at `max_secret_bytes` = 16 MiB
// (`src/layout.rs` default, enforced `src/canonical.rs:1492`), so a
// 30,000,000-byte `Secret` can never reach the projection at all: on
// fixed code the literal shape refuses with
// `Limit { kind: "secret bytes", limit: 16777216 }` (proved live — the
// early-walk refusal is already gone there, so the fix itself works).
// A `SecretRef` locator does not escape it either: promotion moves a
// solely-secret-reachable locator's bytes to the secret heap
// (`canonical.rs:2966-2967`). The shape below preserves the finding's
// arithmetic exactly instead: the binding NAME is still 30,000,000
// bytes, the extension still 40,000,000, the unfixed pre-charge still
// ~70,000,032 > 64 MiB, the actual work still ~40,000,05x. Only the
// secret material changes: one 15,000,000-byte secret appearing TWICE
// in the name (15 MB of secret bytes, under the 16 MiB cap) instead of
// one 30,000,000-byte secret appearing once. The name still redacts to
// markers (24 bytes), proving the same property — the caller-side
// charge must use the redacted name length. The reviewer's minimal FIX
// itself is implemented exactly as specified; only the test shape is
// corrected, because the literal one cannot exist in an encodable
// module. The name's redaction-scan cost is 1 x 30,000,000 x 8 =
// 240,000,000, under the 256 MiB projection redaction budget.
// ---------------------------------------------------------------------------

#[test]
fn pb01_binding_name_redacted_before_caller_side_charge() {
    let secret = "a".repeat(15_000_000);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Secret(SecretBytes::new(secret.clone().into_bytes())));
    module.set_root(Some(root));
    let value = module.push(Inode::Int(1));
    let name = format!("{secret}{secret}");
    module.bind(name.as_str(), value);
    module.add_extension(7, vec![b'y'; 40_000_000]);
    let bytes = to_protobuf(&module).expect(
        "a binding whose name redacts to markers must encode: the caller-side charge must use the redacted name length, not the 30 MB original",
    );
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the redacted binding name (the marker)"
    );
    assert!(
        !bytes.windows(1024).any(|w| w == [b'a'; 1024]),
        "no 1024-byte run of the secret may survive in the projection"
    );
    assert!(
        bytes.len() < 41_000_000,
        "the projection must be ~40 MB (extension + markers), not the 70 MB the unredacted charge implied; got {}",
        bytes.len()
    );
}
// ---------------------------------------------------------------------------
// R2 rework (round 5 of 3, second Bud-authorized exception to the round
// cap): the two findings from the official R4 verdict.
//
// R5-Medium (official R4 finding 2): the round-4 binding-name charge used
// the single-pass `redacted_replace_len` result as though it were the
// canonical redacted length, but `canonical::redact_text` collapses the
// whole label to the 12-byte marker when `redaction_cost` exceeds the
// 64 MiB per-call ceiling (`MAX_REDACTION_SCAN_BYTES`). Sketch: one
// reachable secret "hunter" as root, a 16,000,000-byte secret-free
// binding name, one 52,000,000-byte extension. Early charge:
// 52,000,007 (extension) + 14 (root) + 16,000,005 (name) + 2 + 4 =
// 68,000,032 > 64 MiB, so the legal projection was falsely refused;
// canonical name cost is 16,000,000 x 8 = 128,000,000, above the 64 MiB
// per-call collapse threshold but below the 256 MiB projection redaction
// budget, so the name becomes one 12-byte marker and the actual work is
// ~52,000,041. Test: the sketch module must encode and emit the marker
// name. Fail-before on round-4 code: refused with `protobuf work
// bytes`.
//
// ENCODABILITY (probed live, not assumed): the literal sketch is used
// unchanged — the 16,000,000-byte name is under the 30,000,000-byte name
// the R4 test already encodes, the 52,000,000-byte extension is under
// the 64 MiB per-payload ceiling, and the 6-byte secret is far under the
// 16 MiB `max_secret_bytes` cap. The fail-before run below must refuse
// with `protobuf work bytes` at the early walk (not any other limit) for
// the shape to count as proved encodable; if it refuses otherwise, the
// deviation is documented here, not silently adjusted.
// ---------------------------------------------------------------------------

#[test]
fn pb01_binding_name_collapse_to_marker_before_caller_side_charge() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Secret(SecretBytes::new(b"hunter".to_vec())));
    module.set_root(Some(root));
    let value = module.push(Inode::Int(1));
    let name = "x".repeat(16_000_000);
    module.bind(name.as_str(), value);
    module.add_extension(7, vec![b'y'; 52_000_000]);
    let bytes = to_protobuf(&module).expect(
        "a binding whose 16 MB name collapses to the marker must encode: the caller-side charge must use the canonical collapsed name length, not the 16 MB original",
    );
    assert!(
        pb01_contains_marker(&bytes),
        "the projection must emit the collapsed binding name (the marker)"
    );
    assert!(
        bytes.len() < 53_000_000,
        "the projection must be ~52 MB (extension + marker name), not the 68 MB the uncollapsed charge implied; got {}",
        bytes.len()
    );
}
