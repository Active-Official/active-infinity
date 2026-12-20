//! R2-INF-MRG-07: `extensions_key` hex-encoded every extension payload
//! with no budget charge — a 32 MiB extension cost ~222 MiB of peak RSS to
//! compare (audit `AUDIT-REPORT-ROUND2.md:7628-7637`).
//!
//! The fix (`src/merge.rs`, `extensions_key`): the no-secret arm hashes each
//! payload incrementally with `blake3::Hasher` instead of materialising a
//! 2-bytes-per-payload-byte hex string, compares by `(tag, len, digest)`
//! (`N:<hex(digest)>` for the no-secret arm, `H:` kept exclusively for the
//! secret redacted-bytes arm, so the two arms can never compare equal),
//! sorts borrowed
//! extension entries instead of cloning the whole set, and charges each
//! hashed payload byte to `MAX_MERGE_BYTES` (256 MiB) through the shared
//! `bytes` cell — so a merge whose hashed extension bytes exceed the budget
//! refuses with `Limit { kind: "merge bytes" }` instead of OOMing. The
//! secret arms are unchanged (their work was already charged to the
//! redaction budget, which fails closed to an `<extensions>` conflict).
//!
//! Accounting (see handover §0, D-budget): one merge charges a payload up
//! to 2x (left + right; base is only keyed when left != right) or 3x (all
//! three differ). Three identical 32 MiB-extension modules charge 64 MiB
//! and stay Clean; three 90 MiB-extension modules that all differ charge
//! 270 MiB and refuse with `Limit { kind: "merge bytes" }`.
//!
//! Ceiling interaction (found live in the fail-before run): the merge's
//! final canonical encode enforces `Limits::default()` — one payload past
//! 64 MiB, or payloads summing past 64 MiB, is refused with `Limit {
//! kind: "extension bytes", limit: 67108864 }` (`canonical.rs`,
//! `refuse_if_over` is a strict `>`, so exactly 64 MiB is legal). A
//! decoded module therefore carries at most 64 MiB of extensions, so
//! extension hashing alone can charge at most 3 * 64 = 192 MiB against the
//! 256 MiB budget in production; the budget can only refuse when subtree
//! encodings add the rest. The 90 MiB charge tests use hand-built modules
//! past the encode ceiling on purpose, to exercise the charge in
//! isolation. Identical 90 MiB extensions still refuse with
//! "extension bytes" (the 2x charge, 180 MiB, passes the budget first),
//! which pins that the fix does not change the encode ceiling's verdict.
//!
//! The peak test measures the peak LIVE heap during the merge call with a
//! counting global allocator (the `inf_compress01` / `inf11` precedent),
//! which resets per window and is order-independent. An absolute RSS bound
//! cannot be set for this test, and the handover §0 records why instead
//! of setting a vacuous one: the merge's own clone+encode+decode floor
//! for a 32 MiB extension is 256 MiB live heap (phase probes, handover
//! §0: clone 32, encode 128, decode 160, composed 256 — the merge adds
//! nothing beyond that floor post-fix), and the fresh-process RSS delta
//! post-fix is 193.6 MiB, so the brief's `max(2 * measured max, 16 MiB)`
//! formula would give a 387 MiB RSS bound and a 512 MiB allocator bound
//! — both looser than the bug itself (222 MiB), which the buggy code
//! would pass. The test therefore bounds the merge's EXCESS over its own
//! output-construction floor instead: it measures the tail cost
//! (clone + encode + decode of one input) in the same process and
//! asserts the merge peaks no more than [`MERGE_EXCESS_BOUND_BYTES`]
//! above it. Pre-fix the excess is 96 MiB (352 - 256); post-fix it is
//! 0 MiB. The audit's post-fix expectation of a ~32 MiB RSS delta was
//! wrong about the encode/decode floor; the floor itself is filed as a
//! new out-of-scope candidate in the handover (encode 128 MiB and decode
//! 160 MiB for a 32 MiB payload are separate transients, outside this
//! finding's scope and files). The RSS shape itself (audit probe,
//! `examples/inf06_probe.rs`: Windows `PeakWorkingSet64`, Linux `VmHWM`)
//! is kept in the temporary pre/post probe whose logs are in the
//! scratch dir; this file does not assert on RSS because VmHWM is
//! process-monotonic (the fail-before run proved it live: run after the
//! 90 MiB tests in one binary, the pre-fix delta read 0.0 MiB, a
//! vacuous pass). Run this file with `--test-threads=1`. The large tests
//! serialise on [`MEASURE_LOCK`] so a concurrent large allocation cannot
//! land inside another test's window.
//!
//! Bound derivation (handover §0, D-tests): the tail-relative slack is
//! 16 MiB — about 1000x the comparison's true post-fix cost (three
//! 32-byte digests, three short keys, a borrowed sort) and 6x below the
//! bug's 96 MiB excess, so it cleanly separates fixed from broken. The
//! 3-run series for merge peak / tail peak is in the handover.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use active_infinity::merge::{merge, ConflictKind, Merge};
use active_infinity::{decode, encode, Error, InfinityModule, Inode, SecretBytes};

/// How far the merge's peak live heap may exceed its own
/// output-construction floor (clone + encode + decode of one input,
/// measured in the same process), in bytes. 16 MiB: ~1000x the
/// comparison's true post-fix cost and 6x below the bug's 96 MiB excess
/// (handover §0).
const MERGE_EXCESS_BOUND_BYTES: usize = 16 << 20;

/// Live heap bytes (allocated minus freed) and the peak of that figure.
/// Counting global allocator, the `inf_compress01` precedent: this
/// measures the allocation itself, not RSS, so the window resets per call
/// and a poisoned process peak cannot hide the transient.
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Peak live heap bytes attributable to `f`, in bytes.
fn peak_live_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let live_before = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(live_before, Ordering::Relaxed);
    let value = f();
    let peak = PEAK_BYTES.load(Ordering::Relaxed);
    (value, peak.saturating_sub(live_before))
}

/// Serialises the allocation measurements: the harness runs the tests in
/// this binary on several threads, and a concurrent test's allocations
/// would otherwise land inside another test's peak window.
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

fn lock_measure() -> std::sync::MutexGuard<'static, ()> {
    MEASURE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn int_fields(fields: &[(&str, i64)]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut entries = Vec::new();
    for (name, value) in fields {
        let id = module.push(Inode::Int(*value));
        entries.push((name.to_string(), id));
    }
    let root = module.push(Inode::Table { fields: entries });
    module.set_root(Some(root));
    module
}

/// Push a secret node into the module. The node need not be reachable: the
/// merge's secret walk sees every node in the arena.
fn with_secret(module: &mut InfinityModule, secret: &[u8]) {
    let _ = module.push(Inode::Secret(SecretBytes::new(secret.to_vec())));
}

fn clean_module(result: Merge) -> InfinityModule {
    match result {
        Merge::Clean(module) => *module,
        Merge::Conflicts(found) => panic!("expected a clean merge, got {found:?}"),
    }
}

fn conflicts(result: Merge) -> Vec<active_infinity::Conflict> {
    match result {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("expected conflicts"),
    }
}

/// The flipped audit probe: three identical modules, one 32 MiB extension.
/// Pre-fix this grows peak RSS by ~222 MiB (hex strings + clones) for a
/// comparison whose answer is "equal"; post-fix the merge peaks at its
/// own output-construction floor and no higher. The test measures that
/// floor in the same process — clone + encode + decode of one input —
/// and asserts the merge exceeds it by at most
/// [`MERGE_EXCESS_BOUND_BYTES`]. The tail runs first so the merge can
/// only reuse its freed pages, never be disadvantaged by them; the
/// windows reset independently (see the file header for why no absolute
/// RSS bound is set).
#[test]
fn large_extension_merges_clean_with_small_peak_delta() {
    let _guard = lock_measure();
    let payload = vec![b'x'; 32 << 20];
    let mk = || {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload.clone())]);
        m
    };
    let (base, left, right) = (mk(), mk(), mk());
    let (_, tail_peak) = peak_live_during(|| {
        let cloned = left.clone();
        let image = encode(&cloned).expect("encode");
        let rebuilt = decode(&image).expect("decode");
        std::hint::black_box(&rebuilt);
    });
    let (merged, merge_peak) = peak_live_during(|| merge(&base, &left, &right).expect("merge"));
    let merge_peak_mib = merge_peak as f64 / 1024.0 / 1024.0;
    let tail_peak_mib = tail_peak as f64 / 1024.0 / 1024.0;
    let excess_mib = merge_peak.saturating_sub(tail_peak) as f64 / 1024.0 / 1024.0;
    println!(
        "R2-INF-MRG-07: payload=32MiB clean={} merge_peak={merge_peak_mib:.1}MiB tail_peak={tail_peak_mib:.1}MiB excess={excess_mib:.1}MiB",
        merged.module().is_some(),
    );
    assert!(merged.module().is_some(), "the no-op merge must stay Clean");
    assert!(
        merge_peak <= tail_peak + MERGE_EXCESS_BOUND_BYTES,
        "merging three identical 32 MiB extensions peaked at {merge_peak_mib:.1}MiB live heap, {excess_mib:.1}MiB above the {tail_peak_mib:.1}MiB clone+encode+decode floor (slack {:.1}MiB); the comparison is amplifying again",
        MERGE_EXCESS_BOUND_BYTES as f64 / 1024.0 / 1024.0,
    );
}

/// Equality semantics, small payloads, no secrets: the same payload on all
/// three sides is a clean no-op merge and the merged module keeps it.
#[test]
fn identical_extensions_merge_clean() {
    let mk = |payload: Vec<u8>| {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload)]);
        m
    };
    let (base, left, right) = (
        mk(b"dictionary-blob".to_vec()),
        mk(b"dictionary-blob".to_vec()),
        mk(b"dictionary-blob".to_vec()),
    );
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, b"dictionary-blob".to_vec())]);
}

/// Same tag and length, one byte different, changed on one side only: the
/// base consult sees the left side unchanged and adopts the right side.
#[test]
fn one_sided_extension_change_is_adopted() {
    let mk = |payload: Vec<u8>| {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload)]);
        m
    };
    let base = mk(b"aaaaaaaaaaaaaaaa".to_vec());
    let left = mk(b"aaaaaaaaaaaaaaaa".to_vec());
    let right = mk(b"aaaaaaaaaaaaaaab".to_vec());
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, b"aaaaaaaaaaaaaaab".to_vec())]);
}

/// Same tag and length, a different byte on each side: a genuine two-sided
/// change still conflicts, exactly once, on `<extensions>`.
#[test]
fn two_sided_extension_change_conflicts() {
    let mk = |payload: Vec<u8>| {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload)]);
        m
    };
    let base = mk(b"aaaaaaaaaaaaaaaa".to_vec());
    let left = mk(b"aaaaaaaaaaaaaaab".to_vec());
    let right = mk(b"aaaaaaaaaaaaaaac".to_vec());
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<extensions>");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch);
}

/// The comparison is order-insensitive: the same set listed in a different
/// order still merges clean (the key sorts by tag).
#[test]
fn extension_order_does_not_matter() {
    let mut base = int_fields(&[("a", 1)]);
    base.set_extensions(vec![(7, b"seven".to_vec()), (3, b"three".to_vec())]);
    let mut left = int_fields(&[("a", 1)]);
    left.set_extensions(vec![(3, b"three".to_vec()), (7, b"seven".to_vec())]);
    let mut right = int_fields(&[("a", 1)]);
    right.set_extensions(vec![(7, b"seven".to_vec()), (3, b"three".to_vec())]);
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(
        merged.extensions(),
        &[(3, b"three".to_vec()), (7, b"seven".to_vec())]
    );
}

/// Mixed arms, text payload: only the right side carries a secret, so the
/// left/base keys take the no-secret (hash) arm and the right key takes the
/// redacted-text arm. Identical text still merges clean; the right side is
/// adopted and the merged module keeps the payload.
#[test]
fn identical_text_extensions_with_a_secret_on_one_side_merge_clean() {
    let mk = |with: bool| {
        let mut m = int_fields(&[("a", 1)]);
        if with {
            with_secret(&mut m, b"test-secret");
        }
        m.set_extensions(vec![(7, b"hello-world".to_vec())]);
        m
    };
    let (base, left, right) = (mk(false), mk(false), mk(true));
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, b"hello-world".to_vec())]);
}

/// Mixed arms, binary payload: only the right side carries a secret, so the
/// right key takes the redacted-bytes hash arm. A one-sided change of the
/// binary payload is still adopted.
#[test]
fn one_sided_binary_extension_change_with_a_secret_on_one_side_is_adopted() {
    const BINARY_A: &[u8] = b"\x00\xff\xfe\x80\x01binary-a";
    const BINARY_B: &[u8] = b"\x00\xff\xfe\x80\x02binary-b";
    let mk = |payload: &[u8], with: bool| {
        let mut m = int_fields(&[("a", 1)]);
        if with {
            with_secret(&mut m, b"test-secret");
        }
        m.set_extensions(vec![(7, payload.to_vec())]);
        m
    };
    let base = mk(BINARY_A, false);
    let left = mk(BINARY_A, false);
    let right = mk(BINARY_B, true);
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, BINARY_B.to_vec())]);
}

/// The budget charge bites: three 90 MiB extensions that all differ are
/// hashed 3x (left + right + base) = 270 MiB > 256 MiB `MAX_MERGE_BYTES`,
/// so the merge refuses with `Limit { kind: "merge bytes" }` instead of
/// paying ~700 MiB of transient hex plus clones.
#[test]
fn differing_large_extensions_refuse_with_merge_bytes() {
    let _guard = lock_measure();
    let mk = |byte: u8| {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, vec![byte; 90 << 20])]);
        m
    };
    let (base, left, right) = (mk(b'a'), mk(b'b'), mk(b'c'));
    let error = merge(&base, &left, &right).expect_err("the bytes budget must refuse");
    assert_eq!(
        error,
        Error::Limit {
            kind: "merge bytes",
            limit: 256 << 20,
        },
        "three differing 90 MiB extensions hash 270 MiB against a 256 MiB budget"
    );
}

/// The same 90 MiB extension on all three sides is charged only 2x
/// (left + right; base is not keyed when left == right) = 180 MiB, inside
/// the 256 MiB budget — so the bytes charge does NOT newly refuse it.
/// The merge still refuses, but with the pre-existing verdict: the final
/// canonical encode enforces the 64 MiB extension ceiling, so the error
/// is `Limit { kind: "extension bytes" }`, exactly as before the fix.
/// This pins that the fix changes neither the charge threshold nor the
/// encode ceiling's verdict for identical over-ceiling extensions.
#[test]
fn identical_over_ceiling_extensions_still_refuse_with_extension_bytes() {
    let _guard = lock_measure();
    let payload = vec![b'x'; 90 << 20];
    let mk = || {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload.clone())]);
        m
    };
    let (base, left, right) = (mk(), mk(), mk());
    let error = merge(&base, &left, &right).expect_err("the extension ceiling must refuse");
    assert_eq!(
        error,
        Error::Limit {
            kind: "extension bytes",
            limit: 64 << 20,
        },
        "identical 90 MiB extensions pass the 2x bytes charge (180 MiB) and refuse at the pre-existing 64 MiB extension ceiling"
    );
}

/// The same 64 MiB extension on all three sides — the largest a decoded
/// module may legally carry (`refuse_if_over` is a strict `>`, so exactly
/// 64 MiB is legal) — is charged 2x = 128 MiB, inside the 256 MiB budget,
/// and the final encode accepts it, so the no-op merge stays Clean. This
/// pins the 2x accounting and the Clean requirement at the legal maximum,
/// above the 32 MiB probe scale.
#[test]
fn identical_maximum_legal_extensions_merge_clean() {
    let _guard = lock_measure();
    let payload = vec![b'x'; 64 << 20];
    let mk = || {
        let mut m = int_fields(&[("a", 1)]);
        m.set_extensions(vec![(7, payload.clone())]);
        m
    };
    let (base, left, right) = (mk(), mk(), mk());
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, payload)]);
}

/// Secret arms unchanged, text arm: identical UTF-8 extensions next to the
/// same secret still merge clean through the redacted-text key.
#[test]
fn identical_text_extensions_with_a_secret_still_merge_clean() {
    let mk = || {
        let mut m = int_fields(&[("a", 1)]);
        with_secret(&mut m, b"test-secret");
        m.set_extensions(vec![(7, b"hello-world".to_vec())]);
        m
    };
    let (base, left, right) = (mk(), mk(), mk());
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, b"hello-world".to_vec())]);
}

/// Secret arms unchanged, byte arm: identical non-UTF-8 extensions next to
/// the same secret still merge clean through the redacted-bytes hash key.
#[test]
fn identical_binary_extensions_with_a_secret_still_merge_clean() {
    const BINARY_A: &[u8] = b"\x00\xff\xfe\x80\x01binary-a";
    let mk = || {
        let mut m = int_fields(&[("a", 1)]);
        with_secret(&mut m, b"test-secret");
        m.set_extensions(vec![(7, BINARY_A.to_vec())]);
        m
    };
    let (base, left, right) = (mk(), mk(), mk());
    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, BINARY_A.to_vec())]);
}

/// Secret arms unchanged, redaction equivalence (the `inf_merge02`
/// binary twin): payloads that differ only in the secret bytes they carry
/// redact alike, so the merge stays clean — the fix must not make the hash
/// arm compare raw bytes. The secrets are the same length on purpose, so
/// the length prefix in the key cannot distinguish them either. The merged
/// module keeps the LEFT payload (no side is adopted when all three keys
/// agree).
#[test]
fn binary_extensions_differing_only_in_secret_bytes_merge_clean() {
    let mut base = int_fields(&[("a", 1)]);
    with_secret(&mut base, b"s3cr3t-base-0001");
    let mut base_payload = vec![0xff];
    base_payload.extend_from_slice(b"s3cr3t-base-0001");
    base_payload.push(0xfe);
    base.set_extensions(vec![(7, base_payload)]);
    let mut left = int_fields(&[("a", 1)]);
    with_secret(&mut left, b"s3cr3t-left-0001");
    let mut left_payload = vec![0xff];
    left_payload.extend_from_slice(b"s3cr3t-left-0001");
    left_payload.push(0xfe);
    left.set_extensions(vec![(7, left_payload.clone())]);
    let mut right = int_fields(&[("a", 1)]);
    with_secret(&mut right, b"s3cr3t-right-001");
    let mut right_payload = vec![0xff];
    right_payload.extend_from_slice(b"s3cr3t-right-001");
    right_payload.push(0xfe);
    right.set_extensions(vec![(7, right_payload)]);

    let merged = clean_module(merge(&base, &left, &right).expect("merge"));
    assert_eq!(merged.extensions(), &[(7, left_payload)]);
}

/// R2-INF-MRG-07 round 2 (official R1 review, High): the no-secret hash arm
/// and the secret redacted-hash arm shared the `H:` digest domain, so a
/// cross-arm key equality depended on whether a guessed byte string got
/// redacted -- a one-bit secret-equality oracle per merge (I-11 #5 class).
/// Base has no extensions; left has no secrets and extension `0xff || guess`;
/// right has the same extension and an unreachable `Secret(actual)`. When
/// `actual != guess` redaction changed nothing and the keys matched (Clean);
/// when `actual == guess` redaction changed the right key (conflict). The
/// `N:`/`H:` domain split makes the two arms unequal by construction, so
/// both constructions must now conflict identically on `<extensions>`.
#[test]
fn cross_arm_secret_equality_oracle_is_closed() {
    const GUESS: &[u8] = b"guess-bytes";
    const OTHER: &[u8] = b"other-secret";
    let payload = |guess: &[u8]| {
        let mut p = vec![0xff];
        p.extend_from_slice(guess);
        p
    };
    let run = |actual: &[u8]| {
        let base = int_fields(&[("a", 1)]);
        let mut left = int_fields(&[("a", 1)]);
        left.set_extensions(vec![(7, payload(GUESS))]);
        let mut right = int_fields(&[("a", 1)]);
        with_secret(&mut right, actual);
        right.set_extensions(vec![(7, payload(GUESS))]);
        merge(&base, &left, &right).expect("merge")
    };
    let describe = |result: &Merge| match result {
        Merge::Clean(_) => "Clean".to_string(),
        Merge::Conflicts(found) => format!("{} conflict(s): {found:?}", found.len()),
    };
    let nonmatching = run(OTHER);
    let matching = run(GUESS);
    println!(
        "R2-INF-MRG-07 R2 oracle: nonmatching actual={OTHER:?} -> {}; matching actual={GUESS:?} -> {}",
        describe(&nonmatching),
        describe(&matching),
    );
    for (label, result) in [("nonmatching", nonmatching), ("matching", matching)] {
        let found = conflicts(result);
        assert_eq!(found.len(), 1, "{label}: {found:?}");
        assert_eq!(found[0].field, "<extensions>", "{label}: {found:?}");
        assert_eq!(
            found[0].kind,
            ConflictKind::KindMismatch,
            "{label}: {found:?}"
        );
    }
}
