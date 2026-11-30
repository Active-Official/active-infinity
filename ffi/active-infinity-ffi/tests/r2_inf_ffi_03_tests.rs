//! R2-INF-FFI-03 (Medium): no aggregate byte ceiling on live allocations.
//!
//! The only byte bound was per-allocation (`MAX_ALLOC_BYTES` = 1 GiB); the
//! only aggregate bound was a COUNT (`MAX_LIVE_ALLOCATIONS` = 65,536 live
//! buffers). Nothing summed live bytes, so a caller could hold 5 x 256 MiB
//! = 1.25 GiB -- above the single-allocation cap the docs present as the
//! bound -- and in principle 65,536 x 1 GiB. Second facet: the count check
//! ran AFTER `alloc_zeroed` had already committed the memory, so under
//! concurrency N callers each requesting 1 GiB all allocated before any
//! was refused; the transient spike was N x 1 GiB, not 1 GiB.
//!
//! The fix (coordinator decisions, brief §2): `MAX_LIVE_BYTES` = 1 GiB,
//! exactly equal to `MAX_ALLOC_BYTES` (the 4 GiB alternative is rejected:
//! it would let one tenant hold 4x the documented bound), enforced by two
//! `AtomicUsize` reservation counters (`LIVE_ALLOC_COUNT` /
//! `LIVE_ALLOC_BYTES`) checked-and-reserved by compare-and-swap BEFORE
//! `alloc_zeroed` -- the registry stays `BTreeMap<usize, u64>` (address
//! to generation); the count payload is `len` only, not the 24-byte
//! header overhead. A failed reservation returns null (no `last_error`
//! change); only a successful free releases the reservation, so a
//! refused (wrong-length / stale / foreign) free cannot leak accounting.
//! The old post-allocation `live.len()` count check is removed, replaced
//! by the pre-allocation count reservation.
//!
//! Probe measurements (audit probes in `scratch/ffi03`, filtered
//! single-test runs, `--test-threads=1`):
//! - PRE-fix (unfixed tree at 96468d5): all 5 x 256 MiB succeed,
//!   `held 5 x 268435456 = 1342177280 live bytes simultaneously
//!   (> 1 GiB single-alloc cap)`; `R2-INF-FFI-03 DEMONSTRATED` by the
//!   assertions (log `f1-ffi03-probe-pre.log`). Ordering facet PRE:
//!   `registry filled with 65536 live 1-byte buffers`, a 1 GiB alloc
//!   past it refused (log `f1-ffi03-probe-extra-pre.log`).
//! - POST-fix (adapted probe, same procedure): first 4 x 256 MiB
//!   succeed, the 5th returns null (`alloc 4: 268435456 bytes -> 0x0`),
//!   `held 4 x 268435456 = 1073741824 live bytes simultaneously
//!   (<= 1 GiB single-alloc cap)`; `R2-INF-FFI-03 NOT PRESENT`
//!   (log `f1-ffi03-probe-post.log`). The extra probe runs UNCHANGED
//!   post-fix: a 1 GiB request past a full registry is still refused --
//!   now before allocating (log `f1-ffi03-probe-extra-post.log`).
//!
//! SERIALIZATION: the allocator counters are process-global, so the
//! tests in this file share one live-bytes budget. Each test takes the
//! file-local `TEST_MUTEX` for its whole duration; without it, two
//! tests running in parallel would each assume the full 1 GiB budget
//! is free and spuriously fail each other. The concurrent test (f)
//! spawns its own threads *inside* the mutex-held test -- that is the
//! race being measured, and it is unaffected by the serialization.

use std::sync::Mutex;

use active_infinity_ffi::{
    active_infinity_alloc, active_infinity_alloc_gen, active_infinity_free,
    active_infinity_free_gen, MAX_ALLOC_BYTES, MAX_LIVE_BYTES,
};

/// Serializes the tests in this file (see the module doc): each test
/// assumes the full 1 GiB live-bytes budget is free on entry and frees
/// everything it allocated before returning.
static TEST_MUTEX: Mutex<()> = Mutex::new(());

/// Take the serialization lock, recovering from poisoning: a test that
/// panics while holding the lock must not fail every later test with a
/// poisoned-lock panic instead of its own assertion (this matters for
/// the negative control, where (a) fails first and the rest must still
/// run and report their own verdicts).
fn take_test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const EACH_256M: usize = 256 << 20;
const EACH_512M: usize = 512 << 20;
const ONE_GIB: usize = 1 << 30;

/// (a) 5 x 256 MiB: first 4 succeed, 5th returns null -- THE regression
/// test for the finding. 4 x 256 MiB is exactly the 1 GiB ceiling, so
/// the 5th buffer would push the live total to 1.25 GiB.
#[test]
fn five_256mib_allocations_the_fifth_is_refused() {
    let _guard = take_test_lock();
    assert_eq!(MAX_LIVE_BYTES, MAX_ALLOC_BYTES);
    assert_eq!(MAX_LIVE_BYTES, ONE_GIB);
    let mut held = Vec::with_capacity(4);
    for i in 0..5 {
        let p = active_infinity_alloc(EACH_256M);
        if i < 4 {
            assert!(!p.is_null(), "allocation {i} of 5 x 256 MiB refused");
            held.push(p);
        } else {
            assert!(
                p.is_null(),
                "the 5th 256 MiB allocation must be refused: 4 x 256 MiB already holds the whole 1 GiB live budget"
            );
        }
    }
    assert_eq!(held.len(), 4);
    for p in held {
        // SAFETY: each pointer comes from alloc with this length.
        unsafe { active_infinity_free(p, EACH_256M) };
    }
}

/// (b) A single 1 GiB alloc succeeds; a further 1-byte alloc is refused;
/// free the 1 GiB; the 1-byte alloc then succeeds.
#[test]
fn a_single_1gib_alloc_fills_the_budget_until_freed() {
    let _guard = take_test_lock();
    let big = active_infinity_alloc(ONE_GIB);
    assert!(!big.is_null(), "a single 1 GiB alloc must succeed");
    let small = active_infinity_alloc(1);
    assert!(
        small.is_null(),
        "with 1 GiB live, even a 1-byte alloc must be refused"
    );
    // SAFETY: big comes from alloc with this length.
    unsafe { active_infinity_free(big, ONE_GIB) };
    let small = active_infinity_alloc(1);
    assert!(
        !small.is_null(),
        "after freeing the 1 GiB, a 1-byte alloc must succeed"
    );
    // SAFETY: small comes from alloc with this length.
    unsafe { active_infinity_free(small, 1) };
}

/// (c) Free releases bytes: alloc 512 MiB x 2 (both succeed -- exactly
/// 1 GiB live), free one, alloc 512 MiB succeeds again.
#[test]
fn freeing_releases_bytes_for_a_new_allocation() {
    let _guard = take_test_lock();
    let first = active_infinity_alloc(EACH_512M);
    assert!(!first.is_null());
    let second = active_infinity_alloc(EACH_512M);
    assert!(
        !second.is_null(),
        "2 x 512 MiB is exactly the 1 GiB ceiling"
    );
    let third = active_infinity_alloc(1);
    assert!(
        third.is_null(),
        "with exactly 1 GiB live, a 1-byte alloc is refused"
    );
    // SAFETY: first comes from alloc with this length.
    unsafe { active_infinity_free(first, EACH_512M) };
    let replacement = active_infinity_alloc(EACH_512M);
    assert!(
        !replacement.is_null(),
        "freeing 512 MiB must release 512 MiB of budget"
    );
    // SAFETY: both pointers come from alloc with this length.
    unsafe {
        active_infinity_free(second, EACH_512M);
        active_infinity_free(replacement, EACH_512M);
    }
}

/// (d) `alloc_gen` inherits the ceiling: a gen alloc of 1 GiB fills the
/// budget, the next alloc is refused, `free_gen` releases it.
#[test]
fn alloc_gen_inherits_the_live_bytes_ceiling() {
    let _guard = take_test_lock();
    let mut generation: u64 = 0;
    // SAFETY: generation_out is a writable u64.
    let big = unsafe { active_infinity_alloc_gen(ONE_GIB, &mut generation) };
    assert!(!big.is_null(), "a 1 GiB gen alloc must succeed");
    assert_ne!(generation, 0, "generation 0 is never handed out");
    let small = active_infinity_alloc(1);
    assert!(
        small.is_null(),
        "with 1 GiB live via alloc_gen, a 1-byte alloc is refused"
    );
    // SAFETY: big comes from alloc_gen with this length and generation.
    let status = unsafe { active_infinity_free_gen(big, ONE_GIB, generation) };
    assert_eq!(status, 0, "free_gen of the live buffer must succeed");
    let small = active_infinity_alloc(1);
    assert!(
        !small.is_null(),
        "after free_gen, a 1-byte alloc must succeed"
    );
    // SAFETY: small comes from alloc with this length.
    unsafe { active_infinity_free(small, 1) };
}

/// (e) Wrong-length free does not release bytes: alloc 512 MiB;
/// `free(p, wrong_len)` is a no-op; alloc 512 MiB succeeds (1 GiB live)
/// but a further 1-byte alloc is refused (the first buffer's bytes are
/// still counted); then `free(p, correct_len)` succeeds and a fresh
/// alloc succeeds. Pins the FFI-04 interaction with the byte total.
#[test]
fn a_wrong_length_free_does_not_release_bytes() {
    let _guard = take_test_lock();
    let first = active_infinity_alloc(EACH_512M);
    assert!(!first.is_null());
    // SAFETY: first comes from alloc; the length is deliberately wrong.
    unsafe { active_infinity_free(first, EACH_512M + 1) };
    let second = active_infinity_alloc(EACH_512M);
    assert!(
        !second.is_null(),
        "the wrong-length free must not have freed the first buffer, so the second 512 MiB still fits exactly"
    );
    let third = active_infinity_alloc(1);
    assert!(
        third.is_null(),
        "both 512 MiB buffers are live (1 GiB), so a 1-byte alloc is refused: the wrong-length free released nothing"
    );
    // SAFETY: first comes from alloc with this length.
    unsafe { active_infinity_free(first, EACH_512M) };
    let replacement = active_infinity_alloc(EACH_512M);
    assert!(
        !replacement.is_null(),
        "the correct-length free releases the first buffer's bytes"
    );
    // SAFETY: both pointers come from alloc with this length.
    unsafe {
        active_infinity_free(second, EACH_512M);
        active_infinity_free(replacement, EACH_512M);
    }
}

/// (f) Concurrent: 8 threads each requesting 1 GiB -- exactly one
/// succeeds, the rest return null; free the winner; a fresh alloc
/// succeeds. Proves the reservation is race-free: only one 1 GiB buffer
/// is ever live, so peak memory stays ~1 GiB.
#[test]
fn concurrent_1gib_requests_have_exactly_one_winner() {
    let _guard = take_test_lock();
    // The threads return the pointer as `usize`: a raw pointer is not
    // `Send`, so it cannot cross the scope-join boundary as `*mut u8`.
    let results: Vec<usize> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| active_infinity_alloc(ONE_GIB) as usize))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("alloc thread must not panic"))
            .collect()
    });
    let winners: Vec<*mut u8> = results
        .into_iter()
        .map(|p| p as *mut u8)
        .filter(|p| !p.is_null())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one of the 8 concurrent 1 GiB requests must succeed, got {}",
        winners.len()
    );
    let winner = winners[0];
    // SAFETY: winner comes from alloc with this length.
    unsafe { active_infinity_free(winner, ONE_GIB) };
    let fresh = active_infinity_alloc(1);
    assert!(
        !fresh.is_null(),
        "after freeing the winner, a fresh alloc must succeed"
    );
    // SAFETY: fresh comes from alloc with this length.
    unsafe { active_infinity_free(fresh, 1) };
}

/// (g) `alloc(0)` still returns non-null and frees cleanly; a 1 GiB
/// alloc afterwards still succeeds (no counter corruption from a
/// zero-length reservation).
#[test]
fn a_zero_length_allocation_does_not_corrupt_the_counters() {
    let _guard = take_test_lock();
    let zero = active_infinity_alloc(0);
    assert!(!zero.is_null(), "alloc(0) must still return non-null");
    // SAFETY: zero comes from alloc with length 0.
    unsafe { active_infinity_free(zero, 0) };
    let big = active_infinity_alloc(ONE_GIB);
    assert!(
        !big.is_null(),
        "after a zero-length round-trip, a 1 GiB alloc must still succeed"
    );
    // SAFETY: big comes from alloc with this length.
    unsafe { active_infinity_free(big, ONE_GIB) };
}

/// (h) Drain: alloc 4 x 256 MiB, free all four, then a 1 GiB alloc
/// succeeds (proves the counters return to zero -- no reservation leak).
#[test]
fn draining_the_budget_allows_a_full_1gib_alloc() {
    let _guard = take_test_lock();
    let mut held = Vec::with_capacity(4);
    for i in 0..4 {
        let p = active_infinity_alloc(EACH_256M);
        assert!(!p.is_null(), "allocation {i} of 4 x 256 MiB refused");
        held.push(p);
    }
    for p in held {
        // SAFETY: each pointer comes from alloc with this length.
        unsafe { active_infinity_free(p, EACH_256M) };
    }
    let big = active_infinity_alloc(ONE_GIB);
    assert!(
        !big.is_null(),
        "after freeing all four 256 MiB buffers, a 1 GiB alloc must succeed: the counters must be back at zero"
    );
    // SAFETY: big comes from alloc with this length.
    unsafe { active_infinity_free(big, ONE_GIB) };
}
