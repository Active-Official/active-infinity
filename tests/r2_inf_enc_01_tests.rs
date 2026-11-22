//! Regression tests for R2-INF-ENC-01 (High, CONFIRMED): two detached Blob
//! nodes sharing one hash but with different declared sizes encoded to an
//! image the crate's own validator rejects.
//!
//! Mechanism (audit base 6aad041; current tree 206545b): `prepare()`
//! (`src/canonical.rs`) deduplicated blob table entries on
//! `(hash, size, payload presence)` and sorted by `(hash, size)`, but the
//! emitted table record is only `(hash, heap offset, payload length)` --
//! `(hash, 0, 0)` for every payload-less entry. Two detached blobs with
//! one hash and sizes 100 and 200 therefore survived as two table
//! entries, and `check_blobs` (`src/validate.rs`) requires the entry
//! tuples to be strictly increasing in `(hash, off, len)`, so the second
//! identical tuple tripped `Blob { id: 1, reason: "blob entries are not
//! sorted" }`. The encoder and the validator disagreed about what
//! identifies a blob-table entry.
//!
//! Fix: a payload-less entry deduplicates by hash alone (its stored
//! `size` is 0, so the dedup key, the sort and the index all see
//! `(hash, 0, false)` for it) and the sort by `(hash, size)` therefore
//! orders entries by the emitted `(hash, offset, length)` tuple -- a
//! payload-less entry before a same-hash payload entry -- so emission
//! and validation agree by construction. The declared sizes live on
//! the node records, so collapsing loses no information and decoded
//! modules are unchanged.
//!
//! Fail-before (measured, LEG2-NEWTESTS-PREFIX: 1 passed / 4 failed):
//! tests 1, 2, 3 and 5 fail on the un-fixed tree at the `validate`
//! step with `Blob { id: 1, reason: "blob entries are not sorted" }`.
//! Test 4 fails pre-fix at the entry-order assertion for the
//! detached-size-1000 case (see below); its size-1 direction passes
//! pre-fix and is the control. Test 5's byte-equality and
//! structural-equality sub-assertions pass both before and after --
//! they pin the determinism half. (An array-order variant of test 5
//! was tried and REMOVED: array element order is content, so
//! [200, 100] and [100, 200] are different modules and
//! `structurally_eq` is correctly false for them, with or without the
//! fix. It discriminates nothing. The stored size 0 for payload-less
//! entries is load-bearing for the SORT, not for equality: the sort
//! reads the stored size, so it must be the emitted length --
//! `prepared_eq` compares the stored size, but the first occurrence
//! is canonical-order-determined, so the same logical module stores
//! the same representative size either way. Test 4, not test 5, is
//! what discriminates the stored-size half: under the Option-A
//! variant (LEG5c) test 4 fails at the entry-order assertion while
//! test 5 passes.)
//!
//! The audit's probe (`probe_inf_encode.rs::blob_sort_*`) does not
//! isolate the sort key (its controls pass both before and after; see
//! the mutation-testing caveat in RESULTS-W13-R2-B12.md). These tests
//! do: the `blobs == 1` / `blobs == 2` count assertions pin the table
//! the encoder actually emitted, and test 4 pins the emission order
//! directly, by reading the table entries back through `Validated`:
//! the payload-less entry must be entry 0 and the payload entry
//! entry 1, whatever the detached node's declared size. (Reading the
//! order matters: the image validates in both orders -- a payload
//! entry emitted first leaves the detached entry at a later heap
//! offset, so the `(hash, off, len)` tuples still increase -- and a
//! validate-only test would pass pre-fix for the wrong reason.)

use active_infinity::{decode, encode, validate, DecodeOpts, InfinityModule, Inode, Validated};

/// A detached (payload-less) blob node declaring `size` bytes under `hash`.
fn detached_blob(hash: [u8; 32], size: u64) -> Inode {
    Inode::Blob {
        hash,
        size,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    }
}

/// Declared sizes of the Blob nodes of a module, sorted, so the
/// assertion does not depend on canonical node order.
fn blob_sizes_sorted(module: &InfinityModule) -> Vec<u64> {
    let mut sizes: Vec<u64> = module
        .nodes()
        .iter()
        .filter_map(|node| match node {
            Inode::Blob { size, .. } => Some(*size),
            _ => None,
        })
        .collect();
    sizes.sort_unstable();
    sizes
}

#[test]
fn r2_inf_enc01_two_detached_same_hash_different_sizes_round_trips() {
    // The audit's probe case, verbatim: hash [7u8; 32], sizes 100/200.
    let mut m = InfinityModule::new();
    let a = m.push(detached_blob([7u8; 32], 100));
    let b = m.push(detached_blob([7u8; 32], 200));
    let root = m.push(Inode::Table {
        fields: vec![("a".to_string(), a), ("b".to_string(), b)],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode must succeed");
    let meta = validate(&bytes).expect("R2-INF-ENC-01: encoder output must validate");
    assert_eq!(
        meta.blobs, 1,
        "R2-INF-ENC-01: two detached blobs sharing one hash must collapse to one table entry, not one per declared size"
    );
    let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: decoded module must equal the encoded module (declared sizes live on the nodes)"
    );
    assert_eq!(
        blob_sizes_sorted(&decoded),
        vec![100, 200],
        "R2-INF-ENC-01: each node's declared size must survive the round-trip"
    );
}

#[test]
fn r2_inf_enc01_three_detached_same_hash_round_trips() {
    // The audit's probe case, verbatim: hash [9u8; 32], sizes 5/10/20.
    let mut m = InfinityModule::new();
    let ids: Vec<_> = [5u64, 10, 20]
        .iter()
        .map(|size| m.push(detached_blob([9u8; 32], *size)))
        .collect();
    let root = m.push(Inode::Table {
        fields: vec![
            ("a".to_string(), ids[0]),
            ("b".to_string(), ids[1]),
            ("c".to_string(), ids[2]),
        ],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode must succeed");
    let meta = validate(&bytes).expect("R2-INF-ENC-01: encoder output must validate");
    assert_eq!(
        meta.blobs, 1,
        "R2-INF-ENC-01: three detached blobs sharing one hash must collapse to one table entry"
    );
    let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: decoded module must equal the encoded module"
    );
    assert_eq!(
        blob_sizes_sorted(&decoded),
        vec![5, 10, 20],
        "R2-INF-ENC-01: each node's declared size must survive the round-trip"
    );
}

#[test]
fn r2_inf_enc01_empty_payload_and_detached_same_hash_share_one_entry() {
    // An empty payload and a detached blob both map to `has_payload =
    // false` and encode to the same `(hash, offset, 0)` record (see the
    // `BlobPayload::has_payload` doc) -- so they must share one table
    // entry. The empty payload's hash must be blake3(""): `prepare`
    // verifies it, and the validator holds an empty node to that hash.
    let hash = *blake3::hash(b"").as_bytes();
    let mut m = InfinityModule::new();
    let empty = m.push(Inode::Blob {
        hash,
        size: 0,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(vec![]),
    });
    let detached = m.push(detached_blob(hash, 100));
    let root = m.push(Inode::Table {
        fields: vec![
            ("empty".to_string(), empty),
            ("detached".to_string(), detached),
        ],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode must succeed");
    let meta = validate(&bytes).expect("R2-INF-ENC-01: encoder output must validate");
    assert_eq!(
        meta.blobs, 1,
        "R2-INF-ENC-01: an empty-payload blob and a detached blob sharing one hash must share one table entry"
    );
    let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: decoded module must equal the encoded module (empty stays empty, detached stays detached)"
    );
    assert_eq!(
        blob_sizes_sorted(&decoded),
        vec![0, 100],
        "R2-INF-ENC-01: each node's declared size must survive the round-trip"
    );
}

#[test]
fn r2_inf_enc01_detached_and_payload_same_hash_emit_validator_order() {
    // One payload entry and one detached entry sharing a hash: the
    // emitted tuples must be (hash, 0, 0) then (hash, 0, 3), so the
    // detached entry must sort first whatever its declared size. The
    // old sort by (hash, declared size) put the payload entry first
    // when the detached size was larger (1000 > 3). The image still
    // validates in that order -- the detached entry then sits at heap
    // offset 3, so the (hash, off, len) tuples increase -- which is
    // why the order is asserted on the table entries themselves, not
    // on `validate`. The small-size direction (1 < 3) already emitted
    // the detached entry first and is the control.
    let payload_hash = *blake3::hash(b"abc").as_bytes();
    for detached_size in [1000u64, 1] {
        let mut m = InfinityModule::new();
        let with_payload = m.push(Inode::Blob {
            hash: payload_hash,
            size: 3,
            tainted: false,
            media_type: "text/plain".to_string(),
            payload: Some(b"abc".to_vec()),
        });
        let detached = m.push(detached_blob(payload_hash, detached_size));
        let root = m.push(Inode::Table {
            fields: vec![
                ("payload".to_string(), with_payload),
                ("detached".to_string(), detached),
            ],
        });
        m.set_root(Some(root));
        let bytes = encode(&m).expect("encode must succeed");
        let meta = validate(&bytes)
            .expect("R2-INF-ENC-01: encoder output must validate (detached size 1000 / 1)");
        assert_eq!(
            meta.blobs, 2,
            "R2-INF-ENC-01: one payload entry plus one detached entry sharing a hash is two table entries"
        );
        // Pin the emission order directly: the payload-less entry must
        // be entry 0 (hash, offset 0, length 0) and the payload entry
        // entry 1 (hash, offset 0, length 3). Pre-fix the sort by
        // (hash, declared size) put the payload entry first when the
        // detached size was 1000, so entry 0 was (hash, 0, 3).
        let validated = Validated::new(&bytes, DecodeOpts::default()).expect("image must validate");
        assert_eq!(
            validated.blob_entry(0).expect("entry 0 must exist"),
            (payload_hash, 0, 0),
            "R2-INF-ENC-01: the payload-less entry must sort before the same-hash payload entry"
        );
        assert_eq!(
            validated.blob_entry(1).expect("entry 1 must exist"),
            (payload_hash, 0, 3),
            "R2-INF-ENC-01: the payload entry is second in the table"
        );
        let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode");
        assert!(
            decoded.structurally_eq(&m),
            "R2-INF-ENC-01: decoded module must equal the encoded module"
        );
        let mut saw_payload = false;
        let mut saw_detached_size = false;
        for node in decoded.nodes() {
            if let Inode::Blob { payload, size, .. } = node {
                if payload.as_deref() == Some(b"abc".as_slice()) {
                    saw_payload = true;
                }
                if payload.is_none() && *size == detached_size {
                    saw_detached_size = true;
                }
            }
        }
        assert!(
            saw_payload,
            "R2-INF-ENC-01: the payload node's bytes must survive"
        );
        assert!(
            saw_detached_size,
            "R2-INF-ENC-01: the detached node must keep its declared size {detached_size}"
        );
    }
}

/// Two modules holding the SAME two same-hash, payload-less blobs
/// (declared sizes 200 and 100) pushed in OPPOSITE arena orders --
/// adapted from the audit's sensitivity probe
/// (`probes/r2_enc_a_sensitivity.rs`). The field names bind to the
/// SIZES, not to the push order, so the two modules are semantically
/// identical and differ ONLY in arena push order.
fn arena_order_module(first_size: u64, second_size: u64) -> InfinityModule {
    let mut m = InfinityModule::new();
    let first = m.push(detached_blob([7u8; 32], first_size));
    let second = m.push(detached_blob([7u8; 32], second_size));
    let (big, small) = if first_size == 200 {
        (first, second)
    } else {
        (second, first)
    };
    let root = m.push(Inode::Table {
        fields: vec![("big".to_string(), big), ("small".to_string(), small)],
    });
    m.set_root(Some(root));
    m
}

#[test]
fn r2_inf_enc01_arena_order_does_not_change_canonical_bytes() {
    let m1 = arena_order_module(200, 100);
    let m2 = arena_order_module(100, 200);
    assert!(
        m1.structurally_eq(&m2),
        "R2-INF-ENC-01: the two arena-order variants are the same module"
    );
    let b1 = encode(&m1).expect("encode m1 (200 first)");
    let b2 = encode(&m2).expect("encode m2 (100 first)");
    assert_eq!(
        b1, b2,
        "R2-INF-ENC-01: arena order must not change canonical bytes for same-hash blobs"
    );
    assert_eq!(
        validate(&b1)
            .expect("R2-INF-ENC-01: encoder output must validate")
            .blobs,
        1,
        "R2-INF-ENC-01: the shared entry is one table entry"
    );
}
