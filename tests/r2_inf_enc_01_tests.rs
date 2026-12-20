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
//!
//! Rework 1 (R2-INF-ENC-01-R1-F1/F2, option (a) -- preserve the old order):
//! the formal review (2026-11-22) found the 7ed3792 fix silently moved
//! canonical bytes for a same-hash payload+detached pair -- the pre-fix
//! image for M = [Blob{H,3,Some("abc")}, Blob{H,3,None}] became
//! `[(H,0,0),(H,0,3)]` and the old image failed `validate`/`decode`
//! with `infinity/not-canonical`, although it is structurally valid --
//! and the spec never stated the key rule. The rework keeps the
//! representative declared size for payload-less entries, sorts by
//! `(hash, if has_payload { payload_len } else { declared_size })`, and
//! builds `blob_index` with the lookup key `(hash, 0, false)`, so the
//! encoder emits the pre-fix order again. One correction to the review's
//! exploit sketch, proven on the 206545b worktree (LEG1-BASE206545B-*):
//! the equal-size pair's pre-fix order depends on the construction --
//! the sort keys tie at (hash, 3), so the canonical first-occurrence
//! order decides: Array [payload, detached] is [(H,0,3),(H,3,0)], but
//! a Table with fields ("payload", "detached") is [(H,0,0),(H,0,3)]
//! (fields sort by name). The reviewer's [(H,0,3),(H,3,0)] image for
//! the TABLE shape was never canonical -- not under 206545b either --
//! and option (a) reproduces the 206545b order for all eleven probed
//! constructions. Test 4 pins the pre-fix order per declared size
//! (payload-first for 1000, detached-first for 1), test 6 pins both
//! equal-size orders (Array payload-first, Table detached-first, with a
//! byte comparison across arena orders for the Table shape), and test 7
//! pins that the hand-built legacy-order Array image validates and is a
//! fixed point again, while the hand-built 7ed3792-order image fails
//! with `infinity/not-canonical`. Tests 1, 2, 3 and 5 are unchanged: the
//! 100/200 collapse still holds (the dedup key for a payload-less entry
//! is still `(hash, 0, false)`).
//!
//! Fail-before (measured, LEG2-NEWTESTS-R1-PREFIX2-WIN: 4 passed / 3 failed):
//! on the 7ed3792 tree (canonical.rs reverted to the HEAD bytes), test 4
//! fails at the entry-0 assertion for the detached-size-1000 case, test 6
//! fails at the Array entry assertion, and test 7 fails at the assertion
//! that the hand-built 7ed3792-order image is `infinity/not-canonical`
//! (under 7ed3792 it IS the encoder output, so it validates); tests 1, 2,
//! 3 and 5 pass. (The first version of this note recorded the pre-
//! correction fail-before leg LEG2-NEWTESTS-R1-PREFIX-WIN, same 4/3 counts
//! but with test 6/7 failing at the Table-shape assertions, which the
//! 206545b worktree then proved wrong -- see the correction above.)

use active_infinity::layout::Header;
use active_infinity::{
    decode, decode_with, encode, hash_image, validate, DecodeOpts, InfinityModule, Inode, Section,
    Validated,
};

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
    // emitted order is the PRE-FIX order (R2-INF-ENC-01 rework 1,
    // option (a)) -- sort by (hash, sort size), where the sort size is
    // the payload length (3) for the payload entry and the detached
    // node's declared size. A detached size of 1000 sorts AFTER the
    // payload entry, so the table is (hash, 0, 3) then (hash, 3, 0);
    // a detached size of 1 sorts BEFORE it, so the table is
    // (hash, 0, 0) then (hash, 0, 3). The 7ed3792 fix normalised both
    // directions to the detached-first order, which moved canonical
    // bytes for the 1000 case and made the pre-fix image non-canonical
    // (review finding F1). Both orders validate -- the (hash, off, len)
    // tuples increase either way -- which is why the order is asserted
    // on the table entries themselves, not on `validate`.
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
        // Pin the emission order directly: the expected order is the
        // pre-fix order for this declared size -- payload first when
        // the detached size (1000) exceeds the payload length (3), so
        // entry 0 is (hash, 0, 3) and entry 1 is (hash, 3, 0);
        // detached first when the detached size (1) is smaller, so
        // entry 0 is (hash, 0, 0) and entry 1 is (hash, 0, 3).
        let expected: [([u8; 32], u32, u32); 2] = if detached_size > 3 {
            [(payload_hash, 0, 3), (payload_hash, 3, 0)]
        } else {
            [(payload_hash, 0, 0), (payload_hash, 0, 3)]
        };
        let validated = Validated::new(&bytes, DecodeOpts::default()).expect("image must validate");
        assert_eq!(
            validated.blob_entry(0).expect("entry 0 must exist"),
            expected[0],
            "R2-INF-ENC-01: entry 0 must be the pre-fix order for detached size {detached_size}"
        );
        assert_eq!(
            validated.blob_entry(1).expect("entry 1 must exist"),
            expected[1],
            "R2-INF-ENC-01: entry 1 must be the pre-fix order for detached size {detached_size}"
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

/// Blob table of a structurally validated image: (hash, heap offset,
/// length) per entry. (Same helper shape as `tests/inf11_blobkey_tests.rs`.)
fn blob_table(image: &[u8]) -> Vec<([u8; 32], u32, u32)> {
    let opts = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let validated = Validated::new(image, opts).expect("image validates structurally");
    let count = validated.span(Section::Blobs).count;
    (0..count)
        .map(|id| validated.blob_entry(id).expect("blob entry exists"))
        .collect()
}

/// Hand-build an image for the equal-size pair with a GIVEN blob-table
/// order, from an encoder's output carrying the other order: rewrite the
/// two table entries to `entries`, swap the node records' blob indices
/// (0 <-> 1), and recompute the content hash. Layout facts
/// (docs/spec/layout.md, src/layout.rs Header::parse, src/encode.rs
/// NodeRec): blob entries are 40 bytes { hash[32], offset u32 LE, length
/// u32 LE } at span(Section::Blobs); node records are 32 bytes { kind,
/// flags, pad, aux u32, a u64, b u64, c u64 } at span(Section::Nodes); a
/// Blob node record has kind 23 and a = blob table index; the content hash
/// lives at image[16..48] and hash_image() treats it as zero.
fn reorder_blob_image(current: &[u8], hash: [u8; 32], entries: [(u32, u32); 2]) -> Vec<u8> {
    let header = Header::parse(current).expect("header parses");
    let blobs = header.span(Section::Blobs);
    let nodes = header.span(Section::Nodes);
    assert_eq!(
        blobs.count, 2,
        "image builder: M has two blob table entries"
    );
    let mut image = current.to_vec();
    let base = blobs.offset as usize;
    for (index, (offset, len)) in entries.into_iter().enumerate() {
        let at = base + index * 40;
        image[at..at + 32].copy_from_slice(&hash);
        image[at + 32..at + 36].copy_from_slice(&offset.to_le_bytes());
        image[at + 36..at + 40].copy_from_slice(&len.to_le_bytes());
    }
    // Swap the node records' blob indices (0 <-> 1); the swap is an
    // involution, so the same builder maps either order to the other.
    let mut remapped = 0;
    for i in 0..nodes.count {
        let rec = nodes.offset as usize + i as usize * 32;
        if image[rec] == 23 {
            let a = u64::from_le_bytes(image[rec + 8..rec + 16].try_into().unwrap());
            let new_a: u64 = match a {
                0 => 1,
                1 => 0,
                other => panic!("image builder: unexpected blob index {other}"),
            };
            image[rec + 8..rec + 16].copy_from_slice(&new_a.to_le_bytes());
            remapped += 1;
        }
    }
    assert_eq!(
        remapped, 2,
        "image builder: exactly two Blob node records remapped"
    );
    let new_hash = hash_image(&image).expect("re-hash succeeds");
    image[16..48].copy_from_slice(&new_hash);
    image
}

/// The legacy (pre-fix, 206545b) order for the equal-size pair:
/// [(H,0,3),(H,3,0)].
fn legacy_order_image(current: &[u8], hash: [u8; 32]) -> Vec<u8> {
    reorder_blob_image(current, hash, [(0, 3), (3, 0)])
}

/// The 7ed3792 order for the equal-size pair: [(H,0,0),(H,0,3)].
fn normalised_order_image(current: &[u8], hash: [u8; 32]) -> Vec<u8> {
    reorder_blob_image(current, hash, [(0, 0), (0, 3)])
}

/// The equal-size materialised+detached pair (review finding F1's shape):
/// M = [Blob{H,3,Some("abc")}, Blob{H,3,None}] with H = blake3("abc").
/// The sort keys tie at (hash, 3), so the order is the canonical
/// first-occurrence order -- and that order depends on the construction:
/// an Array [payload, detached] keeps the payload entry first, so the
/// pre-fix order is (hash, 0, 3) then (hash, 3, 0); a Table with fields
/// ("payload", "detached") orders the detached node first (fields sort by
/// name), so the pre-fix order there is (hash, 0, 0) then (hash, 0, 3).
/// The 7ed3792 fix emitted the detached-first order for BOTH shapes, so
/// it moved canonical bytes for the Array shape. Option (a) reproduces
/// the 206545b order for both: proven by encoding all eleven probed
/// constructions on the 206545b worktree (LEG1-BASE206545B-VARIANTS-WIN,
/// LEG1-BASE206545B-VARIANTS2-WIN) and on the reworked tree
/// (LEG2-VARIANTS-WIN, LEG2-VARIANTS2-WIN) -- identical tables throughout.
/// This test pins both orders directly. The Table part also pins that the
/// two arena push orders encode to byte-identical images (the fields bind
/// by role, so both orders are the same logical module; the Array shapes
/// differ in element order, which is content, so they are different
/// modules and are pinned separately, one per shape).
#[test]
fn r2_inf_enc01_equal_size_payload_and_detached_pair_keeps_prefix_order() {
    let hash = *blake3::hash(b"abc").as_bytes();
    // Array shape (the reviewer's M): [payload, detached], both nodes
    // "application/octet-stream" (the audit's probe style). The pre-fix
    // order is payload first.
    let mut m = InfinityModule::new();
    let payload = m.push(Inode::Blob {
        hash,
        size: 3,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(b"abc".to_vec()),
    });
    let detached = m.push(detached_blob(hash, 3));
    let root = m.push(Inode::Array {
        elements: vec![payload, detached],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode M (array) must succeed");
    validate(&bytes).expect("R2-INF-ENC-01: encoder output must validate (array)");
    assert_eq!(
        blob_table(&bytes),
        vec![(hash, 0, 3), (hash, 3, 0)],
        "R2-INF-ENC-01: the equal-size Array pair must emit the pre-fix order [(H,0,3),(H,3,0)]"
    );
    let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode (array)");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: decoded module must equal the encoded module (array)"
    );
    // Table shape: the pre-fix order is detached first. Both arena push
    // orders are the same logical module (fields bind by role), so the
    // bytes must be identical.
    let mut images = Vec::new();
    for payload_first in [true, false] {
        let payload_node = Inode::Blob {
            hash,
            size: 3,
            tainted: false,
            media_type: "text/plain".to_string(),
            payload: Some(b"abc".to_vec()),
        };
        let detached_node = detached_blob(hash, 3);
        let mut m = InfinityModule::new();
        // Vary the ARENA PUSH order; bind the fields by ROLE, not by push
        // order (the audit's sensitivity-probe pattern): both push orders
        // are then the same logical module, so the bytes must be identical.
        let (payload, detached) = if payload_first {
            (m.push(payload_node), m.push(detached_node))
        } else {
            let detached = m.push(detached_node);
            let payload = m.push(payload_node);
            (payload, detached)
        };
        let root = m.push(Inode::Table {
            fields: vec![
                ("payload".to_string(), payload),
                ("detached".to_string(), detached),
            ],
        });
        m.set_root(Some(root));
        let bytes = encode(&m).expect("encode M (table) must succeed");
        validate(&bytes).expect("R2-INF-ENC-01: encoder output must validate (table)");
        assert_eq!(
            blob_table(&bytes),
            vec![(hash, 0, 0), (hash, 0, 3)],
            "R2-INF-ENC-01: the equal-size Table pair must emit the pre-fix order [(H,0,0),(H,0,3)]"
        );
        let decoded = decode(&bytes).expect("R2-INF-ENC-01: encoder output must decode (table)");
        assert!(
            decoded.structurally_eq(&m),
            "R2-INF-ENC-01: decoded module must equal the encoded module (table)"
        );
        images.push(bytes);
    }
    assert_eq!(
        images[0], images[1],
        "R2-INF-ENC-01: arena push order must not change the canonical bytes for the equal-size Table pair"
    );
}

/// The hand-built legacy-order image (review finding F1's exploit) must
/// validate and decode again under option (a). The Array shape is used:
/// M = [Blob{H,3,Some("abc")}, Blob{H,3,None}] as Array [payload,
/// detached], whose pre-fix order is [(H,0,3),(H,3,0)]. From the
/// encoder's output the 7ed3792-order image [(H,0,0),(H,0,3)] is
/// hand-built first and must FAIL `validate`/`decode` with
/// `infinity/not-canonical` (it is the order 7ed3792 moved the bytes to,
/// and it was never canonical -- not under 206545b either); rebuilding the
/// legacy order from it must reproduce the encoder's own bytes exactly,
/// and that image must validate, decode, and be a fixed point. (For the
/// Table shape the legacy order is [(H,0,0),(H,0,3)] itself -- test 6
/// pins it -- so a hand-built [(H,0,3),(H,3,0)] Table image is
/// non-canonical under 206545b, 7ed3792 and option (a) alike.)
#[test]
fn r2_inf_enc01_legacy_order_image_validates_again() {
    let hash = *blake3::hash(b"abc").as_bytes();
    let mut m = InfinityModule::new();
    let payload = m.push(Inode::Blob {
        hash,
        size: 3,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(b"abc".to_vec()),
    });
    let detached = m.push(detached_blob(hash, 3));
    let root = m.push(Inode::Array {
        elements: vec![payload, detached],
    });
    m.set_root(Some(root));
    let current = encode(&m).expect("encode M must succeed");
    assert_eq!(
        blob_table(&current),
        vec![(hash, 0, 3), (hash, 3, 0)],
        "R2-INF-ENC-01: the encoder must emit the legacy order [(H,0,3),(H,3,0)] for the Array pair"
    );
    // The 7ed3792-order image, hand-built from the encoder's output.
    let normalised = normalised_order_image(&current, hash);
    assert_eq!(
        blob_table(&normalised),
        vec![(hash, 0, 0), (hash, 0, 3)],
        "R2-INF-ENC-01: the hand-built image must carry the 7ed3792 order [(H,0,0),(H,0,3)]"
    );
    let canonical = validate(&normalised);
    assert!(
        matches!(canonical, Err(active_infinity::Error::NotCanonical)),
        "R2-INF-ENC-01: the 7ed3792-order image must fail validate with infinity/not-canonical, got {canonical:?}"
    );
    let decoded = decode(&normalised);
    assert!(
        matches!(decoded, Err(active_infinity::Error::NotCanonical)),
        "R2-INF-ENC-01: the 7ed3792-order image must fail decode with infinity/not-canonical, got {decoded:?}"
    );
    // Rebuilding the legacy order from it reproduces the encoder output.
    let legacy = legacy_order_image(&normalised, hash);
    assert_eq!(
        legacy, current,
        "R2-INF-ENC-01: rebuilding the legacy order must reproduce the encoder's own bytes"
    );
    validate(&legacy)
        .expect("R2-INF-ENC-01: the legacy-order image must validate under option (a)");
    let decoded = decode(&legacy).expect("R2-INF-ENC-01: the legacy-order image must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: the legacy-order image must decode to the same module M"
    );
    let re_encoded = encode(&decoded).expect("re-encode must succeed");
    assert_eq!(
        re_encoded, legacy,
        "R2-INF-ENC-01: the legacy-order image must be a fixed point under option (a)"
    );
    // The legacy image is the same module under lenient options too.
    let lenient = decode_with(
        &legacy,
        DecodeOpts {
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("lenient decode must succeed");
    assert!(
        lenient.structurally_eq(&m),
        "R2-INF-ENC-01: the legacy-order image must decode (lenient) to the same module M"
    );
}

/// The 206545b-generated three-entry image (review finding F1's shape),
/// checked in as a fixture and re-addressed to the current dialect golden
/// (header-only: the 39 differing bytes are all in [16..56) -- the dialect
/// field and the content hash; the blob table and every other byte are the
/// 206545b bytes, 560 B, sha256
/// 405680cb314a20e528b2895dda5a4bf17e84bcd1ff66d648d82fdacd3e3a571d).
/// The re-addressing is required because the dialect gate no longer accepts
/// the old 1.2 golden `0xd88b_ecc2_cd76_e657` (see the COMPATIBILITY.md rule
/// for regenerating 1.2 vectors in place on a dialect move).
const F1_THREE_ENTRY_FIXTURE: &[u8] = include_bytes!("fixtures/enc01r2-f1-three-entry.ainf");

/// Array M for the F1/F3 shapes: [payload, d(1), d(1000)] in the given
/// element order, where "p" is the payload node (`Blob{H,3,Some("abc")}`),
/// "1" is `Blob{H,1,None}` and "1000" is `Blob{H,1000,None}`.
fn three_entry_array(hash: [u8; 32], order: [&str; 3]) -> InfinityModule {
    let mut m = InfinityModule::new();
    let payload = m.push(Inode::Blob {
        hash,
        size: 3,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(b"abc".to_vec()),
    });
    let d1 = m.push(detached_blob(hash, 1));
    let d1000 = m.push(detached_blob(hash, 1000));
    let pick = |tag: &str| match tag {
        "p" => payload,
        "1" => d1,
        "1000" => d1000,
        other => panic!("three_entry_array: unexpected element tag {other}"),
    };
    let root = m.push(Inode::Array {
        elements: order.iter().map(|tag| pick(tag)).collect(),
    });
    m.set_root(Some(root));
    m
}

/// The 206545b fixture is canonical again under option (A) (review finding
/// F1): decode succeeds and `encode(decode(x)) == x`, and the current
/// encoder reproduces the fixture byte for byte.
#[test]
fn r2_inf_enc01_three_entry_shape_from_206545b_fixture_is_canonical() {
    let hash = *blake3::hash(b"abc").as_bytes();
    assert_eq!(
        blob_table(F1_THREE_ENTRY_FIXTURE),
        vec![(hash, 0, 0), (hash, 0, 3), (hash, 3, 0)],
        "R2-INF-ENC-01: the 206545b fixture must carry the three-entry table [(H,0,0),(H,0,3),(H,3,0)]"
    );
    let meta = validate(F1_THREE_ENTRY_FIXTURE)
        .expect("R2-INF-ENC-01: the 206545b three-entry image must validate");
    assert_eq!(
        meta.blobs, 3,
        "R2-INF-ENC-01: the fixture must carry three blob entries"
    );
    assert_eq!(
        meta.blob_bytes, 3,
        "R2-INF-ENC-01: the fixture must carry three blob bytes"
    );
    let m = three_entry_array(hash, ["p", "1", "1000"]);
    let decoded = decode(F1_THREE_ENTRY_FIXTURE)
        .expect("R2-INF-ENC-01: the 206545b three-entry image must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: the fixture must decode to M"
    );
    let re_encoded = encode(&decoded).expect("re-encode must succeed");
    assert_eq!(
        re_encoded, F1_THREE_ENTRY_FIXTURE,
        "R2-INF-ENC-01: the fixture must be a fixed point"
    );
    let bytes = encode(&m).expect("encode M must succeed");
    assert_eq!(
        bytes, F1_THREE_ENTRY_FIXTURE,
        "R2-INF-ENC-01: the current encoder must reproduce the 206545b fixture byte for byte"
    );
}

/// Two payload-less nodes of one hash plus a payload whose length lies
/// between their sizes (review finding F3), in both canonical orders.
/// Under option A there is no single per-hash representative: each
/// payload-less entry is keyed by its own declared size, so BOTH orders
/// emit the same three-entry table [(H,0,0),(H,0,3),(H,3,0)] -- the
/// reviewer's expected two-entry tables [(H,0,3),(H,3,0)] and
/// [(H,0,0),(H,0,3)] were written for the rework-1 collapse, where one
/// entry's representative size decided the order; under option A the
/// representative is per entry (the first payload-less node for that
/// declared size in canonical node order) and the table is
/// order-independent. The two Arrays are different modules (element order
/// is content), so byte-equality is NOT asserted -- only the table, the
/// validation, and the fixed point, per order.
#[test]
fn r2_inf_enc01_two_detached_plus_payload_between_sizes_emit_three_entries() {
    let hash = *blake3::hash(b"abc").as_bytes();
    for order in [["1000", "p", "1"], ["1", "p", "1000"]] {
        let m = three_entry_array(hash, order);
        let bytes = encode(&m).expect("encode must succeed");
        assert_eq!(
            blob_table(&bytes),
            vec![(hash, 0, 0), (hash, 0, 3), (hash, 3, 0)],
            "R2-INF-ENC-01: both canonical orders must emit the same three-entry table"
        );
        validate(&bytes).expect("encoder output must validate");
        let decoded = decode(&bytes).expect("encoder output must decode");
        assert!(
            decoded.structurally_eq(&m),
            "R2-INF-ENC-01: decoded must equal the encoded module"
        );
        assert_eq!(
            encode(&decoded).expect("re-encode must succeed"),
            bytes,
            "R2-INF-ENC-01: the image must be a fixed point"
        );
    }
}

/// The merge folds ONLY adjacent byte-identical emitted records (review
/// finding F1, option A): the same detached pair (sizes 100/200, one hash)
/// emits one entry when no payload entry sorts between them, and three
/// entries when a payload entry of length 150 sorts between them.
#[test]
fn r2_inf_enc01_merge_only_folds_adjacent_identical_records() {
    let payload_bytes = vec![b'x'; 150];
    let hash = *blake3::hash(&payload_bytes).as_bytes();
    // With the separating payload: three entries, no merge.
    let mut m = InfinityModule::new();
    let payload = m.push(Inode::Blob {
        hash,
        size: 150,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(payload_bytes),
    });
    let d100 = m.push(detached_blob(hash, 100));
    let d200 = m.push(detached_blob(hash, 200));
    let root = m.push(Inode::Table {
        fields: vec![
            ("payload".to_string(), payload),
            ("a".to_string(), d100),
            ("b".to_string(), d200),
        ],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode must succeed");
    assert_eq!(
        blob_table(&bytes),
        vec![(hash, 0, 0), (hash, 0, 150), (hash, 150, 0)],
        "R2-INF-ENC-01: a payload sorting between two detached entries keeps three entries"
    );
    validate(&bytes).expect("encoder output must validate");
    let decoded = decode(&bytes).expect("encoder output must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-01: decoded must equal the encoded module"
    );
    assert_eq!(
        encode(&decoded).expect("re-encode must succeed"),
        bytes,
        "R2-INF-ENC-01: the image must be a fixed point"
    );
    // Without the payload: the same pair merges to one entry.
    let mut m2 = InfinityModule::new();
    let d100 = m2.push(detached_blob(hash, 100));
    let d200 = m2.push(detached_blob(hash, 200));
    let root = m2.push(Inode::Table {
        fields: vec![("a".to_string(), d100), ("b".to_string(), d200)],
    });
    m2.set_root(Some(root));
    let bytes2 = encode(&m2).expect("encode must succeed");
    assert_eq!(
        blob_table(&bytes2),
        vec![(hash, 0, 0)],
        "R2-INF-ENC-01: the same pair with no payload between them merges to one entry"
    );
    validate(&bytes2).expect("encoder output must validate");
    let decoded2 = decode(&bytes2).expect("encoder output must decode");
    assert!(
        decoded2.structurally_eq(&m2),
        "R2-INF-ENC-01: decoded must equal the encoded module"
    );
    assert_eq!(
        encode(&decoded2).expect("re-encode must succeed"),
        bytes2,
        "R2-INF-ENC-01: the image must be a fixed point"
    );
}

/// Swap the node records' blob indices 0 <-> 2 in a three-entry image,
/// keeping the table: the nodes then point at the wrong entries for their
/// declared sizes. Recomputes the content hash. (Same layout facts as
/// `reorder_blob_image` above.)
fn swap_blob_indices_3(current: &[u8]) -> Vec<u8> {
    let header = Header::parse(current).expect("header parses");
    let blobs = header.span(Section::Blobs);
    let nodes = header.span(Section::Nodes);
    assert_eq!(
        blobs.count, 3,
        "image builder: M has three blob table entries"
    );
    let mut image = current.to_vec();
    let mut remapped = 0;
    for i in 0..nodes.count {
        let rec = nodes.offset as usize + i as usize * 32;
        if image[rec] == 23 {
            let a = u64::from_le_bytes(image[rec + 8..rec + 16].try_into().unwrap());
            let new_a: u64 = match a {
                0 => 2,
                2 => 0,
                1 => 1,
                other => panic!("image builder: unexpected blob index {other}"),
            };
            image[rec + 8..rec + 16].copy_from_slice(&new_a.to_le_bytes());
            remapped += 1;
        }
    }
    assert_eq!(
        remapped, 3,
        "image builder: exactly three Blob node records remapped"
    );
    let new_hash = hash_image(&image).expect("re-hash succeeds");
    image[16..48].copy_from_slice(&new_hash);
    image
}

/// A structurally valid image that is not canonical (review finding F4):
/// the F1 fixture's table with the node indices swapped (d(1000) points at
/// table 0, d(1) at table 2). The table still carries two length-0 records
/// under one hash at different offsets, and the wire validator accepts it --
/// the structural/canonical split: `validate`/`decode` fail with
/// `infinity/not-canonical`, while lenient decode succeeds and re-encoding
/// recovers the canonical fixture bytes.
#[test]
fn r2_inf_enc01_swapped_node_indices_are_structurally_valid_not_canonical() {
    let hash = *blake3::hash(b"abc").as_bytes();
    let swapped = swap_blob_indices_3(F1_THREE_ENTRY_FIXTURE);
    assert_eq!(
        blob_table(&swapped),
        vec![(hash, 0, 0), (hash, 0, 3), (hash, 3, 0)],
        "R2-INF-ENC-01: the swapped image must carry the same table"
    );
    let canonical = validate(&swapped);
    assert!(
        matches!(canonical, Err(active_infinity::Error::NotCanonical)),
        "R2-INF-ENC-01: the swapped image must fail validate with infinity/not-canonical, got {canonical:?}"
    );
    let decoded = decode(&swapped);
    assert!(
        matches!(decoded, Err(active_infinity::Error::NotCanonical)),
        "R2-INF-ENC-01: the swapped image must fail decode with infinity/not-canonical, got {decoded:?}"
    );
    let lenient = decode_with(
        &swapped,
        DecodeOpts {
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("lenient decode must succeed");
    let m = three_entry_array(hash, ["p", "1", "1000"]);
    assert!(
        lenient.structurally_eq(&m),
        "R2-INF-ENC-01: lenient decode must equal M"
    );
    let re_encoded = encode(&lenient).expect("re-encode must succeed");
    assert_eq!(
        re_encoded, F1_THREE_ENTRY_FIXTURE,
        "R2-INF-ENC-01: lenient re-encode must recover the canonical fixture bytes"
    );
}
