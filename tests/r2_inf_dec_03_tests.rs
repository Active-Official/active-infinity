//! R2-INF-DEC-03 regression tests: the cheap metadata accessors
//! `decode_annotations` / `decode_provenance` hard-coded
//! `DecodeOpts::default()`, ignoring the caller's limits.
//!
//! A 5,000-node image is refused by `decode_with` under `Limits::strict()`
//! (`max_nodes` 4096) but the no-opts accessors returned `Ok` on the same
//! bytes, so a caller that decodes strictly could not refuse an over-limit
//! image through these paths. The fix adds `decode_annotations_with` /
//! `decode_provenance_with` taking `DecodeOpts` (same pattern as
//! `decode` / `decode_with` and `validate` / `validate_with`); the no-opts
//! versions delegate to them with `DecodeOpts::default()`, so their
//! behaviour is unchanged.
//!
//! Adapted from the round-2 probe `r2_dec_03_cheap_accessors_ignore_limits`
//! (the probe file itself is not in the tree), flipped to assert the
//! fixed behaviour: the `_with` variants refuse under strict limits.

use active_infinity::decode::{
    decode_annotations, decode_annotations_with, decode_provenance, decode_provenance_with,
};
use active_infinity::{
    decode_with, encode, DecodeOpts, InfinityModule, Inode, Limits, ProvEntry, ProvValue,
    Provenance,
};

/// The verbatim probe image: 5,001 nodes (5,000 `Int` nodes plus the
/// `Array` root), over `Limits::strict().max_nodes` (4096) and far under the
/// default limits, with provenance present and no annotations.
fn over_strict_limit_image() -> Vec<u8> {
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for i in 0..5000u32 {
        elems.push(m.push(Inode::Int(i as i64)));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    m.set_provenance(Some(Provenance {
        producer: Some("r2-probe".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: vec![],
    }));
    encode(&m).unwrap()
}

fn strict_opts() -> DecodeOpts {
    DecodeOpts {
        limits: Limits::strict(),
        verify_hash: true,
        verify_canonical: false,
    }
}

#[test]
fn r2_dec_03_with_variants_refuse_under_strict_limits() {
    let image = over_strict_limit_image();
    let strict = strict_opts();

    // Setup: strict full decode refuses the image, as the probe showed.
    let strict_dec = decode_with(&image, strict);
    assert!(strict_dec.is_err(), "strict decode must refuse >4096 nodes");
    assert_eq!(strict_dec.unwrap_err().code(), "infinity/limit");

    // The fix: the `_with` variants apply the caller's limits, so they
    // refuse the same bytes under the same options.
    let anns = decode_annotations_with(&image, strict);
    assert!(
        anns.is_err(),
        "decode_annotations_with(strict) must refuse >4096 nodes"
    );
    assert_eq!(anns.unwrap_err().code(), "infinity/limit");
    let prov = decode_provenance_with(&image, strict);
    assert!(
        prov.is_err(),
        "decode_provenance_with(strict) must refuse >4096 nodes"
    );
    assert_eq!(prov.unwrap_err().code(), "infinity/limit");
}

#[test]
fn r2_dec_03_no_opts_versions_keep_default_limits() {
    let image = over_strict_limit_image();

    // The no-opts versions delegate with `DecodeOpts::default()`: their
    // behaviour is unchanged -- they still succeed on this image, exactly
    // as the pre-fix probe observed.
    let anns = decode_annotations(&image).expect("decode_annotations uses default limits");
    assert_eq!(anns.len(), 0);
    let prov = decode_provenance(&image).expect("decode_provenance uses default limits");
    assert!(prov.is_some());

    // ... and the `_with` variants under default options agree with them.
    let anns_with =
        decode_annotations_with(&image, DecodeOpts::default()).expect("default-opts annotations");
    assert_eq!(anns_with.len(), anns.len());
    let prov_with =
        decode_provenance_with(&image, DecodeOpts::default()).expect("default-opts provenance");
    assert_eq!(prov_with, prov);
}

/// A small canonical module, encoded, with one byte of the stored content
/// hash flipped (bytes 16..48 hold the hash): the structure stays valid,
/// only the hash claim is wrong.
fn tampered_hash_image() -> Vec<u8> {
    let mut m = InfinityModule::new();
    let hello = m.push(Inode::Str("hello".into()));
    m.set_root(Some(hello));
    let mut img = encode(&m).unwrap();
    img[16] ^= 0xFF;
    img
}

fn assert_hash_mismatch(err: &active_infinity::Error) {
    assert_eq!(
        err.code(),
        "infinity/hash-mismatch",
        "expected infinity/hash-mismatch, got {err}"
    );
}

#[test]
fn r2_dec03r1_with_variants_thread_verify_hash() {
    // R2-INF-DEC-03 rework 1 (F3): the original tests pinned only the
    // node-limit leg, so a regression to
    // `DecodeOpts { limits: opts.limits, ..Default::default() }` passed
    // every test while silently re-enabling `verify_hash`. These legs fail
    // that regression: with verification on the tampered hash is refused,
    // with it off the same bytes are accepted.
    let image = tampered_hash_image();
    let strict_hash = DecodeOpts {
        verify_hash: true,
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let no_hash = DecodeOpts {
        verify_hash: false,
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    assert_hash_mismatch(
        &decode_annotations_with(&image, strict_hash)
            .expect_err("decode_annotations_with(verify_hash:true) must refuse a tampered hash"),
    );
    assert_hash_mismatch(
        &decode_provenance_with(&image, strict_hash)
            .expect_err("decode_provenance_with(verify_hash:true) must refuse a tampered hash"),
    );
    assert!(
        decode_annotations_with(&image, no_hash).is_ok(),
        "decode_annotations_with(verify_hash:false) must accept a tampered hash"
    );
    assert!(
        decode_provenance_with(&image, no_hash).is_ok(),
        "decode_provenance_with(verify_hash:false) must accept a tampered hash"
    );
}

/// A small module with annotations and provenance. The annotations are
/// attached in node order (node 0 first), which is also the order
/// `InfinityModule::from_parts` sorts them into, so the wire order and the
/// full decode agree exactly.
fn annotated_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let hello = m.push(Inode::Str("hello".into()));
    let number = m.push(Inode::Int(42));
    let table = m.push(Inode::Table {
        fields: vec![("greeting".into(), hello), ("answer".into(), number)],
    });
    m.set_root(Some(table));
    m.annotate(
        hello,
        active_infinity::AnnotationKind::Intent("greeting text".into()),
    );
    m.annotate(number, active_infinity::AnnotationKind::AiImmutable(true));
    m.set_provenance(Some(Provenance {
        producer: Some("r2-dec-03".to_string()),
        timestamp_ms: 7,
        model: None,
        tool: Some("rework-test".to_string()),
        parent: None,
        entries: vec![ProvEntry {
            key: "k".into(),
            value: ProvValue::Text("v".into()),
        }],
    }));
    m
}

#[test]
fn r2_dec03r1_with_variants_agree_with_full_decode() {
    // R2-INF-DEC-03 rework 1 (F3): the `_with` accessors must return
    // exactly what `decode_with` returns for the same bytes and options --
    // the same annotations, the same provenance -- not a divergent subset.
    let image = encode(&annotated_module()).unwrap();
    let decoded = decode_with(&image, DecodeOpts::default()).expect("default decode");
    let anns =
        decode_annotations_with(&image, DecodeOpts::default()).expect("default-opts annotations");
    assert_eq!(anns.as_slice(), decoded.annotations());
    let prov =
        decode_provenance_with(&image, DecodeOpts::default()).expect("default-opts provenance");
    assert_eq!(prov, decoded.provenance().cloned());
}
