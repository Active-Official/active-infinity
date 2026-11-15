//! R2-INF-CANON-01 regression tests: secret placement is invisible to the
//! annotation tie-break.
//!
//! Two annotation subjects that differ ONLY in which secret sits at which
//! field (same secret multiset, same annotation) must encode to identical
//! bytes: `docs/spec/layout.md` §6 promises logically equal modules have
//! identical bytes and hashes, and `InfinityModule::structurally_eq` says
//! the two build orders are equal. Before the fix the framed tie-break key
//! folded every secret to the constant `"SECRET"` and appended the secret
//! digests sorted (a position-blind multiset), so the tie fell back to the
//! arena id and the bytes depended on construction order.
//!
//! Adapted from the round-2 probe
//! `probes/inf-canonical/round2_inf_canonical.rs`
//! (`p1_secret_position_is_invisible_to_the_tie_break` and the `p1b` array
//! variant); the probe file's other tests belong to other findings
//! (R2-INF-CANON-02/03/04, CONF-1) and are NOT included here.

use active_infinity::{
    content_hash_hex, decode, encode, validate_canonical, AnnotationKind, InfinityModule, Inode,
    Limits, SecretBytes,
};

/// Assert a module encodes, validates canonical, decodes, and re-encodes
/// to identical bytes (the canonical fixed point) -- same shape as
/// `assert_fixed_point` in `tests/inf10_annotation_key_tests.rs`.
/// Review finding #3: the first-round tests asserted only `forward == reversed`,
/// so a stable-but-non-canonical encoding would have passed.
fn assert_fixed_point(module: &InfinityModule, what: &str) -> Vec<u8> {
    let image = encode(module).unwrap_or_else(|e| panic!("{what}: encode failed: {e}"));
    validate_canonical(&image, Limits::default())
        .unwrap_or_else(|e| panic!("{what}: not canonical: {e}"));
    let decoded = decode(&image).unwrap_or_else(|e| panic!("{what}: decode failed: {e}"));
    let re_encoded = encode(&decoded).unwrap_or_else(|e| panic!("{what}: re-encode failed: {e}"));
    assert_eq!(
        re_encoded, image,
        "{what}: encode/decode must be a fixed point"
    );
    image
}

/// R2-INF-CANON-01: two annotation subjects that differ ONLY in which secret
/// sits at which field. Same annotation on both, same multiset of secrets.
fn secret_swap_module(swapped: bool) -> InfinityModule {
    // S1 = Table{a: Secret(X), b: Secret(Y)}; S2 = Table{a: Secret(Y), b: Secret(X)}
    let build_table = |module: &mut InfinityModule, first: &str, second: &str| {
        let s_first = module.push(Inode::Secret(SecretBytes::from(first)));
        let s_second = module.push(Inode::Secret(SecretBytes::from(second)));
        module.push(Inode::Table {
            fields: vec![("a".to_string(), s_first), ("b".to_string(), s_second)],
        })
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let (s1, s2) = if swapped {
        let s2 = build_table(&mut module, "secret-Y-value-001", "secret-X-value-001");
        let s1 = build_table(&mut module, "secret-X-value-001", "secret-Y-value-001");
        (s1, s2)
    } else {
        let s1 = build_table(&mut module, "secret-X-value-001", "secret-Y-value-001");
        let s2 = build_table(&mut module, "secret-Y-value-001", "secret-X-value-001");
        (s1, s2)
    };
    // Identical annotation on both subjects: the annotation signature cannot
    // tell them apart either.
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

#[test]
fn p1_secret_position_is_invisible_to_the_tie_break() {
    let forward = secret_swap_module(false);
    let reversed = secret_swap_module(true);
    // The two modules hold the same SET of annotated subjects; PartialEq
    // (structural equality, secret contents blinded) says they are equal.
    assert_eq!(
        forward, reversed,
        "setup: the two build orders must be structurally equal"
    );
    let a = encode(&forward).expect("encode forward");
    let b = encode(&reversed).expect("encode reversed");
    println!("p1 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p1 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p1 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01: equal modules (PartialEq) encode to different bytes"
    );
    // Fixed point: the equal bytes must also be canonical bytes.
    assert_fixed_point(&forward, "p1 forward");
    assert_fixed_point(&reversed, "p1 reversed");
}

/// R2-INF-CANON-01 variant: the same blindness inside Array elements.
fn secret_swap_array_module(swapped: bool) -> InfinityModule {
    let build = |module: &mut InfinityModule, first: &str, second: &str| {
        let s_first = module.push(Inode::Secret(SecretBytes::from(first)));
        let s_second = module.push(Inode::Secret(SecretBytes::from(second)));
        module.push(Inode::Array {
            elements: vec![s_first, s_second],
        })
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let (s1, s2) = if swapped {
        let s2 = build(&mut module, "secret-Y-value-001", "secret-X-value-001");
        let s1 = build(&mut module, "secret-X-value-001", "secret-Y-value-001");
        (s1, s2)
    } else {
        let s1 = build(&mut module, "secret-X-value-001", "secret-Y-value-001");
        let s2 = build(&mut module, "secret-Y-value-001", "secret-X-value-001");
        (s1, s2)
    };
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

#[test]
fn p1b_secret_position_array_variant() {
    let forward = secret_swap_array_module(false);
    let reversed = secret_swap_array_module(true);
    assert_eq!(forward, reversed, "setup: structurally equal");
    let a = encode(&forward).expect("encode forward");
    let b = encode(&reversed).expect("encode reversed");
    println!("p1b bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 (array): equal modules encode to different bytes"
    );
    // Fixed point: the equal bytes must also be canonical bytes.
    assert_fixed_point(&forward, "p1b forward");
    assert_fixed_point(&reversed, "p1b reversed");
}

/// R2-INF-CANON-01 review finding #3: the over-1 MiB hashed framed path.
/// Each subject is `Table { s: Str(2 MiB), p: Secret(X|Y) }`, built in
/// opposite push order with the same `Intent` on both -- the shapes from
/// `tests/inf10_annotation_key_tests.rs:70-123`. The 2 MiB string pushes
/// both the primary and the framed render past the 1 MiB key budget, so
/// both keys go through `subtree_digest`/`digest_own`; the framed digest
/// is what separates the subjects (their secrets differ). If the framed
/// `digest_own` secret arm were reverted to the constant `"SECRET"`,
/// the two framed digests would collide, the tie would fall back to the
/// arena id, and the opposite push order would give different bytes.
fn large_secret_subject_module(swapped: bool) -> InfinityModule {
    let build = |module: &mut InfinityModule, secret: &str| {
        let big = module.push(Inode::Str("x".repeat(2 << 20)));
        let p = module.push(Inode::Secret(SecretBytes::from(secret)));
        module.push(Inode::Table {
            fields: vec![("s".to_string(), big), ("p".to_string(), p)],
        })
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let (s1, s2) = if swapped {
        let s2 = build(&mut module, "secret-Y-value-001");
        let s1 = build(&mut module, "secret-X-value-001");
        (s1, s2)
    } else {
        let s1 = build(&mut module, "secret-X-value-001");
        let s2 = build(&mut module, "secret-Y-value-001");
        (s1, s2)
    };
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

#[test]
fn p2_large_subject_framed_secret_key_is_position_sensitive() {
    let forward = large_secret_subject_module(false);
    let reversed = large_secret_subject_module(true);
    assert_eq!(forward, reversed, "setup: structurally equal");
    let a = assert_fixed_point(&forward, "p2 forward");
    let b = assert_fixed_point(&reversed, "p2 reversed");
    println!("p2 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p2 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p2 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 #3: large tied subjects encode to different bytes"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 #3: large tied subjects hash differently"
    );
}
