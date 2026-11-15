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
    content_hash_hex, decode, decode_with, encode, validate_canonical, AnnotationKind, DecodeOpts,
    InfinityModule, Inode, Limits, SecretBytes, UnitTag,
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

/// R2-INF-CANON-01 re-review finding #3: the framed tie-break key is a
/// comparison oracle on `blake3(secret)` -- two subjects differing only
/// in secret placement order BY DIGEST. The order is observable through
/// the public API: the decoded module's nodes sit in canonical order,
/// and the two subjects' `a` secrets have different lengths (1 vs 32
/// bytes, public via `SecretBytes::len`), so the first subject in the
/// decoded module is the one whose `a` secret has the smaller digest.
/// The expected order is computed from the digests in the test itself
/// (blake3 is a dev-dependency). The assertion pins the digest order,
/// not just build-order invariance (p1).
fn secret_placement_digest_order_module(swapped: bool) -> InfinityModule {
    // S1 = Table{a: Secret(short), b: Secret(long)};
    // S2 = Table{a: Secret(long), b: Secret(short)}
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
    let short = "s";
    let long = "llllllllllllllllllllllllllllllll";
    let (s1, s2) = if swapped {
        let s2 = build_table(&mut module, long, short);
        let s1 = build_table(&mut module, short, long);
        (s1, s2)
    } else {
        let s1 = build_table(&mut module, short, long);
        let s2 = build_table(&mut module, long, short);
        (s1, s2)
    };
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

/// The length of the secret at field `a` of the FIRST table subject of
/// a decoded module, in canonical (decoded node) order: 1 for the short
/// secret, 32 for the long one.
fn first_subject_a_secret_len(decoded: &InfinityModule) -> usize {
    let tables: Vec<&Inode> = decoded
        .nodes()
        .iter()
        .filter(|node| matches!(node, Inode::Table { .. }))
        .collect();
    assert_eq!(tables.len(), 2, "setup: exactly two table subjects");
    let Inode::Table { fields } = tables[0] else {
        panic!("setup: the first subject must be a table");
    };
    let (_, a_id) = fields
        .iter()
        .find(|(name, _)| name == "a")
        .expect("setup: field a");
    let Inode::Secret(secret) = &decoded.nodes()[a_id.index()] else {
        panic!("setup: field a must hold a secret");
    };
    secret.len()
}

#[test]
fn p3_secret_placement_orders_subjects_by_digest() {
    let short = "s";
    let long = "llllllllllllllllllllllllllllllll";
    let hex_short = blake3::hash(short.as_bytes()).to_string();
    let hex_long = blake3::hash(long.as_bytes()).to_string();
    assert_ne!(
        hex_short, hex_long,
        "setup: the two secrets must have different digests"
    );
    let expected_first_len = if hex_short < hex_long { 1 } else { 32 };
    println!(
        "p3 blake3(short)={hex_short} blake3(long)={hex_long} expected_first_len={expected_first_len}"
    );
    for swapped in [false, true] {
        let module = secret_placement_digest_order_module(swapped);
        let image = assert_fixed_point(&module, "p3");
        let decoded = decode(&image).expect("decode");
        assert_eq!(
            first_subject_a_secret_len(&decoded),
            expected_first_len,
            "R2-INF-CANON-01 re-review #3: the first subject in canonical order must be the one whose `a` secret has the smaller digest"
        );
    }
    // Build-order invariance as well: the two build orders encode identically.
    let a = encode(&secret_placement_digest_order_module(false)).expect("encode forward");
    let b = encode(&secret_placement_digest_order_module(true)).expect("encode reversed");
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 re-review #3: equal modules encode to different bytes"
    );
}

/// R2-INF-CANON-01 re-review finding #6(a): the exact path (under
/// 1 MiB) for same-placement/different-secret -- two small tied
/// subjects that differ only in which secret value sits at the same
/// field. Both keys render exactly; the tie must break on the digest,
/// not the arena id.
fn same_placement_different_secret_module(swapped: bool) -> InfinityModule {
    let build = |module: &mut InfinityModule, secret: &str| {
        let p = module.push(Inode::Secret(SecretBytes::from(secret)));
        module.push(Inode::Table {
            fields: vec![("a".to_string(), p)],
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
fn p6a_exact_path_same_placement_different_secret() {
    let forward = same_placement_different_secret_module(false);
    let reversed = same_placement_different_secret_module(true);
    assert_eq!(forward, reversed, "setup: structurally equal");
    let a = assert_fixed_point(&forward, "p6a forward");
    let b = assert_fixed_point(&reversed, "p6a reversed");
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 re-review #6(a): exact-path tied subjects with different secrets encode to different bytes"
    );
}

/// R2-INF-CANON-01 re-review finding #6(b): the SECOND secret position
/// is pinned -- the two subjects differ ONLY at field `b` (the same
/// secret sits at `a`). A tie-break that hashed only field `a` would
/// tie, fall back to the arena id, and give different bytes for
/// opposite build orders.
fn second_position_module(swapped: bool) -> InfinityModule {
    let build = |module: &mut InfinityModule, second: &str| {
        let a = module.push(Inode::Secret(SecretBytes::from("secret-X-value-001")));
        let b = module.push(Inode::Secret(SecretBytes::from(second)));
        module.push(Inode::Table {
            fields: vec![("a".to_string(), a), ("b".to_string(), b)],
        })
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let (s1, s2) = if swapped {
        let s2 = build(&mut module, "secret-Z-value-001");
        let s1 = build(&mut module, "secret-Y-value-001");
        (s1, s2)
    } else {
        let s1 = build(&mut module, "secret-Y-value-001");
        let s2 = build(&mut module, "secret-Z-value-001");
        (s1, s2)
    };
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

#[test]
fn p6b_second_secret_position_is_pinned() {
    let forward = second_position_module(false);
    let reversed = second_position_module(true);
    assert_eq!(forward, reversed, "setup: structurally equal");
    let a = assert_fixed_point(&forward, "p6b forward");
    let b = assert_fixed_point(&reversed, "p6b reversed");
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 re-review #6(b): subjects differing only at the second secret position encode to different bytes"
    );
}

/// R2-INF-CANON-01 re-review finding #6(c): a tie group with THREE
/// subjects -- the same secret multiset rotated across three fields.
/// All three build rotations must encode identically.
fn three_subject_module(rotation: usize) -> InfinityModule {
    let defs: [[&str; 3]; 3] = [
        [
            "secret-X-value-001",
            "secret-Y-value-001",
            "secret-Z-value-001",
        ],
        [
            "secret-Y-value-001",
            "secret-Z-value-001",
            "secret-X-value-001",
        ],
        [
            "secret-Z-value-001",
            "secret-X-value-001",
            "secret-Y-value-001",
        ],
    ];
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    for k in 0..3 {
        let def = defs[(rotation + k) % 3];
        let mut fields = Vec::new();
        for (name, secret) in ["a", "b", "c"].iter().zip(def.iter()) {
            let s = module.push(Inode::Secret(SecretBytes::from(*secret)));
            fields.push((name.to_string(), s));
        }
        let subject = module.push(Inode::Table { fields });
        module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
    }
    module
}

#[test]
fn p6c_three_subject_tie_group() {
    let a = assert_fixed_point(&three_subject_module(0), "p6c rot0");
    let b = assert_fixed_point(&three_subject_module(1), "p6c rot1");
    let c = assert_fixed_point(&three_subject_module(2), "p6c rot2");
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 re-review #6(c): three-subject tie groups encode differently by rotation"
    );
    assert_eq!(
        b, c,
        "R2-INF-CANON-01 re-review #6(c): three-subject tie groups encode differently by rotation"
    );
}

/// R2-INF-CANON-01 re-review finding #6(d): a MIXED exact/hashed framed
/// group -- two tied subjects whose framed keys take different paths.
/// Named units share one discriminant, so the two subjects' unframed
/// primary keys are identical; but the framed render carries the unit
/// NAME, so the subject with a 1.5 MiB name runs past the 1 MiB budget
/// and takes the hashed framed path while the short-named subject
/// renders exactly. The tie must still break deterministically.
fn mixed_exact_hashed_module(swapped: bool) -> InfinityModule {
    let build = |module: &mut InfinityModule, name: String| {
        let value = module.push(Inode::Int(0));
        let q = module.push(Inode::Quantity {
            value,
            unit: UnitTag::Named(name),
        });
        let p = module.push(Inode::Secret(SecretBytes::from("secret-X-value-001")));
        module.push(Inode::Table {
            fields: vec![("q".to_string(), q), ("p".to_string(), p)],
        })
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let (s1, s2) = if swapped {
        let s2 = build(&mut module, "n".repeat(1_500_000));
        let s1 = build(&mut module, "m".to_string());
        (s1, s2)
    } else {
        let s1 = build(&mut module, "m".to_string());
        let s2 = build(&mut module, "n".repeat(1_500_000));
        (s1, s2)
    };
    module.annotate(s1, AnnotationKind::Intent("same-rule".to_string()));
    module.annotate(s2, AnnotationKind::Intent("same-rule".to_string()));
    module
}

#[test]
fn p6d_mixed_exact_hashed_framed_group() {
    let forward = mixed_exact_hashed_module(false);
    let reversed = mixed_exact_hashed_module(true);
    assert_eq!(forward, reversed, "setup: structurally equal");
    let a = assert_fixed_point(&forward, "p6d forward");
    let b = assert_fixed_point(&reversed, "p6d reversed");
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 re-review #6(d): a mixed exact/hashed framed tie group encodes to different bytes"
    );
}

/// R2-INF-CANON-01 re-review finding #6(e): a NON-TIED secret-bearing
/// annotated module keeps its primary-key bytes -- the content hash is
/// pinned. A single annotated subject never enters the tie-break, so
/// the framed key must not move its bytes. The golden hash is captured
/// from the run (see the `println!` below) and then pinned: the rework
/// changes how OFTEN digests are computed, never the keys, so the
/// golden value must not change without a dialect decision (review
/// finding #2).
#[test]
fn p6e_non_tied_secret_subject_keeps_its_primary_key_bytes() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let secret = module.push(Inode::Secret(SecretBytes::from("secret-X-value-001")));
    let subject = module.push(Inode::Table {
        fields: vec![("a".to_string(), secret)],
    });
    module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
    let image = assert_fixed_point(&module, "p6e");
    let hash = content_hash_hex(&image).unwrap();
    // Golden pin: captured from the post-fix run
    // (f2-r2infcanon01-rework2-newtests.log). A single annotated subject
    // never enters the tie-break, so its primary-key bytes -- and hence
    // this hash -- must not move; any change needs a dialect decision
    // (review finding #2).
    assert_eq!(
        hash,
        "b826e4a8e7d800d73e1eb748061417ccbeea5303d68b7fdeb849e38359876683",
        "R2-INF-CANON-01 re-review #6(e): a non-tied secret-bearing annotated module changed its primary-key bytes"
    );
}

/// R2-INF-CANON-01 rework 3 finding #3 (MEDIUM): annotation signature
/// parts are not injective. `format!("c:{source}:{rendered}")` joins two
/// attacker-controlled strings with an attacker-controlled separator.
/// The reviewer's confirmed pair (root Int(0), two annotation-only
/// Int(0) subjects):
///   A1 = Constraint{source:"", expr: Quantity{Named("x"), Int(0)}}
///   A2 = Constraint{source:":q5:65535n1:x", expr: Int(0)}
/// both parts render as `c::q5:65535n1:x:i1:0`, so the two subjects'
/// signatures collide, the tie falls back to the arena id, and two push
/// orders of the same content give two hashes (reviewer: 9ce29fdd... vs
/// a29f339e...; control with distinct sources: one hash 7e9482e7...).
/// Both images pass validate_canonical pre-fix (stable fixed points) --
/// two valid addresses for one content, the R2-INF-CANON-01 bug class,
/// in the fix itself.
fn constraint_collision_module(swapped: bool) -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let q_value = module.push(Inode::Int(0));
    let q = module.push(Inode::Quantity {
        value: q_value,
        unit: UnitTag::Named("x".to_string()),
    });
    let plain = module.push(Inode::Int(0));
    // Two annotation-only Int(0) subjects; the (subject, annotation)
    // pairs are the same set in both build orders -- only the arena
    // order differs.
    let (first, second) = if swapped {
        let s2 = module.push(Inode::Int(0));
        let s1 = module.push(Inode::Int(0));
        (s1, s2)
    } else {
        let s1 = module.push(Inode::Int(0));
        let s2 = module.push(Inode::Int(0));
        (s1, s2)
    };
    module.annotate(
        first,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: q,
        },
    );
    module.annotate(
        second,
        AnnotationKind::Constraint {
            source: ":q5:65535n1:x".to_string(),
            expr: plain,
        },
    );
    module
}

#[test]
fn p7_constraint_annotation_parts_are_injective() {
    let forward = constraint_collision_module(false);
    let reversed = constraint_collision_module(true);
    // NOTE: `structurally_eq` is FALSE pre-fix -- it goes through
    // `prepare()`, whose order-dependent tie-break IS the bug -- and
    // TRUE post-fix. The encode equality is the primary assertion.
    let a = assert_fixed_point(&forward, "p7 forward");
    let b = assert_fixed_point(&reversed, "p7 reversed");
    println!("p7 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p7 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p7 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 3 #3: two push orders of the same constraint-annotated content encode to different bytes"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 3 #3: the two push orders must be structurally equal once the signature parts are injective"
    );
}

/// R2-INF-CANON-01 review rework 4 finding #1 (HIGH): the tie-break
/// signature is not closed over the subtree. Subject A = Array[Int(1)]
/// annotated Intent("same"), its child annotated Intent("aaa"); subject
/// B = Array[Int(1)] annotated Intent("same"), its child annotated
/// Intent("bbb"). The two subjects render identically and carry the same
/// own annotation, so pre-fix the tie falls back to the arena id and the
/// two build orders encode to two different (both canonical, both
/// fixed-point) addresses. The duplicate variant adds a second
/// Intent("same") on A, which canonicalization dedups away, so the stored
/// annotation set is unchanged -- but pre-fix the duplicate changes the
/// signature and selects the other image (reviewer: fwd+dup hash == rev
/// hash).
fn descendant_annotation_module(swapped: bool, duplicate: bool) -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let build = |module: &mut InfinityModule, child_text: &str| {
        let child = module.push(Inode::Int(1));
        let subject = module.push(Inode::Array {
            elements: vec![child],
        });
        module.annotate(subject, AnnotationKind::Intent("same".to_string()));
        module.annotate(child, AnnotationKind::Intent(child_text.to_string()));
        subject
    };
    // Only `a` is needed afterwards (the duplicate variant annotates
    // it); `b` is built for its side effect on arena order.
    let a = if swapped {
        let _ = build(&mut module, "bbb");
        build(&mut module, "aaa")
    } else {
        let a = build(&mut module, "aaa");
        let _ = build(&mut module, "bbb");
        a
    };
    if duplicate {
        module.annotate(a, AnnotationKind::Intent("same".to_string()));
    }
    module
}

#[test]
fn p8_descendant_annotations_break_the_tie() {
    let forward = descendant_annotation_module(false, false);
    let reversed = descendant_annotation_module(true, false);
    // NOTE: no `assert_eq!(forward, reversed)` setup here -- PartialEq
    // goes through `prepare()`, whose order-dependent tie-break IS the
    // bug, so the two build orders are unequal pre-fix and equal
    // post-fix. The encode equality + `structurally_eq` assertions below
    // are the test (same pattern as p7, which notes this).
    let a = assert_fixed_point(&forward, "p8 forward");
    let b = assert_fixed_point(&reversed, "p8 reversed");
    println!("p8 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p8 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p8 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 4 #1: two build orders of the same descendant-annotated content encode to different bytes"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 4 #1: the two build orders hash differently"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 4 #1: the two build orders must be structurally equal"
    );
    // Duplicate variant: a no-op duplicate annotation (deduped away in
    // storage) must not move the bytes.
    let dup = descendant_annotation_module(false, true);
    let c = assert_fixed_point(&dup, "p8 duplicate");
    assert_eq!(
        c, a,
        "R2-INF-CANON-01 rework 4 #1: a duplicate annotation that canonicalization dedups away must not change the bytes"
    );
}

/// R2-INF-CANON-01 review rework 4 finding #3 (MEDIUM): a single
/// maximal-size string with one annotation is unencodable -- the
/// unframed digest walk alone charges 1 + 64 MiB against the 64 MiB work
/// budget, plus the 1 MiB aborted-render charge, so the pass refuses a
/// module whose strings and total bytes are inside `Limits`.
/// NOTE on the shape: `validate.rs::check_strings` bounds the WHOLE
/// string heap by `max_string_bytes`, so a max-size string plus any
/// non-empty annotation text encodes but cannot validate at default
/// Limits (heap 64 MiB + 9 > 64 MiB) -- a separate pre-existing rule,
/// not the work budget, and not this finding. The test therefore
/// asserts `encode()` succeeds for the reviewer's shape (the work
/// budget no longer refuses it), and asserts the full fixed point for
/// the same shape with an empty intent, whose heap is exactly at the
/// maximum (64 MiB + 0) and validates.
#[test]
fn p8_max_string_with_one_annotation_encodes() {
    let build = |intent: &str| {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let big = module.push(Inode::Str(
            "x".repeat(Limits::default().max_string_bytes as usize),
        ));
        let subject = module.push(Inode::Array {
            elements: vec![big],
        });
        module.annotate(subject, AnnotationKind::Intent(intent.to_string()));
        module
    };
    // The reviewer's shape: encode must succeed (pre-fix this refused
    // with `infinity/limit` "annotation key work", 64 MiB). NOTE: no
    // `content_hash_hex` on this image -- it validates at default
    // Limits, and the heap (64 MiB + 9) exceeds them, so even hashing
    // refuses; only `encode()` itself is asserted here.
    let image = encode(&build("same-rule"))
        .expect("R2-INF-CANON-01 rework 4 #3: a max-size string with one annotation must encode");
    println!("p8 max-string image bytes: {}", image.len());
    // The same shape with an empty intent: the heap is exactly at the
    // maximum, so the whole pipeline (validate, decode, re-encode)
    // must work at the exact maximum too.
    assert_fixed_point(&build(""), "p8 max-string empty-intent");
}

/// R2-INF-CANON-01 review rework 4 finding #3 (MEDIUM): two subjects
/// sharing one 16 MiB string (the reviewer's probe shape) -- pre-fix each
/// re-walk re-hashes the shared string, so the pass charges ~71 MiB
/// against the 64 MiB budget and refuses; post-fix the bounded pass memo
/// shares the string across walks and the module encodes, with a
/// decode->encode fixed point.
#[test]
fn p8_two_subjects_sharing_16mib_string_fixed_point() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let big = module.push(Inode::Str("x".repeat(16 << 20)));
    for _ in 0..2 {
        let subject = module.push(Inode::Array {
            elements: vec![big],
        });
        module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
    }
    let image = assert_fixed_point(&module, "p8 two-16mib");
    println!("p8 two-16mib hash: {}", content_hash_hex(&image).unwrap());
}

/// R2-INF-CANON-01 review rework 5 finding #2 (HIGH): the tie-break is
/// still not closed over annotation-expression nodes. Subject A =
/// Array[Int(1)] annotated Constraint{source:"", expr: ea}, subject B
/// identical with expr: eb; ea/eb are Int(1) annotated Intent("aaa") /
/// Intent("bbb"). The two subjects render identically and carry equal
/// own parts, so pre-fix the tie falls back to the arena id and the two
/// build orders encode to two different (both canonical, both
/// fixed-point) addresses with different hashes (reviewer: fwd
/// 58f01267b3232845540afa3278df24baad209b9fffa7c27839c201c3e3bde78b, rev
/// ef809211c6911ae1fd3bffc39485cf2c9805f3e23c0b7582dfb0d96afc7100a4). The
/// duplicate variant adds a second Constraint{source:"", expr: ea} on A,
/// which canonicalization dedups away, so the bytes must not move.
fn annotation_expression_module(swapped: bool, duplicate: bool) -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let build = |module: &mut InfinityModule, expr_text: &str| {
        let expr = module.push(Inode::Int(1));
        module.annotate(expr, AnnotationKind::Intent(expr_text.to_string()));
        let child = module.push(Inode::Int(1));
        let subject = module.push(Inode::Array {
            elements: vec![child],
        });
        module.annotate(
            subject,
            AnnotationKind::Constraint {
                source: String::new(),
                expr,
            },
        );
        (subject, expr)
    };
    // Only `a` / `a_expr` are needed afterwards (the duplicate variant
    // annotates `a` again); `b` is built for its side effect on arena
    // order.
    let (a, a_expr) = if swapped {
        let _ = build(&mut module, "bbb");
        build(&mut module, "aaa")
    } else {
        let (a, a_expr) = build(&mut module, "aaa");
        let _ = build(&mut module, "bbb");
        (a, a_expr)
    };
    if duplicate {
        module.annotate(
            a,
            AnnotationKind::Constraint {
                source: String::new(),
                expr: a_expr,
            },
        );
    }
    module
}

#[test]
fn p9_annotation_expression_annotations_break_the_tie() {
    let forward = annotation_expression_module(false, false);
    let reversed = annotation_expression_module(true, false);
    // NOTE: no `assert_eq!(forward, reversed)` setup here -- PartialEq
    // goes through `prepare()`, whose order-dependent tie-break IS the
    // bug, so the two build orders are unequal pre-fix and equal
    // post-fix. The encode equality + `structurally_eq` assertions below
    // are the test (same pattern as p8).
    let a = assert_fixed_point(&forward, "p9 forward");
    let b = assert_fixed_point(&reversed, "p9 reversed");
    println!("p9 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p9 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p9 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 5 #2: two build orders of the same annotation-expression content encode to different bytes"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 5 #2: the two build orders hash differently"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 5 #2: the two build orders must be structurally equal"
    );
    // Duplicate variant: a no-op duplicate constraint (deduped away in
    // storage) must not move the bytes.
    let dup = annotation_expression_module(false, true);
    let c = assert_fixed_point(&dup, "p9 duplicate");
    assert_eq!(
        c, a,
        "R2-INF-CANON-01 rework 5 #2: a duplicate constraint that canonicalization dedups away must not change the bytes"
    );
}

/// Rework 5 finding #6 (LOW): duplicates must not spend the redaction
/// budget before dedup. 200,000 identical 64-byte Intent annotations on
/// one subject, plus one 10-byte secret: pre-fix the redaction scan
/// costs 200,000 x 512 (~100 MiB) and refuses with "redaction scan
/// bytes"; post-fix the raw list is deduped first and the module
/// encodes, byte-identical to the single-annotation module.
#[test]
fn p10_duplicate_annotations_do_not_spend_the_redaction_budget() {
    fn build(dupes: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let secret = module.push(Inode::Secret(SecretBytes::from("secret-123")));
        let subject = module.push(Inode::Array {
            elements: vec![secret],
        });
        let text = "x".repeat(64);
        for _ in 0..dupes {
            module.annotate(subject, AnnotationKind::Intent(text.clone()));
        }
        let root = module.push(Inode::Array {
            elements: vec![subject],
        });
        module.set_root(Some(root));
        module
    }
    let single = encode(&build(1)).expect("the single-annotation module must encode");
    let many = encode(&build(200_000)).expect(
        "R2-INF-CANON-01 rework 5 #6: 200k duplicate annotations must encode once deduped before redaction",
    );
    assert_eq!(
        single, many,
        "R2-INF-CANON-01 rework 5 #6: the 200k-duplicate module must be byte-identical to the single-annotation module"
    );
}

/// Rework 5 finding #1 (CRITICAL): the 60-annotation reviewer shape
/// still decodes under `Limits::strict()` with canonical verification
/// after the incremental parts cap and the render-work charge. One
/// subject carries 60 constraints sharing one 900 KiB expression,
/// tied with an unannotated twin of the same content; the image is
/// 901,824 bytes. Post-fix the parts (~54 MiB) sit under the 64 MiB
/// cap and the work (~55 MiB) under the 80 MiB budget, so the shape
/// must still decode -- a peak-RSS assertion under
/// strict.max_decoded_bytes is impossible (parts alone can be ~54 MiB),
/// so the allocation bound is pinned deterministically by the lib
/// parts-counter test instead and `layout.rs` corrects the claim.
#[test]
fn p11_sixty_annotation_image_decodes_under_strict() {
    let mut module = InfinityModule::new();
    let int0 = module.push(Inode::Int(0));
    let expr = module.push(Inode::Str("x".repeat(900_000)));
    let a = module.push(Inode::Array {
        elements: vec![int0],
    });
    for index in 0..60 {
        module.annotate(
            a,
            AnnotationKind::Constraint {
                source: format!("s{index}"),
                expr,
            },
        );
    }
    let b = module.push(Inode::Array {
        elements: vec![int0],
    });
    let top = module.push(Inode::Array {
        elements: vec![a, b],
    });
    module.set_root(Some(top));
    let image = encode(&module).expect("the 60-annotation module must encode");
    assert_eq!(
        image.len(),
        901_824,
        "R2-INF-CANON-01 rework 5 #1: the 60-annotation image must be 901,824 bytes"
    );
    let opts = DecodeOpts {
        limits: Limits::strict(),
        verify_canonical: true,
        ..DecodeOpts::default()
    };
    decode_with(&image, opts).expect(
        "R2-INF-CANON-01 rework 5 #1: the 60-annotation image must decode under strict limits with canonical verification",
    );
    assert_fixed_point(&module, "p11");
}
