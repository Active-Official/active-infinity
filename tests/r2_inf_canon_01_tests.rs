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
    content_hash_hex, decode, decode_with, encode, validate, validate_canonical, AnnotationKind,
    DecodeOpts, Error, InfinityModule, Inode, InterpPart, Limits, NodeId, PatchOp, SecretBytes,
    UnOp, UnitTag,
};

#[path = "deep_chain_image.rs"]
mod deep_chain_image;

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
    // (f2-r2infcanon01-rework2-newtests.log), re-pinned at the dialect-2
    // bump (R2-INF-CANON-01 dialect bump, Option A + Option (a)) and again
    // at the dialect-bump follow-up (F5: the preimage now commits to the
    // built-in unit-name table, golden 0xd88b_ecc2_cd76_e657). A single
    // annotated subject never enters the tie-break, so its primary-key
    // bytes must not move -- and they did not: rewriting the follow-up
    // image's dialect bytes back to the bump golden and re-hashing
    // reproduces the bump golden exactly, so the only change is the
    // dialect-dependent header. Re-pinned again at R2-INF-ENC-01 rework 2
    // (dialect golden 0xd88b_ecc2_cd76_e657 -> 0x680a_e891_0dd6_d098,
    // blob-key rule restored): rewriting the new image's dialect bytes back
    // reproduces the bump golden exactly (proven by the temporary
    // enc01r2_canon01_proof test, deleted after it ran green). Any further
    // change still needs a dialect decision (review finding #2).
    assert_eq!(
        hash,
        "acc1f11e6f9547e52ef0dd1b7a66266d9356e3ed7b659653c3e290d2651625e2",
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
    // Duplicate variant -- UPDATED at the R2-INF-ENC-07 dispatch
    // (deliberate, authorized): a duplicate annotation used to be a
    // no-op (deduped away in storage, so it must not move the bytes);
    // under ENC-07 `encode()` REFUSES exact duplicates with
    // `Error::Encode` naming the Intent kind and the duplication, so
    // the duplicate module must now fail at `encode()`. The old
    // observed behaviour is recorded here, not asserted.
    let dup = descendant_annotation_module(false, true);
    let message = match encode(&dup) {
        Ok(bytes) => panic!(
            "ENC-07: p8 duplicate encode must refuse the duplicate annotation, got Ok ({} bytes)",
            bytes.len()
        ),
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "ENC-07: the p8 duplicate refusal must be the Encode code, got {error:?}"
            );
            match error {
                Error::Encode(message) => message.to_string(),
                other => panic!("ENC-07: expected Error::Encode, got {other:?}"),
            }
        }
    };
    assert!(
        message.contains("Intent") && message.contains("duplicated"),
        "ENC-07: the p8 duplicate message must name the Intent kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07: the p8 duplicate message must name the single-node duplication: {message}"
    );
}

/// R2-INF-CANON-01 review rework 4 finding #3 (MEDIUM): a single
/// maximal-size string with one annotation is unencodable -- the
/// unframed digest walk alone charges 1 + 64 MiB against the 64 MiB work
/// budget, plus the 1 MiB aborted-render charge, so the pass refuses a
/// module whose strings and total bytes are inside `Limits`.
/// NOTE on the shape: `validate.rs::check_strings` bounds the WHOLE
/// string heap by `max_string_bytes`, and R2-INF-ENC-02 holds the same
/// ceiling at encode -- so the string is sized to leave exactly room
/// for the intent text, and the heap lands exactly at the maximum
/// (64 MiB) for every intent. A full max-size string plus any non-empty
/// intent would exceed the ceiling (heap 64 MiB + 9) and encode now
/// refuses it with "string bytes", as R2-INF-ENC-02 requires. The test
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
        // R2-INF-ENC-02: the heap is the big string plus the intent
        // text, and encode holds it to max_string_bytes -- so the string
        // leaves exactly room for the intent, and the heap lands exactly
        // at the maximum for every intent.
        let big = module.push(Inode::Str(
            "x".repeat(Limits::default().max_string_bytes as usize - intent.len()),
        ));
        let subject = module.push(Inode::Array {
            elements: vec![big],
        });
        module.annotate(subject, AnnotationKind::Intent(intent.to_string()));
        module
    };
    // The reviewer's shape: encode must succeed (pre-fix this refused
    // with `infinity/limit` "annotation key work", 64 MiB). NOTE: no
    // `content_hash_hex` on this image -- only `encode()` itself is
    // asserted here; the full fixed point is asserted for the
    // empty-intent shape below, whose heap is also exactly at the
    // maximum.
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
    // Duplicate variant -- UPDATED at the R2-INF-ENC-07 dispatch
    // (deliberate, authorized): a duplicate constraint used to be a
    // no-op (deduped away in storage, so it must not move the bytes);
    // under ENC-07 `encode()` REFUSES exact duplicates with
    // `Error::Encode` naming the Constraint kind and the duplication,
    // so the duplicate module must now fail at `encode()`. The old
    // observed behaviour is recorded here, not asserted.
    let dup = annotation_expression_module(false, true);
    let message = match encode(&dup) {
        Ok(bytes) => panic!(
            "ENC-07: p9 duplicate encode must refuse the duplicate constraint, got Ok ({} bytes)",
            bytes.len()
        ),
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "ENC-07: the p9 duplicate refusal must be the Encode code, got {error:?}"
            );
            match error {
                Error::Encode(message) => message.to_string(),
                other => panic!("ENC-07: expected Error::Encode, got {other:?}"),
            }
        }
    };
    assert!(
        message.contains("Constraint") && message.contains("duplicated"),
        "ENC-07: the p9 duplicate message must name the Constraint kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07: the p9 duplicate message must name the single-node duplication: {message}"
    );
}

/// Rework 5 finding #6 (LOW): duplicates must not spend the redaction
/// budget before dedup. 200,000 identical 64-byte Intent annotations on
/// one subject, plus one 10-byte secret: pre-fix the redaction scan
/// costs 200,000 x 512 (~100 MiB) and refuses with "redaction scan
/// bytes"; post-fix the raw list is deduped first and the module
/// encodes, byte-identical to the single-annotation module.
///
/// UPDATED at the R2-INF-ENC-07 dispatch (deliberate, authorized): the
/// old assertion -- the 200k-duplicate module encodes, byte-identical
/// to the single-annotation module -- is dead, because ENC-07 REFUSES
/// exact duplicates at `encode()` before redaction. The purpose is
/// still satisfied by the refusal itself: the refusal runs BEFORE
/// redaction (one `windows(2)` scan over the sorted raw list), so no
/// redaction budget is spent on the duplicates -- a refusal proves no
/// redaction budget was spent.
#[test]
fn p10_duplicate_annotations_are_refused_before_the_redaction_budget() {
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
    // The single-annotation module must still encode: the refusal fires
    // only on exact duplicates, never on a lone annotation.
    encode(&build(1)).expect("the single-annotation module must encode");
    let message = match encode(&build(200_000)) {
        Ok(bytes) => panic!(
            "ENC-07: p10 encode must refuse the 200k duplicate annotations, got Ok ({} bytes)",
            bytes.len()
        ),
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "ENC-07: the p10 refusal must be the Encode code, got {error:?}"
            );
            match error {
                Error::Encode(message) => message.to_string(),
                other => panic!("ENC-07: expected Error::Encode, got {other:?}"),
            }
        }
    };
    assert!(
        message.contains("Intent") && message.contains("duplicated"),
        "ENC-07: the p10 message must name the Intent kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07: the p10 message must name the single-node duplication: {message}"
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

/// R2-INF-CANON-01 rework 6 finding #2 (HIGH): the tie-break key is
/// sharing-blind -- it expands a shared child once per occurrence, so a
/// shared node and two distinct equal nodes hash identically. A =
/// Array[W, W] and B = Array[P, Q], W/P/Q = Int(1), both annotated
/// Intent("s"): the framed renders, own parts and subtree-annotation
/// digests agree, so pre-fix the tie falls back to the arena id and the
/// two arena orders (W,A,P,Q,B vs P,Q,B,W,A) encode to different bytes
/// (reviewer hashes bf815d15... vs cdf8e1e8...). Post-fix the sharing
/// structure is folded into the key and both orders encode identically.
/// NOTE: no `assert_eq!(forward, reversed)` setup here -- PartialEq goes
/// through `prepare()`, whose order-dependent tie-break IS the bug, so
/// the two build orders are unequal pre-fix and equal post-fix (same
/// pattern as p9).
#[test]
fn p12_shared_child_breaks_the_tie() {
    fn sharing_blind_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let (a, b) = if swapped {
            let p = module.push(Inode::Int(1));
            let q = module.push(Inode::Int(1));
            let b = module.push(Inode::Array {
                elements: vec![p, q],
            });
            let w = module.push(Inode::Int(1));
            let a = module.push(Inode::Array {
                elements: vec![w, w],
            });
            (a, b)
        } else {
            let w = module.push(Inode::Int(1));
            let a = module.push(Inode::Array {
                elements: vec![w, w],
            });
            let p = module.push(Inode::Int(1));
            let q = module.push(Inode::Int(1));
            let b = module.push(Inode::Array {
                elements: vec![p, q],
            });
            (a, b)
        };
        module.annotate(a, AnnotationKind::Intent("s".to_string()));
        module.annotate(b, AnnotationKind::Intent("s".to_string()));
        module
    }
    let forward = sharing_blind_module(false);
    let reversed = sharing_blind_module(true);
    let a = assert_fixed_point(&forward, "p12 forward");
    let b = assert_fixed_point(&reversed, "p12 reversed");
    println!("p12 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p12 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p12 bytes equal: {}", a == b);
    assert_eq!(
        a.len(),
        512,
        "R2-INF-CANON-01 rework 6 #2: the sharing-blind image must be 512 bytes (reviewer shape)"
    );
    assert_eq!(
        b.len(),
        512,
        "R2-INF-CANON-01 rework 6 #2: the sharing-blind image must be 512 bytes (reviewer shape)"
    );
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 6 #2: two arena orders of the same shared-child content encode to different bytes"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 6 #2: the two arena orders hash differently"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 6 #2: the two arena orders must be structurally equal"
    );
}

/// R2-INF-CANON-01 rework 6 finding #2 (HIGH), repeat-identity
/// variant: A = Array[W, X, W] vs B = Array[W, X, X], W/X both Int(1).
/// The two walks visit equal digests in the order first, first, repeat,
/// so a first/repeat marker alone cannot tell them apart -- the repeat
/// must name WHICH earlier node it repeats (its first-visit position).
/// Pre-fix both arena orders encode differently (arena-id fallback);
/// post-fix identically.
#[test]
fn p13_repeat_position_breaks_the_tie() {
    fn repeat_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let (a, b) = if swapped {
            let x = module.push(Inode::Int(1));
            let w = module.push(Inode::Int(1));
            let b = module.push(Inode::Array {
                elements: vec![w, x, x],
            });
            let a = module.push(Inode::Array {
                elements: vec![w, x, w],
            });
            (a, b)
        } else {
            let w = module.push(Inode::Int(1));
            let x = module.push(Inode::Int(1));
            let a = module.push(Inode::Array {
                elements: vec![w, x, w],
            });
            let b = module.push(Inode::Array {
                elements: vec![w, x, x],
            });
            (a, b)
        };
        module.annotate(a, AnnotationKind::Intent("s".to_string()));
        module.annotate(b, AnnotationKind::Intent("s".to_string()));
        module
    }
    let forward = repeat_module(false);
    let reversed = repeat_module(true);
    let a = assert_fixed_point(&forward, "p13 forward");
    let b = assert_fixed_point(&reversed, "p13 reversed");
    println!("p13 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p13 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p13 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 6 #2: two arena orders of the same repeat-position content encode to different bytes"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 6 #2: the two arena orders hash differently"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 6 #2: the two arena orders must be structurally equal"
    );
}

/// R2-INF-CANON-01 rework 6 finding #3 (MEDIUM): annotation-expression
/// cycles pass the wire validator (`check_acyclic`/`check_depth` use
/// content children only) but are refused at encode, so a lenient
/// decode yields a module encode rejects. Two untied cyclic-expression
/// images (a self-referential constraint and a two-node E1<->E2 cycle,
/// both encodable because their expressions are untied: the E1/E2 pair carries distinct contents (Int(1) vs Int(2)), so no tie-break ever recurses into the cycle -- two Int(1) expressions would tie and the encoder would refuse with infinity/cycle before any image existed; and the subject carries an Intent, not a Constraint at E1, because a second annotation targeting E1 would list it twice among the expressions and the duplicate entry would run the tie-break on it alone)
/// must be refused by lenient decode after the fix; pre-fix
/// `decode_with(verify_canonical: false)` returns Ok.
/// Rework 8 finding #2 (HIGH): the encoder must refuse modules its own
/// decoder refuses. An untied annotation-expression cycle used to encode
/// -- no tie-break ever runs on an untied subject, so the encode-time
/// cycle guard never saw it -- while both decode modes refused the image
/// with `infinity/cycle`. After the fix `prepare` checks acyclicity over
/// the combined content+annotation graph before the order is derived, so
/// `encode` refuses with `Error::Cycle`; the decode-side gates are kept
/// by hand-built wire images (`deep_chain_image.rs`), which reach the
/// validator's own cycle check.
#[test]
fn p14_lenient_decode_refuses_cyclic_expression_annotations() {
    // Self-expr variant: encode refuses, and the hand-built image is
    // refused by both decode modes.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let subject = module.push(Inode::Array {
        elements: vec![root],
    });
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: subject,
        },
    );
    match encode(&module) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 0,
                "R2-INF-CANON-01 rework 9 #7: the self-expr encode must report node 0 -- the lowest node on or behind the cycle (the root, behind the subject's self-loop)"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #2: encode of the untied self-expr module must refuse with infinity/cycle; got {other:?}"
        ),
    }
    let image = deep_chain_image::build_self_expr_cycle_image();
    let opts = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    match decode_with(&image, opts) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 0,
                "R2-INF-CANON-01 rework 9 #7: lenient decode of the self-expr image must report node 0 -- the lowest node on or behind the cycle (the root, behind the subject's self-loop)"
            );
        }
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 6 #3: lenient decode of the self-expr image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 6 #3: lenient decode of the self-expr image must refuse with infinity/cycle; got Ok"
        ),
    }
    match decode(&image) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 0,
                "R2-INF-CANON-01 rework 9 #7: default decode of the self-expr image must report node 0 -- the lowest node on or behind the cycle (the root, behind the subject's self-loop)"
            );
        }
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 8 #2: default decode of the self-expr image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 8 #2: default decode of the self-expr image must refuse with infinity/cycle; got Ok"
        ),
    }
    // Two-node E1 <-> E2 cycle under one untied subject.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let e1 = module.push(Inode::Int(1));
    let e2 = module.push(Inode::Int(2));
    module.annotate(
        e1,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: e2,
        },
    );
    module.annotate(
        e2,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: e1,
        },
    );
    let subject = module.push(Inode::Array {
        elements: vec![root],
    });
    // Intent, not a Constraint at E1: a second annotation targeting
    // E1 would list it twice among the expressions and the duplicate
    // entry would run the tie-break on it alone, recursing into the
    // cycle (rework 6 fix1f).
    module.annotate(subject, AnnotationKind::Intent("s".to_string()));
    match encode(&module) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 1,
                "R2-INF-CANON-01 rework 9 #7: the E1<->E2 encode must report node 1 -- the lowest node ON the cycle (the root and the subject peel first)"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #2: encode of the untied E1<->E2 module must refuse with infinity/cycle; got {other:?}"
        ),
    }
    let image = deep_chain_image::build_mutual_expr_cycle_image();
    let opts = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    match decode_with(&image, opts) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 1,
                "R2-INF-CANON-01 rework 9 #7: lenient decode of the E1<->E2 image must report node 1 -- the lowest node ON the cycle (the root, the subject and its child peel first)"
            );
        }
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 6 #3: lenient decode of the E1<->E2 image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 6 #3: lenient decode of the E1<->E2 image must refuse with infinity/cycle; got Ok"
        ),
    }
    match decode(&image) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 1,
                "R2-INF-CANON-01 rework 9 #7: default decode of the E1<->E2 image must report node 1 -- the lowest node ON the cycle (the root, the subject and its child peel first)"
            );
        }
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 8 #2: default decode of the E1<->E2 image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 8 #2: default decode of the E1<->E2 image must refuse with infinity/cycle; got Ok"
        ),
    }
}

/// Rework 6 finding #1 (CRITICAL): a tied chain of constraint
/// expressions longer than the annotation-depth cap (128) must refuse
/// with `Error::Limit { kind: "annotation depth" }` -- on a 1 MiB
/// stack, where the pre-fix code aborted with 0xC00000FD (measured:
/// n=300 encodes, n=400 aborts). The 2,000-link chain is the triage's
/// required refusal. The encode runs on a spawned 1 MiB thread, so
/// the abort the pre-fix code would produce cannot take the test
/// process down with it.
#[test]
fn p15_two_thousand_link_chain_refuses_on_a_small_stack() {
    fn tied_chain_module(n: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut exprs = Vec::with_capacity(n + 1);
        for i in 0..=n {
            exprs.push(module.push(Inode::Int(i as i64)));
        }
        for i in 0..n {
            module.annotate(
                exprs[i],
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[i + 1],
                },
            );
        }
        for _ in 0..2 {
            let child = module.push(Inode::Int(0));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[0],
                },
            );
        }
        module
    }
    let module = tied_chain_module(2000);
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 6 #1: the 2,000-link chain must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 6 #1: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 6 #1: the 2,000-link chain must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
}

/// Rework 6 finding #1 (CRITICAL), regression guard: a shallow tied
/// chain (100 links, under the 128 cap and under the measured 300-400
/// abort threshold) must still encode on a 1 MiB stack.
#[test]
fn p16_shallow_chain_still_encodes_on_a_small_stack() {
    fn tied_chain_module(n: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut exprs = Vec::with_capacity(n + 1);
        for i in 0..=n {
            exprs.push(module.push(Inode::Int(i as i64)));
        }
        for i in 0..n {
            module.annotate(
                exprs[i],
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[i + 1],
                },
            );
        }
        for _ in 0..2 {
            let child = module.push(Inode::Int(0));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[0],
                },
            );
        }
        module
    }
    let module = tied_chain_module(100);
    let image = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the 100-link chain must encode on a 1 MiB stack");
    assert!(
        !image.is_empty(),
        "R2-INF-CANON-01 rework 6 #1: the 100-link chain must encode to a non-empty image"
    );
}

/// Rework 8 finding #2 (HIGH): a 200-edge annotation chain on a
/// DISTINCT subject used to encode -- no tie break ever runs, so the
/// encoder's recursion was never entered -- but both decode modes
/// refused the image with `Error::Limit { kind: "annotation depth" }`.
/// After the fix `prepare` runs the annotation-depth sweep before the
/// order is derived, so `encode` refuses with the same Limit; the
/// decode-side gates are kept by a hand-built wire image with the same
/// shape (`deep_chain_image.rs`).
#[test]
fn p17_lenient_decode_refuses_a_deep_expression_chain() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let mut exprs = Vec::with_capacity(200);
    for i in 0..200 {
        exprs.push(module.push(Inode::Int(i as i64)));
    }
    for i in 0..199 {
        module.annotate(
            exprs[i],
            AnnotationKind::Constraint {
                source: "chain".to_string(),
                expr: exprs[i + 1],
            },
        );
    }
    let child = module.push(Inode::Int(0));
    let subject = module.push(Inode::Array {
        elements: vec![child],
    });
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "chain".to_string(),
            expr: exprs[0],
        },
    );
    match encode(&module) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 8 #2: the 200-chain module must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 8 #2: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #2: encode of the distinct-subject 200-chain must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    let image = deep_chain_image::build_pure_chain_image(200);
    println!("p17 200-chain fixture image: {} bytes", image.len());
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..Default::default()
    };
    match decode_with(&image, lenient) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 6 #1/#3: the 200-chain image must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 6 #1/#3: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 6 #1/#3: lenient decode of the 200-chain image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    match decode(&image) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "annotation depth");
            assert_eq!(limit, 128);
        }
        other => panic!(
            "R2-INF-CANON-01 rework 6 #1/#3: default decode of the 200-chain image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
}

/// Rework 7 (off-by-one at the 128-edge boundary): rework 6's
/// `check_annotation_depth` started its depth at 1 per node, as in
/// `check_depth`, so the validator allowed only 127 annotation edges
/// while the encoder (tie-break subject depth 0, refuse when
/// depth > 128) allows 128. A tied 128-edge chain therefore encoded
/// to an image neither decode mode accepted. After the fix both sides
/// count edges from 0, so the 128-edge chain round-trips and is a
/// fixed point. The encodes run on a spawned 1 MiB thread, as in
/// p15/p16 (the coordinator's probe measured this image at 6,592
/// bytes, n=127 shape).
#[test]
fn p18_tied_128_edge_chain_round_trips() {
    fn tied_chain_module(n: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut exprs = Vec::with_capacity(n + 1);
        for i in 0..=n {
            exprs.push(module.push(Inode::Int(i as i64)));
        }
        for i in 0..n {
            module.annotate(
                exprs[i],
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[i + 1],
                },
            );
        }
        for _ in 0..2 {
            let child = module.push(Inode::Int(0));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[0],
                },
            );
        }
        module
    }
    // 128 edges from the subject: subject -> e0 (1) + 127 e -> e edges.
    let module = tied_chain_module(127);
    let image = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the 128-edge chain must encode");
    assert!(
        !image.is_empty(),
        "R2-INF-CANON-01 rework 7: the 128-edge chain must encode to a non-empty image"
    );
    println!("p18 image: {} bytes", image.len());
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let decoded_lenient = decode_with(&image, lenient).unwrap_or_else(|e| {
        panic!(
            "R2-INF-CANON-01 rework 7: lenient decode of the 128-edge chain must succeed; got Err {e:?}"
        )
    });
    let decoded = decode(&image).unwrap_or_else(|e| {
        panic!(
            "R2-INF-CANON-01 rework 7: default decode of the 128-edge chain must succeed; got Err {e:?}"
        )
    });
    // Fixed point: the decoded module re-encodes to identical bytes
    // (on a 1 MiB thread, so the small-stack proof covers the
    // re-encode too), and both decode modes agree. Rework 8 finding #6
    // (LOW): BOTH re-encodes run on a 1 MiB thread -- the lenient one
    // used to run on the test thread while the doc comment claimed
    // otherwise.
    let re_encoded = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&decoded))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the decoded 128-edge chain must re-encode");
    assert_eq!(
        re_encoded, image,
        "R2-INF-CANON-01 rework 7: encode/decode of the 128-edge chain must be a fixed point"
    );
    let re_encoded_lenient = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&decoded_lenient))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the lenient-decoded 128-edge chain must re-encode");
    assert_eq!(
        re_encoded_lenient, image,
        "R2-INF-CANON-01 rework 7: lenient decode/re-encode of the 128-edge chain must be a fixed point"
    );
}

/// Rework 7 (off-by-one at the 128-edge boundary): the tied 129-edge
/// chain must refuse on BOTH sides with the same
/// `Error::Limit { kind: "annotation depth", limit: 128 }` -- the
/// encoder refuses it, and the image built through the distinct-subject
/// path (which encodes, as in p17, because no tie-break ever runs)
/// must be refused by both decode modes.
///
/// Rework 8 finding #2 (HIGH): the distinct-subject path no longer
/// encodes either -- `prepare` refuses it at encode -- so the decode
/// gate is kept by a hand-built wire image with the same 129-edge
/// shape instead of an encoder-built one.
#[test]
fn p19_tied_129_edge_chain_refuses_both_sides() {
    fn tied_chain_module(n: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut exprs = Vec::with_capacity(n + 1);
        for i in 0..=n {
            exprs.push(module.push(Inode::Int(i as i64)));
        }
        for i in 0..n {
            module.annotate(
                exprs[i],
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[i + 1],
                },
            );
        }
        for _ in 0..2 {
            let child = module.push(Inode::Int(0));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: exprs[0],
                },
            );
        }
        module
    }
    // Encoder side: the tied 129-edge chain (n=128) refuses.
    // 129 edges from the subject: subject -> e0 (1) + 128 e -> e edges.
    let module = tied_chain_module(128);
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 7: the 129-edge chain must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 7: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 7: the 129-edge chain must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    // Decoder side: the distinct-subject 129-edge chain can no longer
    // be built by `encode` (rework 8 finding #2 refuses it there), so
    // the decode gate is kept by a hand-built wire image with the same
    // shape (`deep_chain_image.rs`): both decode modes must still
    // refuse it with the same Limit. Rework 8 finding #6 (LOW): the old
    // second half used a different (untied) shape from the encoder-side
    // assertion, so the tied-129 boundary was never actually decoded;
    // the fixture carries the same 129-edge shape the encoder refuses.
    let image = deep_chain_image::build_pure_chain_image(129);
    println!("p19 129-chain fixture image: {} bytes", image.len());
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    match decode_with(&image, lenient) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 7: the 129-chain image must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 7: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 7: lenient decode of the 129-chain image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    match decode(&image) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "annotation depth");
            assert_eq!(limit, 128);
        }
        other => panic!(
            "R2-INF-CANON-01 rework 7: default decode of the 129-chain image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
}

/// Rework 8 finding #1 (CRITICAL): the interleaved annotation chain --
/// two identical subjects `Array[Int(0)]` each annotated
/// `Constraint{expr:E_0}`, levels `E_i = Array[C_i]` with `C_i`
/// annotated `Constraint{expr:E_{i+1}}` (every constraint hangs on a
/// CHILD of a compound expression, the natural authoring shape) -- used
/// to abort a 1 MiB stack at and below the cap (measured pre-fix:
/// interleaved 72 encodes, 80/96/128 abort with 0xC00000FD, ~13 KiB of
/// frame per level because each level holds a `subtree_annotation_digest`
/// walk frame under its `annotation_signature` frame). The pure chain
/// p18 tests hides this: its per-level cost is ~3 KiB and it fits.
///
/// After the fix the signature/digest mutual recursion is an explicit
/// frame stack, so the 128-level chain (weighted annotation depth
/// exactly the cap) encodes and decodes on a 1 MiB thread and is a
/// fixed point, and the 129-level chain refuses with
/// `Error::Limit { kind: "annotation depth", limit: 128 }` on a 1 MiB
/// thread instead of aborting.
#[test]
fn p20_interleaved_128_edge_chain_round_trips() {
    fn interleaved_chain_module(levels: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let s0 = module.push(Inode::Array {
            elements: vec![root],
        });
        let s1 = module.push(Inode::Array {
            elements: vec![root],
        });
        let mut e = Vec::with_capacity(levels);
        let mut c = Vec::with_capacity(levels);
        for i in 0..levels {
            c.push(module.push(Inode::Int(i as i64)));
            e.push(module.push(Inode::Array {
                elements: vec![c[i]],
            }));
        }
        for subject in [s0, s1] {
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: e[0],
                },
            );
        }
        for i in 0..levels - 1 {
            module.annotate(
                c[i],
                AnnotationKind::Constraint {
                    source: "chain".to_string(),
                    expr: e[i + 1],
                },
            );
        }
        module
    }
    // 128 levels: weighted annotation depth exactly 128, so the chain
    // is allowed -- and it must encode on a 1 MiB thread, where the
    // pre-fix code aborted.
    let module = interleaved_chain_module(128);
    let image = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the interleaved 128-level chain must encode on a 1 MiB stack");
    assert!(
        !image.is_empty(),
        "R2-INF-CANON-01 rework 8 #1: the interleaved 128-level chain must encode to a non-empty image"
    );
    println!("p20 interleaved 128-level image: {} bytes", image.len());
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let image_for_lenient = image.clone();
    let decoded_lenient = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || decode_with(&image_for_lenient, lenient))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .unwrap_or_else(|e| {
            panic!(
                "R2-INF-CANON-01 rework 8 #1: lenient decode of the interleaved 128-level chain must succeed; got Err {e:?}"
            )
        });
    let image_for_default = image.clone();
    let decoded = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || decode(&image_for_default))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .unwrap_or_else(|e| {
            panic!(
                "R2-INF-CANON-01 rework 8 #1: default decode of the interleaved 128-level chain must succeed; got Err {e:?}"
            )
        });
    // Fixed point: both decoded modules re-encode to identical bytes,
    // on a 1 MiB thread each (rework 8 finding #6: the lenient
    // re-encode runs on the small stack too, as p18 now does).
    let re_encoded = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&decoded))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the decoded interleaved 128-level chain must re-encode");
    assert_eq!(
        re_encoded, image,
        "R2-INF-CANON-01 rework 8 #1: encode/decode of the interleaved 128-level chain must be a fixed point"
    );
    let re_encoded_lenient = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&decoded_lenient))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort")
        .expect("the lenient-decoded interleaved 128-level chain must re-encode");
    assert_eq!(
        re_encoded_lenient, image,
        "R2-INF-CANON-01 rework 8 #1: lenient decode/re-encode of the interleaved 128-level chain must be a fixed point"
    );
    // 129 levels: weighted annotation depth 129, so the chain refuses
    // with Limit on a 1 MiB thread -- no abort.
    let module = interleaved_chain_module(129);
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || encode(&module))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 8 #1: the interleaved 129-level chain must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 8 #1: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #1: the interleaved 129-level chain must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
}

/// Rework 8 finding #3 (MEDIUM): the validator's annotation-depth
/// sweep used to count annotation-only paths, so a 129-edge chain with
/// a content hop between every expression edge looked like a set of
/// length-1 paths (max 1) and passed lenient decode -- while the
/// canonical re-encode then refused it. After the fix the sweep relaxes
/// content children at weight 0 and annotation targets at +1 in the
/// same Kahn pass, so the hand-built interleaved 129-level image is
/// refused by both decode modes with
/// `Error::Limit { kind: "annotation depth", limit: 128 }`, on a 1 MiB
/// thread (no abort -- the refusal runs before the canonical proof, so
/// the re-encode never runs). The 128-level image lenient-decodes (its
/// weighted depth is exactly the cap); its fixed point is covered by
/// p20's module-built round-trip, since a hand-built image is not in
/// canonical node order and default decode would refuse it as
/// not-canonical for that unrelated reason.
#[test]
fn p21_interleaved_129_edge_image_refuses_both_decodes() {
    let image = deep_chain_image::build_interleaved_chain_image(129);
    println!(
        "p21 interleaved 129-level fixture image: {} bytes",
        image.len()
    );
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let image_for_lenient = image.clone();
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || decode_with(&image_for_lenient, lenient))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "R2-INF-CANON-01 rework 8 #3: the interleaved 129-level image must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(
                limit, 128,
                "R2-INF-CANON-01 rework 8 #3: the annotation-depth cap is 128"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #3: lenient decode of the interleaved 129-level image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    let image_for_default = image.clone();
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || decode(&image_for_default))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "annotation depth");
            assert_eq!(limit, 128);
        }
        other => panic!(
            "R2-INF-CANON-01 rework 8 #3: default decode of the interleaved 129-level image must refuse with Limit \"annotation depth\"; got {other:?}"
        ),
    }
    // 128 levels: weighted annotation depth exactly 128, so the image
    // lenient-decodes.
    let image128 = deep_chain_image::build_interleaved_chain_image(128);
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    decode_with(&image128, lenient).unwrap_or_else(|e| {
        panic!(
            "R2-INF-CANON-01 rework 8 #3: lenient decode of the interleaved 128-level image must succeed; got Err {e:?}"
        )
    });
}

/// Rework 9 finding #7 (LOW): p14 matched `Err(Error::Cycle { .. })`
/// without the id. The wire contract says the reported id is the
/// lowest node on/behind a cycle; the encoder sweep's `position()`
/// selection was untested. This test uses the discriminating shape:
/// a high-id cycle (E1<->E2 at ids 2, 3) with unrelated low-id nodes
/// (two fillers at ids 0, 1) that peel first. A sweep that reported
/// the lowest node id outright would answer 0; the correct answer is
/// 2, the lowest node ON the cycle. The root is pushed last (id 5)
/// so every content reference points backwards -- the test file's
/// existing idiom, no forward `NodeId(n)` literals.
#[test]
fn p22_cycle_report_is_the_lowest_node_on_or_behind_the_cycle() {
    let mut module = InfinityModule::new();
    // Unrelated low-id nodes: they peel first and must NOT be reported.
    let unrelated1 = module.push(Inode::Int(10));
    let unrelated2 = module.push(Inode::Int(20));
    let e1 = module.push(Inode::Int(1));
    let e2 = module.push(Inode::Int(2));
    module.annotate(
        e1,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: e2,
        },
    );
    module.annotate(
        e2,
        AnnotationKind::Constraint {
            source: String::new(),
            expr: e1,
        },
    );
    // The subject reaches the cycle nodes; the root (pushed last)
    // reaches everything, so no node is unreachable: the sweep, not
    // the reachability check, must be what refuses the module.
    let subject = module.push(Inode::Array {
        elements: vec![e1, e2],
    });
    // Intent, not a Constraint at E1: as in p14, a second annotation
    // targeting E1 would run the tie-break on it alone.
    module.annotate(subject, AnnotationKind::Intent("s".to_string()));
    let root = module.push(Inode::Array {
        elements: vec![unrelated1, unrelated2, subject],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(Error::Cycle { node }) => {
            assert_eq!(
                node, 2,
                "R2-INF-CANON-01 rework 9 #7: the high-id cycle must report node 2 -- the lowest node ON the cycle (the unrelated low-id nodes 0, 1 peel first)"
            );
        }
        other => panic!(
            "R2-INF-CANON-01 rework 9 #7: encode of the high-id cycle module must refuse with infinity/cycle; got {other:?}"
        ),
    }
}

/// Rework 10 finding #5 (LOW): no test covered two distinct
/// Constraints on one subject -- the exact index the re-read in
/// `deliver_sig_digest_result` depends on (`own[sig.next_ann]`).
/// `own[0]` is only exercised where each node has one annotation
/// (p7/p8/p9/p14/p20; p9's "duplicate" is an identical annotation
/// that dedups; p10 duplicates Intents). A regression that read
/// `own[0]` would panic at the `unreachable!` for an
/// `[Intent, Constraint]` subject, and one that mis-advanced
/// `next_ann` would silently bind the wrong source to an expression
/// -- with the suite green. This test has three tied subjects
/// (`Array[Int(1)]` each): A carries Intent plus two distinct
/// Constraints (different sources and expressions), B carries Intent
/// plus two distinct Constraints sharing A's first expression, and C
/// carries Intent plus one Constraint. The permuted build swaps the
/// arena order; the fixed point pins the bytes.
#[test]
fn p23_two_distinct_constraints_on_one_subject_break_the_tie() {
    fn two_constraint_subject_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        // Expression nodes, each with its own Intent so their
        // digests differ.
        let ea = module.push(Inode::Int(1));
        module.annotate(ea, AnnotationKind::Intent("ea".to_string()));
        let eb = module.push(Inode::Int(2));
        module.annotate(eb, AnnotationKind::Intent("eb".to_string()));
        let ec = module.push(Inode::Int(3));
        module.annotate(ec, AnnotationKind::Intent("ec".to_string()));
        let ed = module.push(Inode::Int(4));
        module.annotate(ed, AnnotationKind::Intent("ed".to_string()));
        let build_a = |module: &mut InfinityModule| {
            let child = module.push(Inode::Int(1));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(subject, AnnotationKind::Intent("mark-a".to_string()));
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "alpha".to_string(),
                    expr: ea,
                },
            );
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "beta".to_string(),
                    expr: eb,
                },
            );
        };
        let build_b = |module: &mut InfinityModule| {
            let child = module.push(Inode::Int(1));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(subject, AnnotationKind::Intent("mark-b".to_string()));
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "alpha".to_string(),
                    expr: ea,
                },
            );
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "gamma".to_string(),
                    expr: ec,
                },
            );
        };
        let build_c = |module: &mut InfinityModule| {
            let child = module.push(Inode::Int(1));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(subject, AnnotationKind::Intent("mark-c".to_string()));
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: "delta".to_string(),
                    expr: ed,
                },
            );
        };
        if swapped {
            build_c(&mut module);
            build_b(&mut module);
            build_a(&mut module);
        } else {
            build_a(&mut module);
            build_b(&mut module);
            build_c(&mut module);
        }
        module
    }
    let forward = two_constraint_subject_module(false);
    let reversed = two_constraint_subject_module(true);
    let a = assert_fixed_point(&forward, "p23 forward");
    let b = assert_fixed_point(&reversed, "p23 reversed");
    println!("p23 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p23 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p23 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 10 #5: two build orders of the same two-constraint subjects encode to different bytes"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 10 #5: the two build orders must be structurally equal"
    );
}

/// Rework 10 finding #6 (LOW): no content+annotation INTERLEAVED
/// CYCLE test existed (only pure annotation cycles, p14, and
/// interleaved chains, p20/p21). A cycle alternating content and
/// annotation edges -- S annotated `Constraint{expr: Array[S]}` --
/// is exactly what spec §6.1's combined-graph claim covers. The
/// encoder sweep (`prepare`) and the wire validator must both return
/// infinity/cycle: the module side refuses on encode, and the
/// hand-built wire image is refused by lenient AND default decode.
/// The reported cycle node ids are printed, not pinned: the encoder
/// reports pre-remap arena ids and the validator wire-order ids,
/// and the two need not agree (rework-9 residual).
#[test]
fn p24_interleaved_content_annotation_cycle_refuses_both_decodes() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let subject = module.push(Inode::Array {
        elements: vec![root],
    });
    let expr = module.push(Inode::Array {
        elements: vec![subject],
    });
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: String::new(),
            expr,
        },
    );
    match encode(&module) {
        Err(Error::Cycle { node }) => println!("p24 encode cycle node: {node}"),
        other => panic!(
            "R2-INF-CANON-01 rework 10 #6: encode of the interleaved-cycle module must refuse with infinity/cycle; got {other:?}"
        ),
    }
    let image = deep_chain_image::build_interleaved_cycle_image();
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    match decode_with(&image, lenient) {
        Err(Error::Cycle { node }) => println!("p24 lenient decode cycle node: {node}"),
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 10 #6: lenient decode of the interleaved-cycle image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 10 #6: lenient decode of the interleaved-cycle image must refuse with infinity/cycle; got Ok"
        ),
    }
    match decode(&image) {
        Err(Error::Cycle { node }) => println!("p24 default decode cycle node: {node}"),
        Err(other) => panic!(
            "R2-INF-CANON-01 rework 10 #6: default decode of the interleaved-cycle image must refuse with infinity/cycle; got Err {other:?}"
        ),
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 10 #6: default decode of the interleaved-cycle image must refuse with infinity/cycle; got Ok"
        ),
    }
}

/// Rework 10 finding #7 (LOW): `prepare` held 3-4 whole copies of
/// annotation text (the `to_vec`, the redaction map, the remap).
/// After the fix the raw list is dropped after the redaction map and
/// the remap moves (rather than clones) each text when no secret
/// applies. The clone counts are not test-observable -- the remapped
/// list is byte-identical either way -- so this test pins the
/// observable contract of the restructured path: a large annotation
/// text survives the encode/decode round-trip VERBATIM on both
/// branches (no-secrets move branch, secrets-present clone branch
/// with a non-matching secret), and both are fixed points. A remap
/// that moved the wrong value (or dropped the text) fails the
/// verbatim assertion, not just the fixed point (a self-consistent
/// corruption would still be a fixed point).
///
/// Rework 11 finding #3 (LOW): this test is a round-trip SMOKE test
/// only, NOT a regression gate for finding #7. The move-vs-clone
/// change is unobservable from the remapped list alone: the test
/// encodes/decodes an 8 MiB annotation on both branches and would
/// pass on the pre-fix code identically. The observable gate for #7
/// is the lib unit test
/// `prepare_remap_moves_text_without_secrets_and_clones_it_with_secrets`
/// (`src/canonical.rs`), which asserts the test-only counters on one
/// `prepare` per branch: no-secrets moves one annotation and clones
/// nothing, secrets-present moves nothing and clones exactly the
/// text (the moved counter is rework 12 finding F5, LOW: the
/// rework-11 clone-bytes assertion on the no-secrets branch was
/// vacuous, because the counter is never noted on that branch).
#[test]
fn p25_large_annotation_text_survives_prepare_verbatim_on_both_remap_branches() {
    let text = "t".repeat(8 << 20);
    // No-secrets branch (the move branch).
    let mut plain = InfinityModule::new();
    let root = plain.push(Inode::Int(0));
    plain.set_root(Some(root));
    let subject = plain.push(Inode::Array {
        elements: vec![root],
    });
    plain.annotate(subject, AnnotationKind::Intent(text.clone()));
    let image = assert_fixed_point(&plain, "p25 no-secrets");
    let decoded = decode(&image).expect("p25 no-secrets: decode must succeed");
    assert!(
        decoded
            .annotations()
            .iter()
            .any(|a| matches!(&a.kind, AnnotationKind::Intent(t) if t == &text)),
        "R2-INF-CANON-01 rework 10 #7: the 8 MiB Intent must survive the no-secrets encode/decode verbatim"
    );
    // Secrets-present branch (the clone branch): the secret literal
    // does not occur in the text, so redaction must leave it alone.
    // The secret node is a content child of the subject, so the
    // module stays reachable (an unreachable node refuses encode).
    let mut secreted = InfinityModule::new();
    let root = secreted.push(Inode::Int(0));
    secreted.set_root(Some(root));
    let secret = secreted.push(Inode::Secret(SecretBytes::from(
        "does-not-occur-in-the-text",
    )));
    let subject = secreted.push(Inode::Array {
        elements: vec![root, secret],
    });
    secreted.annotate(subject, AnnotationKind::Intent(text.clone()));
    let image = assert_fixed_point(&secreted, "p25 secrets-present");
    let decoded = decode(&image).expect("p25 secrets-present: decode must succeed");
    assert!(
        decoded
            .annotations()
            .iter()
            .any(|a| matches!(&a.kind, AnnotationKind::Intent(t) if t == &text)),
        "R2-INF-CANON-01 rework 10 #7: the 8 MiB Intent must survive the secrets-present encode/decode verbatim"
    );
}

/// Rework 11 finding #1 (HIGH): canonical address malleability -- two
/// distinct content-equal, annotation-equal expression nodes fell back
/// to the arena id in the tie-break, so the same logical module built
/// in two arena orders encoded to two different canonical addresses.
/// The subject tie-break key covered only *outgoing* structure (render,
/// own/descendant annotations, sharing); the two `Int(7)` nodes below
/// are referenced asymmetrically by other annotations (`p` + `r` vs
/// `q`), so they tied all the way to `NodeId`. After the fix the
/// tie-break folds an incoming-annotation-reference digest into the key
/// (the sorted (source, referring-subject content key) pairs for every
/// constraint whose expression is the subject), so the two builds
/// converge to one address. The two hashes below are the review's
/// pre-fix repro values (build A `66f34257...`, build B `d864e067...`);
/// they are printed, not pinned -- post-fix both builds share one hash.
/// Pre-fix both images are 520-byte fixed points accepted by
/// `decode`/`validate_canonical`; the decoded node tables are identical
/// and only the annotation `expr` slots swap.
#[test]
fn p26_indistinguishable_annotation_expression_nodes_have_one_address() {
    fn malleability_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        // The two distinct, content-equal, annotation-equal nodes.
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        // Swap the roles: in the swapped build the node pushed second
        // plays the first-pushed role in the annotation graph, so the
        // two builds are the same module in a different arena order.
        let (first, second) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        let a = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            a,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: first,
            },
        );
        let b = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            b,
            AnnotationKind::Constraint {
                source: "q".to_string(),
                expr: second,
            },
        );
        module.annotate(
            b,
            AnnotationKind::Constraint {
                source: "r".to_string(),
                expr: first,
            },
        );
        module
    }
    let forward = malleability_module(false);
    let reversed = malleability_module(true);
    // NOTE: no equality assertion is possible at setup. `PartialEq` is
    // arena-sensitive (the two builds differ in annotation `expr`
    // NodeIds), and `structurally_eq` compares PREPARED modules
    // (`try_structurally_eq` -> `prepared_eq`), so it is false pre-fix
    // -- it is itself a symptom of the bug, not a setup property. The
    // review pins it "(post-fix)", after the encode assertions below.
    let a = assert_fixed_point(&forward, "p26 forward");
    let b = assert_fixed_point(&reversed, "p26 reversed");
    println!("p26 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p26 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p26 bytes equal: {}", a == b);
    println!("p26 image len: {} / {}", a.len(), b.len());
    assert_eq!(
        a.len(),
        520,
        "R2-INF-CANON-01 rework 11 #1: the malleability shape is a 520-byte image"
    );
    assert_eq!(
        b.len(),
        520,
        "R2-INF-CANON-01 rework 11 #1: the malleability shape is a 520-byte image"
    );
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 11 #1: two build orders of one module encode to two addresses (address malleability)"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 11 #1: the two build orders must share one content hash"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 11 #1: the two build orders must be structurally equal (post-fix)"
    );
}

/// Rework 12 finding F1 (HIGH): the incoming-annotation-reference
/// digest identified a referrer by its NON-INJECTIVE primary key, so
/// two referrers that differ only in secret placement (or in a
/// field-name separator collision) shared digest inputs -- the
/// R2-INF-CANON-01 bug reintroduced on the incoming side. The two
/// `Int(7)` nodes below tie on every outgoing component; they are
/// referenced by referrers whose primary keys are equal but whose
/// framed keys differ. Pre-fix the digests are equal, the tie falls
/// back to the arena id, and the two builds encode to two addresses.
/// Post-fix the digest hashes the referrer's framed key, so the two
/// builds converge to one address. Three referrer shapes, each its
/// own sub-case: (a) a different secret at the same field, (b) the
/// same two secrets in swapped positions, (c) a field-name/separator
/// collision (`Patch(Rename)` writes `from` + `to` bare in the
/// unframed render, so `("ab", "c")` and `("a", "bc")` render alike
/// but frame differently).
#[test]
fn p27_incoming_digest_uses_the_referrer_framed_key() {
    fn check(forward: &InfinityModule, reversed: &InfinityModule, what: &str) {
        let a = assert_fixed_point(forward, &format!("p27 {what} forward"));
        let b = assert_fixed_point(reversed, &format!("p27 {what} reversed"));
        println!(
            "p27 {what} forward hash : {}",
            content_hash_hex(&a).unwrap()
        );
        println!(
            "p27 {what} reversed hash: {}",
            content_hash_hex(&b).unwrap()
        );
        println!("p27 {what} bytes equal: {}", a == b);
        assert_eq!(
            a, b,
            "R2-INF-CANON-01 rework 12 F1: two build orders of one module encode to two addresses ({what})"
        );
        assert_eq!(
            content_hash_hex(&a).unwrap(),
            content_hash_hex(&b).unwrap(),
            "R2-INF-CANON-01 rework 12 F1: the two build orders must share one content hash ({what})"
        );
        assert!(
            forward.structurally_eq(reversed),
            "R2-INF-CANON-01 rework 12 F1: the two build orders must be structurally equal (post-fix) ({what})"
        );
    }
    // Shared skeleton: root Int(0); two Int(7) + Intent("E") referents
    // whose roles swap between builds; two referrers, each one
    // Constraint{"p"} to one referent.
    fn referents(module: &mut InfinityModule) -> (NodeId, NodeId) {
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        (first, second)
    }
    fn link(module: &mut InfinityModule, r1: NodeId, r2: NodeId, first: NodeId, second: NodeId) {
        module.annotate(
            r1,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: first,
            },
        );
        module.annotate(
            r2,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: second,
            },
        );
    }
    // (a) A different secret at the same field: Table{a: Secret(X)}
    // vs Table{a: Secret(Y)}. Primary keys are both
    // "{1:a=SECRET,}" (every secret folds to the literal); framed
    // keys carry each secret's Blake3 digest at its position.
    fn secret_value_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let (first, second) = referents(&mut module);
        let (first, second) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        let build_table = |module: &mut InfinityModule, secret: &str| {
            let s = module.push(Inode::Secret(SecretBytes::from(secret)));
            module.push(Inode::Table {
                fields: vec![("a".to_string(), s)],
            })
        };
        let r_x = build_table(&mut module, "secret-X-value-001");
        let r_y = build_table(&mut module, "secret-Y-value-001");
        link(&mut module, r_x, r_y, first, second);
        module
    }
    check(
        &secret_value_module(false),
        &secret_value_module(true),
        "secret-value referrers",
    );
    // (b) The same two secrets in swapped positions:
    // Array[Secret(X), Secret(Y)] vs Array[Secret(Y), Secret(X)].
    // Primary keys are both "[SECRET,SECRET,]" (position-blind);
    // framed keys carry the digests in order.
    fn secret_position_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let (first, second) = referents(&mut module);
        let (first, second) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        let build_array = |module: &mut InfinityModule, a: &str, b: &str| {
            let s1 = module.push(Inode::Secret(SecretBytes::from(a)));
            let s2 = module.push(Inode::Secret(SecretBytes::from(b)));
            module.push(Inode::Array {
                elements: vec![s1, s2],
            })
        };
        let r_xy = build_array(&mut module, "secret-X-value-001", "secret-Y-value-001");
        let r_yx = build_array(&mut module, "secret-Y-value-001", "secret-X-value-001");
        link(&mut module, r_xy, r_yx, first, second);
        module
    }
    check(
        &secret_position_module(false),
        &secret_position_module(true),
        "secret-position referrers",
    );
    // (c) A field-name/separator collision: Patch(Rename) writes
    // `from` + `to` bare in the unframed render, so ("ab", "c") and
    // ("a", "bc") both render "pnabc"; framed they are "pn2:ab1:c"
    // vs "pn1:a2:bc".
    fn rename_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let (first, second) = referents(&mut module);
        let (first, second) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        let r_ab_c = module.push(Inode::Patch(PatchOp::Rename {
            from: "ab".to_string(),
            to: "c".to_string(),
        }));
        let r_a_bc = module.push(Inode::Patch(PatchOp::Rename {
            from: "a".to_string(),
            to: "bc".to_string(),
        }));
        link(&mut module, r_ab_c, r_a_bc, first, second);
        module
    }
    check(
        &rename_module(false),
        &rename_module(true),
        "rename-path referrers",
    );
}

/// Rework 12 finding F2 (HIGH): the rework-11 fix covered only
/// asymmetric referrers; coupled symmetric ties still fell back to
/// arena id. Two referrers `Array[root]` with one `Constraint{"p"}`
/// each, pointing at two content-equal, annotation-equal referents:
/// the referrers tie (equal primary AND framed keys) and the
/// referents tie (equal incoming digests, since the referrers' keys
/// are equal), so pre-fix the annotation table records the pairing
/// in arena order and the two builds encode to different bytes --
/// directly falsifying the spec sentence "Only subjects identical in
/// ... AND incoming annotation references fall back to arena id, and
/// those are interchangeable". Post-fix the annotation table is
/// canonicalised over the symmetric group (the lexicographically
/// smallest table over the tied groups' permutations), so both builds
/// converge to one address.
#[test]
fn p28_coupled_symmetric_ties_have_one_address() {
    fn symmetric_module(swapped: bool) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        let (first, second) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        let a = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            a,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: first,
            },
        );
        let b = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            b,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: second,
            },
        );
        module
    }
    let forward = symmetric_module(false);
    let reversed = symmetric_module(true);
    let a = assert_fixed_point(&forward, "p28 forward");
    let b = assert_fixed_point(&reversed, "p28 reversed");
    println!("p28 forward hash : {}", content_hash_hex(&a).unwrap());
    println!("p28 reversed hash: {}", content_hash_hex(&b).unwrap());
    println!("p28 bytes equal: {}", a == b);
    assert_eq!(
        a, b,
        "R2-INF-CANON-01 rework 12 F2: two build orders of one module encode to two addresses (coupled symmetric ties)"
    );
    assert_eq!(
        content_hash_hex(&a).unwrap(),
        content_hash_hex(&b).unwrap(),
        "R2-INF-CANON-01 rework 12 F2: the two build orders must share one content hash (coupled symmetric ties)"
    );
    assert!(
        forward.structurally_eq(&reversed),
        "R2-INF-CANON-01 rework 12 F2: the two build orders must be structurally equal (post-fix) (coupled symmetric ties)"
    );
}

/// Rework 12 finding F2 (HIGH), group-size-3 case: three symmetric
/// referrers and three symmetric referents -- the search must cover
/// 3! x 3! = 36 joint permutations, not just the size-2 swap. All
/// three rotations of the pairing are one module in three arena
/// orders and must encode to one address.
#[test]
fn p28b_three_way_symmetric_ties_have_one_address() {
    fn symmetric_module(rotation: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut referents = Vec::new();
        for _ in 0..3 {
            let s = module.push(Inode::Int(7));
            module.annotate(s, AnnotationKind::Intent("E".to_string()));
            referents.push(s);
        }
        for i in 0..3 {
            let r = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                r,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: referents[(i + rotation) % 3],
                },
            );
        }
        module
    }
    let modules: Vec<InfinityModule> = (0..3).map(symmetric_module).collect();
    let images: Vec<Vec<u8>> = modules
        .iter()
        .enumerate()
        .map(|(rotation, module)| assert_fixed_point(module, &format!("p28b rotation {rotation}")))
        .collect();
    println!(
        "p28b hashes: {} / {} / {}",
        content_hash_hex(&images[0]).unwrap(),
        content_hash_hex(&images[1]).unwrap(),
        content_hash_hex(&images[2]).unwrap()
    );
    assert_eq!(
        images[0], images[1],
        "R2-INF-CANON-01 rework 12 F2: rotations 0 and 1 of one module encode to two addresses (three-way symmetric ties)"
    );
    assert_eq!(
        images[0], images[2],
        "R2-INF-CANON-01 rework 12 F2: rotations 0 and 2 of one module encode to two addresses (three-way symmetric ties)"
    );
    assert!(
        modules[0].structurally_eq(&modules[1]),
        "R2-INF-CANON-01 rework 12 F2: rotations 0 and 1 must be structurally equal (post-fix) (three-way symmetric ties)"
    );
    assert!(
        modules[0].structurally_eq(&modules[2]),
        "R2-INF-CANON-01 rework 12 F2: rotations 0 and 2 must be structurally equal (post-fix) (three-way symmetric ties)"
    );
}

/// Rework 12 finding F2 (HIGH), bound case (added by the rework-12
/// takeover worker): the search bound must be enforced BEFORE the
/// permutations are enumerated, not after. Ten symmetric referrers
/// and ten symmetric referents are one 10! = 3,628,800-permutation
/// search -- past the 4096 joint-permutation bound -- so the encode
/// must fail closed with `infinity/encode` instead of materialising
/// millions of permutations first. (The predecessor's loop called
/// `all_permutations` and only then checked the joint product, so
/// this shape spent hundreds of megabytes and seconds before the
/// bound refused it; the factorial is now counted first.)
#[test]
fn p28c_ten_way_symmetric_ties_fail_closed_past_the_search_bound() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    module.set_root(Some(root));
    let mut referents = Vec::new();
    for _ in 0..10 {
        let s = module.push(Inode::Int(7));
        module.annotate(s, AnnotationKind::Intent("E".to_string()));
        referents.push(s);
    }
    for referent in &referents {
        let r = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            r,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: *referent,
            },
        );
    }
    let start = std::time::Instant::now();
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "R2-INF-CANON-01 rework 12 F2: the over-bound tie search must fail closed with infinity/encode; got {error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("canonicalisation search bound"),
                "R2-INF-CANON-01 rework 12 F2: the refusal must name the search bound; got {error}"
            );
        }
        Ok(_) => panic!(
            "R2-INF-CANON-01 rework 12 F2: ten coupled symmetric ties (10! permutations) must fail closed past the search bound, not encode"
        ),
    }
    println!("p28c over-bound search refused in {:?}", start.elapsed());
}

/// A unary chain of `depth` nodes: the leaf `Int` is depth `depth`, the
/// root `Unary` depth 1. Returns the module, the leaf id, and the leaf's
/// parent id. Same shape as `chain` in `tests/inf09_depth_tests.rs`.
fn depth_chain(depth: u32) -> (InfinityModule, NodeId, NodeId) {
    assert!(depth >= 2, "a chain needs a leaf and at least one wrap");
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let mut cur = leaf;
    let mut parent = None;
    for _ in 1..depth {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
        if parent.is_none() {
            parent = Some(cur);
        }
    }
    module.set_root(Some(cur));
    (
        module,
        leaf,
        parent.expect("depth >= 2 pushes at least one wrap"),
    )
}

/// Assert `error` is the depth refusal at the default ceiling.
fn assert_depth_refusal(error: &Error) {
    assert_eq!(error.code(), "infinity/depth", "{error}");
    match error {
        Error::Depth { limit } => assert_eq!(
            *limit,
            Limits::default().max_depth,
            "the refusal names the default ceiling"
        ),
        other => panic!("expected Error::Depth, got {other:?}"),
    }
}

/// Dialect-bump follow-up 3 F1 (HIGH), Shape A: a module at content depth
/// 4096 whose deepest node carries a `Constraint { expr }` to an off-path
/// node is depth 4097 in the combined graph. `validate_structure` checks
/// content depth only, so before the fix `encode` returned Ok for a module
/// the default decoder refused with `infinity/depth` -- a producer could
/// return/sign a content address for bytes `validate`, `decode`,
/// `Store::put` and `project_root` refuse. After the fix `encode`
/// refuses first, with the same code and the default ceiling.
#[test]
fn followup3_shape_a_constraint_edge_past_the_depth_ceiling_is_refused_at_encode() {
    let (mut module, leaf, _) = depth_chain(4096);
    let off_path = module.push(Inode::Int(7));
    module.annotate(
        leaf,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: off_path,
        },
    );
    let error = encode(&module).expect_err("encode must refuse the 4097-deep combined graph");
    assert_depth_refusal(&error);
}

/// Dialect-bump follow-up 3 F1 (HIGH), Shape B: a depth-4096 chain ending
/// in a `SecretRef` to a literal-only `Interpolate` gains a promoted
/// `Secret` child, making the encoded content depth 4097. Before the fix
/// `encode` returned Ok and `validate` refused with `infinity/depth`, and
/// no limit setting could make the image canonical (the canonical proof's
/// re-encode hit the same ceiling again). After the fix `encode` refuses
/// first, with the same code and the default ceiling.
#[test]
fn followup3_shape_b_promoted_secret_locator_past_the_depth_ceiling_is_refused_at_encode() {
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    // SecretRef at depth 4095, Interpolate at depth 4096: 4094 Unary nodes
    // above the SecretRef.
    let mut cur = secret_ref;
    for _ in 0..4094 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    assert_eq!(
        module.node_count(),
        4096,
        "setup: the module is 4096 nodes before promotion"
    );
    let error = encode(&module).expect_err("encode must refuse the promoted 4097-deep module");
    assert_depth_refusal(&error);
}

/// Dialect-bump follow-up 3 F1 (HIGH), boundary property:
/// `validate(encode(m))` holds for every module `encode` accepts at the
/// depth ceiling. A depth-4096 chain whose deepest-but-one node carries a
/// `Constraint` expr to the leaf stays at combined depth 4096 -- the edge
/// adds one to a subject at depth 4095, and the leaf is already at 4096 --
/// so it must still encode, validate, decode, and re-encode to identical
/// bytes. The fix refuses only what is past the ceiling; it does not
/// shrink the accepted set.
#[test]
fn followup3_combined_depth_boundary_still_round_trips() {
    let (mut module, leaf, parent) = depth_chain(4096);
    module.annotate(
        parent,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: leaf,
        },
    );
    let image = assert_fixed_point(&module, "follow-up 3 boundary: combined depth 4096");
    validate(&image).expect("a combined-depth-4096 image validates");
    let decoded = decode(&image).expect("a combined-depth-4096 image decodes");
    assert_eq!(
        decoded.node_count(),
        4096,
        "the boundary image holds the 4096-node chain"
    );
}
