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
    content_hash_hex, encode, AnnotationKind, InfinityModule, Inode, SecretBytes,
};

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
}
