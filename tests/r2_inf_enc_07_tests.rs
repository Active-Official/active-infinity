//! Regression tests for R2-INF-ENC-07 (Medium, W13-R2-B12): exact-duplicate
//! annotations are silently dropped by the `sorted_annotations` dedup_by at
//! the `prepare()` step-1c :706 pre-redaction site, with no secret involved.
//! Nothing in the public API prevents duplicate annotations, and nothing
//! refuses them: `annotate()` appends unconditionally and
//! `validate_structure` checks only that the subject/expr ids exist.
//! `prepare()` then sorts and `dedup_by`s exact duplicates away, `encode()`
//! returns `Ok`, and the decoded module has fewer annotations than the
//! input. `InfinityModule::structurally_eq` (which `PartialEq` implements)
//! is blind to the loss -- it compares the two *prepared* forms, both
//! already deduped -- so even an equality check after round-tripping cannot
//! see it; only comparing the raw `annotations()` vecs exposes it.
//!
//! The fix mirrors R2-INF-ENC-06 at its own site: in `prepare()`, at the
//! :706 pre-redaction site, the raw list is sorted, adjacent identical
//! pairs are refused with `Error::Encode` (kind-specific static messages
//! saying DUPLICATED), then deduped as before -- reusing the ENC-06
//! `sort_annotations` + `annotations_are_duplicates` helpers. The dedup
//! STAYS: refusal happens before redaction, so no budget is spent on
//! duplicates (Rework 5 finding #6), and `canonical_order` must see the
//! deduped set (Rework 4 finding #1a tie-break property). The refusal is
//! NOT inside `sorted_annotations` (three other call sites; it would fire
//! outside the encode path) and NOT in `validate_structure` (the :706 site
//! is where the drop happens).
//!
//! Probe-first (measured on main 75bad43, before the fix -- the `PROBE`
//! lines of `scratch/enc07/f1-enc07-probe-pre-fix.log`): REPRODUCED 3/3 --
//! Intent case: input 2 annotations, `encode()` Ok (440 bytes), decoded 1
//! annotation, and `decoded == module` was STILL true (the blindness, live:
//! equality compares prepared forms); Constraint case: input 2, `encode()`
//! Ok (432 bytes), decoded 1, `decoded == module` true; AiImmutable case:
//! input 2, `encode()` Ok (416 bytes), decoded 1, `decoded == module`
//! true; distinct-texts control: input 2, decoded 2; same-Intent-on-
//! different-nodes control: input 2, decoded 2.
//!
//! Post-fix probe (`scratch/enc07/f1-enc07-probe-post-fix.log`): FIXED --
//! Intent case: `Err Encode("Intent annotations on one node are
//! duplicated; use distinct texts")` (code `infinity/encode`); Constraint
//! case: `Err Encode("Constraint annotations on one node are duplicated;
//! use distinct sources")`; AiImmutable case: `Err Encode("AiImmutable
//! annotations on one node are duplicated")`; both controls still 2/2.
//!
//! This fix also updates R2-INF-ENC-06 test (d)
//! (`r2_inf_enc06_exact_duplicate_is_still_deduped`, renamed to
//! `r2_inf_enc06_exact_duplicate_is_now_refused`): that test pinned the OLD
//! observed behaviour (exact duplicates encode Ok, decode 1) and its own
//! comment said "If ENC-07 later changes this, the test must be updated
//! deliberately at that dispatch" -- this dispatch is that moment.

use active_infinity::{decode, encode, AnnotationKind, Error, InfinityModule, Inode, NodeId};

/// A module with one annotated subject and one Constraint expr target, both
/// reachable from the root. The expr target is a node DISTINCT from the
/// annotated subject: using the subject itself as the expr is an annotation
/// self-edge and `encode()` refuses it with `Error::Cycle`, which is not
/// the ENC-07 drop.
fn base_module() -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let subject = module.push(Inode::Int(7));
    let expr_target = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("subject".to_string(), subject),
            ("expr".to_string(), expr_target),
        ],
    });
    module.set_root(Some(root));
    (module, subject, expr_target)
}

/// Assert `encode()` refuses with `Error::Encode` and return the message.
/// The message is asserted, not just `is_err()`: the refusal must name the
/// duplicated kind and the one-node duplication.
fn encode_error_message(module: &InfinityModule) -> String {
    match encode(module) {
        Ok(bytes) => panic!(
            "ENC-07: encode must refuse the duplicate annotation, got Ok ({} bytes)",
            bytes.len()
        ),
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "ENC-07: the refusal must be the Encode code, got {error:?}"
            );
            match error {
                Error::Encode(message) => message.to_string(),
                other => panic!("ENC-07: expected Error::Encode, got {other:?}"),
            }
        }
    }
}

#[test]
fn r2_inf_enc07_intent_duplicate_is_refused() {
    // (a) The Intent case from the finding: two byte-identical Intent
    // annotations on ONE node, no secret involved. Pre-fix this encoded Ok
    // with 1 annotation decoded; post-fix it must fail at encode() with
    // the Encode error naming the Intent kind and the duplication.
    let (mut module, subject, _expr) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    module.annotate(
        subject,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    let message = encode_error_message(&module);
    assert!(
        message.contains("Intent") && message.contains("duplicated"),
        "ENC-07(a): the message must name the Intent kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07(a): the message must name the single-node duplication: {message}"
    );
}

#[test]
fn r2_inf_enc07_constraint_duplicate_is_refused() {
    // (b) The Constraint case: two byte-identical Constraint annotations
    // (same source, same expr) on one node. Pre-fix Ok with 1 decoded;
    // post-fix it must fail at encode() with the Encode error naming the
    // Constraint kind and the duplication.
    let (mut module, subject, expr_target) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "check plain".to_string(),
            expr: expr_target,
        },
    );
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "check plain".to_string(),
            expr: expr_target,
        },
    );
    let message = encode_error_message(&module);
    assert!(
        message.contains("Constraint") && message.contains("duplicated"),
        "ENC-07(b): the message must name the Constraint kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07(b): the message must name the single-node duplication: {message}"
    );
}

#[test]
fn r2_inf_enc07_ai_immutable_duplicate_is_refused() {
    // (c) The AiImmutable case: two identical AiImmutable annotations (same
    // flag) on one node. Pre-fix Ok with 1 decoded; post-fix it must fail
    // at encode() with the Encode error naming the AiImmutable kind and
    // the duplication.
    let (mut module, subject, _expr) = base_module();
    module.annotate(subject, AnnotationKind::AiImmutable(true));
    module.annotate(subject, AnnotationKind::AiImmutable(true));
    let message = encode_error_message(&module);
    assert!(
        message.contains("AiImmutable") && message.contains("duplicated"),
        "ENC-07(c): the message must name the AiImmutable kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07(c): the message must name the single-node duplication: {message}"
    );
}

#[test]
fn r2_inf_enc07_distinct_annotations_control_still_round_trips() {
    // (d) Control 1: distinct annotations on the same node keep both --
    // the refusal must fire only on exact identity, never on distinct
    // prose.
    let (mut module, subject, _expr) = base_module();
    module.annotate(subject, AnnotationKind::Intent("note one end".to_string()));
    module.annotate(subject, AnnotationKind::Intent("note two end".to_string()));
    let bytes = encode(&module).expect("ENC-07(d): distinct annotations must still encode");
    let decoded = decode(&bytes).expect("ENC-07(d): the control image must decode");
    assert_eq!(
        decoded.annotations().len(),
        2,
        "ENC-07(d): both distinct annotations must survive the round-trip"
    );
}

#[test]
fn r2_inf_enc07_same_intent_on_different_nodes_still_round_trips() {
    // (e) Control 2: the same Intent annotation on DIFFERENT nodes keeps
    // both -- duplication is per (node, kind), never across nodes.
    let (mut module, subject, expr_target) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    module.annotate(
        expr_target,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    let bytes =
        encode(&module).expect("ENC-07(e): the same text on different nodes must still encode");
    let decoded = decode(&bytes).expect("ENC-07(e): the control image must decode");
    assert_eq!(
        decoded.annotations().len(),
        2,
        "ENC-07(e): the same Intent on two different nodes must survive the round-trip"
    );
}
