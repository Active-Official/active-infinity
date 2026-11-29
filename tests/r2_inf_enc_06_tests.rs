//! Regression tests for R2-INF-ENC-06 (Medium, W13-R2-B12): annotation
//! prose is redacted *before* ordering (`prepare`, step 1c), so two `Intent`
//! annotations `"note alpha-secret end"` and `"note beta-secret end"` (with
//! `alpha-secret` / `beta-secret` as `Secret` nodes) both redact to
//! `"note ***SECRET*** end"` and `sorted_annotations` then `dedup_by`s them
//! into one -- the second annotation vanishes, `encode()` returns `Ok`, and
//! the decoded module has 1 annotation where the input had 2. `sorted_provenance`
//! refuses the same shape for provenance keys (`Error::Encode("provenance
//! keys collide after redaction; use distinct keys")`); annotations got the
//! silent treatment instead.
//!
//! The fix mirrors `sorted_provenance`: in `prepare()`, after redaction,
//! `encode()` refuses with `Error::Encode` when two annotations become
//! identical post-redaction, naming the colliding kind (one static message
//! per kind) and the single-node collision. `Error::Encode` carries only a
//! `&'static str`, so the numeric node id cannot be embedded in the message;
//! a numeric node id would need a new `Error` variant (a wire-contract
//! change), which is a coordinator decision, not part of this fix.
//!
//! Probe-first (measured on main 7e81b73, before the fix -- the `PROBE`
//! lines of `scratch/enc06/f1-enc06-probe-pre-fix.log`): REPRODUCED --
//! Intent case: input 2 annotations, `encode()` Ok (608 bytes), decoded 1
//! annotation (`Intent(<21 bytes>)`, i.e. `"note ***SECRET*** end"`);
//! Constraint-source case: input 2, `encode()` Ok (600 bytes), decoded 1
//! (`Constraint { source: <redacted>, expr: n3 }`); distinct-texts control:
//! input 2, decoded 2. (Probe correction, measured live: the first probe
//! version used the annotated subject itself as the Constraint expr and
//! `encode()` refused with `Error::Cycle { node: 2 }` -- an annotation
//! self-edge, not the ENC-06 collapse. The expr must be a separate node.)
//!
//! Post-fix probe (`scratch/enc06/f1-enc06-probe-post-fix.log`): FIXED --
//! Intent case: `Err Encode("Intent annotations on one node collide after
//! redaction; use distinct texts")` (code `infinity/encode`);
//! Constraint case: `Err Encode("Constraint annotations on one node collide
//! after redaction; use distinct sources")`; control still 2/2.
//!
//! Exact duplicates (ENC-07 evidence, NOT a claim): two byte-identical
//! `Intent` annotations are NOT refused by this fix -- `encode()` still
//! returns `Ok` and the decoded module has 1. The raw list is already
//! deduped before redaction (`prepare`, step 1c, `sorted_annotations` on
//! the raw list), so exact duplicates never reach the post-redaction
//! refusal; only pairs that are raw-distinct and collide through redaction
//! are refused. ENC-07 stays open as its own row; its dispatch decides
//! whether that pre-redaction dedup is the right behaviour. The
//! `r2_inf_enc06_exact_duplicate_is_still_deduped` test below pins the
//! OBSERVED behaviour so a later change is a deliberate, visible decision.

use active_infinity::{decode, encode, AnnotationKind, Error, InfinityModule, Inode, NodeId};

const ALPHA: &str = "alpha-secret";
const BETA: &str = "beta-secret";

/// A module with two `Secret` nodes, one annotated subject, and one
/// Constraint expr target, all reachable from the root. The expr target is
/// a node DISTINCT from the annotated subject: using the subject itself as
/// the expr is an annotation self-edge and `encode()` refuses it with
/// `Error::Cycle`, which is not the ENC-06 collapse.
fn base_module() -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let secret_a = module.push(Inode::Secret(ALPHA.into()));
    let secret_b = module.push(Inode::Secret(BETA.into()));
    let subject = module.push(Inode::Int(7));
    let expr_target = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("a".to_string(), secret_a),
            ("b".to_string(), secret_b),
            ("subject".to_string(), subject),
            ("expr".to_string(), expr_target),
        ],
    });
    module.set_root(Some(root));
    (module, subject, expr_target)
}

/// Assert `encode()` refuses with `Error::Encode` and return the message.
/// The message is asserted, not just `is_err()`: the refusal must name the
/// colliding kind and the redaction collision.
fn encode_error_message(module: &InfinityModule) -> String {
    match encode(module) {
        Ok(bytes) => panic!(
            "ENC-06: encode must refuse the redaction collision, got Ok ({} bytes)",
            bytes.len()
        ),
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "ENC-06: the refusal must be the Encode code, got {error:?}"
            );
            match error {
                Error::Encode(message) => message.to_string(),
                other => panic!("ENC-06: expected Error::Encode, got {other:?}"),
            }
        }
    }
}

#[test]
fn r2_inf_enc06_intent_redaction_collision_is_refused() {
    // (a) The Intent case from the finding: two annotations on ONE node
    // whose texts differ ONLY inside a secret span, both redacting to
    // "note ***SECRET*** end". Pre-fix this encoded Ok with 1 annotation
    // decoded; post-fix it must fail at encode() with the Encode error
    // naming the Intent kind.
    let (mut module, subject, _expr) = base_module();
    module.annotate(subject, AnnotationKind::Intent(format!("note {ALPHA} end")));
    module.annotate(subject, AnnotationKind::Intent(format!("note {BETA} end")));
    let message = encode_error_message(&module);
    assert!(
        message.contains("Intent") && message.contains("collide after redaction"),
        "ENC-06(a): the message must name the Intent kind and the redaction collision: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-06(a): the message must name the single-node collision: {message}"
    );
}

#[test]
fn r2_inf_enc06_constraint_source_collision_is_refused() {
    // (b) The Constraint-source case: two Constraint annotations with
    // redacted sources that collide and the same expr. Pre-fix this
    // encoded Ok with 1 annotation decoded; post-fix it must fail at
    // encode() with the Encode error naming the Constraint kind.
    let (mut module, subject, expr_target) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: format!("check {ALPHA}"),
            expr: expr_target,
        },
    );
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: format!("check {BETA}"),
            expr: expr_target,
        },
    );
    let message = encode_error_message(&module);
    assert!(
        message.contains("Constraint") && message.contains("collide after redaction"),
        "ENC-06(b): the message must name the Constraint kind and the redaction collision: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-06(b): the message must name the single-node collision: {message}"
    );
}

#[test]
fn r2_inf_enc06_distinct_texts_control_still_round_trips() {
    // (c) The audit's `annotation_distinct_texts_control`: two annotations
    // with genuinely distinct texts on the same node keep both -- the
    // refusal must fire only on post-redaction identity, never on
    // distinct prose.
    let (mut module, subject, _expr) = base_module();
    module.annotate(subject, AnnotationKind::Intent("note one end".to_string()));
    module.annotate(subject, AnnotationKind::Intent("note two end".to_string()));
    let bytes = encode(&module).expect("ENC-06(c): distinct texts must still encode");
    let decoded = decode(&bytes).expect("ENC-06(c): the control image must decode");
    assert_eq!(
        decoded.annotations().len(),
        2,
        "ENC-06(c): both distinct annotations must survive the round-trip"
    );
}

#[test]
fn r2_inf_enc06_exact_duplicate_is_still_deduped() {
    // (d) OBSERVED behaviour, recorded for the ENC-07 dispatch -- NOT a
    // claim that ENC-07 is fixed. Two byte-identical Intent annotations
    // (no secret involved) are still silently deduped: `encode()` returns
    // `Ok` and the decoded module has 1 annotation. The raw list is
    // already deduped before redaction (`prepare`, step 1c), so exact
    // duplicates never reach the post-redaction refusal; this test pins
    // that fact so any later change to it is deliberate and visible.
    // ENC-07's row is left alone by this fix.
    let (mut module, subject, _expr) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    module.annotate(
        subject,
        AnnotationKind::Intent("note plain end".to_string()),
    );
    let bytes = encode(&module).expect("ENC-06(d): exact duplicates still encode (observed)");
    let decoded = decode(&bytes).expect("ENC-06(d): the image must decode");
    assert_eq!(
        decoded.annotations().len(),
        1,
        "ENC-06(d): OBSERVED -- exact duplicates are deduped to 1 before redaction, not refused"
    );
}

#[test]
fn r2_inf_enc06_no_secret_baseline_still_encodes() {
    // (e) A no-secret baseline: two annotations differing in plain text
    // (with secrets present as nodes but not quoted in the prose) still
    // encode fine -- guards against over-refusal, i.e. the check firing on
    // anything but post-redaction identity.
    let (mut module, subject, expr_target) = base_module();
    module.annotate(
        subject,
        AnnotationKind::Intent("reviewer one note".to_string()),
    );
    module.annotate(
        subject,
        AnnotationKind::Intent("reviewer two note".to_string()),
    );
    module.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "check plain".to_string(),
            expr: expr_target,
        },
    );
    let bytes = encode(&module).expect("ENC-06(e): the no-secret baseline must encode");
    let decoded = decode(&bytes).expect("ENC-06(e): the baseline image must decode");
    assert_eq!(
        decoded.annotations().len(),
        3,
        "ENC-06(e): all three plain-text annotations must survive the round-trip"
    );
}
