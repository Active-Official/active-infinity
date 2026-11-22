//! R2-INF-CANON-03 regression tests: the fragment refusal vetoes encodes
//! for text the image never contains, and for any label containing a
//! 1-byte fragment.
//!
//! Two over-broadness defects in one check (`src/canonical.rs`):
//!
//! (a) Fragments were collected from *every* `SecretRef` locator in the
//! arena -- including nodes unreachable from the roots -- but the refusal
//! ran against the *canonical* (reachable) node set. An interpolated
//! secret that never lands in the image could still veto the encode.
//! Reachable through streaming: `merge_fragment` leaves replaced
//! subtrees unreachable in the arena (it never compacts), so a `PutNode`
//! delta that replaces an interpolated secret left its fragment behind,
//! and every later encode of that module on the `drop_unreachable` path
//! was refused -- a persistent, hard-to-diagnose availability failure in
//! a long-lived streamed module.
//!
//! (b) The check was a raw substring test (`text.contains(fragment)`)
//! with no minimum fragment length, so a 1-byte interpolated literal
//! (e.g. `secret("a${x}")`) vetoed the encode for any ordinary label
//! containing that byte (`"data"`, `"token"`, ...).
//!
//! The fix (R2-INF-CANON-03): (a) `prepare` keeps only the fragments
//! whose source interpolation survives canonical numbering -- the
//! `canonical_order` result is exactly the stored node set -- so a
//! dropped secret cannot affect the encode; (b) the veto applies to
//! fragments of at least 4 bytes (`MIN_FRAGMENT_LEN` in
//! `contains_fragment`) on surfaces the encoder never redacts (labels
//! and other structural text), and -- rework 1, H3 -- to a structural
//! text holding at least two distinct fragments from one interpolation
//! even below the floor (the chunk-proof rule, `contains_chunked_fragments`).
//! The floor is on the check, not on the
//! secret: below-floor fragments stay secret material for exports
//! (`interop::secret_texts` collects every locator literal with no
//! floor), and a genuinely stored fragment of at least 4 bytes still
//! vetoes.
//!
//! SCOPE NOTE -- the floor does NOT apply to stored metadata prose
//! (annotations, provenance, deprecation notes). The audit's recommended
//! fix said to floor "the label/provenance/annotation checks", but the
//! T1 probe proved that wrong for prose: a 1-byte fragment in an
//! annotation is stored verbatim on the first encode (fragments are not
//! redaction targets), but on re-encode the promoted fragment is a whole
//! secret, so the prose is redacted -- or the redaction refuses with "a
//! secret occurs inside the redaction marker", when the fragment sits
//! inside the marker -- and `decode` refuses the image as not canonical.
//! The veto for prose therefore carries
//! no length floor (`contains_fragment_any`); the floor's scope is
//! structural text only, where the fixed point holds (an exact match
//! against a stored secret is still refused by the whole-secret heap
//! check on the first encode -- see
//! `label_equal_to_a_one_byte_fragment_is_refused_as_a_whole_secret`).
//!
//! Adapted from the audit's round-2 probe
//! (`p4a_unreachable_interpolated_secret_fragment_vetoes_encode` and
//! `p4b_one_byte_fragment_vetoes_encode` -- builders, setup assertions
//! and assertion messages kept); the probe's other tests belong to
//! other findings (R2-INF-CANON-01/02/04, CONF-1) and are NOT included
//! here. The remaining tests pin the fix's scope: the 3-byte/4-byte
//! floor boundary on labels, the still-vetoing stored fragment, the
//! unfloored veto on annotation/provenance/deprecation prose, the floor
//! holding the fixed point on labels, the untouched INF-04
//! unreachable-node gate, and the below-floor fragment still redacting
//! in exports.
//!
//! REWORK 1 (round-1 formal review: 3 HIGH + 1 MEDIUM + 2 LOW, NOT
//! CLEAN): the review found the `Str` arm missing (an `Inode::Str` fell
//! into `_ => false`, so a stored fragment in a `Str` value never
//! vetoed), the floor bypassable by chunking one secret literal into
//! short parts, and the spec (`docs/spec/layout.md` section 3.1)
//! contradicting the code. This file now also pins: the `Str` refusal,
//! the chunk-proof rule (a structural text holding at least two
//! distinct fragments from one interpolation refuses, even below the
//! floor), the single-below-floor-fragment residual (a text holding
//! only one such fragment still encodes, and re-encodes to itself),
//! and a table-driven pin that every `Inode::strings` contributor is
//! fragment-checked. The 3-byte test now asserts the fixed point
//! (`encode(decode(image)) == image`), not just `Ok`.
//!
//! REWORK 2 (round-2 formal review: 2 HIGH + 4 MEDIUM + 2 LOW, NOT
//! CLEAN): the review found the chunk rule reintroducing the (b)
//! over-broadness (a 1-byte part counted toward a combination), the
//! rule bypassable by splitting the join across two labels, repeated
//! identical parts never counted twice, the spec's "at most 3 bytes"
//! residual false (a Binary join leaks an unbounded joined literal),
//! the section-6 procedure omitting the veto, and the catch-all
//! `_ => false` still standing in the fragment scan. This file now
//! also pins: the 1-byte-part exclusion (a `Str` holding one >=2-byte
//! part plus a 1-byte part still encodes, on the plain and the
//! `drop_unreachable` streaming path), the per-image aggregation (two
//! labels each holding one part refuse), the repeated-part occurrence
//! count ("abab" refuses, "xabx" still encodes), and the Binary-only
//! join as a DOCUMENTED residual (it still encodes -- the code fix is
//! CAND-CANON03-RW1-B1, not this round).
//!
//! REWORK 3 (round-3 formal review: 2 HIGH + 2 MEDIUM + 2 LOW, NOT
//! CLEAN): the review found the 1-byte exclusion publishing the whole
//! secret value (a label could hold the interpolation's literal
//! sequence), the per-image aggregation reintroducing the (b)
//! over-broadness at image scale (2-byte parts in unrelated heap
//! strings), and the residual wording false. This file now also pins:
//! the literal skeleton as a fragment (a label holding the whole
//! literal sequence refuses, including a 3-byte skeleton through the
//! chunk rule), the per-image 2-byte exclusion (unrelated labels
//! holding two 2-byte parts encode, on field names, `Str` values, and
//! a `Str` plus an enum member), the 3-byte per-image policy (two
//! unrelated labels each holding a 3-byte part still refuse), the
//! split-skeleton residual (a skeleton split across labels below the
//! per-image floor still encodes), and the `"xhunx"` label in
//! `single_chunk_fragment_still_encodes` (the advertised 1-byte-part
//! case, previously described but not carried).
//!
//! NEW FINDING (CAND-CANON03-RW3-F1/F2/F3; review 4 of rework 3, NOT
//! CLEAN: 3 MEDIUM). CANON-03 itself is CLOSED (rework 3 ae7ddee was the
//! LAST round, round cap 3); this round fixes the three review-4 MEDIUMs
//! as a new finding, then closes regardless. This file now also pins:
//! the F4 occurrence rule through labels that are NOT the skeleton (a
//! six-part label with separators between the parts, a repeated part
//! occurring twice in one label, and -- the surgical pin -- a repeated
//! 2-byte part occurring twice in one label, which the per-image rule
//! cannot see and the floor cannot refuse), the per-image repeated-part
//! case (one occurrence of a repeated part in each of two labels refuses
//! through the multiplicity cap), the skeleton false-positive surface as
//! DOCUMENTED policy (an ordinary label holding a 2-3 byte skeleton plus
//! one counted part refuses, and a label holding a >= 4-byte skeleton
//! refuses through the floor), and the split-OF-a-fragment residual (a
//! single >= 4-byte part split across two labels still encodes, while
//! the contiguous twin refuses).
//!
//! Scope note (deliberate): the p4a shape reaches the fragment check
//! only on the `drop_unreachable` path. Default `encode()` refuses the
//! module first at the INF-04 gate (`check_reachable` in
//! `encode_into_with`, before `prepare`): INF-04 landed as a935fd7 on
//! 2026-11-09, after the audit's probe run, so the audit observed the
//! fragment error through plain `encode()` while this tree reports
//! `infinity/node` (`unreachable node`) there instead. The defect (a)
//! is live exactly where the finding's production story puts it -- the
//! streaming/merge path, which encodes with `drop_unreachable: true` --
//! and that is the path the regression test pins. The default-encode
//! refusal is pinned unchanged by
//! `unreachable_node_still_refused_by_default_encode`.

use active_infinity::{
    decode, encode, encode_with, interop, AnnotationKind, BinOp, Constraint, EncodeOpts,
    InfinityModule, Inode, InterpPart, NodeId, PatchOp, Provenance, SchemaFieldSpec, TypeSpec,
    UnitTag,
};

/// R2-INF-CANON-03a: a fragment from an UNREACHABLE interpolated secret
/// vetoes the encode, although the secret never lands in the image.
/// (Verbatim from the round-2 probe, except the encode call: see the
/// scope note above -- the streaming path is where the defect bites.)
#[test]
fn unreachable_interpolated_secret_fragment_does_not_veto_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("zzz-frag-".to_string()),
            InterpPart::Expr(name),
        ],
    });
    // SecretRef is never referenced by any root: unreachable, dropped.
    let _secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("zzz-frag-top".to_string(), one)],
    });
    module.set_root(Some(root));
    let result = encode_with(
        &module,
        EncodeOpts {
            drop_unreachable: true,
            ..EncodeOpts::default()
        },
    );
    println!(
        "p4a encode result: {:?}",
        result.as_ref().map(|_| "Ok").map_err(|e| e.to_string())
    );
    let image = result.expect(
        "R2-INF-CANON-03a: encode refused by a fragment from a node that is not in the image",
    );
    // The image is real: it decodes, and the stored table survives.
    let decoded = decode(&image).expect("decode the encoded image");
    assert!(
        decoded
            .nodes()
            .iter()
            .any(|node| matches!(node, Inode::Table { fields } if fields
                .iter()
                .any(|(name, _)| name == "zzz-frag-top"))),
        "p4a: the stored table field must survive the encode"
    );
}

/// INF-04 is untouched by this fix: default `encode()` still refuses a
/// module with an unreachable node, before `prepare` runs. The (a) fix
/// only narrows the fragment veto on the `drop_unreachable` path; it
/// must never turn the fail-closed unreachable refusal into a silent
/// drop.
#[test]
fn unreachable_node_still_refused_by_default_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("zzz-frag-".to_string()),
            InterpPart::Expr(name),
        ],
    });
    let _secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("zzz-frag-top".to_string(), one)],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/node",
                "INF-04: default encode must still refuse the unreachable node, got {error}"
            );
            assert!(
                error.to_string().contains("unreachable node"),
                "INF-04: refusal must name the unreachable node, got {error}"
            );
            println!("INF-04 pin: default encode refused with infinity/node: {error}");
        }
        Ok(_) => panic!("INF-04: default encode must refuse a module with an unreachable node"),
    }
}

/// R2-INF-CANON-03b: a 1-byte fragment vetoes the encode via any ordinary
/// label containing that byte. (Verbatim from the round-2 probe.)
#[test]
fn one_byte_fragment_does_not_veto_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("data".to_string(), one), ("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    println!(
        "p4b encode result: {:?}",
        result.as_ref().map(|_| "Ok").map_err(|e| e.to_string())
    );
    assert!(
        result.is_ok(),
        "R2-INF-CANON-03b: encode refused because an ordinary label contains a 1-byte fragment: {:?}",
        result.err()
    );
    // The label floor must not break the fixed point: labels are never
    // redacted, so the image re-encodes to itself.
    let image = result.expect("p4b encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Floor boundary, below: a 3-byte fragment in an ordinary label does
/// not veto the encode.
#[test]
fn three_byte_fragment_does_not_veto_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("abc".to_string()),
            InterpPart::Expr(name),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xabcx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    println!(
        "3-byte fragment encode result: {:?}",
        result.as_ref().map(|_| "Ok").map_err(|e| e.to_string())
    );
    assert!(
        result.is_ok(),
        "R2-INF-CANON-03 (b): a 3-byte fragment must not veto the encode: {:?}",
        result.err()
    );
    // Rework 1, H3: the 3-byte case must assert the fixed point, not
    // just `Ok` -- a below-floor fragment that survives in a label must
    // re-encode to the same image (labels are never redacted).
    let image = result.expect("3-byte fragment encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Floor boundary, at: a 4-byte fragment in a label still vetoes the
/// encode -- the floor is a floor, not a removal of the check.
#[test]
fn four_byte_fragment_still_vetoes_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("abcd".to_string()),
            InterpPart::Expr(name),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xabcdx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "4-byte fragment: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "4-byte fragment: refusal must be the fragment veto, got {error}"
            );
            println!("4-byte fragment: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!("4-byte fragment: a stored 4-byte fragment must still veto the encode"),
    }
}

/// The fixed-point rationale is NOT weakened: a fragment the image DOES
/// store still vetoes the encode. Same shape as p4a, but the `SecretRef`
/// is reachable from the root, so its `"zzz-frag-"` literal is stored
/// (as a secret node) and the `"zzz-frag-top"` label must refuse.
#[test]
fn stored_fragment_still_vetoes_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("zzz-frag-".to_string()),
            InterpPart::Expr(name),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("zzz-frag-top".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "stored fragment: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "stored fragment: refusal must be the fragment veto, got {error}"
            );
            println!("stored fragment: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!("stored fragment: a fragment the image stores must still veto the encode"),
    }
}

/// The floor does NOT apply to stored metadata prose: a 1-byte fragment
/// in annotation prose still vetoes the encode. (Scope note in the file
/// header -- the T1 probe proved the floor would admit images `decode`
/// refuses as not canonical.)
#[test]
fn one_byte_fragment_in_annotation_still_vetoes_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Table {
        fields: vec![("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    module.annotate(root, AnnotationKind::Intent("data".to_string()));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "1-byte fragment in annotation: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in an annotation"),
                "1-byte fragment in annotation: refusal must be the annotation fragment veto, got {error}"
            );
            println!("1-byte fragment in annotation: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "R2-INF-CANON-03 (b): a 1-byte fragment in annotation prose must still veto the encode"
        ),
    }
}

/// The floor is on the check, not on the secret: the same 1-byte
/// fragment is still secret material for exports -- `interop::intents`
/// (which redacts through `interop::secret_texts`, no floor) still
/// redacts the annotation prose that contains it, even though the
/// encode of that module is refused (previous test). No encode is
/// involved here: the export redaction works on the module in memory.
#[test]
fn one_byte_fragment_still_redacts_in_exports() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Table {
        fields: vec![("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    module.annotate(root, AnnotationKind::Intent("data".to_string()));
    let intents = interop::intents(&module, root);
    println!("intents: {intents:?}");
    assert_eq!(
        intents.len(),
        1,
        "the one annotation must be reported, got {intents:?}"
    );
    assert!(
        intents[0].contains(interop::SECRET_MARKER),
        "the 1-byte fragment must still be redacted in exports, got {:?}",
        intents[0]
    );
    assert!(
        !intents[0].contains("data"),
        "the annotation prose must not survive redaction verbatim, got {:?}",
        intents[0]
    );
}

/// The floor does NOT apply to provenance either: a 1-byte fragment in
/// the producer string still vetoes the encode (same fixed-point reason
/// as annotations -- provenance is redacted on re-encode).
#[test]
fn one_byte_fragment_in_provenance_still_vetoes_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Table {
        fields: vec![("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some("data".to_string()),
        ..Provenance::default()
    }));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "1-byte fragment in provenance: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in provenance"),
                "1-byte fragment in provenance: refusal must be the provenance fragment veto, got {error}"
            );
            println!("1-byte fragment in provenance: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "R2-INF-CANON-03 (b): a 1-byte fragment in provenance must still veto the encode"
        ),
    }
}

/// The floor does NOT apply to a `SchemaField` deprecation note either:
/// it is stored metadata prose, redacted on re-encode like annotations.
#[test]
fn one_byte_fragment_in_deprecation_note_still_vetoes_encode() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let field = module.push(Inode::SchemaField(SchemaFieldSpec {
        deprecated: Some("data".to_string()),
        ..SchemaFieldSpec::bare(TypeSpec::Int)
    }));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), field), ("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "1-byte fragment in deprecation note: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "1-byte fragment in deprecation note: refusal must be the fragment veto, got {error}"
            );
            println!("1-byte fragment in deprecation note: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "R2-INF-CANON-03 (b): a 1-byte fragment in a deprecation note must still veto the encode"
        ),
    }
}

/// The label floor opens no exact-equality hole: a label that EQUALS a
/// 1-byte fragment is still refused -- by the whole-secret heap check,
/// on the first encode. Only a label that merely CONTAINS the fragment
/// (like `"data"` in the p4b test) encodes.
#[test]
fn label_equal_to_a_one_byte_fragment_is_refused_as_a_whole_secret() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), one), ("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "label equal to a 1-byte fragment: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a whole secret is used as a stored label"),
                "label equal to a 1-byte fragment: refusal must be the whole-secret check, got {error}"
            );
            println!("label equal to a 1-byte fragment: refused with infinity/encode: {error}");
        }
        Ok(_) => {
            panic!("a label equal to a stored secret must still be refused, even a 1-byte one")
        }
    }
}

/// Rework 1, H1 (review probe, verbatim shape): a reachable `Str`
/// value holding a stored fragment is refused, exactly like an `Ident`.
/// Before the rework the `Str` fell into `_ => false` in
/// `reject_fragments_in_labels`, so this encoded and the raw image
/// contained `abcd` (decoded heap `["note", "token", "xabcdx"]`).
#[test]
fn str_value_containing_a_fragment_is_refused() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("abcd".to_string()),
            InterpPart::Expr(name),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let str_node = module.push(Inode::Str("xabcdx".to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("note".to_string(), str_node),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "Str fragment: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "Str fragment: refusal must be the fragment veto, got {error}"
            );
            println!("Str fragment: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!("a Str value holding a stored fragment must still veto the encode"),
    }
}

/// Rework 1, H3 (review probe, verbatim shape): the 4-byte floor is
/// bypassable by chunking -- splitting one secret literal into six
/// parts, each at most 3 bytes, lets every part through the
/// per-fragment floor while the label carries the joined literal.
/// The chunk-proof rule refuses it: the label holds six parts from one
/// interpolation, four of them at least 2 bytes (rework 2, F2: the
/// 1-byte parts "2" and "x" never count toward a combination, so the
/// refusal comes from "hun", "ter", "-pr" and "efi").
#[test]
fn chunked_fragments_in_a_label_are_refused() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hun".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("ter".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("2".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("-pr".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("efi".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("x".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("hunter2-prefix".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "chunked fragments: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "chunked fragments: refusal must be the fragment veto, got {error}"
            );
            println!("chunked fragments: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!("a label holding the joined chunked literal must still veto the encode"),
    }
}

/// Rework 1, H3 -- the chunk rule needs TWO counted fragment matches:
/// the same six-part secret with a label holding only one part ("hunt"
/// holds "hun" and no other part) still encodes, and re-encodes to
/// itself. This pins the documented residual: a single below-floor
/// fragment (at most 3 bytes) from one interpolation may appear in
/// structural text. (Rework 3, F-A/F-D: the test now also carries the
/// "xhunx" label -- it holds "hun" plus the one-byte part "x", and a
/// 1-byte fragment never counts toward a combination -- so the
/// advertised 1-byte-part case is pinned by the test, not just
/// described by its comment.)
#[test]
fn single_chunk_fragment_still_encodes() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hun".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("ter".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("2".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("-pr".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("efi".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("x".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("hunt".to_string(), one),
            ("xhunx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "a label holding only one chunked fragment must still encode: {:?}",
        result.err()
    );
    let image = result.expect("single-chunk encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 1, H3 -- counting is by OCCURRENCES, not distinct texts
/// (rework 2, F4): two identical parts from one interpolation count
/// once per occurrence, capped at the part's multiplicity, so a label
/// holding only one occurrence of that text ("xabx") still encodes
/// (and re-encodes to itself). Two occurrences ("abab") refuse -- see
/// `repeated_identical_parts_joined_are_refused`.
#[test]
fn repeated_identical_fragment_does_not_count_twice() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("ab".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("ab".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("xabx".to_string(), one), ("token".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "a label holding one repeated fragment text must still encode: {:?}",
        result.err()
    );
    let image = result.expect("repeated-fragment encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 1, H1 -- table-driven pin: every textual surface
/// `reject_fragments_in_labels` inspects refuses an encode when it
/// carries a stored fragment. The rows are every `Inode::strings`
/// contributor (`Str`, `Ident`, table and schema-table field names,
/// `Env` name, interpolation literals, `Constrained` enum / pattern /
/// custom strings, patch paths, schema-field enum items and deprecation
/// notes, blob media types) plus the two extra surfaces the veto checks
/// although they are not `strings()` contributors: binding names
/// (checked in `prepare`) and `Quantity` unit names (interned in the
/// units heap, not the string heap). Each case builds a module holding
/// the reachable secret interpolation `secret("abcd${name}")` and ONE
/// surface carrying "xabcdx"; the encode must be refused by the
/// fragment veto. The `Str` row is the H1 probe shape; the `Ident` row
/// is the reviewer's control (refused before the rework too).
#[test]
fn every_strings_surface_is_fragment_checked() {
    fn secret_module() -> (InfinityModule, NodeId, NodeId) {
        let mut module = InfinityModule::new();
        let name = module.push(Inode::Str("world".to_string()));
        let interp = module.push(Inode::Interpolate {
            parts: vec![
                InterpPart::Literal("abcd".to_string()),
                InterpPart::Expr(name),
            ],
        });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        let one = module.push(Inode::Int(1));
        // The filler is bound, not just pushed: bindings are roots, so it
        // is reachable in every case. Cases that do not use it as a value
        // would otherwise leave it orphaned and the INF-04 gate would
        // refuse the module before the fragment veto runs.
        module.bind("filler".to_string(), one);
        (module, secret_ref, one)
    }

    fn table_root(module: &mut InfinityModule, surface: NodeId, secret_ref: NodeId) {
        let root = module.push(Inode::Table {
            fields: vec![
                ("surface".to_string(), surface),
                ("token".to_string(), secret_ref),
            ],
        });
        module.set_root(Some(root));
    }

    // One table row: a case name, and a builder that sets the module root.
    // The alias keeps the row type under clippy's `type_complexity` bar.
    type SurfaceCase = (&'static str, fn(&mut InfinityModule, NodeId, NodeId));
    let cases: Vec<SurfaceCase> = vec![
        ("Str value", |module, secret_ref, _| {
            let node = module.push(Inode::Str("xabcdx".to_string()));
            table_root(module, node, secret_ref);
        }),
        ("Ident value", |module, secret_ref, _| {
            let node = module.push(Inode::Ident("xabcdx".to_string()));
            table_root(module, node, secret_ref);
        }),
        ("Table field name", |module, secret_ref, one| {
            let root = module.push(Inode::Table {
                fields: vec![
                    ("xabcdx".to_string(), one),
                    ("token".to_string(), secret_ref),
                ],
            });
            module.set_root(Some(root));
        }),
        ("SchemaTable field name", |module, secret_ref, one| {
            let table = module.push(Inode::SchemaTable {
                fields: vec![("xabcdx".to_string(), one)],
                closed: false,
            });
            table_root(module, table, secret_ref);
        }),
        ("Env name", |module, secret_ref, _| {
            let node = module.push(Inode::Env {
                name: "xabcdx".to_string(),
                default: None,
            });
            table_root(module, node, secret_ref);
        }),
        ("Quantity unit name", |module, secret_ref, one| {
            let node = module.push(Inode::Quantity {
                value: one,
                unit: UnitTag::Named("xabcdx".to_string()),
            });
            table_root(module, node, secret_ref);
        }),
        ("Interpolate literal", |module, secret_ref, _| {
            let name = module.push(Inode::Str("world".to_string()));
            let node = module.push(Inode::Interpolate {
                parts: vec![
                    InterpPart::Literal("xabcdx".to_string()),
                    InterpPart::Expr(name),
                ],
            });
            table_root(module, node, secret_ref);
        }),
        ("Constrained Enum member", |module, secret_ref, one| {
            let node = module.push(Inode::Constrained {
                target: one,
                constraint: Constraint::Enum(vec!["xabcdx".to_string()]),
            });
            table_root(module, node, secret_ref);
        }),
        ("Constrained Pattern", |module, secret_ref, one| {
            let node = module.push(Inode::Constrained {
                target: one,
                constraint: Constraint::Pattern("xabcdx".to_string()),
            });
            table_root(module, node, secret_ref);
        }),
        ("Constrained Custom", |module, secret_ref, one| {
            let node = module.push(Inode::Constrained {
                target: one,
                constraint: Constraint::Custom("xabcdx".to_string()),
            });
            table_root(module, node, secret_ref);
        }),
        ("Patch Set path", |module, secret_ref, one| {
            let node = module.push(Inode::Patch(PatchOp::Set {
                path: "xabcdx".to_string(),
                value: one,
            }));
            table_root(module, node, secret_ref);
        }),
        ("Patch Remove path", |module, secret_ref, _| {
            let node = module.push(Inode::Patch(PatchOp::Remove {
                path: "xabcdx".to_string(),
            }));
            table_root(module, node, secret_ref);
        }),
        ("Patch Rename from", |module, secret_ref, _| {
            let node = module.push(Inode::Patch(PatchOp::Rename {
                from: "xabcdx".to_string(),
                to: "plain".to_string(),
            }));
            table_root(module, node, secret_ref);
        }),
        ("Patch Rename to", |module, secret_ref, _| {
            let node = module.push(Inode::Patch(PatchOp::Rename {
                from: "plain".to_string(),
                to: "xabcdx".to_string(),
            }));
            table_root(module, node, secret_ref);
        }),
        ("SchemaField Enum item", |module, secret_ref, _| {
            let node = module.push(Inode::SchemaField(SchemaFieldSpec {
                typ: TypeSpec::Enum(vec!["xabcdx".to_string()]),
                ..SchemaFieldSpec::bare(TypeSpec::Int)
            }));
            table_root(module, node, secret_ref);
        }),
        ("SchemaField deprecation note", |module, secret_ref, _| {
            let node = module.push(Inode::SchemaField(SchemaFieldSpec {
                deprecated: Some("xabcdx".to_string()),
                ..SchemaFieldSpec::bare(TypeSpec::Int)
            }));
            table_root(module, node, secret_ref);
        }),
        ("Blob media type", |module, secret_ref, _| {
            let node = module.push(Inode::Blob {
                hash: [7u8; 32],
                size: 100,
                tainted: false,
                media_type: "xabcdx".to_string(),
                payload: None,
            });
            table_root(module, node, secret_ref);
        }),
        ("Binding name", |module, secret_ref, one| {
            let root = module.push(Inode::Table {
                fields: vec![("token".to_string(), secret_ref)],
            });
            module.set_root(Some(root));
            module.bind("xabcdx".to_string(), one);
        }),
    ];
    for (name, build) in cases {
        let (mut module, secret_ref, one) = secret_module();
        build(&mut module, secret_ref, one);
        match encode(&module) {
            Err(error) => {
                assert_eq!(
                    error.code(),
                    "infinity/encode",
                    "case {name}: refusal must be infinity/encode, got {error}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("a secret fragment occurs in stored text"),
                    "case {name}: refusal must be the fragment veto, got {error}"
                );
                println!("case {name}: refused with infinity/encode: {error}");
            }
            Ok(_) => panic!("case {name}: the fragment-carrying surface must veto the encode"),
        }
    }
}

/// Rework 2, F2 (review-2 probe, verbatim shape): the chunk rule
/// reintroduced the R2-INF-CANON-03 (b) over-broadness -- it counted a
/// 1-byte part toward a combination, so `secret("sk-" + key + "-" +
/// tenant)` plus a legal `Str("risk-assessment")` (which contains
/// "sk-" and "-") was refused, although it encoded before rework 1.
/// A fragment shorter than 2 bytes never counts toward a combination
/// now: the `Str` holds only one counted match ("sk-"), so it encodes,
/// and re-encodes to itself.
#[test]
fn str_value_with_ubiquitous_short_parts_still_encodes() {
    let mut module = InfinityModule::new();
    let key = module.push(Inode::Str("key".to_string()));
    let tenant = module.push(Inode::Str("tenant".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("sk-".to_string()),
            InterpPart::Expr(key),
            InterpPart::Literal("-".to_string()),
            InterpPart::Expr(tenant),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let str_node = module.push(Inode::Str("risk-assessment".to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("note".to_string(), str_node),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F2: a Str holding one >=2-byte part plus a 1-byte part must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F2 encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 2, F2 -- stream/delta variant: the same shape on the
/// `drop_unreachable` encode path (the streaming/merge path, where a
/// delta adding one user `Str` value must not block the module). The
/// 1-byte part must not count there either.
#[test]
fn str_value_with_ubiquitous_short_parts_still_encodes_on_drop_unreachable() {
    let mut module = InfinityModule::new();
    let key = module.push(Inode::Str("key".to_string()));
    let tenant = module.push(Inode::Str("tenant".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("sk-".to_string()),
            InterpPart::Expr(key),
            InterpPart::Literal("-".to_string()),
            InterpPart::Expr(tenant),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let str_node = module.push(Inode::Str("risk-assessment".to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("note".to_string(), str_node),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode_with(
        &module,
        EncodeOpts {
            drop_unreachable: true,
            ..EncodeOpts::default()
        },
    );
    assert!(
        result.is_ok(),
        "F2 (streaming path): a Str holding one >=2-byte part plus a 1-byte part must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F2 streaming encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 2, F3 (review-2 probe, verbatim shape): the chunk rule was
/// per-text, not per-image -- splitting the join across two labels
/// (`secret("hun"+x+"ter")` with "xhunx" and "xterx") let both parts
/// into the public heap. The per-image aggregation over the collected
/// string heap refuses: one interpolation contributes two counted
/// matches anywhere in the image.
#[test]
fn fragments_split_across_two_labels_are_refused() {
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hun".to_string()),
            InterpPart::Expr(x),
            InterpPart::Literal("ter".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xhunx".to_string(), one),
            ("xterx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F3: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F3: refusal must be the fragment veto, got {error}"
            );
            println!("F3: refused with infinity/encode: {error}");
        }
        Ok(_) => {
            panic!("F3: two labels each holding one part of one interpolation must veto the encode")
        }
    }
}

/// Rework 2, F4 (review-2 probe, verbatim shape): repeated identical
/// parts were counted once (distinctness by text), so
/// `secret("ab"+x+"ab")` with label "abab" encoded although it holds
/// the joined skeleton "ab"+"ab". Occurrence counting counts two
/// matches for the repeated part and refuses. ("xababx" refuses too:
/// it holds the same two occurrences.)
#[test]
fn repeated_identical_parts_joined_are_refused() {
    for label in ["abab", "xababx"] {
        let mut module = InfinityModule::new();
        let x = module.push(Inode::Str("world".to_string()));
        let interp = module.push(Inode::Interpolate {
            parts: vec![
                InterpPart::Literal("ab".to_string()),
                InterpPart::Expr(x),
                InterpPart::Literal("ab".to_string()),
            ],
        });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        let one = module.push(Inode::Int(1));
        let root = module.push(Inode::Table {
            fields: vec![(label.to_string(), one), ("token".to_string(), secret_ref)],
        });
        module.set_root(Some(root));
        match encode(&module) {
            Err(error) => {
                assert_eq!(
                    error.code(),
                    "infinity/encode",
                    "F4 ({label}): refusal must be infinity/encode, got {error}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("a secret fragment occurs in stored text"),
                    "F4 ({label}): refusal must be the fragment veto, got {error}"
                );
                println!("F4 ({label}): refused with infinity/encode: {error}");
            }
            Ok(_) => panic!(
                "F4 ({label}): a label holding the joined repeated parts must veto the encode"
            ),
        }
    }
}

/// New finding CAND-CANON03-RW3-F1 (review 4, F1): the F4 occurrence
/// rule is pinned by labels that are NOT the skeleton. Review 4 showed
/// the two shapes that used to pin it no longer do:
/// `chunked_fragments_in_a_label_are_refused` holds the label
/// `"hunter2-prefix"`, which IS the skeleton of
/// `"hun","ter","2","-pr","efi","x"` (so it now refuses through the
/// 4-byte single-fragment floor), and
/// `repeated_identical_parts_joined_are_refused` holds `"abab"` /
/// `"xababx"`, which contain the skeleton `"abab"` of `"ab","ab"`.
/// Mutations on ae7ddee proved the gap: `contains_chunked_fragments`
/// returning false still passed 24/25, and forcing `occurrences` to 1
/// in `src/canonical.rs` passed 25/25 -- counting by occurrences had
/// zero positive coverage. Every shape below refuses ONLY through
/// occurrence counting: no label contains the skeleton, and no fragment
/// of at least 4 bytes occurs in any label, so the floor cannot refuse
/// them. Shape 1 is the surgical pin: a repeated 2-byte part occurring
/// twice in one label -- the per-image rule cannot see it (2-byte
/// fragments are excluded there) and the floor cannot refuse it, so it
/// fails under BOTH review mutations. Shapes 2 and 3 are the review's
/// own examples (a repeated 3-byte part occurring twice; the six-part
/// secret with separators between the parts); they still refuse
/// per-image under the `occurrences = 1` mutation, so they pin
/// occurrence counting as a property, not the per-text function alone.
/// Do not "fix" any shape by making it encode.
#[test]
fn chunked_fragments_refused_by_occurrence_count_not_the_skeleton() {
    // Shape 1: repeated 2-byte part, twice in one label.
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("ab".to_string()),
            InterpPart::Expr(x),
            InterpPart::Literal("ab".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xab-abx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F1 (repeated 2-byte part, two occurrences): refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F1 (repeated 2-byte part, two occurrences): refusal must be the fragment veto, got {error}"
            );
            println!("F1 (repeated 2-byte part, two occurrences): refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "F1 (repeated 2-byte part, two occurrences): a label holding two occurrences of a repeated part must veto the encode even though it is not the skeleton"
        ),
    }
    // Shape 2: repeated 3-byte part, twice in one label (review example).
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("abc".to_string()),
            InterpPart::Expr(x),
            InterpPart::Literal("abc".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xabc-abcx".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F1 (repeated 3-byte part, two occurrences): refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F1 (repeated 3-byte part, two occurrences): refusal must be the fragment veto, got {error}"
            );
            println!("F1 (repeated 3-byte part, two occurrences): refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "F1 (repeated 3-byte part, two occurrences): a label holding two occurrences of a repeated part must veto the encode even though it is not the skeleton"
        ),
    }
    // Shape 3: the six-part secret, label with separators between parts.
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hun".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("ter".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("2".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("-pr".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("efi".to_string()),
            InterpPart::Expr(name),
            InterpPart::Literal("x".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("xhunxterx2x-prxrefix".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F1 (six-part, non-skeleton label): refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F1 (six-part, non-skeleton label): refusal must be the fragment veto, got {error}"
            );
            println!("F1 (six-part, non-skeleton label): refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "F1 (six-part, non-skeleton label): a label holding four counted parts must veto the encode even though it is not the skeleton"
        ),
    }
}

/// New finding CAND-CANON03-RW3-F1 (review 4, F1): the per-image
/// repeated-part case. Parts `"abc","abc"` with labels `"xabcx"` /
/// `"yabcy"` refuse through the per-image multiplicity cap: each label
/// holds one occurrence of `"abc"`, so neither refuses per text (one
/// counted match is not a combination, and no fragment of at least
/// 4 bytes occurs in either label), but across the heap `"abc"` occurs
/// twice, capped at its multiplicity 2 -- two counted matches, so the
/// encode is refused. The case had no test before this round: the
/// per-image rule's occurrence counting (the same F4 property as the
/// per-text rule) was pinned only for distinct parts
/// (`fragments_split_across_two_labels_are_refused`). Do not "fix" this
/// test by making the shape encode.
#[test]
fn repeated_part_split_across_two_labels_is_refused_per_image() {
    let module = interp_module(&["abc", "abc"], "world", &["xabcx", "yabcy"]);
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F1 (per-image repeated part): refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F1 (per-image repeated part): refusal must be the fragment veto, got {error}"
            );
            println!("F1 (per-image repeated part): refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "F1 (per-image repeated part): two labels each holding one occurrence of a repeated part must veto the encode"
        ),
    }
}

/// New finding CAND-CANON03-RW3-F2 (review 4, F2): the skeleton
/// false-positive surface, pinned as DOCUMENTED policy. A 2-3 byte
/// skeleton counts as a fragment of its own length in the chunk rule,
/// so an ordinary label holding it plus one counted part refuses --
/// the first four rows refuse through the chunk rule (the label holds
/// the 2-byte part and the 3-byte skeleton), the last two through the
/// 4-byte floor (the label holds a >= 4-byte skeleton). Every label
/// below is an ordinary identifier unrelated to the secret, and every
/// shape encoded before rework 3 added the skeleton. The decision is
/// DOCUMENT, not gate: the chunk-rule participation of a 2-3 byte
/// skeleton stays, because gating it at 4 bytes would reopen the F-A
/// case (`secret("ab"+x+"c")` with label `"abc"` refuses through the
/// chunk rule). The policy is stated in `docs/spec/layout.md` section
/// 3.1 and `docs/hardening/STATUS.md`; do not "fix" this test by making
/// any row encode without a coordinator decision to change the policy.
/// The secret field is named `"secret"` (not `"token"`) so the `"token"`
/// label in row 4 does not collide with it.
#[test]
fn skeleton_false_positive_on_unrelated_label_is_documented() {
    // (literals, label): rows 1-4 refuse via the chunk rule, rows 5-6
    // via the 4-byte floor on the skeleton.
    let cases: [(&[&str], &str); 6] = [
        (&["id", "_"], "id_token"),
        (&["sk", "_"], "task_summary"),
        (&["on", "e"], "phone"),
        (&["to", "k"], "token"),
        (&["un", "it"], "unit"),
        (&["api", "_"], "api_key"),
    ];
    for (literals, label) in cases {
        let mut module = InfinityModule::new();
        let mut parts: Vec<InterpPart> = Vec::new();
        for (i, lit) in literals.iter().enumerate() {
            if i > 0 {
                let target = module.push(Inode::Str("world".to_string()));
                parts.push(InterpPart::Expr(target));
            }
            parts.push(InterpPart::Literal(lit.to_string()));
        }
        let interp = module.push(Inode::Interpolate { parts });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        let one = module.push(Inode::Int(1));
        let root = module.push(Inode::Table {
            fields: vec![(label.to_string(), one), ("secret".to_string(), secret_ref)],
        });
        module.set_root(Some(root));
        match encode(&module) {
            Err(error) => {
                assert_eq!(
                    error.code(),
                    "infinity/encode",
                    "F2 ({label}): refusal must be infinity/encode, got {error}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("a secret fragment occurs in stored text"),
                    "F2 ({label}): refusal must be the fragment veto, got {error}"
                );
                println!("F2 ({label}): refused with infinity/encode: {error}");
            }
            Ok(_) => panic!(
                "F2 ({label}): an ordinary label holding a short skeleton plus one counted part must still veto the encode (documented false-positive policy)"
            ),
        }
    }
}

/// New finding CAND-CANON03-RW3-F3 (review 4, F3): a split OF a
/// fragment itself is a DOCUMENTED residual, pinned. The per-image rule
/// counts whole fragments only and never sees substrings, so a single
/// part split across two heap entries still encodes even though the
/// part is >= 4 bytes: `secret("hunter2"+x)` with labels `"xhunt"` and
/// `"er2x"` encodes, while the contiguous twin `"xhunter2x"` refuses
/// through the 4-byte floor (the control below proves the test would
/// catch a fix that refused the split). The multiplicity cap makes a
/// single part count at most once, so "the split-leak stays closed" in
/// `docs/spec/layout.md` section 3.1 holds only for splits at part
/// boundaries. A sound fix would need an ordered-coverage rule over
/// heap entries and a work budget, which is out of scope for this
/// round; the residual wording is in section 3.1 and
/// `docs/hardening/STATUS.md`. Do not "fix" this test by refusing the
/// encode.
#[test]
fn fragment_split_across_two_labels_is_a_documented_residual() {
    let module = interp_module(&["hunter2"], "world", &["xhunt", "er2x"]);
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F3 residual: a single >= 4-byte part split across two labels must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F3 residual encode succeeded above");
    assert!(
        image.windows(5).any(|window| window == b"xhunt")
            && image.windows(4).any(|window| window == b"er2x"),
        "F3 residual: the raw image must still carry both split labels (that is the residual being pinned)"
    );
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
    // Contiguous control: the same part in one label refuses.
    let module = interp_module(&["hunter2"], "world", &["xhunter2x"]);
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F3 control: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F3 control: refusal must be the fragment veto, got {error}"
            );
            println!("F3 control: refused with infinity/encode: {error}");
        }
        Ok(_) => panic!("F3 control: the contiguous twin of a split part must veto the encode"),
    }
}

/// Rework 2, F1 -- DOCUMENTED RESIDUAL, pinned (review-2 probe,
/// verbatim shape): a `Binary` join of two `Str` locator literals
/// (`pw=Str("hunter2")`, `sfx=Str("-suffix")`) contributes NO fragment
/// -- only `Interpolate` literal parts are fragment sources -- so the
/// root field "hunter2-suffix" carries the joined literal at any
/// length and the encode still succeeds (the raw image contains it).
/// This is the CAND-CANON03-RW1-B1 gap, stated in the spec
/// (`docs/spec/layout.md` section 3.1) and marked in-tree at
/// `promote_secret_locators`. The code fix is NOT this round: do not
/// "fix" this test by refusing the encode.
#[test]
fn binary_locator_join_is_a_documented_residual() {
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Str("hunter2".to_string()));
    let sfx = module.push(Inode::Str("-suffix".to_string()));
    let concat = module.push(Inode::Binary {
        op: BinOp::Add,
        lhs: pw,
        rhs: sfx,
    });
    let secret_ref = module.push(Inode::SecretRef { locator: concat });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("hunter2-suffix".to_string(), one),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F1 residual: the Binary-only join is a documented residual and must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F1 residual encode succeeded above");
    assert!(
        image
            .windows(b"hunter2-suffix".len())
            .any(|window| window == b"hunter2-suffix"),
        "F1 residual: the raw image must still carry the joined literal (that is the residual being pinned)"
    );
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 3 test helper: build a module whose root table holds one
/// `Int(1)` per label plus a `("token", secret_ref)` field, where the
/// secret is an interpolation over `literals` joined by Exprs over
/// `Str(expr)` targets. The review-3 probe shapes are all this form.
fn interp_module(literals: &[&str], expr: &str, labels: &[&str]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut parts: Vec<InterpPart> = Vec::new();
    for (i, lit) in literals.iter().enumerate() {
        if i > 0 {
            let target = module.push(Inode::Str(expr.to_string()));
            parts.push(InterpPart::Expr(target));
        }
        parts.push(InterpPart::Literal(lit.to_string()));
    }
    let interp = module.push(Inode::Interpolate { parts });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let mut fields: Vec<(String, NodeId)> = labels
        .iter()
        .map(|label| (label.to_string(), one))
        .collect();
    fields.push(("token".to_string(), secret_ref));
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    module
}

/// Rework 3, F-A (review-3 probe, verbatim shapes): the ordered
/// concatenation of an interpolation's literal parts is itself a
/// fragment (the skeleton), so a label holding the whole literal
/// sequence refuses even when every part is below the floor. The four
/// shapes: `secret("a"+""+"bcd")` with label `"abcd"` (the secret value
/// itself, when the dynamic parts are empty); `secret("ab"+""+"c")`
/// with label `"abc"` (a 3-byte skeleton refuses through the chunk
/// rule, counting alongside the `"ab"` part); `secret("a"+...+ "h")`
/// with label `"abcdefgh"`; and the control `secret("ab"+x+"cd")` with
/// label `"abcd"` (refused on both trees). The fixed-point assertion
/// for the still-legal control -- `secret("sk-"+x+"-"+y)` plus
/// `Str("risk-assessment")` -- closes the test: its skeleton `"sk--"`
/// is not in the `Str`, so it still encodes.
#[test]
fn skeleton_of_interpolation_literals_in_a_label_is_refused() {
    let cases: [(&str, &[&str], &str); 4] = [
        ("abcd", &["a", "bcd"], ""),
        ("abc", &["ab", "c"], ""),
        (
            "abcdefgh",
            &["a", "b", "c", "d", "e", "f", "g", "h"],
            "world",
        ),
        ("abcd", &["ab", "cd"], "world"),
    ];
    for (label, literals, expr) in cases {
        let module = interp_module(literals, expr, &[label]);
        match encode(&module) {
            Err(error) => {
                assert_eq!(
                    error.code(),
                    "infinity/encode",
                    "F-A ({label}): refusal must be infinity/encode, got {error}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("a secret fragment occurs in stored text"),
                    "F-A ({label}): refusal must be the fragment veto, got {error}"
                );
                println!("F-A ({label}): refused with infinity/encode: {error}");
            }
            Ok(_) => panic!(
                "F-A ({label}): a label holding the interpolation's literal skeleton must veto the encode"
            ),
        }
    }
    // Still-legal control: the skeleton "sk--" is not in "risk-assessment".
    let mut module = InfinityModule::new();
    let key = module.push(Inode::Str("key".to_string()));
    let tenant = module.push(Inode::Str("tenant".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("sk-".to_string()),
            InterpPart::Expr(key),
            InterpPart::Literal("-".to_string()),
            InterpPart::Expr(tenant),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let str_node = module.push(Inode::Str("risk-assessment".to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("note".to_string(), str_node),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F-A control: a Str holding one >=2-byte part plus a 1-byte part must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F-A control encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 3, F-B (review-3 probe, verbatim shape): the per-image
/// aggregation reintroduced the (b) over-broadness at image scale -- it
/// counted 2-byte fragments anywhere in the heap, so
/// `secret("on"+x+"of")` plus ordinary field names `"version"` and
/// `"profile"` was refused, although it encoded before rework 2.
/// Two-byte fragments are excluded from the per-image aggregation now
/// (they stay counted in the per-text rule): each heap entry holds only
/// one counted match, so the module encodes, and re-encodes to itself.
/// The same split is covered across two `Str` values and across a `Str`
/// and an enum member -- the per-image rule sees the heap, not the
/// surface kind.
#[test]
fn unrelated_labels_holding_two_short_parts_still_encode() {
    // Case 1: two field names (the review-3 probe shape).
    let module = interp_module(&["on", "of"], "world", &["version", "profile"]);
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F-B (field names): unrelated labels holding two 2-byte parts must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F-B field-names encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
    // Case 2: the same split across two Str values.
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("on".to_string()),
            InterpPart::Expr(x),
            InterpPart::Literal("of".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let first = module.push(Inode::Str("version".to_string()));
    let second = module.push(Inode::Str("profile".to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("first".to_string(), first),
            ("second".to_string(), second),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F-B (two Str values): unrelated Str values holding two 2-byte parts must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F-B Str-values encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
    // Case 3: the same split across a Str and an enum member.
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Str("world".to_string()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("on".to_string()),
            InterpPart::Expr(x),
            InterpPart::Literal("of".to_string()),
        ],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let one = module.push(Inode::Int(1));
    let first = module.push(Inode::Str("version".to_string()));
    let member = module.push(Inode::Constrained {
        target: one,
        constraint: Constraint::Enum(vec!["profile".to_string()]),
    });
    let root = module.push(Inode::Table {
        fields: vec![
            ("first".to_string(), first),
            ("member".to_string(), member),
            ("token".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F-B (Str + enum member): a Str and an enum member holding two 2-byte parts must still encode: {:?}",
        result.err()
    );
    let image = result.expect("F-B Str+enum encode succeeded above");
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}

/// Rework 3, F-B -- DOCUMENTED FALSE-POSITIVE POLICY, pinned (review-3
/// probe row 7): three-byte fragments still aggregate per image, so
/// `secret("id:"+x+":v1")` plus unrelated heap strings `"grid:"` and
/// `"json:v1"` still refuses. That is the deliberate price of keeping
/// the rework-2 F3 split-leak closed (`secret("hun"+x+"ter")` across
/// `"xhunx"`/`"xterx"`): the per-image floor is 3 bytes, not 4, because
/// a 4-byte floor would make the aggregation vacuous (a >= 4-byte
/// fragment is already refused per text wherever it appears). The
/// policy is stated in `docs/spec/layout.md` section 3.1; this test
/// pins that the boundary holds. Do not "fix" this test by making the
/// shape encode without a coordinator decision to move the floor.
#[test]
fn three_byte_parts_split_across_unrelated_labels_still_refuse() {
    let module = interp_module(&["id:", ":v1"], "world", &["grid:", "json:v1"]);
    match encode(&module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "F-B (3-byte policy): refusal must be infinity/encode, got {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("a secret fragment occurs in stored text"),
                "F-B (3-byte policy): refusal must be the fragment veto, got {error}"
            );
            println!("F-B (3-byte policy): refused with infinity/encode: {error}");
        }
        Ok(_) => panic!(
            "F-B (3-byte policy): two unrelated labels each holding a 3-byte part must still veto the encode (see layout.md section 3.1)"
        ),
    }
}

/// Rework 3, F-A/F-B -- DOCUMENTED RESIDUAL, pinned (review-3 probe
/// row 4): a skeleton split across heap entries whose parts are all
/// below the per-image floor still encodes. `secret("a"+x+"b"+y+"c"+z+"d")`
/// with labels `"ad"` and `"bc"` holds every 1-byte part in the public
/// heap, but no single stored text contains the skeleton `"abcd"`, and
/// 1-byte fragments never count toward a combination -- so no substring
/// rule in either pass can refuse it. Refusing it would need counting
/// 1-byte parts per image, which reintroduces the rework-2 F2
/// over-broadness (`secret("sk-"+x+"-"+y)` plus `Str("risk-assessment")`
/// would refuse again), or a new ordered-coverage rule, which is out of
/// scope for this round (record section 20). The permuted reassembly
/// (`"bcda"`) is the same class of residual: no substring rule can catch
/// it. Do not "fix" this test by refusing the encode.
#[test]
fn skeleton_split_across_labels_is_a_documented_residual() {
    let module = interp_module(&["a", "b", "c", "d"], "world", &["ad", "bc"]);
    let result = encode(&module);
    assert!(
        result.is_ok(),
        "F-A/F-B residual: a skeleton split across labels below the per-image floor must still encode: {:?}",
        result.err()
    );
    let image = result.expect("residual encode succeeded above");
    assert!(
        image.windows(2).any(|window| window == b"ad")
            && image.windows(2).any(|window| window == b"bc"),
        "F-A/F-B residual: the raw image must still carry both labels (that is the residual being pinned)"
    );
    let decoded = decode(&image).expect("decode the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode"),
        image,
        "encode(decode(image)) must equal image"
    );
}
