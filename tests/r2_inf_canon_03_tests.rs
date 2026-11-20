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
//! dropped secret cannot affect the encode; (b) the veto applies only to
//! fragments of at least 4 bytes (`MIN_FRAGMENT_LEN` in
//! `contains_fragment`) on surfaces the encoder never redacts (labels
//! and other structural text). The floor is on the check, not on the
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
//! inside the marker -- and `decode` refuses the image as not canonical
//! (see `f2-r2infcanon03-t1-probe.log`: the re-encode of the T1 image
//! fails with exactly that error). The veto for prose therefore carries
//! no length floor (`contains_fragment_any`); the floor's scope is
//! structural text only, where the fixed point holds (an exact match
//! against a stored secret is still refused by the whole-secret heap
//! check on the first encode -- see
//! `label_equal_to_a_one_byte_fragment_is_refused_as_a_whole_secret`).
//!
//! Adapted from the round-2 probe
//! `probes/inf-canonical/round2_inf_canonical.rs`
//! (`p4a_unreachable_interpolated_secret_fragment_vetoes_encode` and
//! `p4b_one_byte_fragment_vetoes_encode` -- builders, setup assertions
//! and assertion messages kept); the probe file's other tests belong to
//! other findings (R2-INF-CANON-01/02/04, CONF-1) and are NOT included
//! here. The remaining tests pin the fix's scope: the 3-byte/4-byte
//! floor boundary on labels, the still-vetoing stored fragment, the
//! unfloored veto on annotation/provenance/deprecation prose, the floor
//! holding the fixed point on labels, the untouched INF-04
//! unreachable-node gate, and the below-floor fragment still redacting
//! in exports.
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
    decode, encode, encode_with, interop, AnnotationKind, EncodeOpts, InfinityModule, Inode,
    InterpPart, Provenance, SchemaFieldSpec, TypeSpec,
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
