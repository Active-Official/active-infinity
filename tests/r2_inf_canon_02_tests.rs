//! R2-INF-CANON-02 regression tests: a whole secret used as a structural
//! label is stored verbatim in the public string heap.
//!
//! `docs/spec/security.md` I-3: secrets never appear in Debug, Display,
//! JSON, Protobuf, diagnostics, logs, errors, annotations, provenance or
//! wire tags; section 4: the format guarantees no *code path* emits secret
//! material. But `prepare()` redacted whole secrets only out of annotation
//! prose, provenance and `SchemaField.deprecated`, refused them only in
//! binary surfaces (extension/blob payloads, 32-byte hashes) and refused
//! only interpolated *fragments* in labels -- so a whole secret used as a
//! Table/SchemaTable field name, a binding name, an Env name, a
//! `UnitTag::Named` name, a Blob media type, a Patch path, a
//! `Constraint::Pattern`/`Custom` string or a `TypeSpec::Enum` member was
//! interned into the public string heap verbatim, readable through
//! `InfinityView::string()` / `fields()` / `bindings()` with no redaction.
//!
//! The fix (R2-INF-CANON-02): in `prepare()`, after the string heap is
//! collected and before it is written, every collected heap string is
//! checked against the whole-secret set (`storage_secret_texts`) and the
//! encode is refused with `infinity/encode` when one matches. Refusal,
//! not redaction: labels are structural identifiers, so redacting one
//! would change the module's meaning.
//!
//! Adapted from the round-2 probe
//! `probes/inf-canonical/round2_inf_canonical.rs`
//! (`p2_whole_secret_as_table_field_name_lands_in_the_string_heap` and
//! `p2b_whole_secret_as_binding_name_and_env_name` -- builders, setup
//! assertions and assertion messages kept); the probe file's other tests
//! belong to other findings (R2-INF-CANON-01/03/04, CONF-1) and are NOT
//! included here. The remaining tests cover the other label surfaces the
//! finding names, plus the controls that pin the fix's scope.
//!
//! Scope note (deliberate, see the fix record section 14): the check is
//! whole-secret EQUALITY against the collected heap strings, exactly the
//! audit's recommended fix. A label that merely CONTAINS a secret as a
//! substring still encodes (see
//! `control_label_containing_a_secret_as_a_substring_encodes`): substring
//! refusal for whole secrets would reintroduce the R2-INF-CANON-03
//! over-broadness class (a 1-byte whole secret would veto every label
//! containing that byte). Interpolated-secret substrings stay covered by
//! the fragment refusal.

use active_infinity::{
    decode, encode, validate_canonical, AnnotationKind, Constraint, DecodeOpts, InfinityModule,
    Inode, Limits, PatchOp, SchemaFieldSpec, SecretBytes, Section, TypeSpec, UnitTag, Validated,
};

/// The secret heap holds the secret by design; the question is whether the
/// PUBLIC string heap also holds it. Slice the strings section out of the
/// validated image and search it. (Verbatim from the round-2 probe.)
fn strings_section_contains(image: &[u8], needle: &[u8]) -> bool {
    let validated = Validated::new(image, DecodeOpts::default()).expect("validate image");
    let strings = validated.section(Section::Strings);
    strings.windows(needle.len()).any(|window| window == needle)
}

/// Assert the encode is refused with `infinity/encode` (the fix). The
/// refusal message must name the secret surface and must never echo the
/// secret or the label bytes.
fn assert_secret_label_refused(module: &InfinityModule, secret: &str, what: &str) {
    match encode(module) {
        Err(error) => {
            assert_eq!(
                error.code(),
                "infinity/encode",
                "{what}: refusal must be infinity/encode, got {error}"
            );
            assert!(
                error.to_string().contains("secret"),
                "{what}: refusal must name the secret surface, got {error}"
            );
            println!("{what}: refused with infinity/encode: {error}");
        }
        Ok(image) => {
            // Pre-fix this arm runs: record whether the secret actually
            // reached the public heap before failing.
            let leaked = strings_section_contains(&image, secret.as_bytes());
            println!("{what}: ENCODED (pre-fix); secret in strings section: {leaked}");
            panic!(
                "{what}: encode must refuse a whole secret used as a structural label (R2-INF-CANON-02)"
            );
        }
    }
}

/// Assert a module encodes, validates canonical, decodes, and re-encodes
/// to identical bytes (the canonical fixed point) -- same shape as
/// `assert_fixed_point` in `tests/r2_inf_canon_01_tests.rs`.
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

/// R2-INF-CANON-02: a whole secret used as a Table field name is present
/// verbatim in the public strings section; the same secret in annotation
/// prose is redacted (control).
#[test]
fn p2_whole_secret_as_table_field_name_lands_in_the_string_heap() {
    let secret = "s3cr3t-value-12345";
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("pw".to_string(), pw),
            (secret.to_string(), one), // field name IS the secret
        ],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "p2 field-name case");
    // Control: the same secret in annotation prose IS redacted.
    let mut control = InfinityModule::new();
    let pw2 = control.push(Inode::Secret(SecretBytes::from(secret)));
    let root2 = control.push(Inode::Table {
        fields: vec![("pw".to_string(), pw2)],
    });
    control.set_root(Some(root2));
    control.annotate(
        root2,
        AnnotationKind::Intent(format!("the password is {secret} here")),
    );
    let control_image = encode(&control).expect("encode control");
    println!(
        "p2 control (annotation prose): secret in strings section: {}",
        strings_section_contains(&control_image, secret.as_bytes())
    );
    assert!(
        !strings_section_contains(&control_image, secret.as_bytes()),
        "p2 control: the secret in annotation prose must be redacted out of the strings section"
    );
}

/// R2-INF-CANON-02: the same for a binding name and an Env name.
#[test]
fn p2b_whole_secret_as_binding_name_and_env_name() {
    let secret = "s3cr3t-value-67890";
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let value = module.push(Inode::Int(7));
    let root = module.push(Inode::Table {
        fields: vec![("pw".to_string(), pw), ("v".to_string(), value)],
    });
    module.set_root(Some(root));
    module.bind(secret.to_string(), value); // binding name IS the secret
    let env = module.push(Inode::Env {
        name: secret.to_string(), // env name IS the secret
        default: None,
    });
    let root2 = module.push(Inode::Array {
        elements: vec![root, env],
    });
    module.set_root(Some(root2));
    assert_secret_label_refused(&module, secret, "p2b binding/env-name case");
}

/// R2-INF-CANON-02: a whole secret used as a SchemaTable field name.
#[test]
fn secret_as_schema_table_field_name_is_refused() {
    let secret = "s3cr3t-value-schema-01";
    let mut module = InfinityModule::new();
    let field = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Int)));
    let table = module.push(Inode::SchemaTable {
        fields: vec![(secret.to_string(), field)], // field name IS the secret
        closed: true,
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![table, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "schema-table field-name case");
}

/// R2-INF-CANON-02: a whole secret used as a `UnitTag::Named` name.
#[test]
fn secret_as_named_unit_name_is_refused() {
    let secret = "s3cr3t-value-unit-01";
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(1));
    let quantity = module.push(Inode::Quantity {
        value,
        unit: UnitTag::Named(secret.to_string()), // unit name IS the secret
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![quantity, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "named-unit case");
}

/// R2-INF-CANON-02: a whole secret used as a Blob media type.
/// Detached blob (no payload), so no payload hash is verified on the way
/// to the label check.
#[test]
fn secret_as_blob_media_type_is_refused() {
    let secret = "s3cr3t-value-blob-01";
    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash: [0u8; 32],
        size: 0,
        tainted: false,
        media_type: secret.to_string(), // media type IS the secret
        payload: None,
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![blob, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "blob media-type case");
}

/// R2-INF-CANON-02: a whole secret used as a Patch path.
#[test]
fn secret_as_patch_path_is_refused() {
    let secret = "s3cr3t-value-patch-01";
    let mut module = InfinityModule::new();
    let one = module.push(Inode::Int(1));
    let patch = module.push(Inode::Patch(PatchOp::Set {
        path: secret.to_string(), // path IS the secret
        value: one,
    }));
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![patch, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "patch-path case");
}

/// R2-INF-CANON-02: a whole secret used as a `Constraint::Pattern` string.
#[test]
fn secret_as_constraint_pattern_is_refused() {
    let secret = "s3cr3t-value-pattern-01";
    let mut module = InfinityModule::new();
    let one = module.push(Inode::Int(1));
    let constrained = module.push(Inode::Constrained {
        target: one,
        constraint: Constraint::Pattern(secret.to_string()), // pattern IS the secret
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![constrained, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "constraint-pattern case");
}

/// R2-INF-CANON-02: a whole secret used as a `Constraint::Custom` string.
#[test]
fn secret_as_constraint_custom_is_refused() {
    let secret = "s3cr3t-value-custom-01";
    let mut module = InfinityModule::new();
    let one = module.push(Inode::Int(1));
    let constrained = module.push(Inode::Constrained {
        target: one,
        constraint: Constraint::Custom(secret.to_string()), // custom IS the secret
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![constrained, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "constraint-custom case");
}

/// R2-INF-CANON-02: a whole secret used as a `Constraint::Enum` member.
#[test]
fn secret_as_constraint_enum_member_is_refused() {
    let secret = "s3cr3t-value-cenum-01";
    let mut module = InfinityModule::new();
    let one = module.push(Inode::Int(1));
    let constrained = module.push(Inode::Constrained {
        target: one,
        constraint: Constraint::Enum(vec![secret.to_string(), "other".to_string()]),
    });
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![constrained, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "constraint-enum-member case");
}

/// R2-INF-CANON-02: a whole secret used as a `TypeSpec::Enum` member.
#[test]
fn secret_as_type_enum_member_is_refused() {
    let secret = "s3cr3t-value-enum-01";
    let mut module = InfinityModule::new();
    let field = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Enum(
        vec![secret.to_string(), "other".to_string()],
    ))));
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![field, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "type-enum-member case");
}

/// R2-INF-CANON-02: a whole secret used as an `Ident` name. `Ident` is
/// not in the finding's enumerated list, but `Inode::strings` interns it
/// into the public heap and the codebase's own Debug redaction
/// (`redact_inode`) redacts it, so the heap-level check covers it.
#[test]
fn secret_as_ident_is_refused() {
    let secret = "s3cr3t-value-ident-01";
    let mut module = InfinityModule::new();
    let ident = module.push(Inode::Ident(secret.to_string()));
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![ident, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "ident case");
}

/// R2-INF-CANON-02: a whole secret used as a plain `Str` value. Beyond
/// the finding's enumerated label list, but the same mechanism: the heap
/// check runs on the exact set of strings that land in the heap, and
/// `Inode::strings` interns `Str` values; `redact_inode` redacts them too.
#[test]
fn secret_as_plain_string_value_is_refused() {
    let secret = "s3cr3t-value-str-01";
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(secret.to_string()));
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Array {
        elements: vec![text, pw],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(&module, secret, "plain-string-value case");
}

/// R2-INF-CANON-02: a `SecretRef` locator literal used as a field name.
/// Locator material is secret material (`storage_secret_texts` includes
/// every `Str`/`Ident` a `SecretRef` locator reaches, and promotion moves
/// it to the secret heap), so a field named after it would publish those
/// bytes in the public heap. No interpolated fragment is involved here,
/// so only the new whole-secret label check can refuse this module.
#[test]
fn secret_ref_locator_literal_as_field_name_is_refused() {
    let locator = "locator-secret-13579";
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str(locator.to_string()));
    let secret_ref = module.push(Inode::SecretRef { locator: name });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("tok".to_string(), secret_ref),
            (locator.to_string(), one), // field name IS the locator literal
        ],
    });
    module.set_root(Some(root));
    assert_secret_label_refused(
        &module,
        locator,
        "secret-ref locator-literal field-name case",
    );
}

/// Control: ordinary labels that are NOT secrets still encode, and the
/// fixed point holds. Guards against over-refusal.
#[test]
fn ordinary_labels_still_encode() {
    let secret = "s3cr3t-value-99999";
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            ("pw".to_string(), pw),
            ("password".to_string(), one),
            ("token".to_string(), one),
            ("api_key".to_string(), one),
        ],
    });
    module.set_root(Some(root));
    module.bind("session".to_string(), one);
    let image = assert_fixed_point(&module, "ordinary-labels control");
    assert!(
        !strings_section_contains(&image, secret.as_bytes()),
        "ordinary-labels control: the secret must not be in the strings section"
    );
    println!("ordinary-labels control: encoded, fixed point holds");
}

/// Control: a label that merely CONTAINS a whole secret as a substring
/// still encodes. Deliberate scope boundary (see the file header): the
/// fix refuses a label that IS a whole secret, not one that contains one.
/// Substring refusal for whole secrets would reintroduce the
/// R2-INF-CANON-03 over-broadness class (a 1-byte whole secret would veto
/// every label containing that byte). The setup assertion proves the
/// substring really is present, so the control is not vacuous.
#[test]
fn control_label_containing_a_secret_as_a_substring_encodes() {
    let secret = "s3cr3t-value-12345";
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("pw".to_string(), pw), (format!("x-{secret}-y"), one)],
    });
    module.set_root(Some(root));
    let image = assert_fixed_point(&module, "substring-label control");
    assert!(
        strings_section_contains(&image, secret.as_bytes()),
        "substring-label control setup: the secret substring must actually be present, or the control proves nothing"
    );
    println!("substring-label control: encoded (equality-only scope)");
}

/// Control: an empty secret must not veto the encode. Without the
/// empty-secret skip, every empty heap string (here the empty annotation
/// prose) would equal the empty secret and refuse the module.
#[test]
fn control_empty_secret_does_not_veto_ordinary_labels() {
    let mut module = InfinityModule::new();
    let empty = module.push(Inode::Secret(SecretBytes::from("")));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("pw".to_string(), empty), ("n".to_string(), one)],
    });
    module.set_root(Some(root));
    module.annotate(root, AnnotationKind::Intent(String::new()));
    assert_fixed_point(&module, "empty-secret control");
    println!("empty-secret control: encoded");
}
