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
    content_hash, decode, decode_with, encode, encode_with, hash_image, interop, validate,
    validate_canonical, AnnotationKind, Constraint, DecodeOpts, EncodeOpts, InfinityModule, Inode,
    Limits, NodeId, PatchOp, SchemaFieldSpec, SecretBytes, Section, TypeSpec, UnitTag, Validated,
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

/// R2-INF-CANON-02 rework 2 F1/F2: a pre-fix (<= 2.4.1) image whose public
/// string heap holds an entry equal to a secret-table entry.
///
/// Built by encoding a module whose field name and secret differ, then
/// patching the secret bytes in the secrets section to equal the field
/// name and re-hashing: exactly the shape the <= 2.4.1 encoder produced
/// (a field named after the secret was legal then), now non-canonical
/// under 1.2. Returns the legacy image and the label text (16 `B`s) that
/// now equals the secret.
fn legacy_image_with_secret_label() -> (Vec<u8>, String) {
    let label = "B".repeat(16);
    let secret = "A".repeat(16);
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret.as_str())));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![(label.clone(), one), ("s".to_string(), pw)],
    });
    module.set_root(Some(root));
    let mut image = encode(&module).expect("encode pre-patch module");
    // The secret bytes occur exactly once (the secrets section): the
    // strings section holds the label (`B`s) and `s`, never the secret.
    let positions: Vec<usize> = image
        .windows(secret.len())
        .enumerate()
        .filter(|(_, window)| *window == secret.as_bytes())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "the pre-patch secret must occur exactly once (the secrets section), found at {positions:?}"
    );
    image[positions[0]..positions[0] + secret.len()].copy_from_slice(label.as_bytes());
    let hash = hash_image(&image).expect("re-hash patched image");
    image[16..48].copy_from_slice(&hash);
    // Setup proof: the label now occurs twice (strings + secrets sections).
    let label_positions = image
        .windows(label.len())
        .filter(|window| *window == label.as_bytes())
        .count();
    assert_eq!(
        label_positions, 2,
        "the patched label must occur twice (strings + secrets sections)"
    );
    (image, label)
}

/// R2-INF-CANON-02 rework 2 F1: a pre-fix image whose heap holds an entry
/// equal to a secret-table entry is non-canonical under 1.2 -- every
/// default entry point refuses it -- but it is recoverable: lenient decode
/// then `redact_module` re-encodes to a canonical image. NON-BUMP
/// decision: the dialect does not move for this rule; a 1.2 image of this
/// shape is non-canonical and recovery is `redact_image`, not re-encode
/// (layout.md §1.2, sixth no-migration class).
#[test]
fn pre_fix_image_with_a_secret_label_is_recoverable_but_not_canonical() {
    let (legacy, label) = legacy_image_with_secret_label();
    let error = validate(&legacy).expect_err("validate must refuse the legacy image");
    assert_eq!(error.code(), "infinity/not-canonical", "{error}");
    let error = validate_canonical(&legacy, Limits::default())
        .expect_err("validate_canonical must refuse the legacy image");
    assert_eq!(error.code(), "infinity/not-canonical", "{error}");
    let error = decode(&legacy).expect_err("decode must refuse the legacy image");
    assert_eq!(error.code(), "infinity/not-canonical", "{error}");
    let error = content_hash(&legacy).expect_err("content_hash must refuse the legacy image");
    assert_eq!(error.code(), "infinity/not-canonical", "{error}");
    // The lenient decode still verifies the hash, so a corrupt image is
    // not laundered into a recovery: only the canonical proof is off.
    let lenient = decode_with(
        &legacy,
        DecodeOpts {
            verify_canonical: false,
            ..Default::default()
        },
    )
    .expect("lenient decode of a hash-correct legacy image");
    let redacted = interop::redact_module(&lenient).expect("redact the lenient module");
    let image = encode(&redacted).expect("re-encode the redacted module");
    validate_canonical(&image, Limits::default()).expect("recovered image is canonical");

    assert!(
        !strings_section_contains(&image, label.as_bytes()),
        "the recovered image must carry no copy of the secret in its public string heap"
    );
    println!("F1: legacy image refused by all four default entry points, recovered via lenient decode + redact_module");
}

/// Table field names of a decoded module, in node order.
fn table_field_names(module: &InfinityModule) -> Vec<String> {
    let mut names = Vec::new();
    for index in 0..module.node_count() {
        if let Some(Inode::Table { fields }) = module.get(NodeId(index as u32)) {
            names.extend(fields.iter().map(|(name, _)| name.clone()));
        }
    }
    names
}

/// R2-INF-CANON-02 rework 3 F5: a pre-fix (<= 2.4.1) image whose public
/// string heap holds an entry equal to a secret-table entry AND a literal
/// `***SECRET***` field name -- so both names redact to the one key.
/// Built like `legacy_image_with_secret_label`, with the extra literal
/// marker field.
fn legacy_image_with_redaction_collision() -> (Vec<u8>, String) {
    let label = "B".repeat(16);
    let secret = "A".repeat(16);
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret.as_str())));
    let one = module.push(Inode::Int(1));
    let two = module.push(Inode::Int(2));
    let root = module.push(Inode::Table {
        fields: vec![
            (label.clone(), one),
            (interop::SECRET_MARKER.to_string(), two),
            ("s".to_string(), pw),
        ],
    });
    module.set_root(Some(root));
    let mut image = encode(&module).expect("encode pre-patch module");
    let positions: Vec<usize> = image
        .windows(secret.len())
        .enumerate()
        .filter(|(_, window)| *window == secret.as_bytes())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "the pre-patch secret must occur exactly once (the secrets section), found at {positions:?}"
    );
    image[positions[0]..positions[0] + secret.len()].copy_from_slice(label.as_bytes());
    let hash = hash_image(&image).expect("re-hash patched image");
    image[16..48].copy_from_slice(&hash);
    (image, label)
}

/// R2-INF-CANON-02 rework 3 F5: the collision shape recovers -- the
/// secret-equal label and the literal marker label disambiguate
/// deterministically (`***SECRET***` then `***SECRET***~2`) instead of
/// refusing with `infinity/encode`, and the recovery is a fixed point.
#[test]
fn pre_fix_image_with_a_redaction_collision_recovers_with_disambiguation() {
    let (legacy, label) = legacy_image_with_redaction_collision();
    let redacted = interop::redact_image(&legacy).expect("redact recovers the collision");
    validate_canonical(&redacted, Limits::default()).expect("recovered image is canonical");
    let decoded = decode(&redacted).expect("decode");
    let names = table_field_names(&decoded);
    assert!(
        names.iter().any(|name| name == interop::SECRET_MARKER),
        "the first redacted name keeps the marker, got {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|name| name == &format!("{}~2", interop::SECRET_MARKER)),
        "the second redacted name gains the ~2 suffix, got {names:?}"
    );
    assert!(
        names.iter().all(|name| !name.contains(&label)),
        "the secret label must not survive the redaction, got {names:?}"
    );
    assert_eq!(
        interop::redact_image(&redacted).expect("redact"),
        redacted,
        "the recovery is a fixed point"
    );
    // `canonical_redacted` recovers the same shape (same disambiguation).
    // Its image still carries the secret node (non-destructive), so it
    // differs from the fully redacted image -- compare the field names,
    // not the bytes.
    let lenient = decode_with(
        &legacy,
        DecodeOpts {
            verify_canonical: false,
            ..Default::default()
        },
    )
    .expect("lenient decode of the collision image");
    let canon = interop::canonical_redacted(&lenient).expect("canonical_redacted recovers");
    assert_eq!(
        table_field_names(&canon),
        table_field_names(&decoded),
        "both recoveries must disambiguate the same way"
    );
}

/// R2-INF-CANON-02 rework 3 F1: a pre-fix (<= 2.4.1) image whose public
/// string heap holds an entry equal to a secret-table entry, combined
/// with a `SecretRef` whose locator is reachable only through the ref.
/// Built like `legacy_image_with_secret_label`, with the extra ref.
fn legacy_image_with_secret_label_and_secret_ref() -> (Vec<u8>, String) {
    let label = "B".repeat(16);
    let secret = "A".repeat(16);
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret.as_str())));
    let literal = module.push(Inode::Str("locator-literal-42".to_string()));
    let secret_ref = module.push(Inode::SecretRef { locator: literal });
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![
            (label.clone(), one),
            ("s".to_string(), pw),
            ("r".to_string(), secret_ref),
        ],
    });
    module.set_root(Some(root));
    let mut image = encode(&module).expect("encode pre-patch module");
    let positions: Vec<usize> = image
        .windows(secret.len())
        .enumerate()
        .filter(|(_, window)| *window == secret.as_bytes())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "the pre-patch secret must occur exactly once (the secrets section), found at {positions:?}"
    );
    image[positions[0]..positions[0] + secret.len()].copy_from_slice(label.as_bytes());
    let hash = hash_image(&image).expect("re-hash patched image");
    image[16..48].copy_from_slice(&hash);
    (image, label)
}

/// R2-INF-CANON-02 rework 3 F1: the legacy combination recovers -- the
/// secret label is redacted AND the `SecretRef` locator subtree is
/// pruned, so neither the label nor the locator literal survives.
#[test]
fn pre_fix_image_with_a_secret_label_and_a_secret_ref_recovers() {
    let (legacy, label) = legacy_image_with_secret_label_and_secret_ref();
    let redacted = interop::redact_image(&legacy).expect("redact recovers the legacy ref image");
    validate_canonical(&redacted, Limits::default()).expect("recovered image is canonical");
    let decoded = decode(&redacted).expect("decode");
    let names = table_field_names(&decoded);
    assert!(
        names.iter().all(|name| !name.contains(&label)),
        "the secret label must not survive the redaction, got {names:?}"
    );
    let mut locator_survives = false;
    for index in 0..decoded.node_count() {
        if let Some(Inode::Str(text)) = decoded.get(NodeId(index as u32)) {
            if text.contains("locator-literal-42") {
                locator_survives = true;
            }
        }
    }
    assert!(
        !locator_survives,
        "the locator literal must not survive the redaction"
    );
    assert_eq!(
        interop::redact_image(&redacted).expect("redact"),
        redacted,
        "the recovery is a fixed point"
    );
}

/// R2-INF-CANON-02 rework 2 F2: `redact_image` recovers a hash-correct
/// legacy image -- it decodes leniently, so the canonical proof cannot
/// refuse the image before the redaction that fixes it runs -- and the
/// result is canonical and carries no copy of the secret in its public
/// string heap.
#[test]
fn redact_image_recovers_a_hash_correct_legacy_image() {
    let (legacy, label) = legacy_image_with_secret_label();
    let recovered =
        interop::redact_image(&legacy).expect("redact_image must recover a legacy image");
    validate_canonical(&recovered, Limits::default()).expect("recovered image is canonical");
    assert!(
        !strings_section_contains(&recovered, label.as_bytes()),
        "the recovered image must carry no copy of the secret in its public string heap"
    );
    // Fixed point: redacting the recovered image changes nothing.
    assert_eq!(
        interop::redact_image(&recovered).expect("re-redact"),
        recovered,
        "redact_image must be a fixed point on the recovered image"
    );
    println!("F2: redact_image recovered the legacy image to a canonical image with no secret copy in the strings section");
}

/// R2-INF-CANON-02 rework 2 F3(a): an orphaned secret dropped by
/// `drop_unreachable` must not veto the encode -- stream deltas and merge
/// leave the replaced subtree in the arena and re-encode with
/// `drop_unreachable: true`, and the produced image contains no secret.
#[test]
fn orphaned_secret_with_an_equal_label_encodes_when_dropped() {
    let secret = "orphan-secret-xyz";
    let mut module = InfinityModule::new();
    let _orphan = module.push(Inode::Secret(SecretBytes::from(secret)));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![(secret.to_string(), one)],
    });
    module.set_root(Some(root));
    let image = encode_with(
        &module,
        EncodeOpts {
            drop_unreachable: true,
            ..Default::default()
        },
    )
    .expect("an orphaned secret dropped from the image must not veto the encode");
    validate_canonical(&image, Limits::default()).expect("canonical");
    let decoded = decode(&image).expect("decode");
    assert!(
        !decoded.has_secret(),
        "the produced image must contain no secret (the orphan was dropped)"
    );
    // Control: the same label with the secret reachable still refuses.
    let mut control = InfinityModule::new();
    let pw = control.push(Inode::Secret(SecretBytes::from(secret)));
    let one = control.push(Inode::Int(1));
    let table = control.push(Inode::Table {
        fields: vec![(secret.to_string(), one)],
    });
    let root = control.push(Inode::Array {
        elements: vec![table, pw],
    });
    control.set_root(Some(root));
    assert_secret_label_refused(&control, secret, "reachable-secret control");
    println!("F3(a): orphaned secret encodes when dropped; reachable secret still refused");
}

/// R2-INF-CANON-02 rework 2 F3(b): a literal shared between the module
/// root and a `SecretRef` locator is deliberately NOT promoted (the root
/// publishes it), so the encode must succeed -- the module encoded
/// pre-commit -- and the projection still redacts the published copy to
/// the marker.
#[test]
fn root_published_locator_literal_encodes_and_projects_to_the_marker() {
    let shared = "shared-secret-abcdef";
    let mut module = InfinityModule::new();
    let literal = module.push(Inode::Str(shared.to_string()));
    let secret_ref = module.push(Inode::SecretRef { locator: literal });
    let root = module.push(Inode::Table {
        fields: vec![("copy".to_string(), literal), ("s".to_string(), secret_ref)],
    });
    module.set_root(Some(root));
    let image = assert_fixed_point(&module, "root-published locator literal");
    // The image carries the locator text in the public heap (the root
    // publishes it) -- that is the documented shape, not a leak of a
    // stored secret: no `Secret` node is stored for it.
    let decoded = decode(&image).expect("decode");
    let stored_secret = (0..decoded.node_count())
        .any(|index| matches!(decoded.get(NodeId(index as u32)), Some(Inode::Secret(_))));
    assert!(
        !stored_secret,
        "no Secret node is stored for a root-published locator literal"
    );
    // The projection redacts the published copy to the marker.
    let proto = active_infinity::to_protobuf(&module).expect("protobuf projection");
    let proto_text = String::from_utf8_lossy(&proto);
    assert!(
        !proto_text.contains(shared),
        "the protobuf projection must not carry the shared literal"
    );
    assert!(
        proto_text.contains("***SECRET***"),
        "the protobuf projection must carry the marker for the shared literal"
    );
    #[cfg(feature = "json")]
    {
        let json = interop::to_redacted_json(&module).expect("json projection");
        let value: serde_json::Value =
            serde_json::from_str(&json).expect("the json projection parses");
        assert_eq!(
            value["value"]["copy"],
            serde_json::Value::String("***SECRET***".to_string()),
            "the projected `copy` value must be the marker, got {json}"
        );
        assert!(
            !json.contains(shared),
            "the json projection must not carry the shared literal"
        );
    }
    println!("F3(b): root-published locator literal encodes and projects to the marker");
}

/// R2-INF-CANON-02 rework 3 F7: a non-UTF-8 secret must not veto a label
/// that merely contains its lossy rendering. The secret's bytes can
/// never equal a `String` label, so the encode must succeed -- the old
/// lossy `String` copy rendered the secret as U+FFFD and refused the
/// module outright. The secret is a single invalid byte on purpose: its
/// lossy rendering is exactly one U+FFFD, so it is the shape the old
/// code refused (a longer invalid secret renders as several U+FFFDs and
/// never equalled the label even before the fix).
#[test]
fn non_utf8_secret_does_not_veto_a_replacement_character_label() {
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::new(vec![0xFF])));
    let one = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("\u{FFFD}".to_string(), one), ("pw".to_string(), pw)],
    });
    module.set_root(Some(root));
    let image = assert_fixed_point(&module, "non-UTF-8 secret with U+FFFD label");
    // The label really is stored, not silently dropped.
    let decoded = decode(&image).expect("decode");
    assert!(
        table_field_names(&decoded)
            .iter()
            .any(|name| name == "\u{FFFD}"),
        "the U+FFFD label must survive the encode"
    );
    // Control: a UTF-8 secret equal to the label is still refused.
    let mut control = InfinityModule::new();
    let pw2 = control.push(Inode::Secret(SecretBytes::from("\u{FFFD}")));
    let one2 = control.push(Inode::Int(1));
    let root2 = control.push(Inode::Table {
        fields: vec![("\u{FFFD}".to_string(), one2), ("pw".to_string(), pw2)],
    });
    control.set_root(Some(root2));
    assert_secret_label_refused(&control, "\u{FFFD}", "U+FFFD secret as label control");
}
