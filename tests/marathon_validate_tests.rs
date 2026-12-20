//! Marathon section I-02 regressions: layout validation of untrusted bytes.
//!
//! Findings from `docs/hardening/COPILOT-MARATHON.md`; each test failed against
//! the code as it stood before the fix.

use active_infinity::layout::{Header, Limits, Section};
use active_infinity::{
    encode, encode_with_limits, validate, validate_with, DecodeOpts, InfinityModule, Inode,
};

fn image() -> Vec<u8> {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("gateway".to_string()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![("name".to_string(), name), ("port".to_string(), port)],
    });
    module.set_root(Some(root));
    module.bind("gateway", root);
    encode(&module).expect("encode")
}

fn span_offset(section: Section) -> usize {
    64 + section as usize * 8
}

#[test]
fn a_count_bomb_in_a_variable_section_is_a_count_error() {
    // A count that fits the configured ceiling but cannot be satisfied by the
    // buffer is a count fault (`infinity/count`), not a truncation: agents branch
    // on the code, and the same fault used to be reported as `truncated` for
    // strings, blobs, secrets and extensions because the table read failed first.
    let cases = [
        (Section::Strings, 1_000_000u32),
        (Section::Blobs, 100_000),
        (Section::Secrets, 100_000),
        (Section::Extensions, 60_000),
    ];
    for (section, count) in cases {
        let mut bytes = image();
        let base = span_offset(section) + 4;
        bytes[base..base + 4].copy_from_slice(&count.to_le_bytes());
        let error = validate(&bytes).expect_err("a count bomb is refused");
        assert_eq!(
            error.code(),
            "infinity/count",
            "{section:?} count {count}: {error:?}"
        );
    }
}

#[test]
fn the_header_total_size_is_bounded() {
    // `total_size` is a header field: it can never be smaller than the header and
    // every section starts 8-aligned. The failure is an offset fault at parse
    // time, not `trailing-bytes` after a full layout walk.
    for bad in [0u64, 1, 100, 225] {
        let mut bytes = image();
        bytes[56..64].copy_from_slice(&bad.to_le_bytes());
        let error = Header::parse(&bytes).expect_err("an impossible total size is refused");
        assert_eq!(error.code(), "infinity/offset", "{bad}: {error:?}");
        assert!(format!("{error}").contains("total-size"), "{error}");
    }
    // A well-formed size still parses.
    Header::parse(&image()).expect("the fixture parses");
}

#[test]
fn a_section_offset_past_the_buffer_is_refused_before_any_read() {
    let mut bytes = image();
    let base = span_offset(Section::Nodes);
    bytes[base..base + 4].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    let error = validate(&bytes).expect_err("an offset past the buffer is refused");
    assert!(
        matches!(error.code(), "infinity/offset" | "infinity/count"),
        "{error:?}"
    );
}

fn schema_field(typ: active_infinity::ir::TypeSpec) -> Inode {
    Inode::SchemaField(active_infinity::ir::SchemaFieldSpec {
        typ,
        min: None,
        max: None,
        min_len: None,
        max_len: None,
        pattern: None,
        default: None,
        deprecated: None,
    })
}

fn rewrite_hash(bytes: &mut [u8]) {
    let hash = active_infinity::encode::hash_image(bytes).expect("hash");
    bytes[16..48].copy_from_slice(&hash);
}

/// A module with two sibling tables, so the fields table has two ranges.
fn two_tables() -> Vec<u8> {
    let mut module = InfinityModule::new();
    let a_name = module.push(Inode::Str("a".to_string()));
    let a_value = module.push(Inode::Int(1));
    let first = module.push(Inode::Table {
        fields: vec![("x".to_string(), a_name), ("y".to_string(), a_value)],
    });
    let b_name = module.push(Inode::Str("b".to_string()));
    let b_value = module.push(Inode::Int(2));
    let second = module.push(Inode::Table {
        fields: vec![("x".to_string(), b_name), ("y".to_string(), b_value)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("first".to_string(), first), ("second".to_string(), second)],
    });
    module.set_root(Some(root));
    encode(&module).expect("encode")
}

fn node_offset(bytes: &[u8], index: usize) -> usize {
    Header::parse(bytes)
        .expect("header")
        .span(Section::Nodes)
        .offset as usize
        + index * active_infinity::layout::NODE_RECORD_SIZE
}

#[test]
fn a_non_zero_node_reserved_byte_is_refused() {
    // Bytes 2..4 of every 32-byte node record are reserved and must be zero.
    // They are hashed, so flipping one breaks the content hash; the hash is
    // recomputed here so the refusal under test comes from `node()` itself,
    // which rejects a non-zero reserved byte outright.
    for index in 0..3 {
        let mut bytes = image();
        let at = node_offset(&bytes, index);
        bytes[at + 2] = 0xFF;
        rewrite_hash(&mut bytes);
        let error = validate(&bytes).expect_err("reserved byte is refused");
        assert_eq!(error.code(), "infinity/node", "node {index}: {error:?}");
    }
}

#[test]
fn a_table_field_range_out_of_order_is_refused() {
    // The fields table is packed in node order: the first table claims [0,2) and
    // the second [2,4). Swapping the two starts keeps both ranges in bounds but
    // breaks the packing, which is how unused or overlapping entries hide.
    let mut bytes = two_tables();
    let nodes = Header::parse(&bytes).expect("header").span(Section::Nodes);
    let mut tables = Vec::new();
    for index in 0..nodes.count as usize {
        let at = nodes.offset as usize + index * active_infinity::layout::NODE_RECORD_SIZE;
        let kind = bytes[at];
        let len = u64::from_le_bytes(bytes[at + 16..at + 24].try_into().expect("len"));
        if kind == 8 && len == 2 {
            tables.push(at);
        }
    }
    assert!(tables.len() >= 2, "the fixture has two two-field tables");
    let first = tables[0];
    let second = tables[1];
    bytes[first + 8..first + 16].copy_from_slice(&2u64.to_le_bytes());
    bytes[second + 8..second + 16].copy_from_slice(&0u64.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a non-packed field range is refused");
    assert_eq!(error.code(), "infinity/count", "{error:?}");
}

#[test]
fn a_duplicate_constraint_bound_is_refused() {
    // `min` and `max` are separate aux tags; the same tag twice decodes to one
    // value and re-encodes to one entry, so two hashes would name one module.
    let mut module = InfinityModule::new();
    let inner = module.push(Inode::Int(5));
    let constrained = module.push(Inode::Constrained {
        target: inner,
        constraint: active_infinity::ir::Constraint::MinMax {
            min: Some(1),
            max: Some(9),
        },
    });
    module.set_root(Some(constrained));
    let mut bytes = encode(&module).expect("encode");
    let header = Header::parse(&bytes).expect("header");
    let aux = header.span(Section::Aux).offset as usize;
    // The second aux entry's tag (max = 1) becomes min (0).
    bytes[aux + 8..aux + 12].copy_from_slice(&0u32.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("duplicate constraint tags are refused");
    assert_eq!(error.code(), "infinity/node", "{error:?}");
}

#[test]
fn a_self_loop_is_a_cycle() {
    let mut bytes = two_tables();
    let edges = Header::parse(&bytes).expect("header").span(Section::Edges);
    assert!(edges.count > 0);
    let at = edges.offset as usize;
    let to = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().expect("to"));
    bytes[at..at + 4].copy_from_slice(&to.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a self-loop is a cycle");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
}

#[test]
fn a_detached_blob_size_is_held_to_the_ceiling() {
    // A blob that travels without bytes still declares its size. That claim is
    // part of the module, so it cannot exceed the blob ceiling.
    //
    // R2-INF-ENC-02: the ceiling is now held at encode too, so this image
    // is built with a raised ceiling (600 MiB declared, 1 GiB allowed) and
    // the test pins the VALIDATE-side check, exactly as before. The
    // encode-side refusal of the same shape is pinned by
    // r2_inf_enc_02_tests::r2_inf_enc02_blob_600mib_detached_refused_at_encode.
    let mut module = InfinityModule::new();
    let media = module.push(Inode::Str("application/octet-stream".to_string()));
    let blob = module.push(Inode::Blob {
        hash: [7u8; 32],
        size: 600 << 20,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    });
    let root = module.push(Inode::Table {
        fields: vec![("media".to_string(), media), ("blob".to_string(), blob)],
    });
    module.set_root(Some(root));
    let bytes = encode_with_limits(
        &module,
        Limits {
            max_blob_bytes: 1 << 30,
            ..Limits::default()
        },
    )
    .expect("encode");
    let error = validate(&bytes).expect_err("an impossible detached size is refused");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
}

#[test]
fn a_table_type_flag_must_agree_with_its_aux_entry() {
    // Code 7 (table) carries the closed flag in the type entry *and* in an aux
    // entry; the decoder reads the flag. If the two disagree, one module has two
    // byte images and a byte hides inside the content hash.
    let mut module = InfinityModule::new();
    let field = module.push(schema_field(active_infinity::ir::TypeSpec::Table {
        closed: true,
    }));
    let root = module.push(Inode::SchemaTable {
        fields: vec![("a".to_string(), field)],
        closed: false,
    });
    module.set_root(Some(root));
    let mut bytes = encode(&module).expect("encode");
    let header = Header::parse(&bytes).expect("header");
    let aux = header.span(Section::Aux).offset as usize;
    // The single aux entry is (AUX_TYPE_TABLE, 1); make it claim open.
    bytes[aux + 4..aux + 8].copy_from_slice(&0u32.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a split-brain table type is refused");
    assert_eq!(error.code(), "infinity/type", "{error:?}");
}

#[test]
fn duplicate_type_content_is_refused() {
    // Two enum types with the same members are one type after canonicalization.
    // An image that lists both validates only if the table is compared by
    // content, which is what canonicalization sorts on.
    let mut module = InfinityModule::new();
    let first = module.push(schema_field(active_infinity::ir::TypeSpec::Enum(vec![
        "a".to_string()
    ])));
    let second = module.push(schema_field(active_infinity::ir::TypeSpec::Enum(vec![
        "b".to_string()
    ])));
    let root = module.push(Inode::SchemaTable {
        fields: vec![("a".to_string(), first), ("b".to_string(), second)],
        closed: false,
    });
    module.set_root(Some(root));
    let mut bytes = encode(&module).expect("encode");
    let header = Header::parse(&bytes).expect("header");
    let aux = header.span(Section::Aux).offset as usize;
    // Make the second enum's member the same string id as the first's.
    let first_member = u32::from_le_bytes(bytes[aux + 4..aux + 8].try_into().expect("value"));
    bytes[aux + 12..aux + 16].copy_from_slice(&first_member.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("duplicate type content is refused");
    assert_eq!(error.code(), "infinity/type", "{error:?}");
}

#[test]
fn an_unreferenced_aux_entry_is_refused() {
    // A constraint carries one aux entry per bound; shrinking its range leaves the
    // other entry in the table with no reader. Canonical images have no such
    // entries (the encoder appends all of them), and the bytes are hashed.
    let mut module = InfinityModule::new();
    let inner = module.push(Inode::Int(5));
    let constrained = module.push(Inode::Constrained {
        target: inner,
        constraint: active_infinity::ir::Constraint::MinMax {
            min: Some(1),
            max: Some(9),
        },
    });
    module.set_root(Some(constrained));
    let mut bytes = encode(&module).expect("encode");
    let nodes = Header::parse(&bytes).expect("header").span(Section::Nodes);
    let mut constraint = None;
    for index in 0..nodes.count as usize {
        let at = nodes.offset as usize + index * active_infinity::layout::NODE_RECORD_SIZE;
        if bytes[at] == 17 {
            constraint = Some(at);
            break;
        }
    }
    let at = constraint.expect("the fixture has a constraint node");
    // `c` is the aux length; drop it to one entry.
    bytes[at + 24..at + 32].copy_from_slice(&1u64.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("an orphan aux entry is refused");
    assert_eq!(error.code(), "infinity/count", "{error:?}");
}

#[test]
fn more_bindings_than_nodes_is_fine_when_max_bindings_allows_it() {
    // `check_bindings` used to compare the binding count against `max_nodes`, so a
    // module with one node and two bindings was refused under a limit that only
    // bounds nodes. Each binding names a node; several may name the same one.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.bind("a", root);
    module.bind("b", root);
    let bytes = encode(&module).expect("encode");
    let opts = DecodeOpts {
        limits: Limits {
            max_nodes: 1,
            max_bindings: 1000,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    validate_with(&bytes, opts).expect("bindings are bounded by max_bindings, not max_nodes");

    // And the binding ceiling itself is enforced.
    let opts = DecodeOpts {
        limits: Limits {
            max_bindings: 1,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let error = validate_with(&bytes, opts).expect_err("two bindings exceed the cap");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(format!("{error}").contains("bindings"), "{error}");
}

#[test]
fn a_dangling_provenance_string_is_a_provenance_fault() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.set_provenance(Some(active_infinity::Provenance {
        producer: Some("marathon".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: vec![active_infinity::ProvEntry {
            key: "run".to_string(),
            value: active_infinity::ProvValue::Text("baseline".to_string()),
        }],
    }));
    let mut bytes = encode(&module).expect("encode");
    let provenance = Section::Provenance as usize;
    let offset = u32::from_le_bytes(
        bytes[64 + provenance * 8..64 + provenance * 8 + 4]
            .try_into()
            .expect("offset"),
    ) as usize;
    // Entry 0: kind at +96, key at +100, value a at +104.
    bytes[offset + 104..offset + 108].copy_from_slice(&9999u32.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a dangling provenance string is refused");
    assert_eq!(error.code(), "infinity/provenance", "{error:?}");
}

/// R2-INF-VAL-03: `decode_provenance` must not return an unredacted secret
/// from a non-canonical image on the lenient path.
///
/// A provenance entry's value is a string id, so surgery can repoint it at
/// any string in the public heap -- including a string that contains a
/// secret literal. The default path already refuses the forged image (the
/// INF-02 canonicality proof), but the lenient path used to hand the
/// carrier text back verbatim, exposing the secret through a metadata
/// accessor. The fix redacts `Validated::provenance()` against the
/// module's secrets, so the lenient path returns the `***SECRET***`
/// marker instead of the secret.
///
/// The carrier contains the secret as a substring ("xxTOPSECRET-VALUExx"):
/// a `Str` that EQUALS the whole secret no longer encodes (CANON-02
/// `reject_secrets_in_labels` refuses a whole secret stored as a public
/// string-heap entry), so the audit's whole-secret probe shape cannot be
/// used here.
#[test]
fn lenient_provenance_must_not_return_a_secret_verbatim() {
    use active_infinity::decode::{decode_provenance, decode_provenance_with};
    use active_infinity::{ProvEntry, ProvValue, Provenance, Validated};

    const SECRET: &str = "TOPSECRET-VALUE";
    const CARRIER: &str = "xxTOPSECRET-VALUExx";
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SECRET.into()));
    let carrier = module.push(Inode::Str(CARRIER.to_string()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("carrier".to_string(), carrier),
            ("secret".to_string(), secret),
        ],
    });
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some("marathon".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: vec![ProvEntry {
            key: "run".to_string(),
            value: ProvValue::Text("hello".to_string()),
        }],
    }));
    let mut bytes = encode(&module).expect("encode");
    // The unforged image is canonical: the default path reads its
    // provenance unchanged, which pins that the fix does not redact
    // honest provenance.
    let clean = decode_provenance(&bytes)
        .expect("default decode_provenance of the unforged image")
        .expect("provenance present");
    assert_eq!(clean.producer.as_deref(), Some("marathon"));
    assert_eq!(clean.entries.len(), 1);
    assert!(
        matches!(&clean.entries[0].value, ProvValue::Text(text) if text.as_str() == "hello"),
        "honest provenance must round-trip unchanged: {:?}",
        clean.entries[0].value
    );
    // The carrier's string id: scan the string heap of the unforged image.
    let validated = Validated::new(&bytes, lenient).expect("lenient validate");
    let strings = validated.span(Section::Strings).count;
    let mut carrier_id = None;
    for id in 0..strings {
        if validated.string(id).expect("string") == CARRIER {
            carrier_id = Some(id);
            break;
        }
    }
    let carrier_id = carrier_id.expect("carrier string id");
    // Surgery: entry 0's value string id lives at prov_off + 96 + 8
    // (96-byte header; kind +0, key +4, value a +8, reserved b +12).
    let prov_off = Header::parse(&bytes)
        .expect("header")
        .span(Section::Provenance)
        .offset as usize;
    bytes[prov_off + 96 + 8..prov_off + 96 + 12].copy_from_slice(&carrier_id.to_le_bytes());
    rewrite_hash(&mut bytes);
    // The default path still refuses the forged image (INF-02): pin it so
    // a future change cannot silently reopen the default path.
    let error = decode_provenance(&bytes)
        .expect_err("default decode_provenance must refuse the forged image");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    // The lenient path must not expose the secret: the entry is redacted
    // to the `***SECRET***` marker (R2-INF-VAL-03 fix).
    let forged = decode_provenance_with(&bytes, lenient)
        .expect("lenient decode_provenance of the forged image")
        .expect("provenance present");
    assert_eq!(forged.entries.len(), 1);
    let text = match &forged.entries[0].value {
        ProvValue::Text(text) => text,
        other => panic!("entry 0 must stay Text, got {other:?}"),
    };
    assert!(
        !text.contains(SECRET),
        "lenient provenance exposed the secret verbatim: {text:?}"
    );
    assert!(
        text.contains("***SECRET***"),
        "the carrier must redact to the marker, got {text:?}"
    );
}

#[test]
fn an_empty_module_with_a_dangling_root_is_refused() {
    // Zero nodes and a root word that names node 0: the image used to validate and
    // then fail in the `root()` accessor.
    let module = InfinityModule::new();
    let mut bytes = encode(&module).expect("encode");
    let bindings = Header::parse(&bytes)
        .expect("header")
        .span(Section::Bindings)
        .offset as usize;
    bytes[bindings..bindings + 4].copy_from_slice(&0u32.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a dangling root is refused");
    assert_eq!(error.code(), "infinity/node-ref", "{error:?}");
}

#[test]
fn enum_member_order_does_not_change_the_identity() {
    // An enum is a set of members. Before canonicalization sorted them, two
    // modules that differed only in member order had two byte images and two
    // content hashes.
    let build = |first: &str, second: &str| {
        let mut module = InfinityModule::new();
        let field = module.push(schema_field(active_infinity::ir::TypeSpec::Enum(vec![
            first.to_string(),
            second.to_string(),
        ])));
        let root = module.push(Inode::SchemaTable {
            fields: vec![("a".to_string(), field)],
            closed: false,
        });
        module.set_root(Some(root));
        encode(&module).expect("encode")
    };
    let forward = build("a", "b");
    let reverse = build("b", "a");
    assert_eq!(forward, reverse, "member order is not part of the identity");
    validate_with(
        &reverse,
        DecodeOpts {
            limits: Limits::default(),
            verify_hash: true,
            verify_canonical: true,
        },
    )
    .expect("the sorted form is canonical");
}

#[test]
fn the_store_refuses_a_non_canonical_image() {
    // `Store::put` promises a canonical image; a structurally valid image that
    // re-encodes differently would get a second key for one logical module.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    let canonical = encode(&module).expect("encode");
    let unmarked = active_infinity::encode::encode_with(
        &module,
        active_infinity::layout::EncodeOpts {
            mark_canonical: false,
            drop_unreachable: false,
        },
    )
    .expect("encode without the canonical flag");
    assert_ne!(canonical, unmarked);
    // The unmarked image is structurally valid (lenient check); the default
    // `validate()` now also proves canonicality (INF-02), so it refuses the
    // unmarked image with `infinity/not-canonical` before the store does.
    validate_with(
        &unmarked,
        DecodeOpts {
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("the unmarked image is structurally valid");

    let root = std::env::temp_dir().join(format!(
        "inf-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let store = active_infinity::store::Store::open(&root).expect("store");
    let error = store
        .put(&unmarked)
        .expect_err("a non-canonical image is not stored");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    store
        .put(&canonical)
        .expect("the canonical image is stored");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn provenance_cloning_is_bounded_before_it_allocates() {
    // Every entry that shares one long string would clone it once when the
    // provenance block is materialised: 64K entries over a 32 KiB value is 2 GiB
    // from a ~1 MiB image. The validator must refuse on the projection, not OOM.
    let value = "v".repeat(32 << 10);
    let entries: Vec<active_infinity::ProvEntry> = (0..400)
        .map(|index| active_infinity::ProvEntry {
            key: format!("k{index:05}"),
            value: active_infinity::ProvValue::Text(value.clone()),
        })
        .collect();
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.set_provenance(Some(active_infinity::Provenance {
        producer: Some("marathon".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    let bytes = encode(&module).expect("encode");
    // 400 entries over a 32 KiB value project to 12.8 MiB; the image itself is
    // about 35 KiB, so the bound has to be the projection — and the lever is
    // the working budget (INF-06), not the total-bytes ceiling: the image is
    // far under the default 1 GiB total, so only a 1 MiB working budget makes
    // the 12.8 MiB projection refuse. (Before INF-06 the guard used
    // `max_total_bytes`; a 1 MiB total was the lever then. The projection is
    // a validation transient, so the working budget governs it now.)
    let opts = DecodeOpts {
        limits: Limits {
            max_working_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let error = validate_with(&bytes, opts).expect_err("the projection exceeds the byte budget");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(format!("{error}").contains("provenance"), "{error}");
}

#[test]
fn a_canonical_image_still_validates_under_strict_limits() {
    let opts = DecodeOpts {
        limits: Limits::strict(),
        verify_hash: true,
        verify_canonical: true,
    };
    validate_with(&image(), opts).expect("the fixture is canonical under strict limits");
}

#[test]
fn the_provenance_ceiling_is_checked_before_the_block_is_walked() {
    // The provenance section count is a byte length; `max_prov_entries` bounds the
    // entries. A block claiming more entries than the ceiling is refused, and the
    // number in the error is the ceiling, not the byte length.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.set_provenance(Some(active_infinity::Provenance {
        producer: Some("marathon".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: Vec::new(),
    }));
    let mut bytes = encode(&module).expect("encode");
    let provenance = Section::Provenance as usize;
    let span = 64 + provenance * 8;
    let offset = u32::from_le_bytes(bytes[span..span + 4].try_into().expect("offset")) as usize;
    assert_ne!(offset, 0, "the fixture carries a provenance block");
    // The entry count lives at byte 4 of the provenance header.
    bytes[offset + 4..offset + 8].copy_from_slice(&1000u32.to_le_bytes());
    let opts = DecodeOpts {
        limits: Limits {
            max_prov_entries: 8,
            ..Limits::default()
        },
        verify_hash: false,
        verify_canonical: false,
    };
    let error = validate_with(&bytes, opts).expect_err("too many entries");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(
        format!("{error}").contains('8'),
        "the reported ceiling is the entry cap, got {error}"
    );
}

fn rehash_in_place(bytes: &mut [u8]) {
    let hash = active_infinity::hash_image(bytes).expect("hash");
    bytes[16..48].copy_from_slice(&hash);
}

fn aux_value_offset(bytes: &[u8], index: u32) -> usize {
    let header = Header::parse(bytes).expect("header");
    header.span(Section::Aux).offset as usize + index as usize * 8 + 4
}

fn swap_aux_values(bytes: &mut [u8], first: u32, second: u32) {
    let a = aux_value_offset(bytes, first);
    let b = aux_value_offset(bytes, second);
    let first_value = u32::from_le_bytes(bytes[a..a + 4].try_into().expect("4 bytes"));
    let second_value = u32::from_le_bytes(bytes[b..b + 4].try_into().expect("4 bytes"));
    bytes[a..a + 4].copy_from_slice(&second_value.to_le_bytes());
    bytes[b..b + 4].copy_from_slice(&first_value.to_le_bytes());
}

#[test]
fn an_empty_materialised_blob_with_a_wrong_hash_is_refused() {
    use active_infinity::Inode;

    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash: *blake3::hash(b"").as_bytes(),
        size: 0,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(Vec::new()),
    });
    module.set_root(Some(blob));
    let mut bytes = encode(&module).expect("encode");
    let header = Header::parse(&bytes).expect("header");
    let table = header.span(Section::Blobs).offset as usize;
    // A zero-length payload skips the payload hash loop; the node arm must
    // still hold the entry to Blake3 of the empty string.
    bytes[table] ^= 0x01;
    rehash_in_place(&mut bytes);
    let error = validate(&bytes).expect_err("the empty payload hash must be checked");
    assert_eq!(error.code(), "infinity/blob", "{error}");
    assert!(error.to_string().contains("empty payload"), "{error}");
}

#[test]
fn unsorted_enum_members_are_refused() {
    use active_infinity::{Inode, SchemaFieldSpec, TypeSpec};

    let mut module = InfinityModule::new();
    let field = module.push(Inode::SchemaField(SchemaFieldSpec {
        typ: TypeSpec::Enum(vec!["alpha".to_string(), "beta".to_string()]),
        min: None,
        max: None,
        min_len: None,
        max_len: None,
        pattern: None,
        default: None,
        deprecated: None,
    }));
    let root = module.push(Inode::Table {
        fields: vec![("kind".to_string(), field)],
    });
    module.set_root(Some(root));
    let mut bytes = encode(&module).expect("encode");
    // The two enum members are the only aux entries, in text order. Swapping
    // their string ids makes the members [beta, alpha].
    swap_aux_values(&mut bytes, 0, 1);
    rehash_in_place(&mut bytes);
    let error = validate(&bytes).expect_err("an unsorted enum is not canonical");
    assert_eq!(error.code(), "infinity/type", "{error}");
    assert!(error.to_string().contains("canonical order"), "{error}");
}

#[test]
fn a_reversed_min_max_constraint_is_refused() {
    use active_infinity::{Constraint, Inode};

    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(5));
    let constrained = module.push(Inode::Constrained {
        target: value,
        constraint: Constraint::MinMax {
            min: Some(1),
            max: Some(9),
        },
    });
    module.set_root(Some(constrained));
    let mut bytes = encode(&module).expect("encode");
    // The encoder writes MIN then MAX with the number-table ids. Swapping the
    // values keeps the tags ascending but makes min resolve to 9 and max to 1.
    swap_aux_values(&mut bytes, 0, 1);
    rehash_in_place(&mut bytes);
    let error = validate(&bytes).expect_err("min > max is not a legal constraint");
    assert_eq!(error.code(), "infinity/node", "{error}");
    assert!(error.to_string().contains("min bound"), "{error}");
}

/// R2-INF-VAL-01: enum-constraint items must be in canonical (sorted) order,
/// mirroring the type-enum check (`unsorted_enum_members_are_refused`).
/// The encoder sorts the items, so an unsorted image re-encodes to different
/// bytes (and a different content hash) while decoding to the same module.
#[test]
fn unsorted_enum_constraint_items_are_refused() {
    use active_infinity::{Constraint, Inode};

    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(5));
    let constrained = module.push(Inode::Constrained {
        target: value,
        constraint: Constraint::Enum(vec!["alpha".to_string(), "beta".to_string()]),
    });
    module.set_root(Some(constrained));
    let mut bytes = encode(&module).expect("encode");
    // The two enum items are the only aux entries, in text order. Swapping
    // their string ids makes the items [beta, alpha].
    swap_aux_values(&mut bytes, 0, 1);
    rehash_in_place(&mut bytes);
    // The structural check must refuse the unsorted items. The default path
    // already refuses via the INF-02 canonicality proof
    // (`infinity/not-canonical`), so the regression pins the lenient path
    // (`verify_canonical: false`), where the defect is live: pre-fix this
    // validates `Ok((2, 2, 344))` and decodes to `Enum(["beta", "alpha"])`,
    // which re-encodes to different bytes than the input.
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    let error =
        validate_with(&bytes, lenient).expect_err("an unsorted enum constraint is not canonical");
    assert_eq!(error.code(), "infinity/node", "{error}");
    assert!(error.to_string().contains("canonical order"), "{error}");
    // The default path must now report the precise structural fault, not
    // the generic canonicality-proof failure.
    let error = validate(&bytes).expect_err("an unsorted enum constraint is refused");
    assert_eq!(error.code(), "infinity/node", "{error}");
    assert!(error.to_string().contains("canonical order"), "{error}");
}

/// R2-INF-VAL-01: duplicates are preserved by the encoder, so the sortedness
/// check uses `>` (not `>=`): two identical items must still validate.
#[test]
fn duplicate_enum_constraint_items_still_validate() {
    use active_infinity::{Constraint, Inode};

    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(5));
    let constrained = module.push(Inode::Constrained {
        target: value,
        constraint: Constraint::Enum(vec!["alpha".to_string(), "alpha".to_string()]),
    });
    module.set_root(Some(constrained));
    let bytes = encode(&module).expect("encode");
    validate(&bytes).expect("duplicate enum items must validate");
    let lenient = DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    };
    validate_with(&bytes, lenient).expect("duplicate enum items must validate (lenient)");
}

/// A forged self-loop with out-of-range endpoints is a forged edge, not a
/// graph property: a caller that alerts on `infinity/edge` must see it.
#[test]
fn a_forged_self_loop_out_of_range_is_an_edge() {
    let mut bytes = two_tables();
    let edges = Header::parse(&bytes).expect("header").span(Section::Edges);
    assert!(edges.count > 0);
    // The last row, so the sortedness check cannot fire first.
    let at = edges.offset as usize + (edges.count as usize - 1) * 8;
    bytes[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[at + 4..at + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    rewrite_hash(&mut bytes);
    let error = validate(&bytes).expect_err("a forged edge is refused");
    assert_eq!(error.code(), "infinity/edge", "{error:?}");
}

/// A hash-table range fault is an offset fault, not a provenance fault.
#[test]
fn a_hash_index_out_of_range_is_an_offset_fault() {
    let bytes = two_tables();
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let count = validated.header().span(Section::Hashes).count;
    let error = validated.hash_entry(count).expect_err("out of range");
    assert_eq!(error.code(), "infinity/offset", "{error}");
}

/// An extension-directory range fault is an offset fault, not an extension
/// fault: the out-of-range index used to be reported in the `tag` field of
/// `Error::Extension`, so a caller routing on the tag read a directory
/// index as an extension tag (CAND-R2-INF-DEC-03-R3-F1-R1-A1).
#[test]
fn an_extension_index_out_of_range_is_an_offset_fault() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("gateway".to_string()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![("name".to_string(), name), ("port".to_string(), port)],
    });
    module.set_root(Some(root));
    module.add_extension(3, b"three".to_vec());
    module.add_extension(7, b"seven".to_vec());
    let bytes = encode(&module).expect("encode");
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let count = validated.header().span(Section::Extensions).count;
    assert_eq!(count, 2, "two extension entries");
    // The in-range entries still read back, so the refusal below is the
    // range check, not a broken directory.
    assert_eq!(validated.extension_entry(0).expect("entry 0").0, 3);
    assert_eq!(validated.extension_entry(1).expect("entry 1").0, 7);
    let error = validated.extension_entry(count).expect_err("out of range");
    assert_eq!(error.code(), "infinity/offset", "{error}");
    assert!(
        format!("{error}").contains("extensions"),
        "the fault names the extensions section: {error}"
    );
    assert!(
        format!("{error}").contains("at 2"),
        "the fault carries the out-of-range index: {error}"
    );
}

/// `bindings()` reads back every entry on a multi-binding image, last
/// entry included: the loop used unchecked `base + index * 8` arithmetic
/// with no bounds check against the bindings section end
/// (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F1).
#[test]
fn bindings_reads_back_the_last_entry_on_a_multi_binding_image() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.bind("gateway", root);
    module.bind("port", root);
    let bytes = encode(&module).expect("encode");
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let bindings = validated.bindings().expect("bindings");
    assert_eq!(bindings.len(), 2, "two bindings");
    assert_eq!(bindings[0].0, "gateway");
    assert_eq!(bindings[0].1, root);
    // The last entry reads back: name and node id both.
    assert_eq!(bindings[1].0, "port");
    assert_eq!(bindings[1].1, root);
}

/// `check_bindings()` reads the root entry's reserved word at the
/// bindings section base: the read used unchecked `base + 4` with no
/// checked arithmetic and no bounds check against the bindings section
/// end (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F2). The bindings section is
/// written last, so on this image it ends exactly at the buffer end,
/// and validation still succeeds through `Validated::new`.
#[test]
fn check_bindings_validates_an_image_whose_bindings_section_ends_at_the_buffer_end() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.bind("gateway", root);
    module.bind("port", root);
    let bytes = encode(&module).expect("encode");
    // `Validated::new` runs `check_bindings` internally: the root-entry
    // read at `base + 4` executes here, on a section that ends exactly
    // at the buffer end.
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let span = validated.header().span(Section::Bindings);
    assert_eq!(
        span.offset as usize + span.count as usize * 8,
        bytes.len(),
        "the bindings section ends exactly at the buffer end"
    );
    let bindings = validated.bindings().expect("bindings");
    assert_eq!(bindings.len(), 2, "two bindings");
    assert_eq!(bindings[0].0, "gateway");
    assert_eq!(bindings[0].1, root);
    // The last entry reads back: name and node id both.
    assert_eq!(bindings[1].0, "port");
    assert_eq!(bindings[1].1, root);
}

/// `hash_entry()` reads back the last hash on a provenance image and
/// refuses `count` as an offset fault: the entry offset used unchecked
/// `base + index * 32` arithmetic with no bounds check against the
/// hashes section end (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F3).
#[test]
fn hash_entry_reads_back_the_last_hash_and_refuses_count_as_an_offset_fault() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    // Two distinct provenance hashes: the table sorts them, so entry 0
    // is the 0xAB hash and the last entry (count - 1) is the 0xCD hash.
    module.set_provenance(Some(active_infinity::Provenance {
        producer: Some("marathon".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries: vec![
            active_infinity::ProvEntry {
                key: "first-hash".to_string(),
                value: active_infinity::ProvValue::Hash([0xAB; 32]),
            },
            active_infinity::ProvEntry {
                key: "second-hash".to_string(),
                value: active_infinity::ProvValue::Hash([0xCD; 32]),
            },
        ],
    }));
    let bytes = encode(&module).expect("encode");
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let count = validated.header().span(Section::Hashes).count;
    assert_eq!(count, 2, "two provenance hashes");
    assert_eq!(validated.hash_entry(0).expect("entry 0"), [0xAB; 32]);
    // The last entry reads back: the full 32 bytes, not a neighbouring entry.
    assert_eq!(
        validated.hash_entry(count - 1).expect("last entry"),
        [0xCD; 32]
    );
    let error = validated.hash_entry(count).expect_err("out of range");
    assert_eq!(error.code(), "infinity/offset", "{error}");
    assert!(
        format!("{error}").contains("hashes"),
        "the fault names the hashes section: {error}"
    );
    assert!(
        format!("{error}").contains("at 2"),
        "the fault carries the out-of-range index: {error}"
    );
}

/// `extension_entry()` reads back the last extension entry on a
/// two-extension image and refuses `count` as an offset fault: the entry
/// offset used unchecked `base + index * 16` arithmetic with no bounds
/// check against the extensions section end
/// (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F4).
#[test]
fn extension_entry_reads_back_the_last_entry_and_refuses_count_as_an_offset_fault() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("gateway".to_string()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![("name".to_string(), name), ("port".to_string(), port)],
    });
    module.set_root(Some(root));
    module.add_extension(3, b"three".to_vec());
    module.add_extension(7, b"seven".to_vec());
    let bytes = encode(&module).expect("encode");
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let count = validated.header().span(Section::Extensions).count;
    assert_eq!(count, 2, "two extension entries");
    assert_eq!(validated.extension_entry(0).expect("entry 0").0, 3);
    // The last entry reads back: tag, payload offset and payload length.
    let (tag, payload_offset, payload_len) =
        validated.extension_entry(count - 1).expect("last entry");
    assert_eq!(tag, 7);
    assert_eq!(payload_len, 5, "payload is b\"seven\"");
    assert_eq!(
        validated
            .extension_payload(payload_offset, payload_len)
            .expect("last payload"),
        b"seven"
    );
    let error = validated.extension_entry(count).expect_err("out of range");
    assert_eq!(error.code(), "infinity/offset", "{error}");
    assert!(
        format!("{error}").contains("extensions"),
        "the fault names the extensions section: {error}"
    );
    assert!(
        format!("{error}").contains("at 2"),
        "the fault carries the out-of-range index: {error}"
    );
}

/// `check_extensions()` validates a multi-extension image and refuses
/// unsorted tags: the per-entry read used unchecked `start as usize +
/// index as usize * EXT_DIR_SIZE` arithmetic with `offset + 8` /
/// `offset + 12` reads instead of routing through `extension_entry()`
/// (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F4-R1-F1).
#[test]
fn check_extensions_validates_a_multi_extension_image_and_refuses_unsorted_tags() {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("gateway".to_string()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![("name".to_string(), name), ("port".to_string(), port)],
    });
    module.set_root(Some(root));
    module.add_extension(3, b"three".to_vec());
    module.add_extension(7, b"seven".to_vec());
    let bytes = encode(&module).expect("encode");
    // `check_extensions` is private, so it is exercised through
    // `Validated::new`, which runs it on every extension-bearing image.
    let validated = active_infinity::Validated::new(&bytes, active_infinity::DecodeOpts::default())
        .expect("valid");
    let span = validated.header().span(Section::Extensions);
    assert_eq!(span.count, 2, "two extension entries");
    assert_eq!(validated.extension_entry(0).expect("entry 0").0, 3);
    assert_eq!(validated.extension_entry(1).expect("entry 1").0, 7);
    // Corrupt the second entry's tag (7 -> 2) so the tags are no longer
    // sorted: only `check_extensions` reads the tag, and it must refuse
    // the image before the hash check runs.
    let mut unsorted = bytes.clone();
    unsorted[span.offset as usize + 16] = 2;
    let error = active_infinity::Validated::new(&unsorted, active_infinity::DecodeOpts::default())
        .expect_err("unsorted extension tags are refused");
    assert_eq!(error.code(), "infinity/extension", "{error:?}");
    assert!(
        format!("{error}").contains("extension tags not sorted"),
        "the fault names the tag-order check: {error}"
    );
    assert!(
        format!("{error}").contains("extension 2"),
        "the fault carries the offending tag: {error}"
    );
}

/// A secret entry a node does not name is covert bytes: `decode` never reports
/// it, yet it is inside the image and its hash. Aliasing one entry from two
/// nodes while another sits unreferenced used to pass `validate` (cross-cutting
/// pass 1, #3).
#[test]
fn an_aliased_or_unreferenced_secret_entry_is_refused() {
    use active_infinity::{InfinityModule, Inode};

    let mut module = InfinityModule::new();
    let first = module.push(Inode::Secret("first-secret".into()));
    let second = module.push(Inode::Secret("second-secret".into()));
    let root = module.push(Inode::Table {
        fields: vec![("first".to_string(), first), ("second".to_string(), second)],
    });
    module.set_root(Some(root));
    let mut bytes = encode(&module).expect("encode");
    validate(&bytes).expect("the canonical image validates");
    active_infinity::validate_canonical(&bytes, active_infinity::Limits::default())
        .expect("canonical");

    // Point the second Secret node at the first entry: entry 0 is now named
    // twice and entry 1 by nobody.
    let secret_nodes: Vec<usize> = (0..3)
        .filter(|index| {
            let at = node_offset(&bytes, *index);
            bytes[at] == 9
        })
        .collect();
    assert_eq!(secret_nodes.len(), 2, "two secret nodes");
    let at = node_offset(&bytes, secret_nodes[1]);
    bytes[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
    rewrite_hash(&mut bytes);

    let error = validate(&bytes).expect_err("an aliased secret entry is refused");
    assert_eq!(error.code(), "infinity/secret-entry", "{error:?}");
}
