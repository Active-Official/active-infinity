//! Regression tests for R2-INF-ENC-02 (High, W13-R2-B12): `encode()`
//! enforces no decode `Limits` at all; its output is undecodable at
//! default (and strict) limits.
//!
//! The fix (see the fix record
//! `records/F2-INF/R2-INF-ENC-02.md`): `encode_with_limits` /
//! `encode_into_with_limits` thread the caller's `Limits` through
//! `prepare_with_limits` -- the input-arena ceilings, the post-promotion
//! depth, and every prepared count and byte total
//! (`check_prepared_limits`, `src/canonical.rs`) -- and through
//! `encode_prepared_into` -- the emitted table counts and the
//! working-bytes bound (`check_emitted_limits`, `src/encode.rs`). A
//! module past any ceiling is refused with `Error::Limit` naming the
//! kind (or `Error::Depth` for depth), mirroring the decoder's refusal
//! for the same shape. `encode` keeps the default profile.
//!
//! Probe-first (measured on HEAD fc418cd, release, before the fix --
//! the `PROBE ...` lines of the probe run, `scratch/enc02/`):
//! REPRODUCED (encode `Ok`, default decode refuses) -- detached blob
//! declaring 600 MiB (`"blob size"` 536870912), one secret of 17 MiB
//! (`"secret bytes"` 16777216), one string of 65 MiB (`"string bytes"`
//! 67108864), provenance of 5,000 entries (`"provenance"` 65536),
//! 65,537 extensions (`"extensions"` 65536), 65,537 units (`"units"`
//! 65536), 5,000 nodes / 20,100 children under `Limits::strict()`
//! (`"nodes"` 4096 / `"children"` 16384); DISCHARGED -- 4,097- and
//! 5,001-deep chains and Shape B already refuse at encode with
//! `infinity/depth` (INF-09 / `check_combined_depth`); BOUNDARY -- a
//! 4,096-deep chain encodes and decodes; MECHANISM -- promotion appends
//! one `Secret` node per literal part of an interpolated locator, so a
//! 3-node module emits 5 nodes, past the count `validate_structure`
//! saw (CAND-CANON03-NF-R1-F1 F3).
//!
//! The tests below pin both halves: the finding's vectors at their real
//! default ceilings (each now refuses at `encode()` with the decoder's
//! kind and limit), and every remaining ceiling at a SMALL limit, so the
//! same check code is exercised without multi-megabyte fixtures. Each
//! small-limit test first verifies the emitted count through
//! `Validated` / `Meta`, so a builder that produces the wrong shape
//! fails loudly at the count assertion, not at a confusing limit
//! assertion.

use active_infinity::{
    decode, decode_with, encode, encode_into_with_limits, encode_with_limits, validate,
    validate_with, AnnotationKind, Constraint, DecodeOpts, Error, InfinityModule, Inode,
    InterpPart, Limits, ProvEntry, ProvValue, Provenance, SchemaFieldSpec, SecretBytes, Section,
    TypeSpec, UnOp, UnitTag, Validated,
};

/// Assert `result` is the `Limit` refusal for `kind` / `limit`.
fn expect_limit(result: Result<Vec<u8>, Error>, kind: &str, limit: u64) {
    match result {
        Err(Error::Limit {
            kind: got_kind,
            limit: got_limit,
        }) => {
            assert_eq!(got_kind, kind, "R2-INF-ENC-02: wrong limit kind");
            assert_eq!(got_limit, limit, "R2-INF-ENC-02: wrong limit for kind {kind}");
        }
        other => panic!("R2-INF-ENC-02: expected Error::Limit {{ kind: {kind:?}, limit: {limit} }}, got {other:?}"),
    }
}

/// Assert `result` is the depth refusal for `limit`.
fn expect_depth(result: Result<Vec<u8>, Error>, limit: u32) {
    match result {
        Err(Error::Depth { limit: got }) => {
            assert_eq!(got, limit, "R2-INF-ENC-02: wrong depth limit");
        }
        other => panic!("R2-INF-ENC-02: expected Error::Depth {{ limit: {limit} }}, got {other:?}"),
    }
}

/// Emitted count of `section` in `bytes`, read back through the validator.
fn span_count(bytes: &[u8], section: Section) -> u32 {
    Validated::new(bytes, DecodeOpts::default())
        .expect("R2-INF-ENC-02: test image must validate")
        .span(section)
        .count
}

fn detached_blob(hash: [u8; 32], size: u64) -> Inode {
    Inode::Blob {
        hash,
        size,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    }
}

/// A chain of `arrays` nested `Array` nodes ending in one `Null` leaf:
/// `arrays + 1` nodes, leaf depth `arrays + 1` (root depth 1).
fn array_chain(arrays: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut cur = module.push(Inode::Null);
    for _ in 0..arrays {
        cur = module.push(Inode::Array {
            elements: vec![cur],
        });
    }
    module.set_root(Some(cur));
    module
}

/// The F3 growth module: a `SecretRef` to an `Interpolate` with two
/// literal parts, reachable only through the secret. Input nodes:
/// Interpolate + SecretRef + Array root = 3; promotion appends one
/// `Secret` node per literal part, so the emitted image holds 5 nodes.
fn promotion_growth_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let interp = m.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hunter-".to_string()),
            InterpPart::Literal("2".to_string()),
        ],
    });
    let secret_ref = m.push(Inode::SecretRef { locator: interp });
    let root = m.push(Inode::Array {
        elements: vec![secret_ref],
    });
    m.set_root(Some(root));
    m
}

/// Shape B, scaled down: a chain whose deepest node is a `SecretRef`
/// to a literal-only `Interpolate`. Input depth 5; promotion grows a
/// `Secret` child under the `Interpolate`, so the encoded depth is 6.
fn shape_b_small_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let mut cur = secret_ref;
    for _ in 0..3 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    module
}

// ---- The finding's vectors, at their real default ceilings -----------

#[test]
fn r2_inf_enc02_blob_600mib_detached_refused_at_encode() {
    let mut m = InfinityModule::new();
    let blob = m.push(detached_blob([7u8; 32], 600 << 20));
    m.set_root(Some(blob));
    expect_limit(encode(&m), "blob size", 536_870_912);
}

#[test]
fn r2_inf_enc02_secret_17mib_refused_at_encode() {
    let mut m = InfinityModule::new();
    let secret = m.push(Inode::Secret(SecretBytes::new(vec![b'x'; 17 << 20])));
    m.set_root(Some(secret));
    expect_limit(encode(&m), "secret bytes", 16_777_216);
}

#[test]
fn r2_inf_enc02_string_65mib_refused_at_encode() {
    let mut m = InfinityModule::new();
    let string = m.push(Inode::Str("x".repeat(65 << 20)));
    m.set_root(Some(string));
    expect_limit(encode(&m), "string bytes", 67_108_864);
}

#[test]
fn r2_inf_enc02_provenance_5000_entries_refused_at_encode() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..5000)
        .map(|i| ProvEntry {
            key: format!("k{i:05}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: Some("probe".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    expect_limit(encode(&m), "provenance", 65_536);
}

#[test]
fn r2_inf_enc02_extensions_65537_refused_at_encode() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    for tag in 0..65_537u64 {
        m.add_extension(tag, Vec::new());
    }
    expect_limit(encode(&m), "extensions", 65_536);
}

#[test]
fn r2_inf_enc02_units_65537_refused_at_encode() {
    let mut m = InfinityModule::new();
    let mut quantities = Vec::with_capacity(65_537);
    for i in 0..65_537 {
        let value = m.push(Inode::Int(i as i64));
        quantities.push(m.push(Inode::Quantity {
            value,
            unit: UnitTag::Named(format!("u{i}")),
        }));
    }
    let root = m.push(Inode::Array {
        elements: quantities,
    });
    m.set_root(Some(root));
    expect_limit(encode(&m), "units", 65_536);
}

#[test]
fn r2_inf_enc02_depth_chain_4096_round_trips() {
    // Leaf depth exactly 4096: the boundary. Both sides accept.
    let m = array_chain(4095);
    let bytes = encode(&m).expect("R2-INF-ENC-02: a 4096-deep chain must encode");
    decode(&bytes).expect("R2-INF-ENC-02: a 4096-deep chain must decode");
}

#[test]
fn r2_inf_enc02_depth_chain_4097_refused_at_encode() {
    // Discharged pre-fix by INF-09; pinned so the ceiling cannot regress.
    expect_depth(encode(&array_chain(4096)), 4096);
}

#[test]
fn r2_inf_enc02_depth_chain_5001_refused_at_encode() {
    // Discharged pre-fix by INF-09; pinned so the ceiling cannot regress.
    expect_depth(encode(&array_chain(5000)), 4096);
}

#[test]
fn r2_inf_enc02_shape_b_refused_at_encode() {
    // A 4096-deep chain ending in a SecretRef to a literal-only
    // Interpolate: promotion grows a Secret child past 4096, so the
    // current encoder already refuses it (dialect_version_tests.rs).
    // Pinned so the post-promotion depth ceiling cannot regress.
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let mut cur = secret_ref;
    for _ in 0..4094 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    expect_depth(encode(&module), 4096);
}

#[test]
fn r2_inf_enc02_strict_nodes_5000_refused_by_encode_with_limits() {
    // 5,000 nodes, 4,999 children: over strict max_nodes (4096) only.
    // Default encode still accepts it -- the strict refusal comes only
    // through the new API -- and strict decode refuses it the same way.
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..4999).map(|_| m.push(Inode::Null)).collect();
    let root = m.push(Inode::Array { elements: leaves });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("R2-INF-ENC-02: 5,000 nodes fit the default limits");
    match decode_with(&bytes, DecodeOpts::paranoid()) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "nodes");
            assert_eq!(limit, 4096);
        }
        other => panic!("R2-INF-ENC-02: strict decode must refuse with nodes/4096, got {other:?}"),
    }
    expect_limit(encode_with_limits(&m, Limits::strict()), "nodes", 4096);
}

#[test]
fn r2_inf_enc02_strict_children_20100_refused_by_encode_with_limits() {
    // 301 nodes, 20,100 child slots / 20,100 edges: over strict
    // max_children (16,384) and max_edges (16,384), under strict
    // max_nodes (4096). A DAG: 100 arrays share the same 200 leaves.
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..200).map(|_| m.push(Inode::Null)).collect();
    let mut arrays = Vec::with_capacity(100);
    for _ in 0..100 {
        arrays.push(m.push(Inode::Array {
            elements: leaves.clone(),
        }));
    }
    let root = m.push(Inode::Array { elements: arrays });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("R2-INF-ENC-02: 20,100 children fit the default limits");
    match decode_with(&bytes, DecodeOpts::paranoid()) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "children");
            assert_eq!(limit, 16384);
        }
        other => {
            panic!("R2-INF-ENC-02: strict decode must refuse with children/16384, got {other:?}")
        }
    }
    expect_limit(encode_with_limits(&m, Limits::strict()), "children", 16384);
}

#[test]
fn r2_inf_enc02_promotion_growth_refused_by_small_node_ceiling() {
    // F3 at small scale: 3 input nodes emit 5 (promotion appends one
    // Secret per literal part), so a max_nodes of 4 must refuse with
    // "nodes", and a max_nodes of 5 must admit it.
    let m = promotion_growth_module();
    assert_eq!(
        m.node_count(),
        3,
        "R2-INF-ENC-02: the growth module must hold 3 input nodes"
    );
    let bytes = encode(&m).expect("R2-INF-ENC-02: 5 nodes fit the default limits");
    assert_eq!(
        validate(&bytes).expect("image must validate").nodes,
        5,
        "R2-INF-ENC-02: promotion must emit 5 nodes from 3 input nodes"
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_nodes: 4,
                ..Limits::default()
            },
        ),
        "nodes",
        4,
    );
    let admitted = encode_with_limits(
        &m,
        Limits {
            max_nodes: 5,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: 5 nodes fit a max_nodes of 5");
    decode(&admitted).expect("R2-INF-ENC-02: the admitted image must decode");
}

#[test]
fn r2_inf_enc02_shared_literal_promotion_does_not_grow() {
    // A shared literal is never moved (it stays a public Str), so this
    // shape emits exactly its 3 input nodes. Pinned so the growth test
    // above cannot be confused with the shared-literal shape.
    let mut m = InfinityModule::new();
    let literal = m.push(Inode::Str("hunter-2".to_string()));
    let secret_ref = m.push(Inode::SecretRef { locator: literal });
    let root = m.push(Inode::Table {
        fields: vec![
            ("plain".to_string(), literal),
            ("secret".to_string(), secret_ref),
        ],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("R2-INF-ENC-02: the shared-literal module must encode");
    assert_eq!(
        validate(&bytes).expect("image must validate").nodes,
        3,
        "R2-INF-ENC-02: a shared literal must not grow the node count"
    );
}

// ---- Every remaining ceiling, at a small limit -----------------------
// Each test builds a shape whose emitted count is verified through the
// validator first, then refuses it one past a small ceiling and admits
// it at the ceiling.

#[test]
fn r2_inf_enc02_nodes_small_limit() {
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..10).map(|_| m.push(Inode::Null)).collect();
    let root = m.push(Inode::Array { elements: leaves });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Nodes), 11);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_nodes: 10,
                ..Limits::default()
            },
        ),
        "nodes",
        10,
    );
    encode_with_limits(
        &m,
        Limits {
            max_nodes: 11,
            ..Limits::default()
        },
    )
    .expect("11 nodes fit a max_nodes of 11");
}

#[test]
fn r2_inf_enc02_children_small_limit() {
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..10).map(|_| m.push(Inode::Null)).collect();
    let root = m.push(Inode::Array { elements: leaves });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Children), 10);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_children: 9,
                ..Limits::default()
            },
        ),
        "children",
        9,
    );
    encode_with_limits(
        &m,
        Limits {
            max_children: 10,
            ..Limits::default()
        },
    )
    .expect("10 children fit a max_children of 10");
}

#[test]
fn r2_inf_enc02_fields_small_limit() {
    let mut m = InfinityModule::new();
    let mut fields = Vec::new();
    for i in 0..10 {
        fields.push((format!("f{i}"), m.push(Inode::Null)));
    }
    let root = m.push(Inode::Table { fields });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Fields), 10);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_fields: 9,
                ..Limits::default()
            },
        ),
        "fields",
        9,
    );
    encode_with_limits(
        &m,
        Limits {
            max_fields: 10,
            ..Limits::default()
        },
    )
    .expect("10 fields fit a max_fields of 10");
}

#[test]
fn r2_inf_enc02_parts_small_limit() {
    let mut m = InfinityModule::new();
    let interp = m.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("x".to_string()); 10],
    });
    m.set_root(Some(interp));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Parts), 10);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_parts: 9,
                ..Limits::default()
            },
        ),
        "parts",
        9,
    );
    encode_with_limits(
        &m,
        Limits {
            max_parts: 10,
            ..Limits::default()
        },
    )
    .expect("10 parts fit a max_parts of 10");
}

#[test]
fn r2_inf_enc02_edges_small_limit() {
    // 10 arrays share the same 10 leaves: 100 (leaf, array) edges plus
    // 10 (array, root) edges = 110 edges, 21 nodes, 110 child slots.
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..10).map(|_| m.push(Inode::Null)).collect();
    let mut arrays = Vec::with_capacity(10);
    for _ in 0..10 {
        arrays.push(m.push(Inode::Array {
            elements: leaves.clone(),
        }));
    }
    let root = m.push(Inode::Array { elements: arrays });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Edges), 110);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_edges: 109,
                ..Limits::default()
            },
        ),
        "edges",
        109,
    );
    encode_with_limits(
        &m,
        Limits {
            max_edges: 110,
            ..Limits::default()
        },
    )
    .expect("110 edges fit a max_edges of 110");
}

#[test]
fn r2_inf_enc02_strings_small_limit() {
    let mut m = InfinityModule::new();
    let strings: Vec<_> = (0..10)
        .map(|i| m.push(Inode::Str(format!("s{i}"))))
        .collect();
    let root = m.push(Inode::Array { elements: strings });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Strings), 10);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_strings: 9,
                ..Limits::default()
            },
        ),
        "strings",
        9,
    );
    encode_with_limits(
        &m,
        Limits {
            max_strings: 10,
            ..Limits::default()
        },
    )
    .expect("10 strings fit a max_strings of 10");
}

#[test]
fn r2_inf_enc02_string_bytes_small_limit() {
    let mut m = InfinityModule::new();
    let string = m.push(Inode::Str("x".repeat(1025)));
    m.set_root(Some(string));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(
        validate(&bytes).expect("image must validate").string_bytes,
        1025
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_string_bytes: 1024,
                ..Limits::default()
            },
        ),
        "string bytes",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_string_bytes: 1025,
            ..Limits::default()
        },
    )
    .expect("1025 string bytes fit a max_string_bytes of 1025");
}

#[test]
fn r2_inf_enc02_blobs_small_limit() {
    let mut m = InfinityModule::new();
    let ids: Vec<_> = (0..5)
        .map(|i| m.push(detached_blob([i as u8; 32], 100)))
        .collect();
    let root = m.push(Inode::Array { elements: ids });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Blobs), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_blobs: 4,
                ..Limits::default()
            },
        ),
        "blobs",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_blobs: 5,
            ..Limits::default()
        },
    )
    .expect("5 blobs fit a max_blobs of 5");
}

#[test]
fn r2_inf_enc02_blob_bytes_small_limit() {
    let payload = vec![b'p'; 1025];
    let hash = *blake3::hash(&payload).as_bytes();
    let mut m = InfinityModule::new();
    let blob = m.push(Inode::Blob {
        hash,
        size: payload.len() as u64,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(payload),
    });
    m.set_root(Some(blob));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(
        validate(&bytes).expect("image must validate").blob_bytes,
        1025
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_blob_bytes: 1024,
                ..Limits::default()
            },
        ),
        "blob bytes",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_blob_bytes: 1025,
            ..Limits::default()
        },
    )
    .expect("1025 blob bytes fit a max_blob_bytes of 1025");
}

#[test]
fn r2_inf_enc02_blob_size_small_limit() {
    let mut m = InfinityModule::new();
    let blob = m.push(detached_blob([7u8; 32], 1025));
    m.set_root(Some(blob));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_blob_bytes: 1024,
                ..Limits::default()
            },
        ),
        "blob size",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_blob_bytes: 1025,
            ..Limits::default()
        },
    )
    .expect("a 1025-byte declared blob fits a max_blob_bytes of 1025");
}

#[test]
fn r2_inf_enc02_blob_size_merged_entry_still_refused() {
    // Two detached blobs sharing one hash merge into one table entry
    // (R2-INF-ENC-01), so the entry's stored size is the survivor's
    // (100). The 1025-byte declaration still lives on its NODE, and the
    // decoder's node check reads it -- so the encoder must read the
    // nodes too, not the table entry, or this module slips through.
    let mut m = InfinityModule::new();
    let small = m.push(detached_blob([7u8; 32], 100));
    let big = m.push(detached_blob([7u8; 32], 1025));
    let root = m.push(Inode::Table {
        fields: vec![("a".to_string(), small), ("b".to_string(), big)],
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(
        span_count(&bytes, Section::Blobs),
        1,
        "R2-INF-ENC-02: the two detached blobs must merge into one table entry"
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_blob_bytes: 1024,
                ..Limits::default()
            },
        ),
        "blob size",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_blob_bytes: 2048,
            ..Limits::default()
        },
    )
    .expect("both declarations fit a max_blob_bytes of 2048");
}

#[test]
fn r2_inf_enc02_annotations_small_limit() {
    let mut m = InfinityModule::new();
    let node = m.push(Inode::Null);
    m.set_root(Some(node));
    for i in 0..5 {
        m.annotate(node, AnnotationKind::Intent(format!("note {i}")));
    }
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Annotations), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_annotations: 4,
                ..Limits::default()
            },
        ),
        "annotations",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_annotations: 5,
            ..Limits::default()
        },
    )
    .expect("5 annotations fit a max_annotations of 5");
}

#[test]
fn r2_inf_enc02_units_small_limit() {
    let mut m = InfinityModule::new();
    let mut quantities = Vec::with_capacity(5);
    for i in 0..5 {
        let value = m.push(Inode::Int(i as i64));
        quantities.push(m.push(Inode::Quantity {
            value,
            unit: UnitTag::Named(format!("u{i}")),
        }));
    }
    let root = m.push(Inode::Array {
        elements: quantities,
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Units), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_units: 4,
                ..Limits::default()
            },
        ),
        "units",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_units: 5,
            ..Limits::default()
        },
    )
    .expect("5 units fit a max_units of 5");
}

#[test]
fn r2_inf_enc02_types_small_limit() {
    let mut m = InfinityModule::new();
    let fields: Vec<_> = (0..5)
        .map(|i| {
            m.push(Inode::SchemaField(SchemaFieldSpec {
                typ: TypeSpec::Enum(vec![format!("m{i}")]),
                min: None,
                max: None,
                min_len: None,
                max_len: None,
                pattern: None,
                default: None,
                deprecated: None,
            }))
        })
        .collect();
    let root = m.push(Inode::Array { elements: fields });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(
        validate(&bytes).expect("image must validate").types,
        5,
        "R2-INF-ENC-02: five distinct enum specs must emit five types"
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_types: 4,
                ..Limits::default()
            },
        ),
        "types",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_types: 5,
            ..Limits::default()
        },
    )
    .expect("5 types fit a max_types of 5");
}

#[test]
fn r2_inf_enc02_aux_small_limit() {
    // One aux entry per enum item of a Constrained node.
    let mut m = InfinityModule::new();
    let mut constrained = Vec::with_capacity(5);
    for i in 0..5 {
        let target = m.push(Inode::Int(i as i64));
        constrained.push(m.push(Inode::Constrained {
            target,
            constraint: Constraint::Enum(vec![format!("e{i}")]),
        }));
    }
    let root = m.push(Inode::Array {
        elements: constrained,
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Aux), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_aux: 4,
                ..Limits::default()
            },
        ),
        "aux",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_aux: 5,
            ..Limits::default()
        },
    )
    .expect("5 aux entries fit a max_aux of 5");
}

#[test]
fn r2_inf_enc02_numbers_small_limit() {
    // One number per distinct MinMax bound of a Constrained node.
    let mut m = InfinityModule::new();
    let mut constrained = Vec::with_capacity(5);
    for i in 0..5 {
        let target = m.push(Inode::Int(i as i64));
        constrained.push(m.push(Inode::Constrained {
            target,
            constraint: Constraint::MinMax {
                min: Some(i as i64),
                max: None,
            },
        }));
    }
    let root = m.push(Inode::Array {
        elements: constrained,
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Numbers), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_numbers: 4,
                ..Limits::default()
            },
        ),
        "numbers",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_numbers: 5,
            ..Limits::default()
        },
    )
    .expect("5 numbers fit a max_numbers of 5");
}

#[test]
fn r2_inf_enc02_secrets_small_limit() {
    let mut m = InfinityModule::new();
    let secrets: Vec<_> = (0..5)
        .map(|i| m.push(Inode::Secret(SecretBytes::new(vec![i as u8; 8]))))
        .collect();
    let root = m.push(Inode::Array { elements: secrets });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(validate(&bytes).expect("image must validate").secrets, 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_secrets: 4,
                ..Limits::default()
            },
        ),
        "secrets",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_secrets: 5,
            ..Limits::default()
        },
    )
    .expect("5 secrets fit a max_secrets of 5");
}

#[test]
fn r2_inf_enc02_secret_bytes_small_limit() {
    let mut m = InfinityModule::new();
    let secret = m.push(Inode::Secret(SecretBytes::new(vec![b'x'; 1025])));
    m.set_root(Some(secret));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_secret_bytes: 1024,
                ..Limits::default()
            },
        ),
        "secret bytes",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_secret_bytes: 1025,
            ..Limits::default()
        },
    )
    .expect("1025 secret bytes fit a max_secret_bytes of 1025");
}

#[test]
fn r2_inf_enc02_extensions_small_limit() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    for tag in 0..5u64 {
        m.add_extension(tag, Vec::new());
    }
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(validate(&bytes).expect("image must validate").extensions, 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_extensions: 4,
                ..Limits::default()
            },
        ),
        "extensions",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_extensions: 5,
            ..Limits::default()
        },
    )
    .expect("5 extensions fit a max_extensions of 5");
}

#[test]
fn r2_inf_enc02_hashes_small_limit() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..5)
        .map(|i| ProvEntry {
            key: format!("k{i}"),
            value: ProvValue::Hash([i as u8; 32]),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: None,
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Hashes), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_hashes: 4,
                ..Limits::default()
            },
        ),
        "hashes",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_hashes: 5,
            ..Limits::default()
        },
    )
    .expect("5 hashes fit a max_hashes of 5");
}

#[test]
fn r2_inf_enc02_bindings_small_limit() {
    // The bindings section count includes the root entry, so 4 bindings
    // span 5: a max_bindings of 4 must refuse, a max_bindings of 5 must
    // admit.
    let mut m = InfinityModule::new();
    let ids: Vec<_> = (0..4).map(|_| m.push(Inode::Null)).collect();
    for (i, id) in ids.iter().enumerate() {
        m.bind(format!("b{i}"), *id);
    }
    let root = m.push(Inode::Array { elements: ids });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Bindings), 5);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_bindings: 4,
                ..Limits::default()
            },
        ),
        "bindings",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_bindings: 5,
            ..Limits::default()
        },
    )
    .expect("4 bindings fit a max_bindings of 5");
}

#[test]
fn r2_inf_enc02_provenance_bytes_small_limit() {
    // 3 entries: 96 + 3 * 16 = 144 provenance bytes.
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..3)
        .map(|i| ProvEntry {
            key: format!("k{i}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: None,
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_prov_bytes: 128,
                ..Limits::default()
            },
        ),
        "provenance",
        128,
    );
    encode_with_limits(
        &m,
        Limits {
            max_prov_bytes: 144,
            ..Limits::default()
        },
    )
    .expect("144 provenance bytes fit a max_prov_bytes of 144");
}

#[test]
fn r2_inf_enc02_provenance_entries_small_limit() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..5)
        .map(|i| ProvEntry {
            key: format!("k{i}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: None,
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_prov_entries: 4,
                ..Limits::default()
            },
        ),
        "provenance entries",
        4,
    );
    encode_with_limits(
        &m,
        Limits {
            max_prov_entries: 5,
            ..Limits::default()
        },
    )
    .expect("5 provenance entries fit a max_prov_entries of 5");
}

#[test]
fn r2_inf_enc02_total_bytes_small_limit() {
    // A 2,048-byte string in a ~2.4 KiB image: past a 1 KiB total
    // ceiling, inside a 1 MiB one.
    let mut m = InfinityModule::new();
    let string = m.push(Inode::Str("x".repeat(2048)));
    m.set_root(Some(string));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_total_bytes: 1024,
                ..Limits::default()
            },
        ),
        "total bytes",
        1024,
    );
    encode_with_limits(
        &m,
        Limits {
            max_total_bytes: 1 << 20,
            ..Limits::default()
        },
    )
    .expect("a ~2.4 KiB image fits a max_total_bytes of 1 MiB");
}

#[test]
fn r2_inf_enc02_working_bytes_small_limit() {
    // A 5,000-node array bounds the validator's working set near
    // 370,564 bytes (see the fix record): past a 100,000-byte working
    // budget, inside a 1,000,000-byte one. No other ceiling trips --
    // nodes, children and edges are all far under their defaults.
    let mut m = InfinityModule::new();
    let leaves: Vec<_> = (0..4999).map(|_| m.push(Inode::Null)).collect();
    let root = m.push(Inode::Array { elements: leaves });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_working_bytes: 100_000,
                ..Limits::default()
            },
        ),
        "working bytes",
        100_000,
    );
    encode_with_limits(
        &m,
        Limits {
            max_working_bytes: 1_000_000,
            ..Limits::default()
        },
    )
    .expect("a 5,000-node image fits a max_working_bytes of 1,000,000");
}

#[test]
fn r2_inf_enc02_provenance_projection_small_limit() {
    // 100 entries sharing one 1 MiB Text value project ~104.9 MB
    // (key + value + one ProvEntry struct each): past a 64 MiB working
    // budget, inside a 256 MiB one. The section byte ceiling (1,696 B)
    // and the working-bytes bound (~72 KB) both pass, so only the
    // projection trips.
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let shared = "x".repeat(1 << 20);
    let entries: Vec<ProvEntry> = (0..100)
        .map(|i| ProvEntry {
            key: format!("k{i:03}"),
            value: ProvValue::Text(shared.clone()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: Some("probe".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_working_bytes: 64 << 20,
                ..Limits::default()
            },
        ),
        "provenance projection bytes",
        64 << 20,
    );
    encode_with_limits(
        &m,
        Limits {
            max_working_bytes: 256 << 20,
            ..Limits::default()
        },
    )
    .expect("a ~104.9 MB projection fits a max_working_bytes of 256 MiB");
}

#[test]
fn r2_inf_enc02_depth_small_limit() {
    // An 11-deep chain: past a max_depth of 5, inside a max_depth of 11.
    let m = array_chain(10);
    expect_depth(
        encode_with_limits(
            &m,
            Limits {
                max_depth: 5,
                ..Limits::default()
            },
        ),
        5,
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 11,
            ..Limits::default()
        },
    )
    .expect("an 11-deep chain fits a max_depth of 11");
}

#[test]
fn r2_inf_enc02_depth_promotion_small_limit() {
    // Shape B, scaled down: input depth 5, promoted depth 6. Only the
    // post-promotion sweep can refuse this at a max_depth of 5 --
    // `validate_structure` sees depth 5 and passes.
    let m = shape_b_small_module();
    expect_depth(
        encode_with_limits(
            &m,
            Limits {
                max_depth: 5,
                ..Limits::default()
            },
        ),
        5,
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 6,
            ..Limits::default()
        },
    )
    .expect("a promoted 6-deep chain fits a max_depth of 6");
}

// ---- The new API's contract ------------------------------------------

#[test]
fn r2_inf_enc02_encode_with_limits_default_matches_encode() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Str("hello".to_string()));
    m.set_root(Some(root));
    m.bind("greeting", root);
    let plain = encode(&m).expect("module must encode");
    let limited = encode_with_limits(&m, Limits::default())
        .expect("the same module must encode under the default limits");
    assert_eq!(
        limited, plain,
        "R2-INF-ENC-02: default limits must not change the bytes"
    );
}

#[test]
fn r2_inf_enc02_encode_with_limits_strict_round_trips() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Str("hello".to_string()));
    m.set_root(Some(root));
    let bytes = encode_with_limits(&m, Limits::strict())
        .expect("R2-INF-ENC-02: a tiny module must encode under strict limits");
    assert_eq!(
        bytes,
        encode(&m).expect("module must encode"),
        "R2-INF-ENC-02: the limits must not change the bytes"
    );
    let decoded = decode_with(&bytes, DecodeOpts::paranoid())
        .expect("R2-INF-ENC-02: a strict-encoded image must strict-decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-02: the strict round-trip must preserve the module"
    );
}

#[test]
fn r2_inf_enc02_zero_ceiling_is_invalid_argument() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    match encode_with_limits(
        &m,
        Limits {
            max_nodes: 0,
            ..Limits::default()
        },
    ) {
        Err(Error::InvalidArgument(message)) => {
            assert_eq!(message, "max_nodes must be non-zero");
        }
        other => panic!("R2-INF-ENC-02: a zero max_nodes must be InvalidArgument, got {other:?}"),
    }
    match encode_with_limits(
        &m,
        Limits {
            max_depth: 0,
            ..Limits::default()
        },
    ) {
        Err(Error::InvalidArgument(message)) => {
            assert_eq!(message, "max_depth must be non-zero");
        }
        other => panic!("R2-INF-ENC-02: a zero max_depth must be InvalidArgument, got {other:?}"),
    }
}

#[test]
fn r2_inf_enc02_encode_into_with_limits_leaves_out_empty_on_refusal() {
    // INF-L06 through the new entry point: a failed encode never leaves
    // a stale image behind.
    let mut m = InfinityModule::new();
    let string = m.push(Inode::Str("x".repeat(1025)));
    m.set_root(Some(string));
    let mut out = b"stale image".to_vec();
    let result = encode_into_with_limits(
        &m,
        &mut out,
        Limits {
            max_string_bytes: 1024,
            ..Limits::default()
        },
    );
    assert!(
        matches!(result, Err(Error::Limit { .. })),
        "R2-INF-ENC-02: the violating encode must fail, got {result:?}"
    );
    assert!(
        out.is_empty(),
        "R2-INF-ENC-02: a failed encode_into_with_limits must leave `out` empty"
    );
    encode_into_with_limits(&m, &mut out, Limits::default())
        .expect("R2-INF-ENC-02: the same module must encode under the defaults");
    assert_eq!(
        out,
        encode(&m).expect("module must encode"),
        "R2-INF-ENC-02: the refilled buffer must hold the fresh image"
    );
}

#[test]
fn r2_inf_enc02_control_tiny_round_trips() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let bytes = encode(&m).expect("R2-INF-ENC-02: a tiny module must encode");
    let decoded = decode(&bytes).expect("R2-INF-ENC-02: a tiny module must decode");
    assert!(
        decoded.structurally_eq(&m),
        "R2-INF-ENC-02: the tiny round-trip must preserve the module"
    );
}

// ---- ENC-02 formal-review rework round 1 (F1 + F2) ----------------------
// Probe-first: these tests FAIL on the pre-rework tree (LEG 06) with the
// reviewer's exact refusals, and pass once F1/F2 are fixed (LEG 11).

/// F1 probe module: 5,000 provenance entries under a raised
/// `max_prov_bytes` (1 MiB). Default `encode()` refuses it
/// (`"provenance"` 65,536); `encode_with_limits` admits it.
fn r1_f1_prov_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..5000)
        .map(|i| ProvEntry {
            key: format!("k{i:05}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: Some("probe".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    m
}

#[test]
fn r2_inf_enc02_r1_f1_raised_prov_limit_round_trips_with_canonical_proof() {
    // R2-INF-ENC-02 review round 1, F1 (HIGH): `Validated::new` decoded
    // with the caller's limits but re-encoded the canonical proof with
    // `Limits::default()`, so a raised-limit image was refused by its own
    // decode with `Limit { kind: "provenance", limit: 65536 }`. The proof
    // must run under the caller's limits (docs/spec/layout.md:808-810).
    let limits = Limits {
        max_prov_bytes: 1 << 20,
        ..Limits::default()
    };
    let m = r1_f1_prov_module();
    let bytes = encode_with_limits(&m, limits)
        .expect("R1-F1: 5,000 provenance entries fit a 1 MiB provenance ceiling");
    // Control: the lenient path never failed -- the refusal lived in the
    // canonical proof, not in the decode.
    decode_with(
        &bytes,
        DecodeOpts {
            limits,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("R1-F1: the raised-limit image must decode without the proof");
    let opts = DecodeOpts {
        limits,
        verify_canonical: true,
        ..DecodeOpts::default()
    };
    decode_with(&bytes, opts).expect(
        "R1-F1: the raised-limit image must decode with verify_canonical: true under the same limits",
    );
    validate_with(&bytes, opts).expect(
        "R1-F1: the raised-limit image must validate with verify_canonical: true under the same limits",
    );
}

#[test]
fn r2_inf_enc02_r1_f1_raised_string_limit_round_trips_with_canonical_proof() {
    // R1-F1, second shape from the review: a 64 MiB + 1 string under a
    // raised `max_string_bytes` (128 MiB) was refused by its own decode
    // with `Limit { kind: "string bytes", limit: 67108864 }`.
    let limits = Limits {
        max_string_bytes: 128 << 20,
        ..Limits::default()
    };
    let mut m = InfinityModule::new();
    let string = m.push(Inode::Str("x".repeat((64 << 20) + 1)));
    m.set_root(Some(string));
    let bytes = encode_with_limits(&m, limits)
        .expect("R1-F1: a 64 MiB + 1 string fits a 128 MiB string ceiling");
    let opts = DecodeOpts {
        limits,
        verify_canonical: true,
        ..DecodeOpts::default()
    };
    decode_with(&bytes, opts).expect(
        "R1-F1: the raised-limit string image must decode with verify_canonical: true under the same limits",
    );
    validate_with(&bytes, opts).expect(
        "R1-F1: the raised-limit string image must validate with verify_canonical: true under the same limits",
    );
}

/// F2 probe module: two `Str` nodes sharing one `size`-byte string, under
/// one `Array` root. The string is interned once (one string-heap entry)
/// but the decoded-bytes budget charges it once per use.
fn r1_f2_shared_string_module(size: usize) -> InfinityModule {
    let shared = "x".repeat(size);
    let mut m = InfinityModule::new();
    let first = m.push(Inode::Str(shared.clone()));
    let second = m.push(Inode::Str(shared));
    let root = m.push(Inode::Array {
        elements: vec![first, second],
    });
    m.set_root(Some(root));
    m
}

#[test]
fn r2_inf_enc02_r1_f2_strict_decoded_budget_refused_at_encode() {
    // R2-INF-ENC-02 review round 1, F2 (HIGH): `max_decoded_bytes` was
    // the one `Limits` field not enforced at encode. Two `Str` nodes
    // sharing a 600 KiB string charge 2 x 600 KiB = 1,228,800 decoded
    // bytes against the strict 1 MiB ceiling, while every strict image
    // ceiling is satisfied (1 string of 614,400 bytes, 3 nodes, image
    // 614,760 B). Pre-fix `encode_with_limits(strict)` returned `Ok` and
    // paranoid decode refused the image; post-fix the encode refuses with
    // the decoder's kind and limit.
    let m = r1_f2_shared_string_module(600 << 10);
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
    // Decode side, pinned on the default-encoded image (the default
    // decoded budget of 256 MiB admits the 1,228,800-byte charge, so the
    // default encode still succeeds and the paranoid decode refuses).
    let bytes = encode(&m).expect("R1-F2: the shared-string module fits the default limits");
    match decode_with(&bytes, DecodeOpts::paranoid()) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "decoded bytes");
            assert_eq!(limit, 1 << 20);
        }
        other => {
            panic!("R1-F2: paranoid decode must refuse with decoded bytes/1048576, got {other:?}")
        }
    }
}

#[test]
fn r2_inf_enc02_r1_f2_strict_decoded_budget_within_budget_round_trips() {
    // Admit side of the F2 boundary: two `Str` nodes sharing a 400 KiB
    // string charge 2 x 400 KiB = 819,200 decoded bytes, under the strict
    // 1 MiB ceiling. Strict encode admits it and paranoid decode accepts
    // it. Guards the mirror against over-charging (a mirror that charged
    // the interned string once per heap entry instead of once per use
    // would admit the F2 shape above; a mirror that double-counted would
    // refuse this one).
    let m = r1_f2_shared_string_module(400 << 10);
    let bytes = encode_with_limits(&m, Limits::strict())
        .expect("R1-F2: 2 x 400 KiB decoded bytes fit the strict 1 MiB ceiling");
    decode_with(&bytes, DecodeOpts::paranoid())
        .expect("R1-F2: the within-budget image must decode under paranoid limits");
}
