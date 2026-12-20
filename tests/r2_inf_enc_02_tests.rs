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

use active_infinity::layout::{Header, DIALECT_HASH_GOLDEN, FORMAT_MAJOR, FORMAT_MINOR};
use active_infinity::{
    decode, decode_with, encode, encode_into_with_limits, encode_with_limits, hash_image, validate,
    validate_with, AnnotationKind, Constraint, DecodeOpts, Error, InfinityModule, Inode,
    InterpPart, Limits, PatchOp, ProvEntry, ProvValue, Provenance, SchemaFieldSpec, SecretBytes,
    Section, TypeSpec, UnOp, UnitTag, Validated,
};

use active_infinity::stream::{
    apply_delta, encode_stream, DeltaOp, Frame, FrameKind, StreamDecoder,
};

/// Assert `result` is the `Limit` refusal for `kind` / `limit`.
/// Generic over the `Ok` type: `decode`'s `InfinityModule` is not `Debug`,
/// so the failure arms print only the `Error`, never the `Ok` value.
fn expect_limit<T>(result: Result<T, Error>, kind: &str, limit: u64) {
    match result {
        Err(Error::Limit {
            kind: got_kind,
            limit: got_limit,
        }) => {
            assert_eq!(got_kind, kind, "R2-INF-ENC-02: wrong limit kind");
            assert_eq!(got_limit, limit, "R2-INF-ENC-02: wrong limit for kind {kind}");
        }
        Err(other) => panic!("R2-INF-ENC-02: expected Error::Limit {{ kind: {kind:?}, limit: {limit} }}, got {other:?}"),
        Ok(_) => panic!("R2-INF-ENC-02: expected Error::Limit {{ kind: {kind:?}, limit: {limit} }}, got Ok"),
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

/// A chain of `arrays` nested `Array` nodes ending in one `Null` leaf,
/// with the root annotated: `arrays + 1` nodes, leaf depth `arrays + 1`.
/// The annotation makes the ordering pass render the root subject's
/// content key -- the fixture for the render-stack valve (row 1366).
fn annotated_array_chain(arrays: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut cur = module.push(Inode::Null);
    for _ in 0..arrays {
        cur = module.push(Inode::Array {
            elements: vec![cur],
        });
    }
    module.set_root(Some(cur));
    module.annotate(cur, AnnotationKind::Intent("row 1366".to_string()));
    module
}

/// Shape B at full scale: a chain whose deepest node is a `SecretRef`
/// to a literal-only `Interpolate`. Input depth `depth`; promotion
/// grows a `Secret` child under the `Interpolate`, so the encoded
/// depth is `depth + 1`.
fn shape_b_chain(depth: usize) -> InfinityModule {
    assert!(
        depth >= 2,
        "R2-INF-ENC-02: Shape B needs at least the SecretRef and the Interpolate"
    );
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let mut cur = secret_ref;
    for _ in 0..depth - 2 {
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
fn r2_inf_enc02_duplicate_annotations_is_now_refused_before_max_annotations() {
    // CAND-R2-INF-ENC-02-R3-DOC4 (LOW, row 1312) -- UPDATED at the
    // R2-INF-ENC-07 dispatch (deliberate, authorized): the old version of
    // this test pinned that 5,000 identical annotations encode `Ok` under
    // `Limits::strict()` (max_annotations 4096) because the canonical
    // table held 1 after dedup. Under ENC-07 exact duplicates are
    // REFUSED at `encode()` by `refuse_duplicate_annotations` at the
    // `prepare()` step-1c :706 pre-redaction site, so duplicates can
    // never reach the `check_prepared_limits` ceiling check and the
    // DOC4 property (the ceiling counts the deduped table, not the input
    // list) is vacuous for annotations; row 1312's pin is superseded
    // by ENC-07 (to be annotated at merge). The old observed behaviour
    // is recorded here, not asserted.
    assert!(Limits::strict().max_annotations < 5000);
    let mut m = InfinityModule::new();
    let node = m.push(Inode::Null);
    m.set_root(Some(node));
    for _ in 0..5000 {
        m.annotate(node, AnnotationKind::Intent("same intent".to_string()));
    }
    assert_eq!(
        m.annotations().len(),
        5000,
        "CAND-R2-INF-ENC-02-R3-DOC4: input list holds 5000 annotations"
    );
    let error = encode_with_limits(&m, Limits::strict())
        .expect_err("ENC-07: 5000 identical annotations must now be refused, not encoded Ok");
    assert_eq!(error.code(), "infinity/encode", "{error:?}");
    let message = match error {
        Error::Encode(message) => message.to_string(),
        other => panic!("ENC-07: expected Error::Encode, got {other:?}"),
    };
    assert!(
        message.contains("Intent") && message.contains("duplicated"),
        "ENC-07: the message must name the Intent kind and the duplication: {message}"
    );
    assert!(
        message.contains("one node"),
        "ENC-07: the message must name the single-node duplication: {message}"
    );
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

// ---- R2-INF-ENC-02 review round 2 (rework round 3) ---------------------
// Finding 1 (HIGH): the delta-generation leg of `StreamDecoder`
// re-encoded under `Limits::default()`; finding 3 (MEDIUM): only
// `Inode::Str` was pinned at encode, so the other mirror arms were
// untested. The tests below pin both, plus the F1+F2 intersection
// (see `tests/decode_budget_tests.rs`).

/// A module whose only content is a `Null` root plus `n` provenance
/// entries (`key: "k{i:05}"`, `Text("v")`): prov bytes are
/// `96 + 16 * n`, so 4000 entries (64,096 B) fit the default 64 KiB
/// provenance ceiling while 5000 (80,096 B) exceed it.
fn provenance_module(n: usize) -> InfinityModule {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..n)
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
fn r2_inf_enc02_r2_stream_delta_generation_uses_receiver_limits() {
    // R2-INF-ENC-02 review round 2, finding 1 (HIGH): after
    // `apply_delta_with_limits` merged under the receiver's ceilings, the
    // generation image was produced by `encode_with` (default limits) and
    // only afterwards validated under `self.limits` -- so a receiver built
    // with `max_prov_bytes = 1 MiB` accepted a 5000-entry module as a
    // first generation and refused every delta generation of it with the
    // default 64 KiB ceiling. The producer in this crate cannot emit
    // that stream either (`StreamEncoder::push_delta` encodes under the
    // defaults), so the delta frame is hand-built here in the narrow
    // string form (`SetProvenance` tag 7; opt strings, timestamp,
    // parent, entry count, then per entry key + `Text` value), and the
    // closing `End` carries the hash and size of the image the receiver
    // must produce under the raised limits. Pre-fix the `End` push
    // fails with `Limit { kind: "provenance", limit: 65536 }`.
    let raised = Limits {
        max_prov_bytes: 1 << 20,
        ..Limits::default()
    };
    let base = provenance_module(4000);
    // Generation 1 fits the default ceiling, so the public producer can
    // emit it; the receiver raises only `max_prov_bytes`.
    let frames = encode_stream(&base, 4096)
        .expect("R2-R1: the 4000-entry base fits the default provenance ceiling");
    let mut decoder = StreamDecoder::new().with_limits(raised);
    for frame in &frames {
        decoder
            .push(frame)
            .expect("R2-R1: generation 1 must be accepted");
    }
    // The delta: replace the provenance with 5000 entries.
    let new_entries: Vec<ProvEntry> = (0..5000)
        .map(|i| ProvEntry {
            key: format!("k{i:05}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    let new_prov = Provenance {
        producer: Some("probe".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries: new_entries,
    };
    let updated = apply_delta(&base, &[DeltaOp::SetProvenance(Some(new_prov.clone()))])
        .expect("R2-R1: the merge must succeed");
    let new_image = encode_with_limits(&updated, raised)
        .expect("R2-R1: the updated module fits the raised ceiling");
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(7); // SetProvenance
    payload.push(1); // Some
    payload.push(1); // producer: Some
    payload.extend_from_slice(&5u16.to_le_bytes());
    payload.extend_from_slice(b"probe");
    payload.push(0); // model: None
    payload.push(0); // tool: None
    payload.extend_from_slice(&0u64.to_le_bytes()); // timestamp_ms
    payload.push(0); // parent: None
    payload.extend_from_slice(&(new_prov.entries.len() as u32).to_le_bytes());
    for entry in &new_prov.entries {
        payload.extend_from_slice(&(entry.key.len() as u16).to_le_bytes());
        payload.extend_from_slice(entry.key.as_bytes());
        payload.push(0); // ProvValue::Text
        let ProvValue::Text(text) = &entry.value else {
            unreachable!("R2-R1: the fixture only builds Text values");
        };
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text.as_bytes());
    }
    let sequence = frames.len() as u64;
    decoder
        .push(&Frame::new(FrameKind::Delta, sequence, payload))
        .expect("R2-R1: the delta frame must be accepted");
    let mut end = Vec::new();
    end.extend_from_slice(&hash_image(&new_image).expect("R2-R1: the new image must hash"));
    end.extend_from_slice(&(new_image.len() as u64).to_le_bytes());
    decoder
        .push(&Frame::new(FrameKind::End, sequence + 1, end))
        .expect("R2-R1: the delta generation under raised limits must be accepted");
    let module = decoder
        .module()
        .expect("R2-R1: the decoder holds the updated module");
    assert_eq!(
        module
            .provenance()
            .expect("R2-R1: the module carries provenance")
            .entries
            .len(),
        5000
    );
    assert_eq!(
        decoder.image().expect("R2-R1: the decoder holds the image"),
        new_image.as_slice()
    );
}

// ---- Finding 3 (MEDIUM): one encode-side pin per mirror arm ----------
// Each fixture shares one payload across many nodes/entries, so the
// per-use decoded charge exceeds the strict 1 MiB budget while every
// other strict ceiling still passes (the heap/table charge counts the
// shared payload once). `check_prepared_decoded_budget` runs last, so
// a fixture tripping any other ceiling would fail here with that
// ceiling's kind instead -- the assertion is the pin.

#[test]
fn r2_inf_enc02_r2_f2_blob_payload_charged_per_blob_node() {
    // Two `Blob` nodes sharing one 600 KiB payload charge
    // 2 x (600 KiB + 24 B media type) = 1,228,848 decoded bytes; the
    // blob table holds one deduped 614,400-byte entry (under the strict
    // 1 MiB `blob bytes` ceiling) and each node's declared size is
    // 614,400 (under `blob size`).
    let payload = vec![0xABu8; 600 << 10];
    let hash = *blake3::hash(&payload).as_bytes();
    let mut m = InfinityModule::new();
    let first = m.push(Inode::Blob {
        hash,
        size: payload.len() as u64,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(payload.clone()),
    });
    let second = m.push(Inode::Blob {
        hash,
        size: payload.len() as u64,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(payload),
    });
    let root = m.push(Inode::Array {
        elements: vec![first, second],
    });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_unit_name_charged_per_quantity_node() {
    // One 32 KiB named unit shared by 40 `Quantity` nodes charges
    // 40 x 32 KiB = 1,310,720 decoded bytes; the units table holds one
    // entry and the string heap holds nothing for it (unit names are
    // not interned as strings), so no other strict ceiling trips.
    let name = "u".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let value = m.push(Inode::Int(1));
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Quantity {
            value,
            unit: UnitTag::Named(name.clone()),
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_table_field_charged_per_field() {
    // 100 `Table` nodes each carrying one field with the same 32 KiB
    // name charge 100 x (32 B tuple + 32 KiB) = 3,280,000 decoded
    // bytes; the name is interned once (32 KiB of string bytes).
    let name = "f".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let value = m.push(Inode::Null);
    let mut elems = Vec::new();
    for _ in 0..100 {
        elems.push(m.push(Inode::Table {
            fields: vec![(name.clone(), value)],
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_secret_charged_per_secret_node() {
    // Two `Secret` nodes sharing 600 KiB of secret bytes charge
    // 2 x 600 KiB = 1,228,800 decoded bytes. This arm cannot be pinned
    // under `Limits::strict()` itself: the secret-bytes ceiling there
    // is 64 KiB, and it charges the same per-node bytes the decoded
    // budget charges, so it always fires first (16x tighter). The
    // profile here raises only `max_secret_bytes` (to 2 MiB) and keeps
    // the strict 1 MiB decoded budget, so the refusal is the mirror's,
    // not the secret ceiling's.
    let limits = Limits {
        max_secret_bytes: 2 << 20,
        ..Limits::strict()
    };
    let mut m = InfinityModule::new();
    let first = m.push(Inode::Secret(SecretBytes::new(vec![b'x'; 600 << 10])));
    let second = m.push(Inode::Secret(SecretBytes::new(vec![b'x'; 600 << 10])));
    let root = m.push(Inode::Array {
        elements: vec![first, second],
    });
    m.set_root(Some(root));
    expect_limit(encode_with_limits(&m, limits), "decoded bytes", 1 << 20);
}

#[test]
fn r2_inf_enc02_r2_f2_env_name_charged_per_env_node() {
    // 40 `Env` nodes sharing one 32 KiB name charge
    // 40 x 32 KiB = 1,310,720 decoded bytes; the name is interned once.
    let name = "e".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Env {
            name: name.clone(),
            default: None,
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_interpolate_literal_charged_per_part() {
    // 40 `Interpolate` nodes each carrying one literal part with the
    // same 32 KiB string charge 40 x 32 KiB = 1,310,720 decoded bytes;
    // the literal is interned once.
    let literal = "l".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Interpolate {
            parts: vec![InterpPart::Literal(literal.clone())],
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_constrained_charged_per_item() {
    // Enum: 40 `Constrained` nodes each carrying the same 32 KiB enum
    // item charge 40 x 32 KiB = 1,310,720 decoded bytes; the item is
    // interned once.
    let item = "c".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let target = m.push(Inode::Null);
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Constrained {
            target,
            constraint: Constraint::Enum(vec![item.clone()]),
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
    // Pattern: the same shape charges the pattern string once per node.
    let mut m = InfinityModule::new();
    let target = m.push(Inode::Null);
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Constrained {
            target,
            constraint: Constraint::Pattern(item.clone()),
        }));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_patch_path_charged_per_op() {
    // Set: 40 `Patch` nodes with the same 32 KiB path charge
    // 40 x 32 KiB = 1,310,720 decoded bytes; the path is interned once.
    let path = "p".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let target = m.push(Inode::Null);
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Patch(PatchOp::Set {
            path: path.clone(),
            value: target,
        })));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
    // Rename: the same shape charges both paths once per node,
    // 40 x 2 x 32 KiB = 2,621,440 decoded bytes.
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::Patch(PatchOp::Rename {
            from: path.clone(),
            to: path.clone(),
        })));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_schema_field_charged_per_item() {
    // Enum: 40 `SchemaField` nodes each naming the same 32 KiB enum
    // item charge 40 x 32 KiB = 1,310,720 decoded bytes; the item is
    // interned once.
    let item = "s".repeat(32 << 10);
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::SchemaField(SchemaFieldSpec {
            typ: TypeSpec::Enum(vec![item.clone()]),
            min: None,
            max: None,
            min_len: None,
            max_len: None,
            pattern: None,
            default: None,
            deprecated: None,
        })));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
    // Deprecated: the same shape charges the deprecation note once
    // per field.
    let mut m = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..40 {
        elems.push(m.push(Inode::SchemaField(SchemaFieldSpec {
            typ: TypeSpec::String,
            min: None,
            max: None,
            min_len: None,
            max_len: None,
            pattern: None,
            default: None,
            deprecated: Some(item.clone()),
        })));
    }
    let root = m.push(Inode::Array { elements: elems });
    m.set_root(Some(root));
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_annotation_charged_per_annotation() {
    // `prepare` dedups identical annotations, so the fixtures use
    // distinct prose: 1000 `Intent` annotations of 1048 bytes each
    // charge 1000 x (40 B struct + 1048 B) = 1,088,000 decoded bytes,
    // while the string heap holds 1,048,000 bytes (under the strict
    // 1 MiB `string bytes` ceiling) and the annotation count (1000) is
    // under the strict 4096 ceiling.
    let mut m = InfinityModule::new();
    let node = m.push(Inode::Null);
    m.set_root(Some(node));
    for i in 0..1000 {
        let intent = format!("a{i:04}");
        let intent = format!("{intent}{}", "x".repeat(1048 - intent.len()));
        m.annotate(node, AnnotationKind::Intent(intent));
    }
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
    // Constraint: the same shape charges the constraint source once
    // per annotation. The expression target is a second node: an
    // annotation whose expr is the node it annotates is a self-cycle.
    let mut m = InfinityModule::new();
    let node = m.push(Inode::Null);
    let expr = m.push(Inode::Null);
    let root = m.push(Inode::Array {
        elements: vec![node, expr],
    });
    m.set_root(Some(root));
    for i in 0..1000 {
        let source = format!("s{i:04}");
        let source = format!("{source}{}", "x".repeat(1048 - source.len()));
        m.annotate(node, AnnotationKind::Constraint { source, expr });
    }
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_binding_charged_per_binding() {
    // 1000 bindings with distinct 1000-byte names, all to one node,
    // charge 1000 x (24 B + 32 B + 1000 B) = 1,056,000 decoded bytes;
    // the string heap holds 1,000,000 bytes (under the strict 1 MiB
    // `string bytes` ceiling) and the binding count (1000 + root) is
    // under the strict 4096 ceiling.
    let mut m = InfinityModule::new();
    let target = m.push(Inode::Null);
    m.set_root(Some(target));
    for i in 0..1000 {
        let name = format!("b{i:06}");
        let name = format!("{name}{}", "x".repeat(1000 - name.len()));
        m.bind(name, target);
    }
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_provenance_charged_per_entry() {
    // Two provenance entries sharing one 600 KiB `Text` value charge
    // 2 x (2 B key + 600 KiB + 64 B entry struct) = 1,228,932 decoded
    // bytes; the value is interned once (614,400 string bytes), the
    // section itself is 96 + 2 x 16 = 128 bytes (under the strict
    // 16 KiB `provenance` ceiling), and the working-bytes projection
    // (1,228,932) is under the strict 8 MiB ceiling.
    let text = "t".repeat(600 << 10);
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = ["k0", "k1"]
        .into_iter()
        .map(|key| ProvEntry {
            key: key.to_string(),
            value: ProvValue::Text(text.clone()),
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
        encode_with_limits(&m, Limits::strict()),
        "decoded bytes",
        1 << 20,
    );
}

#[test]
fn r2_inf_enc02_r2_f2_extension_charged_per_extension() {
    // Two extensions (distinct tags) sharing one 600 KiB payload charge
    // 2 x (32 B tuple + 600 KiB) = 1,228,864 decoded bytes. The extension
    // ceilings are raised for this fixture (R2-INF-LAY-01 added them): each
    // 600 KiB payload fits the 1 MiB per-entry cap and their 1,200 KiB sum
    // fits the 2 MiB aggregate cap, so the decoded-budget charge is what
    // fires; the image (~1.2 MiB) is under the strict 8 MiB `total bytes`
    // ceiling.
    let payload = vec![0xEAu8; 600 << 10];
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    m.add_extension(1, payload.clone());
    m.add_extension(2, payload);
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_extension_bytes: 2 << 20,
                max_extension_payload_bytes: 1 << 20,
                ..Limits::strict()
            },
        ),
        "decoded bytes",
        1 << 20,
    );
}

/// The row 1308 counterexample module (CAND-R2-INF-ENC-02-R3-DOC2): an
/// 8-node root `Array` holding a depth-4 chain (root depth 1) that ends in a
/// `SecretRef` to a literal-only `Interpolate`, plus four `Null` leaves that
/// pad the module to exactly 8 nodes without deepening it. Promotion appends
/// one `Secret` child under the `Interpolate` (one literal part), so the
/// prepared module holds 9 nodes at depth 5.
fn promotion_ordering_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let interp = m.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = m.push(Inode::SecretRef { locator: interp });
    let chain = m.push(Inode::Unary {
        op: UnOp::Neg,
        expr: secret_ref,
    });
    let leaves: Vec<_> = (0..4).map(|_| m.push(Inode::Null)).collect();
    let mut elements = vec![chain];
    elements.extend(leaves);
    let root = m.push(Inode::Array { elements });
    m.set_root(Some(root));
    m
}

#[test]
fn r2_inf_enc02_small_limits_promotion_ordering_depth_before_nodes() {
    // CAND-R2-INF-ENC-02-R3-DOC2 (LOW, row 1308): layout.md section 11 used
    // to state unconditionally that a module at the node ceiling whose
    // promotion would exceed it "is therefore refused at encode with
    // infinity/limit (kind "nodes")". That holds only when no other ceiling
    // is exceeded: in `prepare_with_limits`, the post-promotion
    // `check_combined_depth` sweep runs BEFORE `check_prepared_limits`, so a
    // module violating both post-promotion depth and node count reports
    // Error::Depth first. The sweep -- not the pre-promotion gate -- is the
    // refuser here: the fixture's input depth is 4, at the limit, while the
    // promoted depth is 5. The sweep identity is pinned by
    // `r2_inf_enc02_depth_promotion_small_limit`.
    // Both fixtures use the same 8-node module; only the profile differs.
    // The emitted image of the unrefused shape holds 9 nodes (8 + 1 promoted
    // Secret), proving the fixture really sits at the ceiling pre-promotion.
    let bytes = encode_with_limits(&promotion_ordering_module(), Limits::default())
        .expect("the ordering module fits the default limits");
    assert_eq!(
        span_count(&bytes, Section::Nodes),
        9,
        "the ordering module must emit 9 nodes (8 + 1 promoted Secret)"
    );
    // Shallow: only the node count is exceeded (9 nodes > 8, depth 5 <= 16),
    // so the refusal is kind "nodes".
    let shallow = Limits {
        max_nodes: 8,
        max_depth: 16,
        ..Default::default()
    };
    expect_limit(
        encode_with_limits(&promotion_ordering_module(), shallow),
        "nodes",
        8,
    );
    // CAND-R2-INF-ENC-02-R3-DOC2-R1-F2 (LOW, row 1351): the documented
    // sentence's second half -- the same 9-node image must refuse at
    // decode and at validate under the same shallow limits, with the
    // same kind/limit, not only at encode. `bytes` is the default-limits
    // encoding of the ordering module, asserted above to hold 9 nodes.
    let shallow_opts = DecodeOpts {
        limits: shallow,
        ..Default::default()
    };
    expect_limit(decode_with(&bytes, shallow_opts), "nodes", 8);
    expect_limit(validate_with(&bytes, shallow_opts), "nodes", 8);
    // Deep: BOTH ceilings are exceeded (9 nodes > 8, depth 5 > 4), so the
    // post-promotion depth sweep fires first with Error::Depth, not kind
    // "nodes" -- the row's exact counterexample parameters.
    let deep = Limits {
        max_nodes: 8,
        max_depth: 4,
        ..Default::default()
    };
    expect_depth(encode_with_limits(&promotion_ordering_module(), deep), 4);
}

#[test]
fn r2_inf_enc02_foreign_nine_node_image_total_bytes_before_nodes() {
    // CAND-R2-INF-ENC-02-R3-DOC2-R1-F1 (LOW, row 1350): layout.md section 11
    // used to state unconditionally that "a foreign image with that count is
    // refused by the validator with `infinity/limit` (kind "nodes")". The
    // validator refuses before the node count in other cases:
    // `Validated::new` returns `DialectMismatch` (src/validate.rs:70-71)
    // before anything else, and the total-byte ceiling returns kind
    // "total bytes" (src/validate.rs:74-79) before `validate_counts`
    // (src/validate.rs:80, nodes first at :3127-3128). The corrected
    // wording scopes the claim to an otherwise-conforming foreign image.
    // Both halves are pinned here on the row-1308 9-node image, decoded
    // with `verify_canonical: false` so the refusal under test is the
    // validator's, not the canonical proof's.
    let bytes = encode_with_limits(&promotion_ordering_module(), Limits::default())
        .expect("the ordering module fits the default limits");
    assert_eq!(
        span_count(&bytes, Section::Nodes),
        9,
        "the ordering module must emit 9 nodes (8 + 1 promoted Secret)"
    );
    // Otherwise-conforming: only the node count is exceeded (9 nodes > 8),
    // so the refusal is kind "nodes".
    let nodes_only = Limits {
        max_nodes: 8,
        ..Limits::default()
    };
    match decode_with(
        &bytes,
        DecodeOpts {
            limits: nodes_only,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    ) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "nodes");
            assert_eq!(limit, 8);
        }
        other => panic!(
            "R2-INF-ENC-02: the otherwise-conforming 9-node image must refuse with nodes/8, got {other:?}"
        ),
    }
    // The same image under the same max_nodes 8, but with the buffer one
    // byte past the total-byte ceiling, is refused with kind "total bytes"
    // -- the total-byte check (src/validate.rs:74-79) runs before
    // `validate_counts` (src/validate.rs:80).
    let total_bytes = Limits {
        max_nodes: 8,
        max_total_bytes: (bytes.len() - 1) as u64,
        ..Limits::default()
    };
    match decode_with(
        &bytes,
        DecodeOpts {
            limits: total_bytes,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    ) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "total bytes");
            assert_eq!(limit, (bytes.len() - 1) as u64);
        }
        other => panic!(
            "R2-INF-ENC-02: the 9-node image one byte past max_total_bytes must refuse with total bytes/{}, got {other:?}",
            bytes.len() - 1
        ),
    }
}

#[test]
fn r2_inf_enc02_table_fields_vs_string_bytes_first_kind_differs() {
    // CAND-R2-INF-ENC-02-R3-PIN1-R1-F3 (LOW, row 1357): the documented
    // "same first kind" contract is false for the deferred ceilings.
    // A Table with 100 fields and 10 KB of field names under
    // {max_fields: 50, max_string_bytes: 1000} is refused at encode
    // with kind "string bytes" -- check_prepared_limits runs in
    // validate_counts section order and reaches the string-bytes total
    // (src/canonical.rs) before any emitted-table check runs -- while
    // the same image decoded under the same limits is refused with
    // kind "fields" -- validate_counts (src/validate.rs) reaches the
    // fields count before the strings section. Both refuse
    // (fail-closed); only the reported first kind differs. The
    // corrected doc (src/canonical.rs prepare_with_limits +
    // check_prepared_limits rustdocs) lists the emitted-table counts
    // (children, fields, parts, edges, aux) and working bytes as
    // ordering exceptions to the same-first-kind claim; this test pins
    // that exception with the row's exact shape instead of asserting
    // first-kind equality. First-kind equality itself is the open rows
    // 1297/1302's territory (the underlying behaviour mismatch); if
    // parity ever becomes contractual this test must be updated to
    // assert equality. The 100 field names are distinct 100-byte names
    // (10,000 string bytes total, over the 1,000 ceiling), so the
    // strings count (100) stays under every other ceiling touched here.
    // Decode uses verify_canonical: false (row-1350 precedent) so the
    // refusal pinned is the validator's, not the canonical proof's.
    let mut m = InfinityModule::new();
    let value = m.push(Inode::Null);
    let mut fields = Vec::new();
    for i in 0..100 {
        let name = format!("f{i:03}{}", "x".repeat(96));
        fields.push((name, value));
    }
    let root = m.push(Inode::Table { fields });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(span_count(&bytes, Section::Fields), 100);
    assert_eq!(span_count(&bytes, Section::Strings), 100);
    assert_eq!(
        validate(&bytes).expect("image must validate").string_bytes,
        10_000
    );
    let limits = Limits {
        max_fields: 50,
        max_string_bytes: 1000,
        ..Limits::default()
    };
    expect_limit(encode_with_limits(&m, limits), "string bytes", 1000);
    expect_limit(
        decode_with(
            &bytes,
            DecodeOpts {
                limits,
                verify_canonical: false,
                ..DecodeOpts::default()
            },
        ),
        "fields",
        50,
    );
}

/// The row-1359 fixture: a current-format, current-dialect image of the
/// 3-node promotion-growth module (`promotion_growth_module` above:
/// Interpolate + SecretRef + Array root) stored UNPROMOTED, built with the
/// promotion-disabled derivative encoder (same method as the Shape B fixture
/// in tests/dialect_version_tests.rs and the fragment-scan proof fixture in
/// tests/r2_inf_canon03_nf_r1_f1_r1_l6_tests.rs). Content hash pinned; any
/// byte change to the fixture fails here first.
const UNPROMOTED_NODES_FIXTURE: &[u8] =
    include_bytes!("fixtures/enc02-r3-doc3-r1-f1-unpromoted-nodes.ainf");

#[test]
fn r2_inf_enc02_unpromoted_locator_node_ceiling_proof_refuses_nodes() {
    // CAND-R2-INF-ENC-02-R3-DOC3-R1-F1 (LOW, row 1359): layout.md section 6
    // used to state unconditionally that "an image admitted under raised
    // ceilings is not refused by its own proof". Counterexample (b): a
    // foreign unpromoted-locator image with K nodes is admitted under
    // max_nodes=K, but prepare() appends Secret children and the proof
    // re-encode is refused by check_prepared_limits with "nodes"
    // (src/canonical.rs:1370-1383). The fixture holds exactly 3 stored
    // nodes -- asserted through the lenient decode first, so a wrong-shape
    // fixture fails loudly at the count assertion, not at a confusing limit
    // assertion -- and promotion appends 2 Secret nodes (one per literal
    // part), so the prepared module holds 5.
    let header = Header::parse(UNPROMOTED_NODES_FIXTURE).expect("the fixture header parses");
    assert_eq!(
        (header.major, header.minor),
        (FORMAT_MAJOR, FORMAT_MINOR),
        "the fixture is the current format"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN,
        "the fixture carries the current dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(UNPROMOTED_NODES_FIXTURE).expect("hash the fixture")
        ),
        "df040789a35bd12d105cb2927322d1b541f63b9eed44ce0273b6108f3956c5cc",
        "the fixture bytes hash to the pinned content hash"
    );
    // Growth proven on the current encoder: the same module encodes to
    // 5 nodes (3 + 2 promoted Secrets), so the proof's refusal is the
    // promotion growth, not the stored shape.
    let promoted =
        encode(&promotion_growth_module()).expect("the growth module fits the default limits");
    assert_eq!(
        span_count(&promoted, Section::Nodes),
        5,
        "the growth module must emit 5 nodes (3 + 2 promoted Secrets)"
    );
    // Admitted: lenient validation and decode under max_nodes=3 accept
    // the 3-node image (structure only; the proof is off).
    let admitted = Limits {
        max_nodes: 3,
        ..Limits::default()
    };
    validate_with(
        UNPROMOTED_NODES_FIXTURE,
        DecodeOpts {
            limits: admitted,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("lenient validation must admit the 3-node unpromoted image under max_nodes=3");
    let decoded = decode_with(
        UNPROMOTED_NODES_FIXTURE,
        DecodeOpts {
            limits: admitted,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("lenient decode must admit the 3-node unpromoted image under max_nodes=3");
    assert_eq!(
        decoded.node_count(),
        3,
        "the fixture holds the 3-node unpromoted module"
    );
    // Refused by its own proof: the proof re-encodes under the same
    // max_nodes=3, promotion appends 2 Secret nodes (5 > 3), and
    // check_prepared_limits refuses kind "nodes" -- propagated as
    // infinity/limit by the proof (src/validate.rs:194-203), never
    // infinity/not-canonical.
    let proof_opts = DecodeOpts {
        limits: admitted,
        ..DecodeOpts::default()
    };
    expect_limit(
        validate_with(UNPROMOTED_NODES_FIXTURE, proof_opts),
        "nodes",
        3,
    );
    expect_limit(
        decode_with(UNPROMOTED_NODES_FIXTURE, proof_opts),
        "nodes",
        3,
    );
}
/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F4 (LOW, row 1358): the section-11
/// node-ceiling sentence used to attribute the refusal to
/// `check_prepared_limits` whenever no other ceiling was exceeded, but
/// the earlier vetoes run first: `check_annotation_graph`
/// (src/canonical.rs:753), `canonical_order` (:766),
/// `reject_fragments_in_labels` (:898) and `reject_secrets_in_labels`
/// (:964) all run before `check_prepared_limits` (:1306). This builder
/// is the row's shape: 3 input nodes (Interpolate + SecretRef + Table)
/// whose promotion appends one `Secret` per literal part, so the emitted
/// image holds 5 nodes -- exactly at a `max_nodes` of 5 -- while the
/// Table field name `label` is stored text the fragment veto can see.
fn promotion_overflow_module(label: &str) -> InfinityModule {
    let mut m = InfinityModule::new();
    let interp = m.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hunter-".to_string()),
            InterpPart::Literal("2".to_string()),
        ],
    });
    let secret_ref = m.push(Inode::SecretRef { locator: interp });
    let root = m.push(Inode::Table {
        fields: vec![(label.to_string(), secret_ref)],
    });
    m.set_root(Some(root));
    m
}

#[test]
fn r2_inf_enc02_at_ceiling_promotion_overflow_with_stored_fragment_refused_encode() {
    // The row's shape: at the node ceiling (5 emitted nodes, max_nodes 5)
    // with promotion overflow, carrying a stored fragment (the Table field
    // name holds the promoted fragment "hunter-"). The fragment veto
    // fires before check_prepared_limits, so the refusal is
    // infinity/encode, not the "nodes" limit.
    let m = promotion_overflow_module("hunter-label");
    assert_eq!(
        m.node_count(),
        3,
        "R2-INF-ENC-02: the growth module must hold 3 input nodes"
    );
    // Control: the same shape with a clean label encodes at the ceiling
    // and emits exactly 5 nodes -- the ceiling itself admits it, so the
    // refusal below is the fragment veto, not the ceiling.
    let clean = promotion_overflow_module("plain-label");
    let admitted = encode_with_limits(
        &clean,
        Limits {
            max_nodes: 5,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: 5 nodes fit a max_nodes of 5");
    assert_eq!(
        validate(&admitted).expect("image must validate").nodes,
        5,
        "R2-INF-ENC-02: promotion must emit 5 nodes from 3 input nodes"
    );
    let error = encode_with_limits(
        &m,
        Limits {
            max_nodes: 5,
            ..Limits::default()
        },
    )
    .expect_err("R2-INF-ENC-02: the stored fragment must refuse the at-ceiling encode");
    assert_eq!(error.code(), "infinity/encode", "{error:?}");
    assert!(
        matches!(error, Error::Encode(_)),
        "R2-INF-ENC-02: the fragment refusal must be Error::Encode, got {error:?}"
    );
    // Ordering: even one past the ceiling the fragment veto still wins --
    // it runs before check_prepared_limits, which would report "nodes".
    let error = encode_with_limits(
        &m,
        Limits {
            max_nodes: 4,
            ..Limits::default()
        },
    )
    .expect_err("R2-INF-ENC-02: the stored fragment must refuse even past the ceiling");
    assert_eq!(error.code(), "infinity/encode", "{error:?}");
    // The second caller-limits entry point enforces the same veto, and a
    // failed encode leaves the buffer empty (INF-L06).
    let mut out = Vec::new();
    let error = encode_into_with_limits(
        &m,
        &mut out,
        Limits {
            max_nodes: 5,
            ..Limits::default()
        },
    )
    .expect_err("R2-INF-ENC-02: encode_into_with_limits must refuse the stored fragment too");
    assert_eq!(error.code(), "infinity/encode", "{error:?}");
    assert!(
        out.is_empty(),
        "R2-INF-ENC-02: a failed encode must leave the buffer empty"
    );
}

/// The cycle variant of the row-1358 shape: the at-ceiling
/// promotion-growth module (3 input nodes, 5 emitted) whose annotation
/// graph is cyclic -- a Constraint on the Interpolate whose expression is
/// the Table closes the content loop table -> secret_ref -> interp.
fn promotion_overflow_cycle_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let interp = m.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hunter-".to_string()),
            InterpPart::Literal("2".to_string()),
        ],
    });
    let secret_ref = m.push(Inode::SecretRef { locator: interp });
    let table = m.push(Inode::Table {
        fields: vec![("x".to_string(), secret_ref)],
    });
    m.set_root(Some(table));
    m.annotate(
        interp,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: table,
        },
    );
    m
}

#[test]
fn r2_inf_enc02_at_ceiling_promotion_overflow_cyclic_refused_cycle() {
    // The row's cycle shape: at the node ceiling (5 emitted nodes,
    // max_nodes 5) with promotion overflow, carrying a cycle. The
    // annotation-graph veto runs before check_prepared_limits, so the
    // refusal is infinity/cycle, not the "nodes" limit.
    let m = promotion_overflow_cycle_module();
    assert_eq!(
        m.node_count(),
        3,
        "R2-INF-ENC-02: the growth module must hold 3 input nodes"
    );
    let error = encode_with_limits(
        &m,
        Limits {
            max_nodes: 5,
            ..Limits::default()
        },
    )
    .expect_err("R2-INF-ENC-02: the cycle must refuse the at-ceiling encode");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    assert!(
        matches!(error, Error::Cycle { .. }),
        "R2-INF-ENC-02: the cycle refusal must be Error::Cycle, got {error:?}"
    );
    // Control: the same cycle refuses under the defaults too -- the cycle,
    // not the ceiling, is the refusal.
    let error =
        encode(&m).expect_err("R2-INF-ENC-02: the cycle must refuse under the defaults too");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
}

/// A 150-deep array chain whose leaf Null carries a Constraint annotation
/// whose expression is the root: the annotation edge leaf -> root closes
/// the content loop root -> ... -> leaf, so the module is cyclic AND
/// deeper than any small `max_depth`. 150 nodes, leaf depth 150.
fn deep_cycle_chain() -> InfinityModule {
    let mut m = InfinityModule::new();
    let leaf = m.push(Inode::Null);
    let mut cur = leaf;
    for _ in 0..149 {
        cur = m.push(Inode::Array {
            elements: vec![cur],
        });
    }
    m.set_root(Some(cur));
    m.annotate(
        leaf,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: cur,
        },
    );
    m
}

#[test]
fn r2_inf_enc02_first_failing_check_keeps_its_code_mixed_nodes_depth() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F1 (LOW, row 1365): layout.md section
    // 11 used to state unconditionally that a module deeper than the
    // caller's ceiling "is refused at encode with `infinity/depth`". That
    // holds only when depth is the first violated check: in
    // `validate_structure` (src/ir.rs) the `max_nodes` check runs before
    // `check_depth`, and reachability (`encode.rs`) and cycles
    // (`check_acyclic`) run first too. A 101-node chain 101 deep under
    // Limits { max_nodes: 100, max_depth: 100 } violates BOTH ceilings, so
    // the refusal is `infinity/limit` (kind "nodes"), not
    // `infinity/depth` -- the row's exact probe parameters (F2-verified at
    // row 1313, 2 passed; re-verified live pre-edit, 3 passed in
    // scratch/doc1365/probe.log). Control: the same chain under
    // Limits { max_nodes: 1000, max_depth: 100 } violates depth only, so it
    // IS `infinity/depth` -- proving the fixture really is past the depth
    // ceiling and the nodes win is the ordering, not the shape.
    let m = array_chain(100);
    assert_eq!(
        m.node_count(),
        101,
        "R2-INF-ENC-02: the mixed fixture must hold 101 nodes"
    );
    let mixed = Limits {
        max_nodes: 100,
        max_depth: 100,
        ..Default::default()
    };
    expect_limit(encode_with_limits(&m, mixed), "nodes", 100);
    let depth_only = Limits {
        max_nodes: 1000,
        max_depth: 100,
        ..Default::default()
    };
    expect_depth(encode_with_limits(&m, depth_only), 100);
}

#[test]
fn r2_inf_enc02_first_failing_check_keeps_its_code_deep_cycle() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F1 (LOW, row 1365): the same
    // first-failing-check rule for cycles -- a 150-deep cyclic chain under
    // Limits { max_nodes: 1000, max_depth: 100 } violates depth, but the
    // cycle veto (`check_acyclic`, src/ir.rs) runs before `check_depth` in
    // `validate_structure`, so the refusal is `infinity/cycle`, not
    // `infinity/depth`. The helper closes the loop with an annotation edge
    // (leaf -> root), the same construction as
    // `promotion_overflow_cycle_module` above. Control: the same cycle
    // refuses under the defaults too -- the cycle, not the ceiling, is the
    // refusal.
    let m = deep_cycle_chain();
    assert_eq!(
        m.node_count(),
        150,
        "R2-INF-ENC-02: the deep-cycle fixture must hold 150 nodes"
    );
    let error = encode_with_limits(
        &m,
        Limits {
            max_nodes: 1000,
            max_depth: 100,
            ..Default::default()
        },
    )
    .expect_err("R2-INF-ENC-02: the deep cyclic chain must refuse");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    assert!(
        matches!(error, Error::Cycle { .. }),
        "R2-INF-ENC-02: the deep-cycle refusal must be Error::Cycle, got {error:?}"
    );
    let error =
        encode(&m).expect_err("R2-INF-ENC-02: the deep cycle must refuse under the defaults too");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
}

#[test]
fn r2_inf_enc02_annotated_70k_chain_at_raised_ceiling_hits_render_stack_valve() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F2 (LOW, row 1366): the "still
    // encodes" sentence is false for in-profile modules -- a 70,000-deep
    // nested Array chain annotated at the root, under `max_depth:
    // 100,000`, is inside the caller's ceiling, but the
    // annotation-ordering pass renders the root subject's content key
    // and the fixed 65,536-entry render-stack valve trips, so the
    // encode is refused with `infinity/limit` (kind "annotation key
    // render stack", limit 65,536). The valve is NOT scaled to
    // `limits.max_depth` (coordinator decision: documentation route).
    // Controls: the same chain unannotated encodes under the same
    // ceiling (the refusal is the annotation-key render, not depth),
    // and a 30,000-deep annotated chain encodes (about two stack
    // entries per level, ~60,000 < 65,536 -- below the valve).
    let m = annotated_array_chain(69_999);
    assert_eq!(
        m.node_count(),
        70_000,
        "R2-INF-ENC-02: the annotated fixture must hold 70,000 nodes"
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_depth: 100_000,
                ..Limits::default()
            },
        ),
        "annotation key render stack",
        65_536,
    );
    let m = array_chain(69_999);
    encode_with_limits(
        &m,
        Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: the unannotated 70k chain fits max_depth 100,000");
    let m = annotated_array_chain(29_999);
    assert_eq!(
        m.node_count(),
        30_000,
        "R2-INF-ENC-02: the annotated control must hold 30,000 nodes"
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: the annotated 30k chain fits the render-stack valve");
}

#[test]
fn r2_inf_enc02_shape_b_at_raised_ceiling_refused_depth() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F2 (LOW, row 1366): Shape B at the
    // ceiling -- input depth 8192, `max_depth: 8192`. Promotion adds a
    // Secret child under the Interpolate, so the encoded depth is 8193
    // and the encode is refused with `infinity/depth` limit 8192, even
    // though the INPUT depth is within the caller's ceiling: the
    // ceiling binds the post-promotion depth. Control: the same shape
    // fits `max_depth: 8193`, so the refusal is the +1 promotion
    // growth, not the shape itself.
    let m = shape_b_chain(8192);
    assert_eq!(
        m.node_count(),
        8192,
        "R2-INF-ENC-02: the Shape B fixture must hold 8192 nodes"
    );
    expect_depth(
        encode_with_limits(
            &m,
            Limits {
                max_depth: 8192,
                ..Limits::default()
            },
        ),
        8192,
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 8193,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: Shape B at 8192 fits max_depth 8193");
}

/// A module that is BOTH past the default depth ceiling (4096) and past
/// the default node ceiling (4,194,304): a 4097-deep array chain hung
/// under a wide root array holding 4,190,207 extra Null siblings, for
/// 4,194,305 nodes total and leaf depth 4098. The wide root keeps the
/// fixture cheap to build (one 4.19M-element Vec, no per-node allocation
/// beyond the arena pushes); a pure 4.19M-deep chain would cost one
/// allocation per node. All nodes are reachable from the root, the module
/// is acyclic and unannotated, so the nodes ceiling is the first violated
/// check.
fn default_path_mixed_nodes_depth_module() -> InfinityModule {
    let mut m = InfinityModule::new();
    let mut cur = m.push(Inode::Null);
    for _ in 0..4096 {
        cur = m.push(Inode::Array {
            elements: vec![cur],
        });
    }
    let chain_root = cur;
    let mut elements = Vec::with_capacity(4_190_208);
    elements.push(chain_root);
    for _ in 0..4_190_207 {
        elements.push(m.push(Inode::Null));
    }
    let root = m.push(Inode::Array { elements });
    m.set_root(Some(root));
    m
}

#[test]
fn r2_inf_enc02_first_failing_check_keeps_its_code_default_path_mixed_nodes_depth() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F1-R1-F1 (LOW, row 1497): the
    // default-path half of the depth-ceiling sentence in layout.md section
    // 11 was still unconditional -- "a module deeper than [4096] is refused
    // at encode with `infinity/depth`" -- but in `validate_structure`
    // (src/ir.rs) the `max_nodes` check runs before `check_depth`, and the
    // default path (`prepare()` -> `prepare_with_limits` with
    // `Limits::default()`, src/canonical.rs) is no exception. The default
    // node ceiling is 4,194,304 (`Limits::default().max_nodes`,
    // src/layout.rs -- NOT 4096, which is the `strict()` value the row as
    // filed carried; corrected live, see the checks log), so the fixture
    // holds 4,194,305 nodes at leaf depth 4098 and violates BOTH ceilings:
    // the refusal is `infinity/limit` (kind "nodes", limit 4194304), not
    // `infinity/depth` (probe-verified pre-edit, 1 passed in
    // scratch/doc1497/probe.log; fixture builds in ~0.6s). Control: the
    // bare 4097-deep chain (4097 nodes, inside the node ceiling) IS
    // `infinity/depth` -- proving the fixture really is past the depth
    // ceiling and the nodes win is the ordering, not the shape.
    let m = default_path_mixed_nodes_depth_module();
    assert_eq!(
        m.node_count(),
        4_194_305,
        "R2-INF-ENC-02: the default-path mixed fixture must hold 4194305 nodes"
    );
    expect_limit(encode(&m), "nodes", 4_194_304);
    let error = encode(&m).expect_err("R2-INF-ENC-02: the mixed fixture must refuse at encode");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    expect_depth(encode(&array_chain(4096)), 4096);
}

/// A chain of `unaries` nested `Unary` (`Neg`) nodes ending in one `Null`
/// leaf, with the root annotated: `unaries + 1` nodes, leaf depth
/// `unaries + 1`. The annotation makes the ordering pass render the root
/// subject's content key, like `annotated_array_chain` -- but a `Unary`
/// pushes only a `Visit` for its operand (src/canonical.rs), popped
/// before the render-stack length check, so the chain retains almost no
/// stack entries per level: the fixture for the shape-dependence of the
/// render-stack valve (row 1499).
fn annotated_unary_chain(unaries: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut cur = module.push(Inode::Null);
    for _ in 0..unaries {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    module.annotate(cur, AnnotationKind::Intent("row 1499".to_string()));
    module
}

#[test]
fn r2_inf_enc02_annotated_unary_70k_chain_at_raised_ceiling_encodes() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1 (LOW, row 1499): the
    // ~32,768-level render-stack threshold is shape-dependent, not a
    // universal annotated-subject limit. A 70,000-node annotated `Unary`
    // chain under `max_depth: 100,000` is inside the caller's ceiling
    // and encodes: each `Unary` pushes only a `Visit` for its operand
    // (the `I::Unary` arm of `render_key_prefix`), popped before the stack-length check
    // (the `render_key_exact` stack-length check), so the render retains about one entry
    // in total and the valve never trips -- unlike the nested single-element `Array`
    // chain of the same depth, which retains `Seq` + `Comma` per level
    // and trips (see the boundary test below). Probe-verified live
    // pre-edit (1 passed in scratch/doc1499/probe.log; the encode
    // emits 2,800,264 bytes -- the row's "sub-1-MiB" is the rendered
    // key, which fits the 1 MiB `KEY_BYTES` render budget).
    let m = annotated_unary_chain(69_999);
    assert_eq!(
        m.node_count(),
        70_000,
        "R2-INF-ENC-02: the annotated Unary fixture must hold 70,000 nodes"
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: the annotated Unary 70k chain encodes under max_depth 100,000");
}

#[test]
fn r2_inf_enc02_annotated_array_chain_render_stack_boundary() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1 (LOW, row 1499): pin the
    // render-stack boundary directly, for the nested single-element
    // `Array` fixture the ~32,768 threshold is scoped to. The valve
    // checks `stack.len() > MAX_RENDER_STACK` (65,536) after each pop
    // (the `render_key_exact` stack-length check), and an `Array` level retains `Seq` +
    // `Comma` (the `I::Array` arm of `render_key_seq_item`), so a chain of A arrays
    // retains 2A entries at the leaf `Visit` pop: A = 32,768 (32,769
    // nodes) peaks at exactly 65,536 and encodes, A = 32,769 (32,770
    // nodes) pops at 65,538 and is refused with `infinity/limit`
    // (kind "annotation key render stack", limit 65,536). Bisection
    // probe-verified live pre-edit (1 passed in
    // scratch/doc1499/probe.log); the row-1366 bisection said the same
    // (32,769 encodes, 32,770 trips).
    let m = annotated_array_chain(32_768);
    assert_eq!(
        m.node_count(),
        32_769,
        "R2-INF-ENC-02: the boundary fixture must hold 32,769 nodes"
    );
    encode_with_limits(
        &m,
        Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
    )
    .expect("R2-INF-ENC-02: the 32,769-node annotated Array chain encodes under max_depth 100,000");
    let m = annotated_array_chain(32_769);
    assert_eq!(
        m.node_count(),
        32_770,
        "R2-INF-ENC-02: the boundary fixture must hold 32,770 nodes"
    );
    expect_limit(
        encode_with_limits(
            &m,
            Limits {
                max_depth: 100_000,
                ..Limits::default()
            },
        ),
        "annotation key render stack",
        65_536,
    );
    let error = encode_with_limits(
        &m,
        Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
    )
    .expect_err("R2-INF-ENC-02: the 32,770-node annotated Array chain must refuse");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
}

/// R2-INF-LAY-01 (High): extensions have no byte ceiling -- a 2 MiB
/// extension payload sails through `Limits::strict()` at the validation
/// layer while the same 2 MiB as a blob is refused. The fix adds
/// `max_extension_bytes` (aggregate) and `max_extension_payload_bytes`
/// (per-entry) to `Limits`, enforced in `check_extensions` and mirrored in
/// `check_prepared_limits`, both refused with kind `"extension bytes"`.
/// This test pins the finding's own vector: one 2 MiB extension under strict.
#[test]
fn r2_inf_lay01_single_extension_over_strict_payload_cap() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Str("hello".to_string()));
    m.set_root(Some(root));
    m.add_extension(7, vec![0xABu8; 2 << 20]);
    // The shape encodes under the defaults (64 MiB extension ceilings).
    let bytes = encode(&m).expect("2 MiB extension must encode under the defaults");
    assert_eq!(validate(&bytes).expect("image must validate").extensions, 1);
    // Encode under strict refuses with the new kind (before the decoded
    // budget check, so the kind is "extension bytes", not "decoded bytes").
    expect_limit(
        encode_with_limits(&m, Limits::strict()),
        "extension bytes",
        1 << 20,
    );
    // Validate under strict refuses at the structural layer, with and
    // without the canonical proof (the proof's decoded-budget refusal used
    // to be the only thing standing between this image and a decoder).
    let strict_nocanon = DecodeOpts {
        limits: Limits::strict(),
        verify_hash: true,
        verify_canonical: false,
    };
    expect_limit(
        validate_with(&bytes, strict_nocanon),
        "extension bytes",
        1 << 20,
    );
    let strict_canon = DecodeOpts {
        limits: Limits::strict(),
        verify_hash: true,
        verify_canonical: true,
    };
    expect_limit(
        validate_with(&bytes, strict_canon),
        "extension bytes",
        1 << 20,
    );
}

/// R2-INF-LAY-01: the aggregate ceiling -- two 600-byte payloads each fit
/// a 1024-byte per-entry cap, but their 1200-byte sum exceeds the 1024-byte
/// aggregate cap, so the image is refused. Without the aggregate check the
/// split-dodge would sail through.
#[test]
fn r2_inf_lay01_split_dodge_aggregate_cap() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    m.add_extension(1, vec![0xABu8; 600]);
    m.add_extension(2, vec![0xCDu8; 600]);
    let bytes = encode(&m).expect("shape must encode under the defaults");
    assert_eq!(validate(&bytes).expect("image must validate").extensions, 2);
    let limits = Limits {
        max_extension_payload_bytes: 1024,
        max_extension_bytes: 1024,
        ..Limits::default()
    };
    expect_limit(encode_with_limits(&m, limits), "extension bytes", 1024);
    expect_limit(
        validate_with(
            &bytes,
            DecodeOpts {
                limits,
                verify_hash: true,
                verify_canonical: false,
            },
        ),
        "extension bytes",
        1024,
    );
}

/// R2-INF-LAY-01: a payload exactly at the per-entry cap (and exactly at
/// the aggregate cap, with a single payload) passes on both sides.
#[test]
fn r2_inf_lay01_payload_at_cap_passes() {
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    m.add_extension(1, vec![0xABu8; 1024]);
    let limits = Limits {
        max_extension_payload_bytes: 1024,
        max_extension_bytes: 1024,
        ..Limits::default()
    };
    let bytes = encode_with_limits(&m, limits).expect("1024-byte payload fits caps of 1024");
    let meta = validate_with(
        &bytes,
        DecodeOpts {
            limits,
            verify_hash: true,
            verify_canonical: true,
        },
    )
    .expect("1024-byte payload validates at caps of 1024");
    assert_eq!(meta.extensions, 1);
}

/// R2-INF-LAY-01 control: the same 2 MiB as a blob payload is still refused
/// with kind "blob bytes" -- the fix must not change the blob ceiling or
/// its kind string.
#[test]
fn r2_inf_lay01_blob_control_still_blob_bytes() {
    let blob_payload = vec![0xCDu8; 2 << 20];
    let blob_hash = *blake3::hash(&blob_payload).as_bytes();
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Blob {
        hash: blob_hash,
        size: blob_payload.len() as u64,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(blob_payload),
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("encode blob module");
    expect_limit(
        validate_with(
            &bytes,
            DecodeOpts {
                limits: Limits::strict(),
                verify_hash: true,
                verify_canonical: false,
            },
        ),
        "blob bytes",
        1 << 20,
    );
}
