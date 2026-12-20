//! Alignment tests for the local `active-core` bridge surface (RELAY-7):
//! the core IR grew `ActiveType::Blob` / `ActiveType::OneOf`, schema-field
//! arguments (`format`, `description`, `enum_descriptions`, `requires`,
//! `removed_in`, `blob_media_type`, `blob_max_size`, `one_of`), schema-table
//! `meta`, a `Zeroizing<String>` secret value, blob values and
//! `ContentAddressed` / `Comprehension` nodes, and a borrowed
//! `EvalError::code()`. Each test pins one fixed error path: representable
//! constructs convert 1:1, unrepresentable semantic constructs refuse by
//! name, and documentation-only arguments drop as a documented loss.

#![cfg(feature = "active-core")]

use active_core::ir::{
    Module as CoreModule, Node as CoreNode, NodeId as CoreNodeId, SchemaField as CoreSchemaField,
    Value as CoreValue,
};
use active_core::types::ActiveType;
use active_infinity::interop::{from_active_core, to_active_core};
use active_infinity::{InfinityModule, Inode, SchemaFieldSpec, TypeSpec};

/// A core module whose root is the single given node.
fn core_root(node: CoreNode) -> CoreModule {
    let mut core = CoreModule::new("align.active");
    let id = core.add_node(node);
    core.root = Some(id);
    core
}

/// A core module whose root is a schema field of the given type, with the
/// field mutated by `fill` before lowering.
fn core_schema_field(typ: ActiveType, fill: impl FnOnce(&mut CoreSchemaField)) -> CoreModule {
    let mut field = CoreSchemaField::bare(typ, None);
    fill(&mut field);
    core_root(CoreNode::SchemaField { field })
}

fn refusal(core: &CoreModule) -> String {
    from_active_core(core)
        .expect_err("the construct must be refused, not silently dropped")
        .to_string()
}

#[test]
fn blob_schema_type_converts_both_ways() {
    let core = core_schema_field(ActiveType::Blob, |_| {});
    let lowered = from_active_core(&core).expect("bare Blob type lowers");
    let root = lowered.root().expect("root");
    match lowered.get(root) {
        Some(Inode::SchemaField(spec)) => assert_eq!(spec.typ, TypeSpec::Blob),
        other => panic!("expected a schema field, got {other:?}"),
    }
    let back = to_active_core(&lowered).expect("Blob type converts back");
    match &back.arena[0] {
        CoreNode::SchemaField { field } => {
            assert!(matches!(field.typ, ActiveType::Blob), "{:?}", field.typ);
            assert!(field.blob_media_type.is_none());
            assert!(field.blob_max_size.is_none());
            assert!(field.one_of.is_empty());
        }
        other => panic!("expected a core schema field, got {other:?}"),
    }
}

#[test]
fn one_of_schema_type_is_refused_by_name() {
    let core = core_schema_field(ActiveType::OneOf, |field| {
        field.one_of = vec![CoreNodeId(0)];
    });
    let message = refusal(&core);
    assert!(
        message.contains("does not carry OneOf schema types"),
        "{message}"
    );
    // The bare type with no branches (hand-built inconsistency) refuses
    // in `lower_type` itself, not only via the branch guard.
    let bare = core_schema_field(ActiveType::OneOf, |_| {});
    assert!(
        refusal(&bare).contains("does not carry OneOf schema types"),
        "bare OneOf refuses by name"
    );
}

#[test]
fn one_of_branches_without_the_type_are_refused() {
    // A hand-built field whose branches are present but whose type is not
    // OneOf is inconsistent; the branches must not drop silently either.
    let core = core_schema_field(ActiveType::Int, |field| {
        field.one_of = vec![CoreNodeId(0)];
    });
    assert!(refusal(&core).contains("OneOf"), "branches refuse by name");
}

#[test]
fn semantic_schema_field_arguments_are_refused_by_name() {
    for (name, fill) in [
        (
            "format",
            (|f: &mut CoreSchemaField| f.format = Some(CoreNodeId(0))) as fn(&mut CoreSchemaField),
        ),
        ("requires", |f: &mut CoreSchemaField| {
            f.requires = Some(CoreNodeId(0))
        }),
        ("removed_in", |f: &mut CoreSchemaField| {
            f.removed_in = Some("2.0.0".to_string())
        }),
        ("media_type", |f: &mut CoreSchemaField| {
            f.blob_media_type = Some(CoreNodeId(0))
        }),
        ("max_size", |f: &mut CoreSchemaField| {
            f.blob_max_size = Some(CoreNodeId(0))
        }),
    ] {
        let core = core_schema_field(ActiveType::Blob, fill);
        let message = refusal(&core);
        assert!(
            message.contains(name),
            "the {name} refusal must name the argument: {message}"
        );
    }
}

#[test]
fn documentation_schema_field_arguments_drop_as_a_documented_loss() {
    let mut core = CoreModule::new("align.active");
    let text = core.add_node(CoreNode::Literal(CoreValue::String("docs".to_string())));
    let mut field = CoreSchemaField::bare(ActiveType::Int, None);
    field.description = Some(text);
    field.enum_descriptions = Some(text);
    let id = core.add_node(CoreNode::SchemaField { field });
    core.root = Some(id);
    let lowered = from_active_core(&core).expect("documentation arguments lower");
    let back = to_active_core(&lowered).expect("and convert back");
    let field = back
        .arena
        .iter()
        .find_map(|node| match node {
            CoreNode::SchemaField { field } => Some(field),
            _ => None,
        })
        .expect("schema field survives");
    assert!(
        field.description.is_none(),
        "description is a documented loss"
    );
    assert!(field.enum_descriptions.is_none());
}

#[test]
fn schema_table_meta_is_refused_and_absent_meta_lowers() {
    let table = |meta: active_core::SchemaMeta| {
        core_root(CoreNode::SchemaTable {
            fields: Default::default(),
            closed: true,
            meta,
            contracts: Vec::new(),
        })
    };
    let lowered = from_active_core(&table(active_core::SchemaMeta::default()))
        .expect("absent meta lowers exactly");
    let back = to_active_core(&lowered).expect("and converts back");
    match &back.arena[0] {
        CoreNode::SchemaTable { meta, closed, .. } => {
            assert!(*closed);
            assert!(meta.version.is_none());
            assert!(meta.min_reader.is_none());
            assert!(meta.min_writer.is_none());
        }
        other => panic!("expected a schema table, got {other:?}"),
    }
    for meta in [
        active_core::SchemaMeta {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
        active_core::SchemaMeta {
            min_reader: Some("1.0.0".to_string()),
            ..Default::default()
        },
        active_core::SchemaMeta {
            min_writer: Some("1.0.0".to_string()),
            ..Default::default()
        },
    ] {
        let message = refusal(&table(meta));
        assert!(message.contains("schema table metadata"), "{message}");
    }
}

#[test]
fn secret_value_lowers_without_a_plain_string_clone() {
    let core = core_root(CoreNode::Literal(CoreValue::Secret(
        zeroize::Zeroizing::new("align-canary".to_string()),
    )));
    let lowered = from_active_core(&core).expect("secret value lowers");
    assert!(
        lowered.has_secret(),
        "the lowered module carries the secret"
    );
    let root = lowered.root().expect("root");
    assert!(
        matches!(lowered.get(root), Some(Inode::Secret(_))),
        "the secret lowers to a structural secret node"
    );
}

#[test]
fn blob_value_converts_both_ways_and_tainted_payload_refuses() {
    let hash = *blake3::hash(b"align-blob").as_bytes();
    let core = core_root(CoreNode::Literal(CoreValue::Blob {
        hash,
        size: 10,
        tainted: false,
        media_type: "text/plain".to_string(),
        payload: Some(b"align-blob".to_vec()),
    }));
    let lowered = from_active_core(&core).expect("blob value lowers");
    let root = lowered.root().expect("root");
    match lowered.get(root) {
        Some(Inode::Blob {
            hash: lowered_hash,
            size,
            tainted,
            media_type,
            payload,
        }) => {
            assert_eq!(*lowered_hash, hash);
            assert_eq!(*size, 10);
            assert!(!tainted);
            assert_eq!(media_type, "text/plain");
            assert_eq!(payload.as_deref(), Some(b"align-blob".as_slice()));
        }
        other => panic!("expected a blob node, got {other:?}"),
    }
    let back = to_active_core(&lowered).expect("blob converts back");
    assert!(matches!(
        &back.arena[0],
        CoreNode::Literal(CoreValue::Blob { .. })
    ));

    let tainted = core_root(CoreNode::Literal(CoreValue::Blob {
        hash,
        size: 10,
        tainted: true,
        media_type: "text/plain".to_string(),
        payload: Some(b"align-blob".to_vec()),
    }));
    assert!(
        refusal(&tainted).contains("tainted blob with a payload"),
        "a tainted blob carrying a payload is invalid in both IRs"
    );
}

#[test]
fn content_addressed_converts_both_ways() {
    let mut core = CoreModule::new("align.active");
    let media_type = core.add_node(CoreNode::Literal(CoreValue::String(
        "text/plain".to_string(),
    )));
    let data = core.add_node(CoreNode::Literal(CoreValue::String("hello".to_string())));
    let addressed = core.add_node(CoreNode::ContentAddressed { media_type, data });
    core.root = Some(addressed);
    let lowered = from_active_core(&core).expect("ContentAddressed lowers");
    let root = lowered.root().expect("root");
    assert!(matches!(
        lowered.get(root),
        Some(Inode::ContentAddressed { .. })
    ));
    let back = to_active_core(&lowered).expect("and converts back");
    assert!(back
        .arena
        .iter()
        .any(|node| matches!(node, CoreNode::ContentAddressed { .. })));
}

#[test]
fn comprehension_is_refused_by_name() {
    let mut core = CoreModule::new("align.active");
    let element = core.add_node(CoreNode::Ident("x".to_string()));
    let source = core.add_node(CoreNode::Array { elements: vec![] });
    let comprehension = core.add_node(CoreNode::Comprehension {
        element,
        binder: "x".to_string(),
        source,
    });
    core.root = Some(comprehension);
    let message = refusal(&core);
    assert!(message.contains("array comprehensions"), "{message}");
}

#[test]
fn schema_field_convert_fills_absent_arguments() {
    let mut module = InfinityModule::new();
    let field = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Int)));
    module.set_root(Some(field));
    let core = to_active_core(&module).expect("schema field converts");
    match &core.arena[0] {
        CoreNode::SchemaField { field } => {
            assert!(field.format.is_none());
            assert!(field.description.is_none());
            assert!(field.enum_descriptions.is_none());
            assert!(field.requires.is_none());
            assert!(field.removed_in.is_none());
            assert!(field.blob_media_type.is_none());
            assert!(field.blob_max_size.is_none());
            assert!(field.one_of.is_empty());
            assert!(field.span.is_none());
        }
        other => panic!("expected a core schema field, got {other:?}"),
    }
}

/// A core module whose root is a blob value with the given form.
fn core_blob(hash: [u8; 32], size: u64, tainted: bool, payload: Option<Vec<u8>>) -> CoreModule {
    core_root(CoreNode::Literal(CoreValue::Blob {
        hash,
        size,
        tainted,
        media_type: "text/plain".to_string(),
        payload,
    }))
}

/// An Infinity module whose root is a blob node with the given form.
fn infinity_blob(
    hash: [u8; 32],
    size: u64,
    tainted: bool,
    payload: Option<Vec<u8>>,
) -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Blob {
        hash,
        size,
        tainted,
        media_type: "text/plain".to_string(),
        payload,
    });
    module.set_root(Some(root));
    module
}

#[test]
fn blob_payload_form_is_verified_from_active_core() {
    // The codec verifies a materialised payload against its declared
    // size and hash at encode (`canonical.rs`); the bridge must refuse
    // the same inconsistent form at its own boundary instead of
    // lowering a hand-built core value into a module the codec would
    // reject (or, worse, whose payload does not match its identity).
    let hash = *blake3::hash(b"align-blob").as_bytes();

    // Wrong hash, isolated: the size agrees with the payload length,
    // so only the hash check can refuse this.
    let wrong_hash = core_blob(hash, 10, false, Some(b"evil-blob!".to_vec()));
    let message = refusal(&wrong_hash);
    assert!(message.contains("blob payload hash mismatch"), "{message}");

    // Wrong size, isolated: the payload hashes to the declared hash,
    // so only the size check can refuse this.
    let wrong_size = core_blob(hash, 5, false, Some(b"align-blob".to_vec()));
    let message = refusal(&wrong_size);
    assert!(
        message.contains("blob payload length disagrees with size"),
        "{message}"
    );

    // An empty payload is still a payload: it must hash to the
    // declared hash (here it does not), exactly as at encode.
    let empty_wrong_hash = core_blob(hash, 0, false, Some(Vec::new()));
    let message = refusal(&empty_wrong_hash);
    assert!(message.contains("blob payload hash mismatch"), "{message}");
}

#[test]
fn blob_payload_form_is_verified_to_active_core() {
    // The same verification on the way back: `validate_structure` has
    // no `Inode::Blob` arm, so without this check a hand-built module
    // could hand core a payload that does not match its identity.
    let hash = *blake3::hash(b"align-blob").as_bytes();

    let wrong_hash = infinity_blob(hash, 10, false, Some(b"evil-blob!".to_vec()));
    let message = to_active_core(&wrong_hash)
        .expect_err("a payload that does not hash to the declared hash must be refused")
        .to_string();
    assert!(message.contains("blob payload hash mismatch"), "{message}");

    let wrong_size = infinity_blob(hash, 5, false, Some(b"align-blob".to_vec()));
    let message = to_active_core(&wrong_size)
        .expect_err("a payload whose length disagrees with size must be refused")
        .to_string();
    assert!(
        message.contains("blob payload length disagrees with size"),
        "{message}"
    );

    let empty_wrong_hash = infinity_blob(hash, 0, false, Some(Vec::new()));
    let message = to_active_core(&empty_wrong_hash)
        .expect_err("an empty payload must still hash to the declared hash")
        .to_string();
    assert!(message.contains("blob payload hash mismatch"), "{message}");
}

#[test]
fn blob_without_payload_converts_both_ways() {
    // No payload, nothing to verify: a tainted blob (which must never
    // carry bytes) and a detached untainted blob both convert 1:1 in
    // both directions, with identity preserved. This pins the check
    // to payload-bearing blobs only.
    let hash = *blake3::hash(b"align-blob").as_bytes();
    for tainted in [true, false] {
        let core = core_blob(hash, 10, tainted, None);
        let lowered = from_active_core(&core).expect("payload-less blob lowers");
        let root = lowered.root().expect("root");
        match lowered.get(root) {
            Some(Inode::Blob {
                hash: lowered_hash,
                size,
                tainted: lowered_tainted,
                media_type,
                payload,
            }) => {
                assert_eq!(*lowered_hash, hash);
                assert_eq!(*size, 10);
                assert_eq!(*lowered_tainted, tainted);
                assert_eq!(media_type, "text/plain");
                assert!(payload.is_none());
            }
            other => panic!("expected a blob node, got {other:?}"),
        }
        let back = to_active_core(&lowered).expect("payload-less blob converts back");
        match &back.arena[0] {
            CoreNode::Literal(CoreValue::Blob {
                hash: back_hash,
                size,
                tainted: back_tainted,
                media_type,
                payload,
            }) => {
                assert_eq!(*back_hash, hash);
                assert_eq!(*size, 10);
                assert_eq!(*back_tainted, tainted);
                assert_eq!(media_type, "text/plain");
                assert!(payload.is_none());
            }
            other => panic!("expected a core blob value, got {other:?}"),
        }

        // Starting from a hand-built Infinity module, the same form
        // converts to core and back.
        let module = infinity_blob(hash, 10, tainted, None);
        let core = to_active_core(&module).expect("payload-less blob converts to core");
        let lowered = from_active_core(&core).expect("and lowers back");
        let root = lowered.root().expect("root");
        assert!(matches!(
            lowered.get(root),
            Some(Inode::Blob { payload: None, .. })
        ));
    }
}
