//! Marathon I-11: the three-way merge's refusals, paths and bounds.
//!
//! These pin the properties the review found missing: paths are unambiguous,
//! a shape change is not mislabelled, metadata is base-aware and compared
//! redacted, annotations are order-insensitive, inputs are validated up front,
//! and an over-ceiling take is refused, while a shared cone is imported once and charged once.

use active_infinity::merge::{merge, ConflictKind, Merge, MAX_MERGE_NODES};
use active_infinity::{InfinityModule, Inode, NodeId, Provenance};

fn int_fields(fields: &[(&str, i64)]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut entries = Vec::new();
    for (name, value) in fields {
        let id = module.push(Inode::Int(*value));
        entries.push((name.to_string(), id));
    }
    let root = module.push(Inode::Table { fields: entries });
    module.set_root(Some(root));
    module
}

fn conflicts(result: Merge) -> Vec<active_infinity::Conflict> {
    match result {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("expected conflicts"),
    }
}

#[test]
fn a_field_name_with_a_dot_is_escaped_in_the_path() {
    let base = int_fields(&[("a.b", 1)]);
    let left = int_fields(&[("a.b", 2)]);
    let right = int_fields(&[("a.b", 3)]);
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "a\\.b");
    assert_eq!(found[0].kind, ConflictKind::ModifyModify);
}

#[test]
fn a_field_named_like_a_metadata_marker_is_escaped() {
    let base = int_fields(&[("<bindings>", 1)]);
    let left = int_fields(&[("<bindings>", 2)]);
    let right = int_fields(&[("<bindings>", 3)]);
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found[0].field, "\\<bindings>");
}

/// The base says `server` is an integer while both sides turned it into a
/// table: the shape changed, so the conflict belongs to `server` and is
/// `ModifyModify`. Descending would report `server.port` as an addition.
#[test]
fn a_non_table_base_is_not_descended_into() {
    let base = int_fields(&[("server", 1)]);
    let mut left = InfinityModule::new();
    let port = left.push(Inode::Int(8080));
    let server = left.push(Inode::Table {
        fields: vec![("port".into(), port)],
    });
    let root = left.push(Inode::Table {
        fields: vec![("server".into(), server)],
    });
    left.set_root(Some(root));

    let mut right = InfinityModule::new();
    let port = right.push(Inode::Int(9090));
    let server = right.push(Inode::Table {
        fields: vec![("port".into(), port)],
    });
    let root = right.push(Inode::Table {
        fields: vec![("server".into(), server)],
    });
    right.set_root(Some(root));

    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "server");
    assert_eq!(found[0].kind, ConflictKind::ModifyModify);
}

#[test]
fn annotations_in_a_different_order_do_not_conflict() {
    let mut base = int_fields(&[("a", 1)]);
    let mut left = int_fields(&[("a", 1)]);
    let mut right = int_fields(&[("a", 1)]);
    let base_root = base.root().expect("root");
    let left_root = left.root().expect("root");
    let right_root = right.root().expect("root");
    let intent = active_infinity::AnnotationKind::Intent("first".into());
    let flag = active_infinity::AnnotationKind::AiImmutable(true);
    base.annotate(base_root, intent.clone());
    base.annotate(base_root, flag.clone());
    // Same two annotations, added in the opposite order on each side.
    left.annotate(left_root, flag.clone());
    left.annotate(left_root, intent.clone());
    right.annotate(right_root, intent);
    right.annotate(right_root, flag);

    assert!(
        merge(&base, &left, &right)
            .expect("merge")
            .module()
            .is_some(),
        "annotation insertion order is not a semantic difference"
    );
}

#[test]
fn a_one_sided_extension_is_adopted() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let mut right = int_fields(&[("a", 1)]);
    right.set_extensions(vec![(7, b"extension".to_vec())]);

    let module = merge(&base, &left, &right)
        .expect("merge")
        .into_module()
        .expect("a one-sided extension is adopted");
    assert_eq!(module.extensions(), &[(7, b"extension".to_vec())]);
}

#[test]
fn different_extensions_on_both_sides_conflict() {
    let base = int_fields(&[("a", 1)]);
    let mut left = int_fields(&[("a", 1)]);
    left.set_extensions(vec![(7, b"left".to_vec())]);
    let mut right = int_fields(&[("a", 1)]);
    right.set_extensions(vec![(7, b"right".to_vec())]);

    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found[0].field, "<extensions>");
}

/// A secret in one side's provenance must not be comparable as text: an
/// attacker who guesses it would otherwise see the merge turn clean.
#[test]
fn provenance_text_is_compared_redacted() {
    let base = int_fields(&[("a", 1)]);
    let mut left = int_fields(&[("a", 1)]);
    left.set_provenance(Some(Provenance {
        producer: Some("hunter2".into()),
        ..Provenance::default()
    }));
    let mut right = int_fields(&[("a", 1)]);
    let _secret = right.push(Inode::Secret(active_infinity::SecretBytes::from("hunter2")));
    right.set_provenance(Some(Provenance {
        producer: Some("hunter2".into()),
        ..Provenance::default()
    }));

    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(found[0].field, "<provenance>", "{found:?}");
}

#[test]
fn a_dangling_reference_is_refused_before_any_comparison() {
    let mut bad = InfinityModule::new();
    let dangling = bad.push(Inode::Ref(NodeId::NONE));
    bad.set_root(Some(dangling));
    let good = int_fields(&[("a", 1)]);

    let error = merge(&good, &good, &bad).expect_err("a dangling input is refused");
    assert_eq!(error.code(), "infinity/node-ref", "{error}");
}

/// One over-ceiling take is refused by the INPUT node-count ceiling, not by
/// the import budget (Bud Option 1, §296; I-11 #1: arena growth bounded).
/// A single take of one table with `MAX_MERGE_NODES + 1` = 262,145 `Int`
/// entries holds a cone of 262,146 nodes, so the right module itself has
/// `node_count()` 262,147 — over the 262,144 ceiling — and the `:211`
/// input-count gate (`"merge node count"`) fires before any import work
/// happens. The import budget now charges APPENDED (materialised) nodes
/// only, so a shared cone is charged once; under the new accounting the
/// import budget is subsumed by the input gate (`imported` can never
/// exceed `right.node_count()`, which the input ceiling already bounds).
/// The input ceiling still bounds every input module and the output
/// ceiling still bounds the merged module.
#[test]
fn the_input_ceiling_refuses_a_single_over_ceiling_take() {
    let entries = MAX_MERGE_NODES + 1;
    let mut right = InfinityModule::new();
    let mut cone_fields = Vec::with_capacity(entries);
    for index in 0..entries {
        let value = right.push(Inode::Int(index as i64));
        cone_fields.push((format!("k{index}"), value));
    }
    let cone = right.push(Inode::Table {
        fields: cone_fields,
    });
    let root = right.push(Inode::Table {
        fields: vec![("a".into(), cone)],
    });
    right.set_root(Some(root));
    let right_nodes = right.node_count();
    let cone_nodes = entries + 1;
    println!(
        "MARATHON-A: entries={entries} cone_nodes={cone_nodes} right_node_count={right_nodes} ceiling={MAX_MERGE_NODES}"
    );

    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let error = merge(&base, &left, &right).expect_err("the input ceiling refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(
        error.to_string().contains("merge node count"),
        "MARATHON-A: entries={entries} cone_nodes={cone_nodes} right_node_count={right_nodes} ceiling={MAX_MERGE_NODES} error={error}"
    );
}

/// The root-table slot for `name`, if the module root is a table.
fn root_field(module: &InfinityModule, name: &str) -> Option<NodeId> {
    let root = module.root()?;
    let Inode::Table { fields } = module.get(root)? else {
        return None;
    };
    fields.iter().find(|(n, _)| n == name).map(|(_, id)| *id)
}

/// Two fields that both take one large shared cone merge Clean with exactly
/// ONE copy of the cone (Bud Option 1, §296; I-11 #1: arena growth bounded
/// — k takes of one cone grow the arena by N, not k x N). The import
/// budget charges APPENDED (materialised) nodes only: the second take
/// appends nothing, so `imported` is 131,074 and the merged module has
/// `node_count` 131,075, with both fields resolving to the SAME node
/// (`a_id == b_id`) — the sharing is pinned, not just Clean. The input
/// ceiling still bounds every input module and the output ceiling still
/// bounds the merged module.
#[test]
fn two_takes_of_a_shared_cone_merge_clean_with_one_copy() {
    let half = (MAX_MERGE_NODES / 2) + 1;
    let mut right = InfinityModule::new();
    let mut entries = Vec::with_capacity(half);
    for index in 0..half {
        let value = right.push(Inode::Int(index as i64));
        entries.push((format!("k{index}"), value));
    }
    let cone = right.push(Inode::Table { fields: entries });
    let root = right.push(Inode::Table {
        fields: vec![("a".into(), cone), ("b".into(), cone)],
    });
    right.set_root(Some(root));
    println!(
        "PROBE-B: half={half} cone_nodes={} right_node_count={} ceiling={MAX_MERGE_NODES}",
        half + 1,
        right.node_count()
    );

    let base = int_fields(&[("a", 1), ("b", 2)]);
    let left = int_fields(&[("a", 1), ("b", 2)]);
    let merged = match merge(&base, &left, &right).expect("merge") {
        Merge::Clean(module) => *module,
        Merge::Conflicts(conflicts) => panic!("PROBE-B: unexpected conflicts: {conflicts:?}"),
    };
    let a_id = root_field(&merged, "a").unwrap();
    let b_id = root_field(&merged, "b").unwrap();
    println!(
        "PROBE-B: node_count={} a_id={a_id:?} b_id={b_id:?}",
        merged.node_count()
    );
    assert_eq!(merged.node_count(), 131_075, "cone 131,074 + root");
    assert_eq!(a_id, b_id, "a and b must stay the same node");
}

/// A node can hold far more fields than the node budget counts nodes. A wide
/// array must be refused before its whole child list is pushed or mapped.
#[test]
fn a_wide_array_is_refused_before_it_is_walked() {
    // One more than the merge edge ceiling (4 x MAX_MERGE_NODES).
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(7));
    let wide = module.push(Inode::Array {
        elements: vec![leaf; 1_048_577],
    });
    let root = module.push(Inode::Table {
        fields: vec![("wide".into(), wide)],
    });
    module.set_root(Some(root));

    let error = merge(&module, &module, &module).expect_err("the width is refused");
    assert_eq!(error.code(), "infinity/limit", "{error}");
}

/// Equality re-encodes a fragment per field, so one shared large value under
/// many fields must be charged in bytes, not only in nodes.
#[test]
fn a_shared_large_value_is_charged_in_bytes() {
    let mut module = InfinityModule::new();
    let text = "x".repeat(2 << 20);
    let value = module.push(Inode::Str(text));
    let mut fields = Vec::new();
    for index in 0..200 {
        fields.push((format!("f{index:03}"), value));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));

    let error =
        merge(&module, &module, &module).expect_err("the encoded work exceeds the byte budget");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(error.to_string().contains("bytes"), "{error}");
    // The probe re-encodes 400 MiB against a 256 MiB merge byte budget.
}
