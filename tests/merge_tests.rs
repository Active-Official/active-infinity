//! Three-way merge: clean merges produce a canonical module, and every
//! incompatible change reports its typed conflict.

use std::collections::BTreeMap;

use active_infinity::{
    content_hash, decode, encode, merge, ConflictKind, Error, InfinityModule, Inode, InterpPart,
    Merge, UnOp,
};

fn table(fields: &[(&str, Inode)]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut nodes = Vec::with_capacity(fields.len());
    for (name, node) in fields {
        let id = module.push(node.clone());
        nodes.push(((*name).to_string(), id));
    }
    let root = module.push(Inode::Table { fields: nodes });
    module.set_root(Some(root));
    module
}

fn int_fields(fields: &[(&str, i64)]) -> InfinityModule {
    table(
        &fields
            .iter()
            .map(|(name, value)| (*name, Inode::Int(*value)))
            .collect::<Vec<_>>(),
    )
}

fn ints(module: &InfinityModule) -> BTreeMap<String, i64> {
    let root = module.root().expect("root");
    let Inode::Table { fields } = module.get(root).expect("root node") else {
        panic!("root is not a table");
    };
    fields
        .iter()
        .map(|(name, id)| {
            let Inode::Int(value) = module.get(*id).expect("value") else {
                panic!("field {name} is not an int");
            };
            (name.clone(), *value)
        })
        .collect()
}

fn clean(result: Merge) -> InfinityModule {
    match result.into_module() {
        Some(module) => module,
        None => panic!("unexpected conflicts"),
    }
}

fn conflicts(result: Merge) -> Vec<active_infinity::Conflict> {
    match result {
        Merge::Clean(_) => panic!("expected conflicts"),
        Merge::Conflicts(conflicts) => conflicts,
    }
}

#[test]
fn a_clean_merge_takes_each_sides_change() {
    let base = int_fields(&[("a", 1), ("b", 2), ("c", 3)]);
    let left = int_fields(&[("a", 10), ("b", 2), ("c", 3)]);
    let right = int_fields(&[("a", 1), ("b", 20), ("c", 3)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let fields = ints(&merged);
    assert_eq!(fields["a"], 10);
    assert_eq!(fields["b"], 20);
    assert_eq!(fields["c"], 3);
}

#[test]
fn identical_changes_merge_once() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 5)]);
    let right = int_fields(&[("a", 5)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert_eq!(ints(&merged)["a"], 5);
}

#[test]
fn an_add_on_one_side_is_taken() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1), ("b", 2)]);
    let right = int_fields(&[("a", 1)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert_eq!(ints(&merged)["b"], 2);
}

#[test]
fn the_same_addition_on_both_sides_is_clean() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1), ("d", 4)]);
    let right = int_fields(&[("a", 1), ("d", 4)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert_eq!(ints(&merged)["d"], 4);
}

#[test]
fn different_additions_conflict() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1), ("d", 4)]);
    let right = int_fields(&[("a", 1), ("d", 5)]);
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].field, "d");
    assert_eq!(conflicts[0].kind, ConflictKind::AddAdd);
}

#[test]
fn different_modifications_conflict() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 2)]);
    let right = int_fields(&[("a", 3)]);
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts[0].field, "a");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
}

#[test]
fn delete_versus_modify_conflicts() {
    let base = int_fields(&[("a", 1), ("b", 2)]);
    let left = int_fields(&[("b", 2)]);
    let right = int_fields(&[("a", 9), ("b", 2)]);
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts[0].field, "a");
    assert_eq!(conflicts[0].kind, ConflictKind::DeleteModify);
}

#[test]
fn a_delete_on_one_side_wins_over_an_unchanged_field() {
    let base = int_fields(&[("a", 1), ("b", 2)]);
    let left = int_fields(&[("b", 2)]);
    let right = int_fields(&[("a", 1), ("b", 2)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let fields = ints(&merged);
    assert!(!fields.contains_key("a"));
    assert_eq!(fields["b"], 2);
}

#[test]
fn a_non_table_root_is_a_kind_mismatch() {
    let mut base = InfinityModule::new();
    let root = base.push(Inode::Int(1));
    base.set_root(Some(root));
    let left = int_fields(&[("a", 1)]);
    let right = int_fields(&[("a", 1)]);
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts[0].kind, ConflictKind::KindMismatch);
}

#[test]
fn the_merged_module_is_canonical_and_stable() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 2), ("left_only", 7)]);
    let right = int_fields(&[("a", 1), ("right_only", 8)]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let image = encode(&merged).expect("encode");
    let decoded = decode(&image).expect("decode");
    assert_eq!(ints(&decoded)["left_only"], 7);
    assert_eq!(ints(&decoded)["right_only"], 8);
    assert_eq!(
        content_hash(&image).expect("hash"),
        content_hash(&encode(&decoded).expect("re-encode")).expect("hash again")
    );
}

#[test]
fn nested_tables_compare_by_content() {
    // Build base { cfg = { x = 1, y = 2 } }, left unchanged, right { x = 1, y = 3 }.
    let nested = |y: i64, z: i64| {
        let mut module = InfinityModule::new();
        let x = module.push(Inode::Int(1));
        let y_node = module.push(Inode::Int(y));
        let z_node = module.push(Inode::Int(z));
        let inner = module.push(Inode::Table {
            fields: vec![
                ("x".to_string(), x),
                ("y".to_string(), y_node),
                ("z".to_string(), z_node),
            ],
        });
        let root = module.push(Inode::Table {
            fields: vec![("cfg".to_string(), inner)],
        });
        module.set_root(Some(root));
        module
    };
    let base = nested(2, 0);
    let left = nested(2, 0);
    let right = nested(3, 0);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let root = merged.root().expect("root");
    let Inode::Table { fields } = merged.get(root).expect("root node") else {
        panic!("root");
    };
    let cfg = fields
        .iter()
        .find(|(name, _)| name == "cfg")
        .expect("cfg")
        .1;
    let Inode::Table { fields: inner } = merged.get(cfg).expect("cfg node") else {
        panic!("cfg");
    };
    let y = inner.iter().find(|(name, _)| name == "y").expect("y").1;
    assert_eq!(merged.get(y), Some(&Inode::Int(3)));
}

#[test]
fn a_conflict_returns_no_module() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 2)]);
    let right = int_fields(&[("a", 3)]);
    let result = merge(&base, &left, &right).expect("merge");
    assert!(result.module().is_none());
    assert_eq!(result.conflicts().len(), 1);
}

/// A module-level component changed on one side only is adopted: metadata is
/// base-aware, like a field.
#[test]
fn a_binding_added_on_one_side_is_adopted() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let mut right = int_fields(&[("a", 1)]);
    let root = right.root().expect("root");
    right.bind("extra", root);

    let merged = merge(&base, &left, &right).expect("merge");
    let module = merged.module().expect("a one-sided binding is adopted");
    assert!(
        module.bindings().iter().any(|(name, _)| name == "extra"),
        "the binding is carried"
    );
}

/// Two sides that add the same binding name to different values disagree.
#[test]
fn a_binding_changed_differently_on_both_sides_conflicts() {
    let base = int_fields(&[("a", 1)]);
    let left = bound_module(&[("a", 1)], 100);
    let right = bound_module(&[("a", 1)], 200);

    match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => {
            assert_eq!(conflicts[0].field, "<bindings>", "{conflicts:?}");
            assert_eq!(conflicts[0].kind, ConflictKind::KindMismatch);
        }
        Merge::Clean(_) => panic!("a retargeted binding must not merge cleanly"),
    }
}

#[test]
fn a_provenance_changed_on_one_side_is_adopted() {
    use active_infinity::Provenance;

    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let mut right = int_fields(&[("a", 1)]);
    right.set_provenance(Some(Provenance {
        producer: Some("agent-b".into()),
        ..Provenance::default()
    }));

    let module = merge(&base, &left, &right)
        .expect("merge")
        .into_module()
        .expect("a one-sided provenance is adopted");
    assert_eq!(
        module
            .provenance()
            .and_then(|prov| prov.producer.as_deref()),
        Some("agent-b")
    );
}

#[test]
fn a_provenance_changed_differently_on_both_sides_conflicts() {
    use active_infinity::Provenance;

    let mut base = int_fields(&[("a", 1)]);
    base.set_provenance(Some(Provenance {
        producer: Some("agent-base".into()),
        ..Provenance::default()
    }));
    let mut left = int_fields(&[("a", 1)]);
    left.set_provenance(Some(Provenance {
        producer: Some("agent-left".into()),
        ..Provenance::default()
    }));
    let mut right = int_fields(&[("a", 1)]);
    right.set_provenance(Some(Provenance {
        producer: Some("agent-right".into()),
        ..Provenance::default()
    }));

    match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => {
            assert_eq!(conflicts[0].field, "<provenance>", "{conflicts:?}");
        }
        Merge::Clean(_) => panic!("different provenance must not merge cleanly"),
    }
}

/// Equality of secrets is an oracle (`SECURITY.md` I-2). A field whose subtree
/// reaches a secret conflicts even when both sides are byte-identical, so the
/// outcome never reveals whether two secrets match.
#[test]
fn a_secret_field_never_merges_cleanly_even_when_both_sides_agree() {
    use active_infinity::SecretBytes;

    let base = table(&[("s", Inode::Str("plain".into()))]);
    let left = table(&[("s", Inode::Secret(SecretBytes::new(b"hunter2".to_vec())))]);
    let right = table(&[("s", Inode::Secret(SecretBytes::new(b"hunter2".to_vec())))]);

    match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => {
            assert_eq!(conflicts[0].field, "s");
            assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
        }
        Merge::Clean(_) => panic!("a secret field must not merge cleanly"),
    }

    // A secret on only one side is also a conflict.
    let plain = table(&[("s", Inode::Str("plain".into()))]);
    match merge(&base, &left, &plain).expect("merge") {
        Merge::Conflicts(conflicts) => assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify),
        Merge::Clean(_) => panic!("a one-sided secret must not merge cleanly"),
    }

    // An unrelated field still merges while another field holds a secret: the
    // walk is over the compared subtree, not the whole module.
    let base = table(&[("s", Inode::Str("plain".into())), ("n", Inode::Int(1))]);
    let left = table(&[
        ("s", Inode::Secret(SecretBytes::new(b"a".to_vec()))),
        ("n", Inode::Int(2)),
    ]);
    let right = table(&[
        ("s", Inode::Secret(SecretBytes::new(b"a".to_vec()))),
        ("n", Inode::Int(1)),
    ]);
    // The secret field conflicts; the merge still reports only that field.
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("the secret field must conflict"),
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].field, "s");
}

fn root_field_names(module: &InfinityModule) -> Vec<String> {
    let root = module.root().expect("root");
    let Inode::Table { fields } = module.get(root).expect("root node") else {
        panic!("root is not a table");
    };
    fields.iter().map(|(name, _)| name.clone()).collect()
}

/// A root table whose `s` field is a table holding a secret `tok` and a plain
/// int `v`, plus a plain int field `n`.
fn secret_table_module(secret: &[u8], v: i64) -> InfinityModule {
    use active_infinity::SecretBytes;

    let mut module = InfinityModule::new();
    let tok = module.push(Inode::Secret(SecretBytes::new(secret.to_vec())));
    let value = module.push(Inode::Int(v));
    let s = module.push(Inode::Table {
        fields: vec![("tok".to_string(), tok), ("v".to_string(), value)],
    });
    let n = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), s), ("n".to_string(), n)],
    });
    module.set_root(Some(root));
    module
}

/// INF-MERGE-07: a secret field deleted on one side and kept unchanged on the
/// other merges cleanly as a deletion. Deleting removes the secret instead of
/// comparing or preserving it, so the outcome cannot be used to guess a
/// secret value (`SECURITY.md` I-2); the keeper side is checked against base
/// by structure with secrets by presence only, never by secret bytes.
#[test]
fn a_secret_field_deleted_on_one_side_and_unchanged_on_the_other_merges_as_delete() {
    use active_infinity::SecretBytes;

    let base = table(&[
        ("s", Inode::Secret(SecretBytes::new(b"hunter2".to_vec()))),
        ("n", Inode::Int(1)),
    ]);
    // Left deletes `s`; right keeps it byte-identical.
    let left = int_fields(&[("n", 1)]);
    let right = table(&[
        ("s", Inode::Secret(SecretBytes::new(b"hunter2".to_vec()))),
        ("n", Inode::Int(1)),
    ]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));
    assert_eq!(ints(&merged)["n"], 1);

    // Mirror image: right deletes `s`, left keeps it.
    let merged = clean(merge(&base, &right, &left).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));
    assert_eq!(ints(&merged)["n"], 1);
}

/// INF-MERGE-07: a rotated secret still counts as unchanged for the delete
/// exemption, because secrets compare by presence only (INF-07): the merge
/// cannot tell the value changed without reading secret bytes, and the
/// exemption only ever deletes the field, so no secret value is preserved
/// or revealed on the strength of that answer. The keeper's rotation is
/// dropped with the field -- the documented consequence of deleting
/// against a possibly-rotated secret.
#[test]
fn a_rotated_secret_counts_as_unchanged_when_the_other_side_deletes() {
    use active_infinity::SecretBytes;

    let base = table(&[
        ("s", Inode::Secret(SecretBytes::new(b"old-value".to_vec()))),
        ("n", Inode::Int(1)),
    ]);
    let left = int_fields(&[("n", 1)]);
    let right = table(&[
        (
            "s",
            Inode::Secret(SecretBytes::new(b"rotated-value".to_vec())),
        ),
        ("n", Inode::Int(1)),
    ]);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));

    // The same holds one level down: a rotated secret inside a table field
    // the keeper otherwise left alone.
    let base = secret_table_module(b"old-value", 1);
    let left = int_fields(&[("n", 1)]);
    let right = secret_table_module(b"rotated-value", 1);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));
}

/// INF-MERGE-07 (boundary): the exemption only fires when the keeper is
/// unchanged from base. Here the keeper changes the plain value next to the
/// secret, so the deletion is a real delete-vs-modify and still conflicts.
#[test]
fn a_secret_field_deleted_on_one_side_and_changed_on_the_other_still_conflicts() {
    let base = secret_table_module(b"a", 1);
    let left = int_fields(&[("n", 1)]);
    let right = secret_table_module(b"a", 2);
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].field, "s");
    assert_eq!(conflicts[0].kind, ConflictKind::DeleteModify);
}

/// A Shape B chain of input depth `chain_depth` under root-table field `s`:
/// an `Interpolate` with one literal part, reached through a `SecretRef`,
/// under (chain_depth - 2) `Unary` nodes. The module depth is chain_depth + 1
/// (the root table adds one level); promotion grows one `Secret` child under
/// the `Interpolate`, so the keeper fragment prepares at depth chain_depth + 1.
fn shape_b_module(chain_depth: usize) -> InfinityModule {
    assert!(
        chain_depth >= 2,
        "Shape B needs at least the SecretRef and the Interpolate"
    );
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let mut cur = secret_ref;
    for _ in 0..chain_depth - 2 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    let n = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), cur), ("n".to_string(), n)],
    });
    module.set_root(Some(root));
    module
}

/// Root table { s: SecretRef -> Interpolate[Literal(17 MiB)], n: 1 }.
/// The literal promotes to a 17 MiB Secret, past the default
/// max_secret_bytes ceiling (16 MiB), so the keeper fragment cannot be
/// prepared at the default ceiling.
fn big_literal_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("x".repeat(17 << 20))],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let n = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret_ref), ("n".to_string(), n)],
    });
    module.set_root(Some(root));
    module
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F4-R1-F1-R1-F1 (LOW, row 1511): depth
/// cannot flip an admitted keeper to "changed". The module is exactly
/// 4096 deep -- the deepest admissible Shape B keeper -- so its fragment
/// prepares at the default ceiling even after promotion grows it one
/// level, and the one-sided deletion still merges cleanly.
#[test]
fn a_secret_field_at_the_4096_depth_boundary_still_merges_as_delete() {
    use active_infinity::merge::MAX_MERGE_NODES;

    let base = shape_b_module(4095);
    let left = int_fields(&[("n", 1)]);
    let right = shape_b_module(4095);
    assert_eq!(base.node_count(), 4097, "chain 4095 + n + root");
    assert_eq!(
        base.validate_structure(MAX_MERGE_NODES as u64, 4095),
        Err(Error::Depth { limit: 4095 }),
        "the fixture module is exactly 4096 deep"
    );
    assert!(
        base.validate_structure(MAX_MERGE_NODES as u64, 4096)
            .is_ok(),
        "the boundary module passes the merge gate ceiling"
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));
    assert_eq!(ints(&merged)["n"], 1);

    // Mirror image: right deletes `s`, left keeps it.
    let merged = clean(merge(&base, &right, &left).expect("merge"));
    assert!(!root_field_names(&merged).contains(&"s".to_string()));
    assert_eq!(ints(&merged)["n"], 1);
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F4-R1-F1-R1-F1 (LOW, row 1511): a module
/// past the default depth ceiling never reaches `unchanged_from_base` --
/// `merge()` refuses it at the gate with `infinity/depth` instead of
/// reporting the keeper "changed". A past-ceiling fragment therefore
/// cannot surface as a silent delete-vs-modify conflict.
#[test]
fn a_module_past_the_4096_depth_ceiling_is_refused_not_changed() {
    use active_infinity::merge::MAX_MERGE_NODES;

    let base = shape_b_module(4096);
    let left = int_fields(&[("n", 1)]);
    let right = shape_b_module(4096);
    assert_eq!(
        base.validate_structure(MAX_MERGE_NODES as u64, 4096),
        Err(Error::Depth { limit: 4096 }),
        "the fixture module is exactly 4097 deep"
    );
    assert!(
        base.validate_structure(MAX_MERGE_NODES as u64, 4097)
            .is_ok(),
        "the over-ceiling module passes at 4097"
    );
    let error = merge(&base, &left, &right).expect_err("over-ceiling modules must be refused");
    assert_eq!(error, Error::Depth { limit: 4096 });
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F4-R1-F1-R1-F1 (LOW, row 1511): the
/// fail-closed arm is live for prepare failures other than depth. The
/// keeper's 17 MiB literal promotes to a secret past the default
/// secret-bytes ceiling, so the fragment cannot be prepared and the
/// keeper reads "changed" by design: one `DeleteModify` conflict, never
/// a wrong clean merge.
#[test]
fn an_unpreparable_keeper_fails_closed_to_a_delete_modify_conflict() {
    let base = big_literal_module();
    let left = int_fields(&[("n", 1)]);
    let right = big_literal_module();
    assert_eq!(
        base.try_structurally_eq(&right),
        Err(Error::Limit {
            kind: "secret bytes",
            limit: 16_777_216,
        }),
        "the 17 MiB literal fails prepare at the secret-bytes ceiling"
    );
    let conflicts = conflicts(merge(&base, &left, &right).expect("merge"));
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].field, "s");
    assert_eq!(conflicts[0].kind, ConflictKind::DeleteModify);
}

/// The merge bounds its own work: a module past the node ceiling is refused
/// before any canonical form is computed.
#[test]
fn a_module_over_the_merge_ceiling_is_refused() {
    use active_infinity::merge::MAX_MERGE_NODES;

    let mut big = InfinityModule::new();
    for _ in 0..=MAX_MERGE_NODES {
        big.push(Inode::Int(0));
    }
    let error = merge(&big, &big, &big).expect_err("the node ceiling must refuse");
    assert_eq!(error.code(), "infinity/limit");
    assert!(error.to_string().contains("merge node count"), "{error}");
}

fn bound_module(root_fields: &[(&str, i64)], bound: i64) -> InfinityModule {
    let mut module = int_fields(root_fields);
    let target = module.push(Inode::Int(bound));
    module.bind("b", target);
    module
}

/// A binding retarget between two nodes with the same shape but different
/// values used to compare equal by canonical position, so the merge kept the
/// left binding and dropped the right side's change.
#[test]
fn a_binding_retarget_with_a_different_value_is_a_conflict() {
    let base = int_fields(&[("a", 1)]);
    let left = bound_module(&[("a", 1)], 100);
    let right = bound_module(&[("a", 1)], 200);
    match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => {
            assert_eq!(conflicts[0].field, "<bindings>", "{conflicts:?}");
        }
        Merge::Clean(_) => panic!("a retargeted binding must not merge cleanly"),
    }
}

/// Identical bindings must not conflict just because one side added a field:
/// the added node shifts canonical numbering, which the positional comparison
/// mistook for a metadata change.
#[test]
fn an_unrelated_field_change_does_not_conflict_on_identical_bindings() {
    let base = bound_module(&[("a", 1)], 7);
    let left = bound_module(&[("a", 2)], 7);
    let right = bound_module(&[("a", 1), ("c", 3)], 7);
    let merged = merge(&base, &left, &right).expect("merge");
    let module = merged.module().expect("a clean merge");
    let fields = ints(module);
    assert_eq!(fields.get("a"), Some(&2));
    assert_eq!(fields.get("c"), Some(&3));
}

/// Build a module with one level of nested tables.
fn nested(fields: &[(&str, Vec<(&str, Inode)>)]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut outer = Vec::new();
    for (name, inners) in fields {
        let mut inner_fields = Vec::new();
        for (key, value) in inners {
            let id = module.push(value.clone());
            inner_fields.push(((*key).to_string(), id));
        }
        let table = module.push(Inode::Table {
            fields: inner_fields,
        });
        outer.push(((*name).to_string(), table));
    }
    let root = module.push(Inode::Table { fields: outer });
    module.set_root(Some(root));
    module
}

#[test]
fn a_nested_leaf_conflict_is_reported_with_its_path() {
    let base = nested(&[(
        "server",
        vec![("host", Inode::Int(1)), ("port", Inode::Int(80))],
    )]);
    let left = nested(&[(
        "server",
        vec![("host", Inode::Int(1)), ("port", Inode::Int(8080))],
    )]);
    let right = nested(&[(
        "server",
        vec![("host", Inode::Int(1)), ("port", Inode::Int(9090))],
    )]);
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("a nested leaf conflict must not merge cleanly"),
    };
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "server.port");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
}

#[test]
fn a_nested_add_conflict_is_reported_with_its_path() {
    let base = nested(&[("server", vec![("port", Inode::Int(80))])]);
    let left = nested(&[(
        "server",
        vec![("port", Inode::Int(80)), ("tls", Inode::Bool(true))],
    )]);
    let right = nested(&[(
        "server",
        vec![("port", Inode::Int(80)), ("tls", Inode::Bool(false))],
    )]);
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("both sides added the same nested field differently"),
    };
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "server.tls");
    assert_eq!(conflicts[0].kind, ConflictKind::AddAdd);
}

#[test]
fn a_nested_delete_modify_is_reported_with_its_path() {
    let base = nested(&[(
        "server",
        vec![("port", Inode::Int(80)), ("tls", Inode::Bool(true))],
    )]);
    let left = nested(&[("server", vec![("port", Inode::Int(80))])]);
    let right = nested(&[(
        "server",
        vec![("port", Inode::Int(80)), ("tls", Inode::Bool(false))],
    )]);
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("delete versus modify must conflict"),
    };
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "server.tls");
    assert_eq!(conflicts[0].kind, ConflictKind::DeleteModify);
}

#[test]
fn a_two_level_conflict_reports_the_leaf_path() {
    let build = |port: i64| {
        let mut module = InfinityModule::new();
        let leaf = module.push(Inode::Int(port));
        let middle = module.push(Inode::Table {
            fields: vec![("port".to_string(), leaf)],
        });
        let outer = module.push(Inode::Table {
            fields: vec![("server".to_string(), middle)],
        });
        let root = module.push(Inode::Table {
            fields: vec![("config".to_string(), outer)],
        });
        module.set_root(Some(root));
        module
    };
    let base = build(80);
    let left = build(8080);
    let right = build(9090);
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("a deep leaf conflict must not merge cleanly"),
    };
    assert_eq!(conflicts[0].field, "config.server.port");
}

/// A secret inside a nested table is never walked into: the report names the
/// table, and the outcome says nothing about whether the secrets match.
#[test]
fn a_secret_inside_a_nested_table_keeps_the_parent_conflict() {
    use active_infinity::SecretBytes;

    let with_secret = |value: &[u8]| {
        let mut module = InfinityModule::new();
        let secret = module.push(Inode::Secret(SecretBytes::new(value.to_vec())));
        let inner = module.push(Inode::Table {
            fields: vec![("token".to_string(), secret)],
        });
        let root = module.push(Inode::Table {
            fields: vec![("server".to_string(), inner)],
        });
        module.set_root(Some(root));
        module
    };
    let base = with_secret(b"plain");
    let left = with_secret(b"a");
    let right = with_secret(b"b");
    let conflicts = match merge(&base, &left, &right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("a secret field must not merge"),
    };
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "server");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
}

/// A conflict path is an export: a field name that copies a secret literal must
/// not appear in the report (cross-cutting pass 1, #5).
#[test]
fn a_conflict_path_does_not_carry_a_secret_copy() {
    use active_infinity::{merge, InfinityModule, Inode};

    const CANARY: &str = "merge-path-canary";

    let build = |value: i64, with_secret: bool| {
        let mut module = InfinityModule::new();
        let leaf = module.push(Inode::Int(value));
        let table = module.push(Inode::Table {
            fields: vec![(CANARY.to_string(), leaf)],
        });
        let mut fields = vec![("app".to_string(), table)];
        if with_secret {
            let secret = module.push(Inode::Secret(CANARY.into()));
            fields.push(("secret".to_string(), secret));
        }
        let root = module.push(Inode::Table { fields });
        module.set_root(Some(root));
        module
    };

    // The secret lives in the base only; left and right disagree on the field
    // that copies its text.
    let base = build(1, true);
    let left = build(2, false);
    let right = build(3, false);
    let result = merge(&base, &left, &right).expect("merge runs");
    let active_infinity::Merge::Conflicts(conflicts) = result else {
        panic!("the sides disagree: {result:?}");
    };
    for conflict in &conflicts {
        assert!(
            !conflict.field.contains(CANARY),
            "the conflict path carries the secret text: {:?}",
            conflict.field
        );
    }
}
