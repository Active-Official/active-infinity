//! Regression tests for R2-INF-MRG-01: a field deleted by one side
//! survives in the clean merge output when an annotation (or a binding)
//! still points at a node inside it.
//!
//! The merged module starts as `left.clone()`, and a field the left side
//! deleted while the right side kept it unchanged is a `KeepLeft`
//! decision (`decide` returns `KeepLeft`, not `Delete`), so there is no
//! `Delete` decision and no left cone reference to collect -- the
//! annotation/binding on the orphaned nodes survives because `roots()`
//! treats its subject/target as a root. A field both sides deleted has a
//! `Delete` decision but no left field to collect from either. The fix
//! collects the left cone of every field the left side deleted, by
//! matching the field's base cone against the nodes the left root no
//! longer reaches: a candidate matches only when its whole cone is
//! canonically structurally equal to the base cone (secrets by presence
//! only), never by value alone. Candidates are accountable to deleted
//! fields (one orphaned cone per deleted field of that shape); an excess
//! with metadata at stake reports `<annotations>` / `<bindings>` instead
//! of guessing. A node that still survives through another field keeps
//! its annotation or binding (the live-guard).
//!
//! Fail-before / pass-after at main `1902639` (branch `f1/mrg01`):
//! tests 1-11 and 14-17 FAIL before the fix (the annotation/binding
//! survives, `int10_count` stays 1) and pass after it; tests 12-13 pin
//! the fail-closed ambiguity fallback and expect a conflict both before
//! and after (before: the merge is clean and the ghost survives -- the
//! conflict is the fix's doing, so these two tests FAIL before the fix
//! at the "merge is a conflict" assertion, not at a ghost assertion).

use active_infinity::{
    content_hash, decode, encode, merge, Annotation, AnnotationKind, InfinityModule, Inode, Merge,
    NodeId, SecretBytes,
};

/// A tiny nested-module spec, so tests read as the modules they build.
enum Spec<'a> {
    Int(i64),
    Table(Vec<(&'a str, Spec<'a>)>),
}

fn push_spec(module: &mut InfinityModule, spec: &Spec<'_>) -> NodeId {
    match spec {
        Spec::Int(value) => module.push(Inode::Int(*value)),
        Spec::Table(fields) => {
            let inner: Vec<(String, NodeId)> = fields
                .iter()
                .map(|(name, child)| ((*name).to_string(), push_spec(module, child)))
                .collect();
            module.push(Inode::Table { fields: inner })
        }
    }
}

/// A module whose root is a table built from `spec`.
fn build(spec: &[(&str, Spec<'_>)]) -> InfinityModule {
    let mut module = InfinityModule::new();
    let fields: Vec<(String, NodeId)> = spec
        .iter()
        .map(|(name, child)| ((*name).to_string(), push_spec(&mut module, child)))
        .collect();
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    module
}

fn node_at(module: &InfinityModule, path: &[&str]) -> NodeId {
    assert!(!path.is_empty(), "a path names at least one field");
    let mut current = module.root().expect("root");
    for name in path {
        let Inode::Table { fields } = module.get(current).expect("node") else {
            panic!("{name}: its parent is not a table");
        };
        current = fields
            .iter()
            .find(|(field, _)| field == name)
            .unwrap_or_else(|| panic!("missing field {name}"))
            .1;
    }
    current
}

fn int_at(module: &InfinityModule, path: &[&str]) -> i64 {
    match module.get(node_at(module, path)) {
        Some(Inode::Int(value)) => *value,
        other => panic!("{} is not an int: {other:?}", path.join(".")),
    }
}

fn has_path(module: &InfinityModule, path: &[&str]) -> bool {
    let mut current = match module.root() {
        Some(root) => root,
        None => return false,
    };
    for name in path {
        let Some(Inode::Table { fields }) = module.get(current) else {
            return false;
        };
        match fields.iter().find(|(field, _)| field == name) {
            Some((_, id)) => current = *id,
            None => return false,
        }
    }
    true
}

fn count_int(module: &InfinityModule, value: i64) -> usize {
    module
        .nodes()
        .iter()
        .filter(|node| matches!(node, Inode::Int(found) if *found == value))
        .count()
}

fn binding_target(module: &InfinityModule, name: &str) -> Option<NodeId> {
    module
        .bindings()
        .iter()
        .find(|(bound, _)| bound == name)
        .map(|(_, id)| *id)
}

fn intent_annotation<'a>(module: &'a InfinityModule, text: &str) -> Option<&'a Annotation> {
    module.annotations().iter().find(
        |annotation| matches!(&annotation.kind, AnnotationKind::Intent(found) if found == text),
    )
}

fn clean(result: Merge) -> InfinityModule {
    match result.into_module() {
        Some(module) => module,
        None => panic!("unexpected conflicts"),
    }
}

/// The merged module is canonical: encode, decode, re-encode, same hash.
fn assert_canonical(module: &InfinityModule) {
    let image = encode(module).expect("encode the merged module");
    let decoded = decode(&image).expect("decode the merged module");
    assert_eq!(
        content_hash(&image).expect("hash"),
        content_hash(&encode(&decoded).expect("re-encode")).expect("hash again"),
        "the merged module is canonical and stable"
    );
}

/// Annotate the node at `path` in `module`.
fn annotate_at(module: &mut InfinityModule, path: &[&str], kind: AnnotationKind) {
    let id = node_at(module, path);
    module.annotate(id, kind);
}

/// Remove the field `name` from the table at `parent_path` (empty path
/// names the root table), leaving the field's nodes in the arena. This is
/// how a side "deletes a field but keeps the annotation/binding" on one of
/// its nodes: the nodes stay addressable, only the field is gone.
fn remove_field_at(module: &mut InfinityModule, parent_path: &[&str], name: &str) {
    let parent = if parent_path.is_empty() {
        module.root().expect("root")
    } else {
        node_at(module, parent_path)
    };
    let table = module.node_mut(parent).expect("parent table");
    let Inode::Table { fields } = table else {
        panic!("parent is not a table");
    };
    let before = fields.len();
    fields.retain(|(field, _)| field != name);
    assert_eq!(
        fields.len() + 1,
        before,
        "field {name} was present to delete"
    );
}

/// The audit shape: base `{f:{x:10}, g:1}` with an `Intent("keep")`
/// annotation on `x` on every side.
fn audit_mk() -> InfinityModule {
    build(&[
        ("f", Spec::Table(vec![("x", Spec::Int(10))])),
        ("g", Spec::Int(1)),
    ])
}

fn annotate_audit_x(module: &mut InfinityModule) {
    annotate_at(module, &["f", "x"], AnnotationKind::Intent("keep".into()));
}

#[test]
fn deleted_field_annotation_is_dropped() {
    // The audit probe verbatim: left deletes `f`, right is unchanged, the
    // annotation on `x` must go with the field instead of ghosting the
    // value back into a clean merge.
    let mut base = audit_mk();
    annotate_audit_x(&mut base);
    let mut left = audit_mk();
    annotate_audit_x(&mut left);
    remove_field_at(&mut left, &[], "f");
    let mut right = audit_mk();
    annotate_audit_x(&mut right);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["g"]), 1);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn deleted_field_binding_is_dropped() {
    // The binding twin: left deletes `f` but keeps binding `b -> x`.
    let mk = || {
        let mut module = audit_mk();
        let x = node_at(&module, &["f", "x"]);
        module.bind("b", x);
        module
    };
    let base = mk();
    let mut left = mk();
    remove_field_at(&mut left, &[], "f");
    let right = mk();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

fn nested_mk(g: i64) -> InfinityModule {
    build(&[
        (
            "t",
            Spec::Table(vec![
                ("f", Spec::Table(vec![("x", Spec::Int(10))])),
                ("g", Spec::Int(g)),
            ]),
        ),
        ("h", Spec::Int(1)),
    ])
}

#[test]
fn nested_deleted_field_annotation_is_dropped() {
    // The nested shape: left deletes `f` inside `t`; the parent `t` is
    // `KeepLeft` (right unchanged), so no nested decision exists for `t`
    // at all -- the fix must find the deletion without one.
    let mut base = nested_mk(1);
    annotate_at(
        &mut base,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let mut left = nested_mk(1);
    annotate_at(
        &mut left,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    remove_field_at(&mut left, &["t"], "f");
    let mut right = nested_mk(1);
    annotate_at(
        &mut right,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["t", "f"]));
    assert_eq!(int_at(&merged, &["t", "g"]), 1);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn nested_deleted_field_binding_is_dropped() {
    // The nested binding twin of test 3.
    let mk = || {
        let mut module = nested_mk(1);
        let x = node_at(&module, &["t", "f", "x"]);
        module.bind("b", x);
        module
    };
    let base = mk();
    let mut left = mk();
    remove_field_at(&mut left, &["t"], "f");
    let right = mk();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["t", "f"]));
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn nested_deleted_field_under_mergenested_parent_is_dropped() {
    // Left deletes nested `f` while right changes sibling `g` 1->2, so
    // `t` merges per nested field (`MergeNested`) with a `KeepLeft`
    // child for `f` -- the child decision carries no left cone either.
    let mk = |g: i64| {
        build(&[
            (
                "t",
                Spec::Table(vec![
                    ("f", Spec::Table(vec![("x", Spec::Int(10))])),
                    ("g", Spec::Int(g)),
                    ("k", Spec::Int(1)),
                ]),
            ),
            ("h", Spec::Int(1)),
        ])
    };
    let mut base = mk(1);
    annotate_at(
        &mut base,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let mut left = mk(1);
    annotate_at(
        &mut left,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    remove_field_at(&mut left, &["t"], "f");
    let mut right = mk(2);
    annotate_at(
        &mut right,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["t", "f"]));
    assert_eq!(int_at(&merged, &["t", "g"]), 2);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn both_sides_delete_field_annotation_is_dropped() {
    // Both sides delete root `f` and both keep the annotation on `x`:
    // the `Delete` decision exists, but neither side's table names `f`,
    // so the old hook has no left cone to collect.
    let mut base = audit_mk();
    annotate_audit_x(&mut base);
    let mut left = audit_mk();
    annotate_audit_x(&mut left);
    remove_field_at(&mut left, &[], "f");
    let mut right = audit_mk();
    annotate_audit_x(&mut right);
    remove_field_at(&mut right, &[], "f");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn both_sides_delete_field_binding_is_dropped() {
    // The binding twin of test 6.
    let mk = || {
        let mut module = audit_mk();
        let x = node_at(&module, &["f", "x"]);
        module.bind("b", x);
        module
    };
    let base = mk();
    let mut left = mk();
    remove_field_at(&mut left, &[], "f");
    let mut right = mk();
    remove_field_at(&mut right, &[], "f");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn nested_both_sides_delete_field_annotation_is_dropped() {
    // Both sides delete nested `f` inside `t`: `try_nested_merge` never
    // sees the base-only field, so no child decision names `f` at all.
    let mut base = nested_mk(1);
    annotate_at(
        &mut base,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let mut left = nested_mk(1);
    annotate_at(
        &mut left,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    remove_field_at(&mut left, &["t"], "f");
    let mut right = nested_mk(1);
    annotate_at(
        &mut right,
        &["t", "f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    remove_field_at(&mut right, &["t"], "f");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["t", "f"]));
    assert_eq!(int_at(&merged, &["t", "g"]), 1);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn two_identical_deleted_fields_drop_both_annotations() {
    // The counting rule: two deleted fields share one cone shape, so two
    // orphaned cones are exactly accounted for -- both annotations drop.
    let mk = || {
        build(&[
            ("f", Spec::Table(vec![("x", Spec::Int(10))])),
            ("h", Spec::Table(vec![("x", Spec::Int(10))])),
            ("g", Spec::Int(1)),
        ])
    };
    let mut base = mk();
    annotate_at(
        &mut base,
        &["f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    annotate_at(
        &mut base,
        &["h", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let mut left = mk();
    annotate_at(
        &mut left,
        &["f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    annotate_at(
        &mut left,
        &["h", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    remove_field_at(&mut left, &[], "f");
    remove_field_at(&mut left, &[], "h");
    let mut right = mk();
    annotate_at(
        &mut right,
        &["f", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    annotate_at(
        &mut right,
        &["h", "x"],
        AnnotationKind::Intent("keep".into()),
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert!(!has_path(&merged, &["h"]));
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn deleted_field_shared_with_surviving_field_keeps_annotation() {
    // The live-guard on the new path: one `Int(10)` node is shared by
    // `f.x` and `g.v`; left deletes `f`, but the node survives through
    // `g.v`, so the annotation stays on its surviving home.
    let mk = |w: i64| {
        let mut module = InfinityModule::new();
        let shared = module.push(Inode::Int(10));
        let w_node = module.push(Inode::Int(w));
        let f = module.push(Inode::Table {
            fields: vec![("x".to_string(), shared), ("w".to_string(), w_node)],
        });
        let g = module.push(Inode::Table {
            fields: vec![("v".to_string(), shared)],
        });
        let root = module.push(Inode::Table {
            fields: vec![("f".to_string(), f), ("g".to_string(), g)],
        });
        module.set_root(Some(root));
        module
    };
    let base = mk(1);
    let mut left = mk(1);
    let shared = node_at(&left, &["f", "x"]);
    assert_eq!(shared, node_at(&left, &["g", "v"]));
    left.annotate(shared, AnnotationKind::Intent("shared".into()));
    remove_field_at(&mut left, &[], "f");
    let mut right = mk(1);
    let shared_right = node_at(&right, &["f", "x"]);
    right.annotate(shared_right, AnnotationKind::Intent("shared".into()));
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(count_int(&merged, 10), 1);
    assert_eq!(merged.annotations().len(), 1);
    let annotation = intent_annotation(&merged, "shared").expect("the annotation survives");
    assert_eq!(annotation.node, node_at(&merged, &["g", "v"]));
    assert_canonical(&merged);
}

#[test]
fn renamed_field_with_fresh_copy_drops_annotation() {
    // Left renames `f` to `h` with fresh nodes: the old cone is orphaned
    // and not live (nothing reaches it through `h`), so the annotation
    // on the old `x` drops while the new `h.x` survives.
    let mut base = audit_mk();
    annotate_audit_x(&mut base);
    let mut left = audit_mk();
    annotate_audit_x(&mut left);
    remove_field_at(&mut left, &[], "f");
    let hx = left.push(Inode::Int(10));
    let h = left.push(Inode::Table {
        fields: vec![("x".to_string(), hx)],
    });
    let root = left.root().expect("root");
    let table = left.node_mut(root).expect("root table");
    let Inode::Table { fields } = table else {
        panic!("root is not a table");
    };
    fields.push(("h".to_string(), h));
    let mut right = audit_mk();
    annotate_audit_x(&mut right);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["h", "x"]), 10);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}

#[test]
fn ambiguous_identical_orphan_conflicts_annotations() {
    // The fail-closed ambiguity fallback: left deletes `f`, but its arena
    // also holds an unattached table structurally identical to `f`'s
    // cone, so two orphaned cones match one deleted field and the merge
    // cannot tell which cone the annotation belongs to. It reports
    // `<annotations>` instead of guessing.
    let mut base = audit_mk();
    annotate_audit_x(&mut base);
    let mut left = audit_mk();
    annotate_audit_x(&mut left);
    let junk_x = left.push(Inode::Int(10));
    let _junk = left.push(Inode::Table {
        fields: vec![("x".to_string(), junk_x)],
    });
    remove_field_at(&mut left, &[], "f");
    let mut right = audit_mk();
    annotate_audit_x(&mut right);
    let outcome = merge(&base, &left, &right).expect("merge");
    assert!(outcome.module().is_none(), "the merge must conflict");
    let conflicts = outcome.conflicts();
    assert!(
        conflicts.iter().any(|c| c.field == "<annotations>"),
        "expected an <annotations> conflict, got {conflicts:?}"
    );
    assert!(
        !conflicts.iter().any(|c| c.field == "<bindings>"),
        "no binding is at stake, got {conflicts:?}"
    );
}

#[test]
fn ambiguous_identical_orphan_conflicts_bindings() {
    // The binding twin of test 12: the binding `b -> x` names a node in
    // one of two identical orphaned cones, so the merge reports
    // `<bindings>` instead of guessing.
    let mk = || {
        let mut module = audit_mk();
        let x = node_at(&module, &["f", "x"]);
        module.bind("b", x);
        module
    };
    let base = mk();
    let mut left = mk();
    let junk_x = left.push(Inode::Int(10));
    let _junk = left.push(Inode::Table {
        fields: vec![("x".to_string(), junk_x)],
    });
    remove_field_at(&mut left, &[], "f");
    let right = mk();
    let outcome = merge(&base, &left, &right).expect("merge");
    assert!(outcome.module().is_none(), "the merge must conflict");
    let conflicts = outcome.conflicts();
    assert!(
        conflicts.iter().any(|c| c.field == "<bindings>"),
        "expected a <bindings> conflict, got {conflicts:?}"
    );
    assert!(
        !conflicts.iter().any(|c| c.field == "<annotations>"),
        "no annotation is at stake, got {conflicts:?}"
    );
}

#[test]
fn deleted_leaf_field_annotation_is_dropped() {
    // The leaf case: the deleted field itself is the annotated node.
    // The match is on the one-node cone, not on the value -- and with no
    // other `Int(10)` around, the candidate is unique.
    let mk = || build(&[("f", Spec::Int(10)), ("g", Spec::Int(1))]);
    let mut base = mk();
    annotate_at(&mut base, &["f"], AnnotationKind::Intent("keep".into()));
    let mut left = mk();
    annotate_at(&mut left, &["f"], AnnotationKind::Intent("keep".into()));
    remove_field_at(&mut left, &[], "f");
    let mut right = mk();
    annotate_at(&mut right, &["f"], AnnotationKind::Intent("keep".into()));
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

/// A module with a leaf field `f = 10` and a binding-only `Int(10)` node
/// `twin` (bound as `b2` on every side, never a field anywhere).
/// Returns the module, the `f` leaf, and the twin leaf.
fn leaf_with_twin() -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let f = module.push(Inode::Int(10));
    let g = module.push(Inode::Int(1));
    let twin = module.push(Inode::Int(10));
    let root = module.push(Inode::Table {
        fields: vec![("f".to_string(), f), ("g".to_string(), g)],
    });
    module.set_root(Some(root));
    module.bind("b2", twin);
    (module, f, twin)
}

#[test]
fn binding_only_twin_leaf_does_not_block_the_drop() {
    // The binding disambiguation: two orphaned `Int(10)` leaves match
    // the deleted field's cone, but the twin is the target of binding
    // `b2`, and base's `b2` names a node OUTSIDE the deleted cone -- so
    // the twin is base's binding-only node, not the deleted field. The
    // annotation on `f` drops, the binding and its node survive.
    let (mut base, base_f, _) = leaf_with_twin();
    base.annotate(base_f, AnnotationKind::Intent("keep".into()));
    let (mut left, left_f, _) = leaf_with_twin();
    left.annotate(left_f, AnnotationKind::Intent("keep".into()));
    remove_field_at(&mut left, &[], "f");
    let (mut right, right_f, _) = leaf_with_twin();
    right.annotate(right_f, AnnotationKind::Intent("keep".into()));
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(merged.annotations().len(), 0);
    let bound = binding_target(&merged, "b2").expect("binding b2 survives");
    assert_eq!(merged.get(bound), Some(&Inode::Int(10)));
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}

#[test]
fn constraint_expression_on_a_deleted_field_drops_the_annotation() {
    // The left-delete twin of ghost test 17: a Constraint sits on the
    // surviving `g`, but its expression is `f.x` inside the field the
    // left side deleted, so the annotation drops whole.
    let mk = || {
        build(&[
            ("f", Spec::Table(vec![("x", Spec::Int(10))])),
            ("g", Spec::Int(5)),
        ])
    };
    let mut base = mk();
    let expr = node_at(&base, &["f", "x"]);
    let subject = node_at(&base, &["g"]);
    base.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "x-nonzero".into(),
            expr,
        },
    );
    let mut left = mk();
    let expr = node_at(&left, &["f", "x"]);
    let subject = node_at(&left, &["g"]);
    left.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "x-nonzero".into(),
            expr,
        },
    );
    remove_field_at(&mut left, &[], "f");
    let mut right = mk();
    let expr = node_at(&right, &["f", "x"]);
    let subject = node_at(&right, &["g"]);
    right.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "x-nonzero".into(),
            expr,
        },
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["g"]), 5);
    assert_eq!(merged.annotations().len(), 0);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

/// A module whose field `f` holds a secret leaf: `{f:{x: Secret}, g:1}`.
fn secret_mk() -> InfinityModule {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("hunter2-secret")));
    let f = module.push(Inode::Table {
        fields: vec![("x".to_string(), secret)],
    });
    let g = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("f".to_string(), f), ("g".to_string(), g)],
    });
    module.set_root(Some(root));
    module
}

#[test]
fn deleted_secret_field_annotation_is_dropped() {
    // The secret path: left deletes a secret-bearing field, right keeps
    // it unchanged, so `decide` returns `Delete` (INF-MERGE-07) -- but
    // the left table no longer names `f`, so the old hook still has no
    // left cone. The scan matches the cone with secrets by presence
    // only, never by secret bytes, and the annotation goes with it.
    let mk = || {
        let mut module = secret_mk();
        let x = node_at(&module, &["f", "x"]);
        module.annotate(x, AnnotationKind::Intent("keep".into()));
        module
    };
    let base = mk();
    let mut left = mk();
    remove_field_at(&mut left, &[], "f");
    let right = mk();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(merged.annotations().len(), 0);
    assert!(
        !merged.nodes().iter().any(|n| matches!(n, Inode::Secret(_))),
        "the secret must not survive its field's deletion"
    );
    assert_eq!(merged.node_count(), 2);
    assert_canonical(&merged);
}
