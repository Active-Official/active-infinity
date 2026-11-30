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
//!
//! Round-2 rework at main `3c0cd36` (R1 review NOT CLEAN: Mediums M1+M2):
//! the binding-based candidate exclusion is REMOVED -- a left binding
//! cannot prove a candidate is some other node, so the excess-candidate
//! conflict is the fail-closed answer instead, and the M1 "elsewhere"
//! hole closes with it (no elsewhere judgment remains to be wrong).
//! Test 15 is renamed `binding_only_twin_leaf_conflicts_rather_than_guessing`
//! and now pins the conflict outcome (same shape, same position -- not a
//! renumber, not a weakening: the merge now refuses to guess instead of
//! silently dropping on a binding guess). Tests 18-21 are the reviewer's
//! missing tests: 18 (M1), 19 (M2a), 20-21 (M2b, correct-collection and
//! fail-closed halves). Fail-before at `3c0cd36`: tests 15 and 18-21 FAIL
//! (15: the merge is clean pre-fix, so the "must conflict" assertion
//! fails; 18-20: the ghost survives; 21: the merge is clean pre-fix);
//! all 21 pass after the rework.
//!
//! Round-3 rework at main `55fa03e` (R2 review NOT CLEAN: Medium Alert 1):
//! the exact-count accounting collected a sole orphaned candidate even
//! when the deleted cone had no orphaned counterpart at all (left
//! rebuilt the module without it) and the candidate was a pre-existing
//! binding-only twin. `resolve_deleted_group` now preserves proven
//! survivors -- candidates an all-sides-unchanged binding or annotation
//! names, whose base target lies outside the union of every base cone
//! in the group and survives only through metadata -- and collects the
//! rest. Tests 22-24 are the reviewer's missing tests: 22 (rebuilt-left
//! binding twin), 23 (annotation-only analogue), 24 (table twin bound
//! by a child). Fail-before at `55fa03e`: tests 22-24 FAIL (clean with
//! the binding/annotation silently dropped); all 24 pass after the
//! rework.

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

/// Left rebuilt WITHOUT any `f` arena node: only `g`, the binding-only
/// `twin`, and the unchanged `b2 -> twin` binding.
fn rebuilt_left_with_twin() -> InfinityModule {
    let mut module = InfinityModule::new();
    let g = module.push(Inode::Int(1));
    let twin = module.push(Inode::Int(10));
    let root = module.push(Inode::Table {
        fields: vec![("g".to_string(), g)],
    });
    module.set_root(Some(root));
    module.bind("b2", twin);
    module
}

/// A module with a leaf field `f = 10` and a binding-only `Int(10)` node
/// `twin` carrying an `Intent("keep")` annotation (no binding anywhere).
/// Returns the module and the twin leaf.
fn leaf_with_annotated_twin() -> (InfinityModule, NodeId) {
    let mut module = InfinityModule::new();
    let f = module.push(Inode::Int(10));
    let g = module.push(Inode::Int(1));
    let twin = module.push(Inode::Int(10));
    let root = module.push(Inode::Table {
        fields: vec![("f".to_string(), f), ("g".to_string(), g)],
    });
    module.set_root(Some(root));
    module.annotate(twin, AnnotationKind::Intent("keep".into()));
    (module, twin)
}

/// The annotated-twin module rebuilt WITHOUT any `f` arena node.
fn rebuilt_left_with_annotated_twin() -> InfinityModule {
    let mut module = InfinityModule::new();
    let g = module.push(Inode::Int(1));
    let twin = module.push(Inode::Int(10));
    let root = module.push(Inode::Table {
        fields: vec![("g".to_string(), g)],
    });
    module.set_root(Some(root));
    module.annotate(twin, AnnotationKind::Intent("keep".into()));
    module
}

#[test]
fn binding_only_twin_leaf_conflicts_rather_than_guessing() {
    // ROUND-2 REWORK (R1 review Medium M2): the binding exclusion this
    // test used to pin is REMOVED -- a left binding cannot prove a
    // candidate is some other node, because a retargeted binding names
    // the same component by name and structural target equality cannot
    // prove identity for same-valued retargets. Two orphaned `Int(10)`
    // leaves match one deleted field, so the merge now fails closed
    // with `<annotations>` (the annotation on `f` names a node in one
    // of the two identical cones) and `<bindings>` (binding `b2` names a
    // node in one of them) instead of guessing which cone was deleted.
    // The ghost never survives cleanly; the twin is no longer silently
    // dropped on a binding guess either.
    let (mut base, base_f, _) = leaf_with_twin();
    base.annotate(base_f, AnnotationKind::Intent("keep".into()));
    let (mut left, left_f, _) = leaf_with_twin();
    left.annotate(left_f, AnnotationKind::Intent("keep".into()));
    remove_field_at(&mut left, &[], "f");
    let (mut right, right_f, _) = leaf_with_twin();
    right.annotate(right_f, AnnotationKind::Intent("keep".into()));
    let outcome = merge(&base, &left, &right).expect("merge");
    assert!(outcome.module().is_none(), "the merge must conflict");
    let conflicts = outcome.conflicts();
    assert!(
        conflicts.iter().any(|c| c.field == "<annotations>"),
        "expected an <annotations> conflict, got {conflicts:?}"
    );
    assert!(
        conflicts.iter().any(|c| c.field == "<bindings>"),
        "expected a <bindings> conflict, got {conflicts:?}"
    );
    assert!(
        conflicts
            .iter()
            .all(|c| c.field == "<annotations>" || c.field == "<bindings>"),
        "no other conflict is at stake, got {conflicts:?}"
    );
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

#[test]
fn two_identical_deleted_fields_with_binding_into_nonrepresentative_field() {
    // R1 review Medium M1: two identical deleted fields `f={x:10}` and
    // `h={x:10}` with `b -> h.x`; left deletes both fields but retains
    // the nodes/binding, right is unchanged. The group has `count=2`,
    // and "elsewhere" must be judged against the union of BOTH cones,
    // not the representative `f` alone -- and since the round-2 fix
    // removes the exclusion entirely, both cones are collected and the
    // binding and ghost disappear. (Pre-fix the `h` candidate is
    // excluded because base's binding target is outside `f`, so only
    // `f` is collected and `b` plus `h.x` survive cleanly.)
    let mk = || {
        build(&[
            ("f", Spec::Table(vec![("x", Spec::Int(10))])),
            ("h", Spec::Table(vec![("x", Spec::Int(10))])),
            ("g", Spec::Int(1)),
        ])
    };
    let mut base = mk();
    let hx = node_at(&base, &["h", "x"]);
    base.bind("b", hx);
    let mut left = mk();
    let hx = node_at(&left, &["h", "x"]);
    left.bind("b", hx);
    remove_field_at(&mut left, &[], "f");
    remove_field_at(&mut left, &[], "h");
    let mut right = mk();
    let hx = node_at(&right, &["h", "x"]);
    right.bind("b", hx);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert!(!has_path(&merged, &["h"]));
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn retargeted_binding_into_deleted_cone_drops_binding_and_ghost() {
    // R1 review Medium M2, different-valued variant: base `f={x:10}`,
    // `y=20`, `b -> y`. Left deletes `f` and retargets `b -> f.x`;
    // right remains base. Metadata planning accepts the one-sided
    // binding change, so the retarget must not exclude the true deleted
    // cone: the cone is collected and the binding and ghost disappear.
    // (Pre-fix the candidate contains left's binding target while
    // base's same-named target is outside `f`, so the candidate is
    // excluded, no cone is collected, and the clean output retains
    // `f.x` through `b`.)
    let mk = || {
        build(&[
            ("f", Spec::Table(vec![("x", Spec::Int(10))])),
            ("y", Spec::Int(20)),
            ("g", Spec::Int(1)),
        ])
    };
    let mut base = mk();
    let y = node_at(&base, &["y"]);
    base.bind("b", y);
    let mut left = mk();
    let fx = node_at(&left, &["f", "x"]);
    let y = node_at(&left, &["y"]);
    left.bind("b", y);
    remove_field_at(&mut left, &[], "f");
    left.bind("b", fx);
    let mut right = mk();
    let y = node_at(&right, &["y"]);
    right.bind("b", y);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["y"]), 20);
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 0);
    assert_canonical(&merged);
}

#[test]
fn same_valued_twin_retarget_collects_the_deleted_cone() {
    // R1 review Medium M2, same-valued twin variant (correct-collection
    // half): base `f={x:10}`, `y={x:10}`, `b -> y.x`. Left deletes `f`
    // and retargets `b -> f.x`; right remains base. The two targets are
    // structurally identical, so no name or structural check can prove
    // which cone `b` names -- but the `y` cone is still field-reachable
    // in left, so it is not a candidate at all: exactly one orphaned
    // cone matches one deleted field, it is collected, and the binding
    // and ghost disappear while `y.x` survives. (Pre-fix the `f`
    // candidate is excluded because base's `b` target is outside `f`,
    // and the ghost survives cleanly with both `Int(10)` nodes present.)
    let mk = || {
        build(&[
            ("f", Spec::Table(vec![("x", Spec::Int(10))])),
            ("y", Spec::Table(vec![("x", Spec::Int(10))])),
            ("g", Spec::Int(1)),
        ])
    };
    let mut base = mk();
    let yx = node_at(&base, &["y", "x"]);
    base.bind("b", yx);
    let mut left = mk();
    let fx = node_at(&left, &["f", "x"]);
    let yx = node_at(&left, &["y", "x"]);
    left.bind("b", yx);
    remove_field_at(&mut left, &[], "f");
    left.bind("b", fx);
    let mut right = mk();
    let yx = node_at(&right, &["y", "x"]);
    right.bind("b", yx);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["y", "x"]), 10);
    assert_eq!(binding_target(&merged, "b"), None);
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}

#[test]
fn same_valued_leaf_twin_retarget_conflicts_rather_than_ghosting() {
    // R1 review Medium M2, same-valued twin variant (fail-closed half):
    // base `f=10` leaf plus a binding-only `Int(10)` twin bound as `b2`,
    // with an `Intent` annotation on `f`. Left deletes `f` and retargets
    // `b2` onto the deleted leaf. Two identical orphaned leaves match
    // one deleted field, so the merge reports `<annotations>` and
    // `<bindings>` instead of guessing -- never a clean ghost. (Pre-fix
    // the `f` candidate is excluded and the twin is collected instead,
    // so the annotation and binding survive cleanly.)
    let (mut base, base_f, _) = leaf_with_twin();
    base.annotate(base_f, AnnotationKind::Intent("keep".into()));
    let (mut left, left_f, _) = leaf_with_twin();
    left.annotate(left_f, AnnotationKind::Intent("keep".into()));
    remove_field_at(&mut left, &[], "f");
    left.bind("b2", left_f);
    let (mut right, right_f, _) = leaf_with_twin();
    right.annotate(right_f, AnnotationKind::Intent("keep".into()));
    let outcome = merge(&base, &left, &right).expect("merge");
    assert!(outcome.module().is_none(), "the merge must conflict");
    let conflicts = outcome.conflicts();
    assert!(
        conflicts.iter().any(|c| c.field == "<annotations>"),
        "expected an <annotations> conflict, got {conflicts:?}"
    );
    assert!(
        conflicts.iter().any(|c| c.field == "<bindings>"),
        "expected a <bindings> conflict, got {conflicts:?}"
    );
    assert!(
        conflicts
            .iter()
            .all(|c| c.field == "<annotations>" || c.field == "<bindings>"),
        "no other conflict is at stake, got {conflicts:?}"
    );
}

#[test]
fn rebuilt_left_binding_only_twin_is_preserved() {
    // ROUND-3 REWORK (R2 review Medium Alert 1): base and right contain
    // `f = Int(10)`, `g = Int(1)` and a binding-only `twin = Int(10)`
    // with `b2 -> twin`; left is REBUILT with no `f` arena node at all
    // (only `g`, `twin`, unchanged `b2 -> twin`). The deleted-`f` group
    // has count=1 and the twin is the sole orphaned matching candidate,
    // so the old exact-count accounting collected it and
    // `reconcile_metadata` silently removed the unchanged `b2`. The
    // twin is a proven survivor -- the all-sides-unchanged binding names
    // a base node outside the union of the group's deleted cones, and
    // that node survives only through the binding -- so the merge keeps
    // `b2` and its `Int(10)` target. (Fail-before: clean with
    // binding_b2=None and int10_count=0.)
    let (base, _, _) = leaf_with_twin();
    let left = rebuilt_left_with_twin();
    let (right, _, _) = leaf_with_twin();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["g"]), 1);
    let target = binding_target(&merged, "b2");
    assert!(target.is_some(), "b2 must survive, got {target:?}");
    assert!(
        matches!(merged.get(target.unwrap()), Some(Inode::Int(10))),
        "b2 must still target Int(10), got {:?}",
        merged.get(target.unwrap())
    );
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}

#[test]
fn rebuilt_left_annotation_only_twin_is_preserved() {
    // ROUND-3 REWORK (R2 review Medium Alert 1, annotation analogue):
    // the twin carries an `Intent("keep")` annotation on all three
    // sides and NO binding names it. Annotations use the same collection
    // accounting (`reconcile_metadata` drops annotations naming orphaned
    // non-live nodes), so the rebuilt-left shape silently dropped the
    // unchanged annotation too. The annotation names a base node outside
    // the deleted union that survives only through metadata, so it is a
    // proven survivor and the merge keeps it with its `Int(10)` target.
    // (Fail-before: clean with annotations=0 and int10_count=0.)
    let (base, _) = leaf_with_annotated_twin();
    let left = rebuilt_left_with_annotated_twin();
    let (right, _) = leaf_with_annotated_twin();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["g"]), 1);
    assert_eq!(merged.annotations().len(), 1);
    let annotation = intent_annotation(&merged, "keep").expect("the Intent annotation survives");
    assert!(
        matches!(merged.get(annotation.node), Some(Inode::Int(10))),
        "the annotation must still sit on Int(10), got {:?}",
        merged.get(annotation.node)
    );
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}

#[test]
fn rebuilt_left_table_twin_bound_by_child_is_preserved() {
    // ROUND-3 REWORK (table analogue of test 22): base and right contain
    // `f = {x: 10}`, `g = 1` and a binding-only table `T = {x: 10}` with
    // `b -> T.x`; left is REBUILT with no `f` node (only `g`, `T`,
    // unchanged `b -> T.x`). The survivor's base counterpart is an
    // ANCESTOR of the binding target (`T`, not `T.x`), so the union
    // comparison must walk up from the base target to the cone that
    // matches the candidate. (Fail-before: clean with binding_b=None and
    // int10_count=0.)
    let mk = || {
        let mut module = InfinityModule::new();
        let fx = module.push(Inode::Int(10));
        let f = module.push(Inode::Table {
            fields: vec![("x".to_string(), fx)],
        });
        let g = module.push(Inode::Int(1));
        let tx = module.push(Inode::Int(10));
        let t = module.push(Inode::Table {
            fields: vec![("x".to_string(), tx)],
        });
        let root = module.push(Inode::Table {
            fields: vec![("f".to_string(), f), ("g".to_string(), g)],
        });
        module.set_root(Some(root));
        module.bind("b", tx);
        let _ = t;
        module
    };
    let base = mk();
    let mut left = InfinityModule::new();
    let g = left.push(Inode::Int(1));
    let tx = left.push(Inode::Int(10));
    let t = left.push(Inode::Table {
        fields: vec![("x".to_string(), tx)],
    });
    let root = left.push(Inode::Table {
        fields: vec![("g".to_string(), g)],
    });
    left.set_root(Some(root));
    left.bind("b", tx);
    let _ = t;
    let right = mk();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    assert!(!has_path(&merged, &["f"]));
    assert_eq!(int_at(&merged, &["g"]), 1);
    let target = binding_target(&merged, "b");
    assert!(target.is_some(), "b must survive, got {target:?}");
    assert!(
        matches!(merged.get(target.unwrap()), Some(Inode::Int(10))),
        "b must still target Int(10), got {:?}",
        merged.get(target.unwrap())
    );
    assert_eq!(count_int(&merged, 10), 1);
    assert_canonical(&merged);
}
