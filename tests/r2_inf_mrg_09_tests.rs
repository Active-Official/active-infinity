//! R2-INF-MRG-09: an identical annotation on a container conflicts whenever
//! the container's contents change, because `annotation_keys` keyed the
//! subject by the canonical image of the whole subject subtree and the
//! comparison never consulted base (audit `AUDIT-REPORT-ROUND2.md:7639-7648`).
//!
//! The fix (`src/merge.rs`, `metadata_plan` + `annotation_keys`):
//! (a) the annotation comparison is base-aware like bindings, provenance
//! and extensions — left and right agreeing keeps the set, base agreeing
//! with one side takes the other side's set, anything else conflicts — and
//! (b) a container subject is keyed by its field path from the root
//! (the audit's conservative rule: leaf subjects keep the subtree-image
//! key, container subjects key by position), so a content change the
//! field decisions already resolved no longer renames the subject.
//! The `"SECRET"` subject treatment and the redaction of annotation text
//! are unchanged: a secret-bearing subject still keys `"SECRET"` and a
//! merge outcome never depends on secret equality (see
//! `r2_09h_secret_subject_annotation_is_value_independent_and_fail_closed`).
//!
//! Known residual of the conservative rule, pinned by
//! `r2_09j_annotated_leaf_changed_differently_on_both_sides_still_conflicts`:
//! an annotated LEAF whose value changes differently on both sides still
//! conflicts on `<annotations>` (in addition to the field conflict),
//! because a leaf's image IS its value. A one-sided leaf change is still
//! saved by the base-aware comparison. Full position-keying for leaves
//! is a follow-up candidate, not part of this fix: it would also make the
//! rename case (`inf_merge03_annotation_ghost_tests`, test 7 — left
//! annotates `f.x`, right annotates the renamed `f.z`, same `Int(10)`)
//! conflict where the pinned behaviour is Clean with the annotation
//! dropped.
//!
//! Fail-before (unmodified `a4c2201`): 09a, 09b, 09d, 09f, 09g, 09i, 09l,
//! 09m fail with `Conflicts([<annotations> KindMismatch])` for identical
//! annotations; 09c, 09e, 09h, 09j, 09k already behave as specified.
//! Run with `--test-threads=1` like the other merge suites.
//!
//! Round 2 (R1 verdict NOT CLEAN: 2 Mediums, tests `r2_09n`–`r2_09x`):
//! Finding 1 — the flat `code|subject|expr|text` key lets a `|` inside
//! any component collide across a boundary, so a one-sided right change
//! is silently lost (09n: `|` in a field name and in the text;
//! 09o: `|` in a constraint expression and in the source). Finding 2 —
//! a right-hand one-sided change on a pathless annotation subject
//! (unreachable from the root, or below `Interpolate` / `SchemaField`)
//! cannot be translated, so the merge conflicts instead of adopting
//! it (09p, 09q, 09r, 09x, with left-side mirrors 09s–09u and
//! fail-closed ambiguity pins 09v, 09w).
//!
//! Fail-before (unmodified `235ac13`): 09n, 09o fail Clean with ZERO
//! annotations (the right change is never adopted); 09p, 09q, 09r, 09x
//! fail with exactly `Conflicts([<annotations> KindMismatch])`;
//! 09s, 09t, 09u, 09v, 09w already pass (control pins proving the
//! constructions are valid).
//!
//! Round 3 (R2 verdict NOT CLEAN: 1 Medium, tests `r2_09y`–`r2_09z`):
//! cached secret candidates bypass the merge-work budget in
//! `translate_by_image` — `charge(1)?` sits AFTER the `has_secret`
//! skip, and a memo hit charges nothing, so after the first scan
//! populates the memo every subsequent pathless annotation translation
//! rescans every cached secret-bearing candidate for free. The
//! corrected exploit shape is 100 pathless annotations x 45,000
//! orphaned secret leaves: (100 - 1) x 45,000 = 4,455,000 uncharged
//! candidate iterations, above `MAX_MERGE_WORK` 4,194,304 (09y must
//! fail closed with `Limit { kind: "merge work" }`; the just-under
//! control 100 x 40,000 = 3,960,000 stays Clean, 09z).
//!
//! Fail-before (unmodified `33afaef`): 09y returns Clean with 100
//! annotations; 09z already passes (control pin proving the
//! construction is valid).

use active_infinity::{
    content_hash, decode, encode, merge, AnnotationKind, Conflict, ConflictKind, Error,
    InfinityModule, Inode, InterpPart, Merge, NodeId, SchemaFieldSpec, SecretBytes, TypeSpec,
};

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

fn root_field(module: &InfinityModule, name: &str) -> Option<NodeId> {
    let root = module.root()?;
    let Inode::Table { fields } = module.get(root)? else {
        return None;
    };
    fields.iter().find(|(n, _)| n == name).map(|(_, id)| *id)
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

/// The subject node of the `Intent(text)` annotation, if one is present.
fn intent_on(module: &InfinityModule, text: &str) -> Option<NodeId> {
    module.annotations().iter().find_map(|annotation| {
        matches!(&annotation.kind, AnnotationKind::Intent(found) if found == text)
            .then_some(annotation.node)
    })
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

fn clean(result: Merge) -> InfinityModule {
    match result {
        Merge::Clean(module) => *module,
        Merge::Conflicts(found) => panic!("expected a clean merge, got {found:?}"),
    }
}

fn conflicts(result: Merge) -> Vec<Conflict> {
    match result {
        Merge::Conflicts(found) => found,
        Merge::Clean(_) => panic!("expected conflicts"),
    }
}

/// Remove the field `name` from the table at `parent_path` (empty path
/// names the root table), leaving the field's nodes in the arena. This is
/// how a side "deletes a field but keeps the annotation" on one of its
/// nodes: the nodes stay addressable, only the field is gone.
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

// ---------------------------------------------------------------------------
// R2-INF-MRG-09a: the audit's probe, fixed behaviour.
// ---------------------------------------------------------------------------

#[test]
fn r2_09a_root_annotation_plus_one_sided_edit_is_clean() {
    let mk = |a: i64| {
        let mut m = int_fields(&[("a", a), ("b", 2)]);
        let root = m.root().unwrap();
        m.annotate(root, AnnotationKind::Intent("note".into()));
        m
    };
    let base = mk(1);
    let left = mk(2); // one-sided edit; annotation identical on both sides
    let right = mk(1);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09a: one-sided edit + identical root annotation: clean, a={}, annotations={}",
        int_at(&merged, &["a"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["a"]), 2);
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(intent_on(&merged, "note"), Some(merged.root().unwrap()));
    assert_canonical(&merged);
}

#[test]
fn r2_09b_nested_table_annotation_plus_edit_inside_is_clean() {
    let mk = |port: i64| {
        let mut m = InfinityModule::new();
        let host = m.push(Inode::Str("h".into()));
        let p = m.push(Inode::Int(port));
        let server = m.push(Inode::Table {
            fields: vec![("host".to_string(), host), ("port".to_string(), p)],
        });
        let root = m.push(Inode::Table {
            fields: vec![("server".to_string(), server)],
        });
        m.set_root(Some(root));
        m.annotate(server, AnnotationKind::Intent("server-note".into()));
        m
    };
    let base = mk(80);
    let left = mk(8080); // one-sided edit INSIDE the annotated table
    let right = mk(80);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09b: edit inside annotated table + identical annotation: clean, port={}, annotations={}",
        int_at(&merged, &["server", "port"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["server", "port"]), 8080);
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(
        intent_on(&merged, "server-note"),
        Some(node_at(&merged, &["server"]))
    );
    assert_canonical(&merged);
}

#[test]
fn r2_09c_annotation_on_unchanged_leaf_is_clean() {
    // Control: the annotation subject (leaf "c") does not change, so the
    // subject image is stable and the merge is clean.
    let mk = |a: i64, b: i64| {
        let mut m = int_fields(&[("a", a), ("b", b), ("c", 3)]);
        let c = root_field(&m, "c").unwrap();
        m.annotate(c, AnnotationKind::Intent("note".into()));
        m
    };
    let base = mk(1, 2);
    let left = mk(10, 2);
    let right = mk(1, 20);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09c: control clean, a={}, b={}, annotations={}",
        int_at(&merged, &["a"]),
        int_at(&merged, &["b"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["a"]), 10);
    assert_eq!(int_at(&merged, &["b"]), 20);
    assert_eq!(merged.annotations().len(), 1);
    assert_canonical(&merged);
}

#[test]
fn r2_09d_both_sides_edit_different_fields_is_clean() {
    // The case part (a) alone cannot fix: base carries the root
    // annotation, left edits `a`, right edits `b`. Only the position
    // key (part (b)) makes the two identical annotations compare equal.
    let mk = |a: i64, b: i64| {
        let mut m = int_fields(&[("a", a), ("b", b)]);
        let root = m.root().unwrap();
        m.annotate(root, AnnotationKind::Intent("note".into()));
        m
    };
    let base = mk(1, 2);
    let left = mk(2, 2);
    let right = mk(1, 3);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09d: both-sides-different-fields + identical root annotation: clean, a={}, b={}, annotations={}",
        int_at(&merged, &["a"]),
        int_at(&merged, &["b"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["a"]), 2);
    assert_eq!(int_at(&merged, &["b"]), 3);
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(intent_on(&merged, "note"), Some(merged.root().unwrap()));
    assert_canonical(&merged);
}

#[test]
fn r2_09e_genuine_annotation_difference_still_conflicts() {
    // Both sides changed the annotation differently: the fix must not
    // turn a real difference into Clean.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1), ("b", 2)]);
        let root = m.root().unwrap();
        m.annotate(root, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("base");
    let left = mk("note");
    let right = mk("other");
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09e: genuine two-sided annotation difference: {found:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<annotations>", "{found:?}");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch, "{found:?}");
}

#[test]
fn r2_09f_one_sided_annotation_change_is_adopted() {
    // D-plan proof: base agrees with the left set, so the right set is
    // taken — the merged module must carry the RIGHT annotation, not
    // just report Clean.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1), ("b", 2)]);
        let root = m.root().unwrap();
        m.annotate(root, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09f: one-sided annotation change adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(
        intent_on(&merged, "other"),
        Some(merged.root().unwrap()),
        "the merged root must carry the right side's annotation"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

#[test]
fn r2_09g_one_sided_annotation_change_on_left_is_kept() {
    // Mirror of 09f: base agrees with the right set, so the left set is
    // kept — the merged module already carries it as `left.clone()`.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1), ("b", 2)]);
        let root = m.root().unwrap();
        m.annotate(root, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("other");
    let right = mk("note");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09g: one-sided annotation change on the left kept: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(
        intent_on(&merged, "other"),
        Some(merged.root().unwrap()),
        "the merged root must carry the left side's annotation"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

#[test]
fn r2_09h_secret_subject_annotation_is_value_independent_and_fail_closed() {
    // D-tests (vi): the annotation subject is a table that is NOT a
    // field anywhere, so no field decision ever compares it — but its
    // cone holds a secret, so the subject keys `"SECRET"` on all three
    // sides. (A secret as a field value can never be the subject of a
    // Clean merge: `decide` conflicts on any secret-bearing field even
    // when byte-identical, SECURITY.md I-2 — the first construction of
    // this test used a secret field and failed fail-before with a
    // `ModifyModify` conflict on the secret field itself.)
    //
    // The merge outcome must not depend on secret equality: the same
    // merge with the secret identical on all three sides and with a
    // DIFFERENT secret on each side must give the same Clean result
    // with the annotation intact. And a genuine annotation difference
    // on a secret-bearing subject must still conflict — `"SECRET"`
    // must not mask it.
    let mk = |a: i64, secret: &[u8]| {
        let mut m = int_fields(&[("a", a)]);
        let s_id = m.push(Inode::Secret(SecretBytes::new(secret.to_vec())));
        let subject = m.push(Inode::Table {
            fields: vec![("s".to_string(), s_id)],
        });
        m.annotate(subject, AnnotationKind::Intent("note".into()));
        m
    };
    let assert_intact = |merged: &InfinityModule| {
        assert_eq!(merged.annotations().len(), 1);
        let node = intent_on(merged, "note").expect("the annotation survives");
        let Inode::Table { fields } = merged.get(node).expect("subject") else {
            panic!("the secret subject is not a table");
        };
        let secret_id = fields
            .iter()
            .find(|(n, _)| n == "s")
            .map(|(_, id)| *id)
            .expect("subject holds s");
        assert!(
            matches!(merged.get(secret_id), Some(Inode::Secret(_))),
            "the annotation is still on the secret-bearing subject"
        );
    };
    // Run A: the same secret on all three sides.
    let (base, left, right) = (
        mk(1, b"secret-one"),
        mk(2, b"secret-one"),
        mk(1, b"secret-one"),
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09h: secret subject, matching secrets: clean, a={}, annotations={}",
        int_at(&merged, &["a"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["a"]), 2);
    assert_intact(&merged);
    // Run B: a DIFFERENT secret on each side — the outcome must be
    // identical, or the merge would be a secret-equality oracle.
    let (base, left, right) = (
        mk(1, b"secret-base"),
        mk(2, b"secret-left"),
        mk(1, b"secret-rght"),
    );
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09h: secret subject, nonmatching secrets: clean, a={}, annotations={}",
        int_at(&merged, &["a"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["a"]), 2);
    assert_intact(&merged);
    // Run C: a genuine annotation difference on the secret-bearing
    // subject still conflicts.
    let mk_text = |text: &str| {
        let mut m = int_fields(&[("a", 1)]);
        let s_id = m.push(Inode::Secret(SecretBytes::new(b"secret-one".to_vec())));
        let subject = m.push(Inode::Table {
            fields: vec![("s".to_string(), s_id)],
        });
        m.annotate(subject, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk_text("base");
    let left = mk_text("note");
    let right = mk_text("other");
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09h: genuine difference on a secret subject: {found:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<annotations>", "{found:?}");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch, "{found:?}");
}

#[test]
fn r2_09i_constraint_on_container_plus_edit_inside_is_clean() {
    // The constraint arm of the same defect: the subject is the root
    // table and the expression is the `server` table, so BOTH the
    // subject and the expression are containers whose images change
    // when `port` changes. Both must key by position.
    let mk = |port: i64| {
        let mut m = InfinityModule::new();
        let host = m.push(Inode::Str("h".into()));
        let p = m.push(Inode::Int(port));
        let server = m.push(Inode::Table {
            fields: vec![("host".to_string(), host), ("port".to_string(), p)],
        });
        let root = m.push(Inode::Table {
            fields: vec![("server".to_string(), server)],
        });
        m.set_root(Some(root));
        m.annotate(
            root,
            AnnotationKind::Constraint {
                source: "server-ok".into(),
                expr: server,
            },
        );
        m
    };
    let base = mk(80);
    let left = mk(8080);
    let right = mk(80);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09i: constraint on a container + edit inside: clean, port={}, annotations={}",
        int_at(&merged, &["server", "port"]),
        merged.annotations().len()
    );
    assert_eq!(int_at(&merged, &["server", "port"]), 8080);
    assert_eq!(merged.annotations().len(), 1);
    let annotation = merged
        .annotations()
        .iter()
        .find(|a| matches!(&a.kind, AnnotationKind::Constraint { .. }))
        .expect("the constraint survives");
    assert_eq!(annotation.node, merged.root().unwrap());
    match &annotation.kind {
        AnnotationKind::Constraint { source, expr } => {
            assert_eq!(source, "server-ok");
            assert_eq!(*expr, node_at(&merged, &["server"]));
        }
        other => panic!("unexpected annotation kind: {other:?}"),
    }
    assert_canonical(&merged);
}

#[test]
fn r2_09j_annotated_leaf_changed_differently_on_both_sides_still_conflicts() {
    // DOCUMENTED RESIDUAL of the conservative rule (see the file
    // header): a leaf's image IS its value, so an annotated leaf whose
    // value changes differently on both sides still conflicts on
    // `<annotations>` — on top of the field conflict on `c` itself.
    // This pins the boundary; it is not a bug in the fix.
    let mk = |c: i64| {
        let mut m = int_fields(&[("a", 1), ("b", 2), ("c", c)]);
        let leaf = root_field(&m, "c").unwrap();
        m.annotate(leaf, AnnotationKind::Intent("note".into()));
        m
    };
    let base = mk(3);
    let left = mk(4);
    let right = mk(5);
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09j: annotated leaf changed differently on both sides: {found:?}");
    assert_eq!(found.len(), 2, "{found:?}");
    let fields: std::collections::BTreeSet<&str> = found.iter().map(|c| c.field.as_str()).collect();
    assert_eq!(fields, ["<annotations>", "c"].into_iter().collect());
    for conflict in &found {
        match conflict.field.as_str() {
            "c" => assert_eq!(conflict.kind, ConflictKind::ModifyModify, "{found:?}"),
            "<annotations>" => {
                assert_eq!(conflict.kind, ConflictKind::KindMismatch, "{found:?}")
            }
            other => panic!("unexpected conflict field {other}: {found:?}"),
        }
    }
}

#[test]
fn r2_09k_take_right_annotation_on_deleted_field_conflicts() {
    // Fail-closed write-back: base agrees with the left annotation set,
    // so the right set is taken — but the right annotation names field
    // `a`, which the merge deleted. The annotation has no home in the
    // merged module, so the merge conflicts on `<annotations>` instead
    // of silently installing a partial set.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1), ("b", 2)]);
        let leaf = root_field(&m, "a").unwrap();
        m.annotate(leaf, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let mut left = mk("note");
    remove_field_at(&mut left, &[], "a");
    let right = mk("other");
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09k: take-right annotation on a deleted field: {found:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<annotations>", "{found:?}");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch, "{found:?}");
}

#[test]
fn r2_09l_annotation_on_array_element_table_is_clean() {
    // The position key descends arrays by index: the annotation is on
    // the table at `arr[0]`, and an edit inside it must not rename the
    // subject.
    let mk = |x: i64| {
        let mut m = InfinityModule::new();
        let xv = m.push(Inode::Int(x));
        let elem = m.push(Inode::Table {
            fields: vec![("x".to_string(), xv)],
        });
        let other = m.push(Inode::Int(7));
        let arr = m.push(Inode::Array {
            elements: vec![elem, other],
        });
        let root = m.push(Inode::Table {
            fields: vec![("arr".to_string(), arr)],
        });
        m.set_root(Some(root));
        m.annotate(elem, AnnotationKind::Intent("elem-note".into()));
        m
    };
    let base = mk(1);
    let left = mk(2);
    let right = mk(1);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let arr = root_field(&merged, "arr").unwrap();
    let Inode::Array { elements } = merged.get(arr).unwrap() else {
        panic!("arr is not an array");
    };
    let elem = elements[0];
    let Inode::Table { fields } = merged.get(elem).unwrap() else {
        panic!("arr[0] is not a table");
    };
    let x = fields
        .iter()
        .find(|(n, _)| n == "x")
        .map(|(_, id)| *id)
        .unwrap();
    println!(
        "R2-INF-MRG-09l: annotation on arr[0] + edit inside: clean, x={}, annotations={}",
        match merged.get(x) {
            Some(Inode::Int(v)) => *v,
            other => panic!("arr[0].x is not an int: {other:?}"),
        },
        merged.annotations().len()
    );
    assert_eq!(merged.get(x), Some(&Inode::Int(2)));
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(intent_on(&merged, "elem-note"), Some(elem));
    assert_canonical(&merged);
}

#[test]
fn r2_09m_one_sided_annotation_change_on_dotted_field_is_adopted() {
    // The position key must not confuse a field literally named `a.b`
    // with nested fields `a` then `b`: the segment is escaped in the
    // key, and the take-right translation resolves it back to the same
    // node.
    let mk = |text: &str| {
        let mut m = InfinityModule::new();
        let x = m.push(Inode::Int(1));
        let inner = m.push(Inode::Table {
            fields: vec![("x".to_string(), x)],
        });
        let root = m.push(Inode::Table {
            fields: vec![("a.b".to_string(), inner)],
        });
        m.set_root(Some(root));
        m.annotate(inner, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09m: one-sided annotation change on dotted field adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(
        intent_on(&merged, "other"),
        Some(node_at(&merged, &["a.b"])),
        "the merged node at field `a.b` must carry the right side's annotation"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

// ---------------------------------------------------------------------------
// R2-INF-MRG-09 round 2: Finding 1 — `|` collisions in the flat key.
// ---------------------------------------------------------------------------

#[test]
fn r2_09n_pipe_in_field_name_and_text_collision_is_disambiguated() {
    // Finding 1: left `Intent("x||y")` on container field `a` and right
    // `Intent("y")` on container field `a||x` serialize to the SAME flat
    // key `0|P.a||x||y` on the unmodified tree, so the comparison sees
    // the two sets as agreeing, keeps the left set, and the field
    // decision then orphans it — Clean with ZERO annotations. After
    // the fix the keys differ and the right change is adopted.
    let mk_left = || {
        let mut m = InfinityModule::new();
        let v = m.push(Inode::Int(1));
        let table = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        let b = m.push(Inode::Int(2));
        let root = m.push(Inode::Table {
            fields: vec![("a".to_string(), table), ("b".to_string(), b)],
        });
        m.set_root(Some(root));
        m.annotate(table, AnnotationKind::Intent("x||y".into()));
        m
    };
    let mk_right = || {
        let mut m = InfinityModule::new();
        let v = m.push(Inode::Int(1));
        let table = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        let b = m.push(Inode::Int(2));
        let root = m.push(Inode::Table {
            fields: vec![("a||x".to_string(), table), ("b".to_string(), b)],
        });
        m.set_root(Some(root));
        m.annotate(table, AnnotationKind::Intent("y".into()));
        m
    };
    let base = mk_left();
    let left = mk_left();
    let right = mk_right();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09n: pipe collision: clean, annotations={}, y at a||x: {:?}",
        merged.annotations().len(),
        intent_on(&merged, "y"),
    );
    assert_eq!(merged.annotations().len(), 1);
    assert_eq!(
        intent_on(&merged, "y"),
        Some(node_at(&merged, &["a||x"])),
        "the merged node at field `a||x` must carry the right side's annotation"
    );
    assert_eq!(intent_on(&merged, "x||y"), None);
    assert_canonical(&merged);
}

#[test]
fn r2_09o_pipe_in_constraint_expr_and_source_collision_is_disambiguated() {
    // Finding 1 through the `expr` component: left
    // `Constraint { source: "x|y", expr: table at field "a" }` and right
    // `Constraint { source: "y", expr: table at field "a|x" }` both
    // serialize to `1|P|P.a|x|y` on the unmodified tree (a single pipe
    // in each — the double-pipe variant does NOT collide, checked char
    // by char), so the comparison sees the sets as agreeing, keeps the
    // left set, and the field decision orphans its expression — Clean
    // with ZERO annotations. After the fix the keys differ and the
    // right change is adopted.
    let mk_left = || {
        let mut m = InfinityModule::new();
        let v = m.push(Inode::Int(1));
        let table = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        let b = m.push(Inode::Int(2));
        let root = m.push(Inode::Table {
            fields: vec![("a".to_string(), table), ("b".to_string(), b)],
        });
        m.set_root(Some(root));
        m.annotate(
            root,
            AnnotationKind::Constraint {
                source: "x|y".into(),
                expr: table,
            },
        );
        m
    };
    let mk_right = || {
        let mut m = InfinityModule::new();
        let v = m.push(Inode::Int(1));
        let table = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        let b = m.push(Inode::Int(2));
        let root = m.push(Inode::Table {
            fields: vec![("a|x".to_string(), table), ("b".to_string(), b)],
        });
        m.set_root(Some(root));
        m.annotate(
            root,
            AnnotationKind::Constraint {
                source: "y".into(),
                expr: table,
            },
        );
        m
    };
    let base = mk_left();
    let left = mk_left();
    let right = mk_right();
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09o: pipe collision in constraint expr/source: clean, annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let annotation = &merged.annotations()[0];
    assert_eq!(annotation.node, merged.root().unwrap());
    match &annotation.kind {
        AnnotationKind::Constraint { source, expr } => {
            assert_eq!(source, "y");
            assert_eq!(
                *expr,
                node_at(&merged, &["a|x"]),
                "the constraint expression must be the node at field `a|x`"
            );
        }
        other => panic!("unexpected annotation kind: {other:?}"),
    }
    assert_canonical(&merged);
}

// ---------------------------------------------------------------------------
// R2-INF-MRG-09 round 2: Finding 2 — pathless subjects, take-right.
// ---------------------------------------------------------------------------

#[test]
fn r2_09p_one_sided_right_change_on_pathless_container_is_adopted() {
    // Finding 2: the subject table is unreachable from the root (the
    // 09h shape minus the secret), so `node_path` returns `None` and
    // the take-right translation fails — the merge conflicts on
    // `<annotations>` on the unmodified tree instead of adopting the
    // one-sided right change. No `assert_canonical`: the subject is
    // unreachable from the root (09h omits it for the same reason).
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1)]);
        let v = m.push(Inode::Int(1));
        let subject = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        m.annotate(subject, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09p: one-sided right change on a pathless container adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the right annotation is adopted");
    let Inode::Table { fields } = merged.get(node).expect("subject") else {
        panic!("the adopted subject is not a table");
    };
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].0, "v");
    assert_eq!(merged.get(fields[0].1), Some(&Inode::Int(1)));
    assert_eq!(intent_on(&merged, "note"), None);
}

#[test]
fn r2_09q_one_sided_right_change_on_interpolate_child_is_adopted() {
    // Finding 2 below an `Interpolate`: the subject is the `Str("bob")`
    // expression child of the `greeting` interpolation, so it has no
    // field path and the take-right translation fails on the
    // unmodified tree.
    let mk = |text: &str| {
        let mut m = InfinityModule::new();
        let name = m.push(Inode::Str("bob".into()));
        let greeting = m.push(Inode::Interpolate {
            parts: vec![InterpPart::Literal("hi ".into()), InterpPart::Expr(name)],
        });
        let root = m.push(Inode::Table {
            fields: vec![("greeting".to_string(), greeting)],
        });
        m.set_root(Some(root));
        m.annotate(name, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09q: one-sided right change on an Interpolate child adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the right annotation is adopted");
    assert!(
        matches!(merged.get(node), Some(Inode::Str(text)) if text == "bob"),
        "the adopted subject is the Str(\"bob\") node"
    );
    let greeting = node_at(&merged, &["greeting"]);
    let Inode::Interpolate { parts } = merged.get(greeting).expect("greeting") else {
        panic!("greeting is not an Interpolate");
    };
    assert!(
        parts
            .iter()
            .any(|part| matches!(part, InterpPart::Expr(id) if *id == node)),
        "the Interpolate at `greeting` must contain Expr(the adopted node)"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

#[test]
fn r2_09r_one_sided_right_change_on_schema_field_child_is_adopted() {
    // Finding 2 below a `SchemaField`: the subject is the `Int(0)`
    // `min` child of the `score` schema field, so it has no field path
    // and the take-right translation fails on the unmodified tree.
    let mk = |text: &str| {
        let mut m = InfinityModule::new();
        let min = m.push(Inode::Int(0));
        let mut spec = SchemaFieldSpec::bare(TypeSpec::Int);
        spec.min = Some(min);
        let score = m.push(Inode::SchemaField(spec));
        let root = m.push(Inode::Table {
            fields: vec![("score".to_string(), score)],
        });
        m.set_root(Some(root));
        m.annotate(min, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09r: one-sided right change on a SchemaField child adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the right annotation is adopted");
    assert_eq!(merged.get(node), Some(&Inode::Int(0)));
    let score = node_at(&merged, &["score"]);
    let Inode::SchemaField(spec) = merged.get(score).expect("score") else {
        panic!("score is not a SchemaField");
    };
    assert_eq!(
        spec.min,
        Some(node),
        "the SchemaField at `score` must keep min = the adopted node"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

// ---------------------------------------------------------------------------
// R2-INF-MRG-09 round 2: Finding 2 — left-side mirrors (asymmetry pins).
// ---------------------------------------------------------------------------

#[test]
fn r2_09s_one_sided_left_change_on_pathless_container_is_kept() {
    // Mirror of 09p: the same one-sided change on the left is kept
    // through `left.clone()` on the unmodified tree already — this pins
    // that the asymmetry closes in both directions. No
    // `assert_canonical`, as in 09p.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1)]);
        let v = m.push(Inode::Int(1));
        let subject = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        m.annotate(subject, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("other");
    let right = mk("note");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09s: one-sided left change on a pathless container kept: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the left annotation is kept");
    let Inode::Table { fields } = merged.get(node).expect("subject") else {
        panic!("the kept subject is not a table");
    };
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].0, "v");
    assert_eq!(merged.get(fields[0].1), Some(&Inode::Int(1)));
    assert_eq!(intent_on(&merged, "note"), None);
}

#[test]
fn r2_09t_one_sided_left_change_on_interpolate_child_is_kept() {
    // Mirror of 09q.
    let mk = |text: &str| {
        let mut m = InfinityModule::new();
        let name = m.push(Inode::Str("bob".into()));
        let greeting = m.push(Inode::Interpolate {
            parts: vec![InterpPart::Literal("hi ".into()), InterpPart::Expr(name)],
        });
        let root = m.push(Inode::Table {
            fields: vec![("greeting".to_string(), greeting)],
        });
        m.set_root(Some(root));
        m.annotate(name, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("other");
    let right = mk("note");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09t: one-sided left change on an Interpolate child kept: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the left annotation is kept");
    assert!(
        matches!(merged.get(node), Some(Inode::Str(text)) if text == "bob"),
        "the kept subject is the Str(\"bob\") node"
    );
    let greeting = node_at(&merged, &["greeting"]);
    let Inode::Interpolate { parts } = merged.get(greeting).expect("greeting") else {
        panic!("greeting is not an Interpolate");
    };
    assert!(
        parts
            .iter()
            .any(|part| matches!(part, InterpPart::Expr(id) if *id == node)),
        "the Interpolate at `greeting` must contain Expr(the kept node)"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

#[test]
fn r2_09u_one_sided_left_change_on_schema_field_child_is_kept() {
    // Mirror of 09r.
    let mk = |text: &str| {
        let mut m = InfinityModule::new();
        let min = m.push(Inode::Int(0));
        let mut spec = SchemaFieldSpec::bare(TypeSpec::Int);
        spec.min = Some(min);
        let score = m.push(Inode::SchemaField(spec));
        let root = m.push(Inode::Table {
            fields: vec![("score".to_string(), score)],
        });
        m.set_root(Some(root));
        m.annotate(min, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("other");
    let right = mk("note");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09u: one-sided left change on a SchemaField child kept: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let node = intent_on(&merged, "other").expect("the left annotation is kept");
    assert_eq!(merged.get(node), Some(&Inode::Int(0)));
    let score = node_at(&merged, &["score"]);
    let Inode::SchemaField(spec) = merged.get(score).expect("score") else {
        panic!("score is not a SchemaField");
    };
    assert_eq!(
        spec.min,
        Some(node),
        "the SchemaField at `score` must keep min = the kept node"
    );
    assert_eq!(intent_on(&merged, "note"), None);
    assert_canonical(&merged);
}

// ---------------------------------------------------------------------------
// R2-INF-MRG-09 round 2: Finding 2 — fail-closed ambiguity pins.
// ---------------------------------------------------------------------------

#[test]
fn r2_09v_ambiguous_image_match_still_conflicts() {
    // Two identical unreachable tables share one image, so the fallback
    // finds two candidates and must conflict fail-closed — on the
    // unmodified tree (no translation at all) and after the fix alike.
    let mk = |text: &str| {
        let mut m = int_fields(&[("a", 1)]);
        let v1 = m.push(Inode::Int(1));
        let first = m.push(Inode::Table {
            fields: vec![("v".to_string(), v1)],
        });
        let v2 = m.push(Inode::Int(1));
        let _second = m.push(Inode::Table {
            fields: vec![("v".to_string(), v2)],
        });
        m.annotate(first, AnnotationKind::Intent(text.into()));
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09v: ambiguous image match: {found:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<annotations>", "{found:?}");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch, "{found:?}");
}

#[test]
fn r2_09w_no_image_match_still_conflicts() {
    // The right-only annotation names a pathless table that exists in
    // no other module, so the image match finds nothing and the merge
    // conflicts fail-closed — on the unmodified tree and after the fix
    // alike.
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let mut right = int_fields(&[("a", 1)]);
    let v = right.push(Inode::Int(1));
    let subject = right.push(Inode::Table {
        fields: vec![("v".to_string(), v)],
    });
    right.annotate(subject, AnnotationKind::Intent("note".into()));
    let found = conflicts(merge(&base, &left, &right).expect("merge"));
    println!("R2-INF-MRG-09w: no image match: {found:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].field, "<annotations>", "{found:?}");
    assert_eq!(found[0].kind, ConflictKind::KindMismatch, "{found:?}");
}

#[test]
fn r2_09x_one_sided_right_change_on_pathless_constraint_expr_is_adopted() {
    // Finding 2 through the constraint expression: the expr is a
    // pathless table, so the take-right translation fails on the
    // unmodified tree; the image fallback translates it (the subject
    // itself is the root, translated by path as before).
    let mk = |source: &str| {
        let mut m = int_fields(&[("a", 1)]);
        let v = m.push(Inode::Int(1));
        let expr = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        let root = m.root().unwrap();
        m.annotate(
            root,
            AnnotationKind::Constraint {
                source: source.into(),
                expr,
            },
        );
        m
    };
    let base = mk("note");
    let left = mk("note");
    let right = mk("other");
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09x: one-sided right change on a pathless constraint expr adopted: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 1);
    let annotation = &merged.annotations()[0];
    assert_eq!(annotation.node, merged.root().unwrap());
    match &annotation.kind {
        AnnotationKind::Constraint { source, expr } => {
            assert_eq!(source, "other");
            let Inode::Table { fields } = merged.get(*expr).expect("expr") else {
                panic!("the constraint expr is not a table");
            };
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].0, "v");
            assert_eq!(merged.get(fields[0].1), Some(&Inode::Int(1)));
        }
        other => panic!("unexpected annotation kind: {other:?}"),
    }
    assert_canonical(&merged);
}

/// R3: the corrected exploit shape — `subjects` pathless tables
/// `Table { v: Int(i) }` (distinct images, each annotated
/// `Intent(text)`) plus `secrets` orphaned secret leaves with identical
/// bytes, pushed with no field. The subjects are unreachable from the
/// root, so every one-sided annotation change goes through
/// `translate_by_image`, which scans every candidate of the merged
/// module once per annotation. No `assert_canonical`: the subjects are
/// unreachable from the root (09p precedent).
fn wide_secret_module(text: &str, subjects: usize, secrets: usize) -> InfinityModule {
    let mut m = int_fields(&[("a", 1)]);
    for i in 0..subjects {
        let v = m.push(Inode::Int(i as i64));
        let subject = m.push(Inode::Table {
            fields: vec![("v".to_string(), v)],
        });
        m.annotate(subject, AnnotationKind::Intent(text.into()));
    }
    for _ in 0..secrets {
        m.push(Inode::Secret(SecretBytes::new(b"s".to_vec())));
    }
    m
}

#[test]
fn r2_09y_cached_secret_candidates_over_budget_fail_closed_with_limit() {
    // R3 (R2 verdict NOT CLEAN, 1 Medium): cached secret candidates
    // bypass the merge-work budget in `translate_by_image` — the
    // `charge(1)?` sits AFTER the `has_secret` skip, and a memo hit
    // charges nothing, so after the first scan populates the memo every
    // subsequent pathless annotation translation rescans every cached
    // secret-bearing candidate for free. 100 annotations x 45,000
    // orphaned secret leaves = (100 - 1) x 45,000 = 4,455,000
    // uncharged candidate iterations, above MAX_MERGE_WORK 4,194,304 —
    // so the merge must fail closed with `Limit { kind: "merge work" }`.
    // Pre-fix it returns Clean with 100 annotations (fail-before).
    // The reviewer's literal 5,000 x 1,000 numbers are NOT used: with
    // 5,000 subjects the non-secret candidate charges alone would trip
    // the budget before the bypass matters; the bypass bites when
    // secret candidates dominate the arena (S >> A).
    use active_infinity::merge::MAX_MERGE_WORK;

    let base = wide_secret_module("note", 100, 45_000);
    let left = wide_secret_module("note", 100, 45_000);
    let right = wide_secret_module("other", 100, 45_000);
    match merge(&base, &left, &right) {
        Err(Error::Limit { kind, limit }) => {
            assert_eq!(kind, "merge work");
            assert_eq!(limit, MAX_MERGE_WORK as u64);
            println!(
                "R2-INF-MRG-09y: over-budget cached-secret scan fails closed: Limit {{ kind: {kind}, limit: {limit} }}"
            );
        }
        Ok(Merge::Clean(merged)) => panic!(
            "expected Error::Limit {{ kind: \"merge work\", .. }}, got Clean with {} annotations",
            merged.annotations().len()
        ),
        Ok(Merge::Conflicts(found)) => panic!(
            "expected Error::Limit {{ kind: \"merge work\", .. }}, got {} conflicts",
            found.len()
        ),
        Err(other) => {
            panic!("expected Error::Limit {{ kind: \"merge work\", .. }}, got Err({other:?})")
        }
    }
}

#[test]
fn r2_09z_just_under_boundary_cached_secret_scan_stays_clean() {
    // R3 control: the same construction with 40,000 secret leaves —
    // uncharged iterations (100 - 1) x 40,000 = 3,960,000 <
    // MAX_MERGE_WORK 4,194,304 — stays Clean post-fix, with all 100
    // right annotations adopted. This proves the fix is a budget fix,
    // not a shape ban.
    let base = wide_secret_module("note", 100, 40_000);
    let left = wide_secret_module("note", 100, 40_000);
    let right = wide_secret_module("other", 100, 40_000);
    let merged = clean(merge(&base, &left, &right).expect("merge"));
    println!(
        "R2-INF-MRG-09z: just-under-boundary cached-secret scan stays Clean: annotations={}",
        merged.annotations().len()
    );
    assert_eq!(merged.annotations().len(), 100);
    let mut seen = std::collections::BTreeSet::new();
    for annotation in merged.annotations() {
        assert_eq!(
            annotation.kind,
            AnnotationKind::Intent("other".to_string()),
            "every adopted annotation is the right-hand text"
        );
        let Inode::Table { fields } = merged.get(annotation.node).expect("subject") else {
            panic!("the adopted subject is not a table");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "v");
        let Some(Inode::Int(i)) = merged.get(fields[0].1) else {
            panic!("the adopted subject's field is not an int");
        };
        assert!(seen.insert(*i), "each subject image adopted once");
    }
    assert_eq!(seen.len(), 100);
    assert_eq!(intent_on(&merged, "note"), None);
}
