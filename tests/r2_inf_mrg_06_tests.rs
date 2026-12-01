//! Regression tests for R2-INF-MRG-06: a right-hand cone shared by two
//! fields (or by a field and a binding) is imported once per use, so the
//! merged module holds two copies of one node and the two aliases diverge.
//!
//! Sharing is preserved *within* one `import_subtree` call
//! (`subtree_fragment` has a `seen` set) but not *across* calls: each
//! `TakeRight` copies the cone fresh. Two fields that were the same node
//! on the right become two nodes, so an edit to one silently leaves the
//! other behind, and `node_count()` is inflated, so a merge can hit
//! `MAX_MERGE_NODES` on the output check for a module that would have
//! fit if sharing had been preserved.
//!
//! The fix (D1) keeps one right-NodeId -> merged-NodeId map for the whole
//! merge (`RemapState.shared_imports`, sized by `right.node_count()` in
//! `merge()`), shared across every `import_subtree` call — the root field
//! loop (`src/merge.rs:390`), `apply_metadata` (`:2053`, binding imports)
//! and `apply_nested` (`:2126`, nested-table `TakeRight`). `import_subtree`
//! walks the cone in post-order exactly as `subtree_fragment` does (same
//! `seen` set, same `MAX_MERGE_EDGES` check, same `NodeRef` failures) but
//! materialises each node straight into the merged module, reusing the
//! mapped node when an earlier take already imported it, and stages the
//! remapped nodes before pushing any of them, so a remap failure still
//! leaves the caller's arena untouched (the fail-atomicity
//! `merge_fragment` used to provide). `subtree_fragment` itself is
//! unchanged — it is still the comparison paths' fragment builder — and
//! `has_secret`, redaction, and the MRG-01 survivor logic are untouched.
//!
//! Budget analysis (D2, mandatory — recorded here and in the code comment
//! at `import_subtree`): the new cost model is "a second import of a
//! shared cone appends 0 nodes; `imported` charges only appended nodes"
//! (`:391`, `:2054`, `:2127` still charge
//! `imported.saturating_add(nodes)`, where `nodes` is now the appended
//! count). The `imported > MAX_MERGE_NODES` refusal, the `Limit` kind
//! (`"merge imported nodes"`), and the output-ceiling check are all
//! unchanged in shape, only in threshold: a merge whose second take
//! re-imports a shared cone now charges 0 for it. The `merge_fragment`
//! arena check (`base + import <= 1 << 22`, `stream.rs`) that the old
//! path carried is vacuous for merges — inputs are at most
//! `MAX_MERGE_NODES` (262,144) each and `imported` is capped at the same,
//! so the arena stays far below 4,194,304 — and the output-ceiling check
//! remains the exact backstop. No error handling was changed and no budget
//! was raised. If any suite newly hits a `Limit`, that is a STOP, not a
//! cue to raise a budget.
//!
//! NOTE (D7 — the marathon budget pin, NOT decided here): the new cost
//! model makes the marathon test
//! `the_import_budget_refuses_two_takes_of_a_shared_cone`
//! (`tests/marathon_merge_tests.rs:167-189`) go Clean where it expects
//! `infinity/limit` "imported": two takes of a cone of
//! `MAX_MERGE_NODES / 2 + 1` entries now append the cone once
//! (131,074 nodes) instead of twice (262,148). That conflict is a design
//! question for Bud; this file deliberately contains no test at that
//! scale, and no test here touches the marathon pin. Test 1's
//! `node_count` pin is the small-scale proof of the same accounting.
//!
//! Fail-before / pass-after at main `201e587` (branch `f1/mrg06`):
//! all three tests FAIL before the fix (1: `a_id != b_id`,
//! `count_int(42) == 2`; 2: `x_in_field != x_via_binding`,
//! `count_int(43) == 2`; 3: the nested `b`/`c` slots hold distinct cone
//! nodes) and pass after it.

use active_infinity::{merge, InfinityModule, Inode, Merge};

/// A module whose root is a table with the given int fields.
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

/// The root-table slot for `name`, if the module root is a table.
fn root_field(module: &InfinityModule, name: &str) -> Option<active_infinity::NodeId> {
    let root = module.root()?;
    let Inode::Table { fields } = module.get(root)? else {
        return None;
    };
    fields.iter().find(|(n, _)| n == name).map(|(_, id)| *id)
}

/// A slot of a named table node, if that node is a table.
fn table_slot(
    module: &InfinityModule,
    table: active_infinity::NodeId,
    name: &str,
) -> Option<active_infinity::NodeId> {
    let Inode::Table { fields } = module.get(table)? else {
        return None;
    };
    fields.iter().find(|(n, _)| n == name).map(|(_, id)| *id)
}

/// How many nodes of the module hold the int `value`.
fn count_int(module: &InfinityModule, value: i64) -> usize {
    module
        .nodes()
        .iter()
        .filter(|n| matches!(n, Inode::Int(v) if *v == value))
        .count()
}

/// The merged module of a three-way merge, panicking on conflicts.
fn clean(result: Merge) -> InfinityModule {
    match result {
        Merge::Clean(module) => *module,
        Merge::Conflicts(conflicts) => panic!("unexpected conflicts: {conflicts:?}"),
    }
}

/// A right-hand cone `{x: 42}` shared by fields `a` and `b` is imported
/// once: the merged `a` and `b` are the SAME node, `42` occurs once, and
/// the decoded module holds exactly the root, the cone table and the int
/// (3 nodes — not 5, which is what two copies decode to).
#[test]
fn shared_cone_is_imported_once_across_two_fields() {
    let base = int_fields(&[("a", 1), ("b", 2)]);
    let left = int_fields(&[("a", 1), ("b", 2)]);
    let mut right = InfinityModule::new();
    let x = right.push(Inode::Int(42));
    let cone = right.push(Inode::Table {
        fields: vec![("x".to_string(), x)],
    });
    let root = right.push(Inode::Table {
        fields: vec![("a".to_string(), cone), ("b".to_string(), cone)],
    });
    right.set_root(Some(root));

    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let a_id = root_field(&merged, "a").unwrap();
    let b_id = root_field(&merged, "b").unwrap();
    assert_eq!(a_id, b_id, "a and b must stay the same node");
    assert_eq!(count_int(&merged, 42), 1);
    assert_eq!(merged.node_count(), 3, "root + cone table + Int(42)");
}

/// A right-hand node shared by a field and a binding is imported once:
/// the `x` inside field `a` and the `x` binding `b` names are the SAME
/// node, `43` occurs once, and the decoded module holds exactly the root,
/// the inner table and the int (3 nodes — not 4).
#[test]
fn shared_node_is_imported_once_for_field_and_binding() {
    let base = int_fields(&[("a", 1)]);
    let left = int_fields(&[("a", 1)]);
    let mut right = InfinityModule::new();
    let x = right.push(Inode::Int(43));
    let inner = right.push(Inode::Table {
        fields: vec![("x".to_string(), x)],
    });
    let root = right.push(Inode::Table {
        fields: vec![("a".to_string(), inner)],
    });
    right.set_root(Some(root));
    right.bind("b", x);

    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let a_id = root_field(&merged, "a").unwrap();
    let x_in_field = table_slot(&merged, a_id, "x").unwrap();
    let x_via_binding = merged
        .bindings()
        .iter()
        .find(|(n, _)| n == "b")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        x_in_field, x_via_binding,
        "field slot and binding must stay the same node"
    );
    assert_eq!(count_int(&merged, 43), 1);
    assert_eq!(merged.node_count(), 3, "root + inner table + Int(43)");
}

/// A right-hand cone shared by two fields of a NESTED table is imported
/// once (the `apply_nested` call site): the left changes `t.a` alone, the
/// right changes `t.b` and `t.c` to the same cone `{x: 44}`, so the merge
/// recurses into `t` and both nested slots take the cone. The merged `b`
/// and `c` are the SAME node and `44` occurs once.
#[test]
fn shared_cone_is_imported_once_across_nested_fields() {
    // base t = {a: 1, b: 2, c: 3}; left changes a only; right retargets
    // b and c at the same cone.
    let mut base = InfinityModule::new();
    let (mut left, mut right) = (InfinityModule::new(), InfinityModule::new());
    let build = |module: &mut InfinityModule, a: i64, b: i64, c: i64| {
        let a_id = module.push(Inode::Int(a));
        let b_id = module.push(Inode::Int(b));
        let c_id = module.push(Inode::Int(c));
        let t = module.push(Inode::Table {
            fields: vec![
                ("a".to_string(), a_id),
                ("b".to_string(), b_id),
                ("c".to_string(), c_id),
            ],
        });
        let root = module.push(Inode::Table {
            fields: vec![("t".to_string(), t)],
        });
        module.set_root(Some(root));
        t
    };
    build(&mut base, 1, 2, 3);
    build(&mut left, 9, 2, 3);
    // Right: b and c both name the one cone {x: 44}.
    let x = right.push(Inode::Int(44));
    let cone = right.push(Inode::Table {
        fields: vec![("x".to_string(), x)],
    });
    let a_id = right.push(Inode::Int(1));
    let t = right.push(Inode::Table {
        fields: vec![
            ("a".to_string(), a_id),
            ("b".to_string(), cone),
            ("c".to_string(), cone),
        ],
    });
    let root = right.push(Inode::Table {
        fields: vec![("t".to_string(), t)],
    });
    right.set_root(Some(root));

    let merged = clean(merge(&base, &left, &right).expect("merge"));
    let t_id = root_field(&merged, "t").unwrap();
    // The left's change to a survives the nested merge.
    let a_slot = table_slot(&merged, t_id, "a").unwrap();
    let Inode::Int(a_value) = merged.get(a_slot).unwrap() else {
        panic!("t.a is an int")
    };
    assert_eq!(*a_value, 9);
    let b_id = table_slot(&merged, t_id, "b").unwrap();
    let c_id = table_slot(&merged, t_id, "c").unwrap();
    assert_eq!(b_id, c_id, "nested b and c must stay the same node");
    assert_eq!(count_int(&merged, 44), 1);
}
