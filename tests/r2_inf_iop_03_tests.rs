//! Regression tests for R2-INF-IOP-03 (Medium): `resolve_path` did not
//! follow `Ref` / `Semantic` wrappers when descending.
//!
//! The doc on `resolve_path` promises evaluator parity ("Resolve a dotted
//! path the way the evaluator does"), but the walk matched only `Table` /
//! `SchemaTable` nodes, so a `Ref`-wrapped or `Semantic`-wrapped root (or
//! intermediate node) resolved to `None` while `evaluate()` returned the
//! field. Both wrappers are transparent to the value everywhere else in the
//! crate (`build_projected` follows both, `resolves_to_secret` follows both,
//! `Inode::children` lists the wrapped node); `resolve_path` was the odd one
//! out. The fix dereferences `Ref` / `Semantic` inside the per-segment loop
//! before the table match, bounded by `PROJECTION_DEPTH` (4096) unwraps and
//! a visited set, so a `Ref` cycle returns `None` instead of looping.
//!
//! Scope note: only `resolve_path` changed. The returned node id is never
//! dereferenced (a `Ref`-valued leaf resolves to the `Ref` node itself,
//! case (k)); the empty path keeps its existing meaning (case (j)).

use active_infinity::interop::resolve_path;
use active_infinity::{InfinityModule, Inode, NodeId, SemanticTag};

// `evaluate` lives behind the `active-core` feature (default on, but the
// `--no-default-features` clippy leg builds without it), so only the
// evaluator-agreement case (i) and its import are gated -- the suite itself
// is ungated, exactly like the `json`-gated imports in
// `inf_interop07_resolve_path_tests.rs`.
#[cfg(feature = "active-core")]
use active_infinity::interop::evaluate;

/// Root table `{a: 1}`; returns the module, the root table id and the leaf id.
fn table_module() -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), leaf)],
    });
    (module, root, leaf)
}

/// Root table `{a: {b: 1}}`; returns the module, the root id, the inner
/// table id and the leaf id.
fn nested_module() -> (InfinityModule, NodeId, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let inner = module.push(Inode::Table {
        fields: vec![("b".to_string(), leaf)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), inner)],
    });
    (module, root, inner, leaf)
}

/// The evaluator must see the same table `resolve_path` now names: the
/// module evaluates (no diagnostics) to a table whose `a` is `Int(1)`.
#[cfg(feature = "active-core")]
fn evaluated_table_has_a(module: &InfinityModule) {
    let (value, diagnostics) =
        evaluate(module, active_core::Budget::default()).expect("evaluate must succeed");
    assert!(
        diagnostics.is_empty(),
        "unexpected diagnostics: {diagnostics:?}"
    );
    match value {
        active_core::Value::Table(table) => {
            assert!(
                table.contains_key("a"),
                "evaluated table must carry a: {table:?}"
            );
            assert!(
                matches!(table.get("a"), Some(active_core::Value::Int(1))),
                "evaluated a must be Int(1): {table:?}"
            );
        }
        other => panic!("expected a table, got {other:?}"),
    }
}

/// (a) A `Ref`-wrapped root resolves `a` to the leaf.
#[test]
fn ref_wrapped_root_resolves_a() {
    let (mut module, table, leaf) = table_module();
    let root = module.push(Inode::Ref(table));
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a"),
        Some(leaf),
        "Ref is transparent to the value: the wrapped root must resolve a"
    );
}

/// (b) A `Semantic`-wrapped root (tag `Prompt`) resolves `a` to the leaf.
#[test]
fn semantic_prompt_wrapped_root_resolves_a() {
    let (mut module, table, leaf) = table_module();
    let root = module.push(Inode::Semantic {
        tag: SemanticTag::Prompt,
        inner: table,
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a"),
        Some(leaf),
        "Semantic is transparent to the value: the wrapped root must resolve a"
    );
}

/// (c) A `Semantic`-wrapped root with a different tag (`Policy`) resolves
/// too: the tag is opaque to the walk, never special-cased.
#[test]
fn semantic_policy_wrapped_root_resolves_a() {
    let (mut module, table, leaf) = table_module();
    let root = module.push(Inode::Semantic {
        tag: SemanticTag::Policy,
        inner: table,
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a"),
        Some(leaf),
        "the Semantic tag must not affect resolution"
    );
}

/// (d) An intermediate `Ref` is followed: the field `a` is a `Ref` to a
/// table, and `a.b` resolves through it to the leaf.
#[test]
fn intermediate_ref_is_followed() {
    let (mut module, _root, inner, leaf) = nested_module();
    let reference = module.push(Inode::Ref(inner));
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), reference)],
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a.b"),
        Some(leaf),
        "an intermediate Ref must be dereferenced while descending"
    );
}

/// (e) An intermediate `Semantic` is followed: the field `a` is a
/// `Semantic`-wrapped table, and `a.b` resolves through it to the leaf.
#[test]
fn intermediate_semantic_is_followed() {
    let (mut module, _root, inner, leaf) = nested_module();
    let wrapped = module.push(Inode::Semantic {
        tag: SemanticTag::Template,
        inner,
    });
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), wrapped)],
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a.b"),
        Some(leaf),
        "an intermediate Semantic must be dereferenced while descending"
    );
}

/// (f) A `Ref` cycle returns `None`, never loops: two nodes referencing
/// each other as the root path target (construction mirrors
/// `unit_tests::validator_rejects_cycles_and_unreachable_nodes`).
#[test]
fn ref_cycle_returns_none() {
    let mut module = InfinityModule::new();
    let a = module.push(Inode::Null);
    let b = module.push(Inode::Ref(a));
    *module.node_mut(a).unwrap() = Inode::Ref(b);
    module.set_root(Some(a));
    assert_eq!(
        resolve_path(&module, "a"),
        None,
        "a Ref cycle must fail closed, not loop"
    );
}

/// (g) A dangling `Ref` target returns `None`: the target id names no node
/// in the module, and resolution fails closed instead of panicking.
#[test]
fn dangling_ref_target_returns_none() {
    let (mut module, table, _leaf) = table_module();
    let dangling = NodeId(1_000_000);
    assert!(
        module.get(dangling).is_none(),
        "the test target must really dangle"
    );
    let root = module.push(Inode::Ref(dangling));
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a"),
        None,
        "a dangling Ref must fail closed, not panic"
    );
    // The unwrapped table itself is untouched: the bare root still resolves.
    module.set_root(Some(table));
    assert_eq!(resolve_path(&module, "a"), Some(_leaf));
}

/// (h) Bare-table control: the audit's control case still resolves.
#[test]
fn bare_table_root_still_resolves_a() {
    let (mut module, table, leaf) = table_module();
    module.set_root(Some(table));
    assert_eq!(
        resolve_path(&module, "a"),
        Some(leaf),
        "the unwrapped control must keep resolving"
    );
}

/// (i) Evaluator agreement: the wrapped cases evaluate to the same table
/// `resolve_path` now names.
#[test]
#[cfg(feature = "active-core")]
fn wrapped_roots_agree_with_the_evaluator() {
    let (mut module, table, leaf) = table_module();
    let root = module.push(Inode::Ref(table));
    module.set_root(Some(root));
    evaluated_table_has_a(&module);
    assert_eq!(resolve_path(&module, "a"), Some(leaf));

    let (mut module, table, leaf) = table_module();
    let root = module.push(Inode::Semantic {
        tag: SemanticTag::Prompt,
        inner: table,
    });
    module.set_root(Some(root));
    evaluated_table_has_a(&module);
    assert_eq!(resolve_path(&module, "a"), Some(leaf));
}

/// (j) The empty path keeps its existing meaning, pinned by
/// `inf_interop07_resolve_path_tests`: `""` is ONE empty segment (see
/// `split_escaped_path`), so it names the root's `""` field -- it does NOT
/// return the root as-is, and on a plain table with no `""` field it is
/// `None`. The dereference happens inside the per-segment loop, so a
/// `Ref`-wrapped root still resolves the `""` field through the wrapper.
#[test]
fn empty_path_keeps_its_existing_meaning() {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let inner = module.push(Inode::Table {
        fields: vec![("a".to_string(), leaf)],
    });
    let root = module.push(Inode::Table {
        fields: vec![(String::new(), inner)],
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, ""),
        Some(inner),
        "empty path names the root's empty field, per inf_interop07"
    );

    let (mut plain, table, _leaf) = table_module();
    plain.set_root(Some(table));
    assert_eq!(
        resolve_path(&plain, ""),
        None,
        "empty path on a plain table with no empty field stays None"
    );

    let (mut module, table, _leaf) = table_module();
    let wrapped = module.push(Inode::Ref(table));
    module.set_root(Some(wrapped));
    assert_eq!(
        resolve_path(&module, ""),
        None,
        "empty path through a Ref-wrapped plain table stays None"
    );
}

/// (k) A `Ref`-valued LEAF field returns the `Ref` node id itself, not its
/// target: only descent dereferences, never the returned node.
#[test]
fn ref_valued_leaf_returns_the_ref_node_itself() {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let reference = module.push(Inode::Ref(leaf));
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), reference)],
    });
    module.set_root(Some(root));
    assert_eq!(
        resolve_path(&module, "a"),
        Some(reference),
        "the returned id must be the Ref node, not its target"
    );
    assert!(
        matches!(module.get(reference), Some(Inode::Ref(target)) if *target == leaf),
        "the returned id really is the Ref node"
    );
}
