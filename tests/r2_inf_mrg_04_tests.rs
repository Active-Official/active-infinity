//! Regression tests for R2-INF-MRG-04: nested conflict paths never escape
//! the first segment.
//!
//! `merge()` called `nested_conflicts` with the raw top-level field name as
//! the initial path, while deeper segments were appended through
//! `field_label` (redacted + `escape_field`). A top-level field literally
//! named `"a.b"` holding a table whose `x` conflicts therefore reported
//! `"a.b.x"`, which parses as field `a` -> `b` -> `x`; worse, a module with
//! both `"a.b" -> {x}` and `"a" -> {"b" -> {x}}` reported the identical
//! string `"a.b.x"` for two different conflicts. The fix escapes the first
//! segment with `field_label` before passing it as the initial path
//! (`src/merge.rs`, call site `:290`).
//!
//! The audit's literal one-liner (`field_label(name)?` inside the `:290`
//! match scrutinee) is NOT what landed: a `Limit` from redaction would
//! propagate out of `merge()` as an error and discard the whole established
//! conflict report, against the INF-MERGE-06 invariant at `:292` ("never an
//! error for a conflict the merge already established"). The fix computes
//! the label first; on a `Limit` it keeps the historical raw name for the
//! refinement, so any deeper conflicts the refinement establishes still
//! stand exactly as before, and the existing parent fallback (`:303-311`)
//! stands the parent or swallows the same `Limit` exactly as before. Any
//! other error still propagates. The `Limit` corner cannot be exercised by
//! a runtime probe at `MAX_MERGE_WORK` scale (4,194,304); the proof is by
//! code: `redact_within` fails iff `cost > remaining` without charging
//! (`interop.rs:1613-1621`), `redaction_cost` scales with name length
//! (`canonical.rs:1878-1884`), so a shorter child name can succeed where a
//! longer parent name fails -- which is exactly why skipping the refinement
//! on a `Limit` (the literal "route into the fallback" reading) would drop
//! deeper conflicts the current code reports, while the raw-name fallback
//! preserves the `Limit`-corner behaviour bit for bit.
//!
//! Fail-before / pass-after at main `811118c` (branch `f1/mrg04`): tests 1-5
//! FAIL before the fix (1: `"a.b.x"` not `"a\\.b.x"`; 2: two identical
//! `"a.b.x"`; 3: `"a\\b.x"` not `"a\\\\b.x"`; 4: `"<a.x"` not `"\\<a.x"`;
//! 5: the two paths resolve to the same node) and pass after it. Tests 1, 2
//! and 5 also pin the `interop::resolve_path` round-trip (D7): the fixed
//! path unescapes back to the flat field plus `x`, and the buggy spelling
//! resolves to the nested field (or nowhere), never to the flat one.

use active_infinity::interop::resolve_path;
use active_infinity::{merge, Conflict, ConflictKind, InfinityModule, Inode, Merge, NodeId};

/// The conflicts of a three-way merge, in reported order.
fn conflicts_of(
    base: &InfinityModule,
    left: &InfinityModule,
    right: &InfinityModule,
) -> Vec<Conflict> {
    match merge(base, left, right).expect("merge") {
        Merge::Conflicts(conflicts) => conflicts,
        Merge::Clean(_) => panic!("expected conflicts"),
    }
}

/// Just the conflict path strings, sorted, so assertions do not depend on
/// the report's internal ordering.
fn sorted_fields(conflicts: &[Conflict]) -> Vec<String> {
    let mut fields: Vec<String> = conflicts.iter().map(|c| c.field.clone()).collect();
    fields.sort();
    fields
}

/// A module whose root is a table with one field `name` holding `{x: value}`.
fn dotted_table(name: &str, x: i64) -> (InfinityModule, NodeId) {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(x));
    let inner = module.push(Inode::Table {
        fields: vec![("x".to_string(), leaf)],
    });
    let root = module.push(Inode::Table {
        fields: vec![(name.to_string(), inner)],
    });
    module.set_root(Some(root));
    (module, leaf)
}

/// A module with both `"a.b" -> {x: x_dot}` and `"a" -> {"b" -> {x:
/// x_nested}}`; returns the module and `(flat_x, nested_x)` leaf ids.
fn collision_module(x_dot: i64, x_nested: i64) -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let leaf_dot = module.push(Inode::Int(x_dot));
    let inner_dot = module.push(Inode::Table {
        fields: vec![("x".to_string(), leaf_dot)],
    });
    let leaf_nested = module.push(Inode::Int(x_nested));
    let inner_nested = module.push(Inode::Table {
        fields: vec![("x".to_string(), leaf_nested)],
    });
    let middle = module.push(Inode::Table {
        fields: vec![("b".to_string(), inner_nested)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("a.b".to_string(), inner_dot), ("a".to_string(), middle)],
    });
    module.set_root(Some(root));
    (module, leaf_dot, leaf_nested)
}

/// The `Int` value stored at `id` in `module`.
fn int_at(module: &InfinityModule, id: NodeId) -> i64 {
    match module.get(id).expect("node") {
        Inode::Int(value) => *value,
        other => panic!("expected Int, got {other:?}"),
    }
}

#[test]
fn nested_conflict_path_escapes_a_dotted_first_segment() {
    let (base, _) = dotted_table("a.b", 1);
    let (left, left_x) = dotted_table("a.b", 2);
    let (right, _) = dotted_table("a.b", 3);
    let conflicts = conflicts_of(&base, &left, &right);
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "a\\.b.x", "{conflicts:?}");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
    // D7: the fixed path resolves back to the flat field's `x`; the buggy
    // spelling resolves nowhere in this flat-only module.
    assert_eq!(resolve_path(&left, "a\\.b.x"), Some(left_x));
    assert_eq!(resolve_path(&left, "a.b.x"), None);
}

#[test]
fn two_distinct_conflicts_report_distinct_paths() {
    let (base, _, _) = collision_module(1, 1);
    let (left, left_flat, left_nested) = collision_module(2, 2);
    let (right, _, _) = collision_module(3, 3);
    assert_ne!(
        left_flat, left_nested,
        "the two x leaves are distinct nodes"
    );
    let conflicts = conflicts_of(&base, &left, &right);
    assert_eq!(conflicts.len(), 2, "{conflicts:?}");
    assert_eq!(
        sorted_fields(&conflicts),
        vec!["a.b.x".to_string(), "a\\.b.x".to_string()]
    );
    assert!(
        conflicts
            .iter()
            .all(|c| c.kind == ConflictKind::ModifyModify),
        "{conflicts:?}"
    );
    // D7: each spelling resolves to its own leaf, never to the other's.
    assert_eq!(resolve_path(&left, "a\\.b.x"), Some(left_flat));
    assert_eq!(resolve_path(&left, "a.b.x"), Some(left_nested));
}

#[test]
fn nested_conflict_path_escapes_a_backslash_in_the_first_segment() {
    // A hand-rolled dot-only escape would leave the backslash bare; only
    // `field_label` (via `escape_field`) doubles it.
    let (base, _) = dotted_table("a\\b", 1);
    let (left, left_x) = dotted_table("a\\b", 2);
    let (right, _) = dotted_table("a\\b", 3);
    let conflicts = conflicts_of(&base, &left, &right);
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "a\\\\b.x", "{conflicts:?}");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
    assert_eq!(resolve_path(&left, "a\\\\b.x"), Some(left_x));
}

#[test]
fn nested_conflict_path_escapes_a_leading_lt_in_the_first_segment() {
    // A leading `<` is escaped so the path cannot be mistaken for a
    // `<bindings>` / `<annotations>` metadata marker.
    let (base, _) = dotted_table("<a", 1);
    let (left, left_x) = dotted_table("<a", 2);
    let (right, _) = dotted_table("<a", 3);
    let conflicts = conflicts_of(&base, &left, &right);
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(conflicts[0].field, "\\<a.x", "{conflicts:?}");
    assert_eq!(conflicts[0].kind, ConflictKind::ModifyModify);
    assert_eq!(resolve_path(&left, "\\<a.x"), Some(left_x));
}

#[test]
fn nested_conflict_paths_round_trip_through_resolve_path_to_distinct_values() {
    // Same collision shape as test 2, but the two `x` leaves carry distinct
    // values on the left, so the round-trip is pinned by value, not just by
    // node id: the fixed spelling must land on the flat field's value.
    let (base, _, _) = collision_module(1, 10);
    let (left, _, _) = collision_module(2, 20);
    let (right, _, _) = collision_module(3, 30);
    let conflicts = conflicts_of(&base, &left, &right);
    assert_eq!(
        sorted_fields(&conflicts),
        vec!["a.b.x".to_string(), "a\\.b.x".to_string()]
    );
    let flat = resolve_path(&left, "a\\.b.x").expect("flat field resolves");
    let nested = resolve_path(&left, "a.b.x").expect("nested field resolves");
    assert_ne!(flat, nested, "the two spellings resolve to distinct nodes");
    assert_eq!(
        int_at(&left, flat),
        2,
        "escaped path lands on the flat field's x"
    );
    assert_eq!(
        int_at(&left, nested),
        20,
        "unescaped path lands on the nested field's x"
    );
}
