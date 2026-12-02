//! Regression tests for R2-INF-SCH-03 (Medium): `validate_instance`
//! re-walks a shared subtree once per schema field: O(fields x subtree),
//! no cross-field memo.
//!
//! Before the fix, every `Any` or open-`Table` schema field triggered a
//! fresh `is_value_subtree` walk of the instance value's whole cone, because
//! `validate_instance` created a fresh `proven` set per field check
//! (`src/schema.rs`). The walk has a per-call budget and a per-walk
//! `visited` set (INF-SCHEMA-01), but no memo shared across fields, so a
//! subtree shared by F fields was walked F times: F=L=400 -> 101.9 ms,
//! F=L=1200 -> 1.19 s, F=L=3600 -> 8.50 s, ratio t(3600)/t(400) = 83.5
//! (quadratic predicts ~81, linear predicts ~9). The auditor's probe is
//! `probes/inf-schema/r2_schema_probes.rs`
//! `r2_validate_instance_rewalks_shared_subtree_per_field`; this suite is
//! the in-repo equivalent, with the ratio assertion inverted (ratio < 20)
//! and the SCH-01-F1 min-of-reps timing methodology.
//!
//! The fix shares the `proven` set across the checks of one
//! `validate_instance` call -- but as TWO sets, never one: one
//! `proven_instance` shared across all present-value field checks (all
//! address the instance module) and one `proven_defaults` shared across
//! all default checks (all address the schema module). A NodeId is only
//! unique within its own module, so a proof from one module must never
//! short-circuit a check in the other (SCH-01-F1); the two-set shape
//! preserves that invariant while making total validation work linear in
//! the instance size. The per-call budget stays as the backstop, failed
//! walks still record nothing, and the per-walk `visited` set stays scoped
//! to one walk.
//!
//! This suite pins:
//! (a) the scaling: F fields sharing one L-leaf table validate in
//!     near-linear time (ratio < 20 for the 9x step 400 -> 3600), for both
//!     the present-value path and the missing-field default path.
//! (b) the sharing never blesses an un-walked subtree: a shared subtree
//!     hiding a program-plane node is still refused, for `Any` fields and
//!     for open-`Table` fields alike.
//! (c) mixed field types validate correctly with the shared proofs, and a
//!     wrong-typed value is still refused (the memo proves value-plane
//!     membership only; it never proves a type match).

use active_infinity::ir::{SchemaFieldSpec, TypeSpec};
use active_infinity::{encode, InfinityModule, Inode, Schema};
use std::time::Instant;

fn bare(typ: TypeSpec) -> SchemaFieldSpec {
    SchemaFieldSpec {
        typ,
        min: None,
        max: None,
        min_len: None,
        max_len: None,
        pattern: None,
        default: None,
        deprecated: None,
    }
}

/// Instance: root table with `fields` entries, every one pointing at the
/// SAME shared table node holding `leaves` distinct Str leaves; plus a
/// schema with one `Any` field per root field name.
///
/// This is the auditor's `shared_subtree_instance` builder, with the
/// schema built from owned names instead of `Box::leak`ed ones.
fn shared_subtree_instance(fields: usize, leaves: usize) -> (InfinityModule, Schema) {
    let mut m = InfinityModule::new();
    let mut shared_fields = Vec::with_capacity(leaves);
    for i in 0..leaves {
        let leaf = m.push(Inode::Str(format!("leaf-{i}")));
        shared_fields.push((format!("l{i}"), leaf));
    }
    let shared = m.push(Inode::Table {
        fields: shared_fields,
    });
    let mut root_fields = Vec::with_capacity(fields);
    for i in 0..fields {
        root_fields.push((format!("f{i}"), shared));
    }
    let root = m.push(Inode::Table {
        fields: root_fields,
    });
    m.set_root(Some(root));
    let names: Vec<String> = (0..fields).map(|i| format!("f{i}")).collect();
    let specs: Vec<(&str, TypeSpec)> = names
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Any))
        .collect();
    let schema = Schema::from_fields(&specs, false).expect("schema");
    (m, schema)
}

/// Min of `reps` `validate_instance` runs, in milliseconds. The minimum
/// (not the mean) filters scheduling noise on a loaded machine; a
/// systematic slowdown -- the quadratic term -- survives the minimum.
/// (Same methodology as the SCH-01-F1 load-timing tests.)
fn validate_ms_min(instance: &InfinityModule, schema: &Schema, reps: usize) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..reps {
        let start = Instant::now();
        schema
            .validate_instance(instance)
            .expect("shared value subtree is valid");
        best = best.min(start.elapsed().as_secs_f64() * 1000.0);
    }
    best
}

#[test]
fn validate_instance_does_not_rewalk_a_shared_subtree_per_field() {
    // R2-INF-SCH-03: each schema field re-walked the whole shared subtree,
    // so work was O(F x L). (F, L) = (400,400) -> 160k pops;
    // (1200,1200) -> 1.44M; (3600,3600) -> 13M. Quadratic predicts
    // t3600/t400 ~= 81; linear predicts ~= 9. Pre-fix probe: 101.9 ms /
    // 1.19 s / 8.50 s, ratio 83.5. Post-fix the ratio must be near-linear;
    // the 20.0 bound sits between linear (9) and quadratic (81).
    // Run with --test-threads=1, as the auditor did.
    let sizes = [400usize, 1200, 3600];
    let mut times = Vec::new();
    for &n in &sizes {
        let (instance, schema) = shared_subtree_instance(n, n);
        let ms = validate_ms_min(&instance, &schema, 3);
        println!("r2-sch-03 F=L={n}: validate_instance took {ms:.2}ms (min of 3)");
        times.push(ms);
    }
    let ratio = times[2] / times[0];
    println!(
        "r2-sch-03 ratio t(3600)/t(400) = {ratio:.1} (quadratic predicts ~81, linear predicts ~9)"
    );
    assert!(
        ratio < 20.0,
        "validate_instance re-walks the shared subtree once per field: t(3600)={}ms vs t(400)={}ms (ratio x{ratio:.1}; linear predicts ~9, quadratic ~81)",
        times[2],
        times[0]
    );
    // Control: the same instance against a ONE-field schema is fast: the
    // cost is per schema field, not per instance size. (Pre-fix probe:
    // 2.7 ms for the 3600x3600 instance.)
    let (instance, _) = shared_subtree_instance(3600, 3600);
    let one = Schema::from_fields(&[("f0", TypeSpec::Any)], false).expect("schema");
    let start = Instant::now();
    one.validate_instance(&instance)
        .expect("one-field schema accepts");
    println!(
        "r2-sch-03 control: 1-field schema over the same instance took {:?}",
        start.elapsed()
    );
}

/// Schema with `n_fields` `Any` fields sharing ONE default table of
/// `table_size` Int leaves, plus an instance missing every field (an
/// empty root table), so `validate_instance` re-checks each default.
/// Node count is Theta(n_fields + table_size); pre-fix validate work was
/// Theta(n_fields * table_size) because every default check re-walked the
/// shared table with a fresh proven set. (Mirrors the SCH-01-F1
/// `shared_default_schema_bytes` builder, exercised at validate time
/// instead of load time: the load itself is already linear since
/// SCH-01-F1, so this test isolates the `proven_defaults` half of the
/// SCH-03 fix.)
fn shared_default_schema(n_fields: usize, table_size: usize) -> (Schema, InfinityModule) {
    let mut m = InfinityModule::new();
    let mut entries = Vec::with_capacity(table_size);
    for i in 0..table_size {
        let id = m.push(Inode::Int(i as i64));
        entries.push((format!("k{i}"), id));
    }
    let shared = m.push(Inode::Table { fields: entries });
    let mut fields = Vec::with_capacity(n_fields);
    for i in 0..n_fields {
        let spec = SchemaFieldSpec {
            default: Some(shared),
            ..bare(TypeSpec::Any)
        };
        let id = m.push(Inode::SchemaField(spec));
        fields.push((format!("f{i}"), id));
    }
    let root = m.push(Inode::SchemaTable {
        fields,
        closed: false,
    });
    m.set_root(Some(root));
    let bytes = encode(&m).expect("hand-built schema module must encode");
    let schema = Schema::from_bytes(&bytes).expect("shared-default schema must load");
    let mut instance = InfinityModule::new();
    let instance_root = instance.push(Inode::Table { fields: vec![] });
    instance.set_root(Some(instance_root));
    (schema, instance)
}

#[test]
fn missing_fields_sharing_one_default_table_validate_in_linear_time() {
    // R2-INF-SCH-03, default half: a 4x schema (400 -> 1600 fields
    // sharing a 400 -> 1600-node default table, every field missing) must
    // take ~4x as long (linear), not ~16x (quadratic). The 8.0 bound sits
    // at the geometric middle of linear (4.0) and quadratic (16.0), the
    // same bound as the SCH-01-F1 load-timing tests.
    let (small_schema, small_instance) = shared_default_schema(400, 400);
    let (big_schema, big_instance) = shared_default_schema(1600, 1600);
    let small_ms = validate_ms_min(&small_instance, &small_schema, 3);
    let big_ms = validate_ms_min(&big_instance, &big_schema, 3);
    let ratio = big_ms / small_ms;
    println!(
        "r2-sch-03 defaults: 400-field schema {small_ms:.2}ms vs 1600-field schema {big_ms:.2}ms (ratio x{ratio:.2})"
    );
    assert!(
        ratio < 8.0,
        "shared-default validate is super-linear: the 1600-field schema took {big_ms:.2}ms vs {small_ms:.2}ms for the 400-field schema (ratio x{ratio:.2}; linear predicts x4.0, quadratic x16.0)"
    );
}

#[test]
fn shared_subtree_hiding_a_program_node_is_still_refused() {
    // R2-INF-SCH-03 correctness pin for the sharing: a shared subtree
    // hiding a program-plane node must STILL be refused. The memoized
    // proof must never bless a subtree it did not fully walk, and a
    // failed walk records nothing: eight `Any` fields share one table
    // holding a single `Ident` node, and validation must fail with the
    // wrong-type field error (not pass on a later field's short-circuit,
    // and not pass because an earlier field's partial walk recorded the
    // nodes it visited before reaching the `Ident`).
    let mut m = InfinityModule::new();
    let ident = m.push(Inode::Ident("smuggled".to_string()));
    let shared = m.push(Inode::Table {
        fields: vec![("bad".to_string(), ident)],
    });
    let mut root_fields = Vec::with_capacity(8);
    for i in 0..8 {
        root_fields.push((format!("f{i}"), shared));
    }
    let root = m.push(Inode::Table {
        fields: root_fields,
    });
    m.set_root(Some(root));
    let names: Vec<String> = (0..8).map(|i| format!("f{i}")).collect();
    let specs: Vec<(&str, TypeSpec)> = names
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Any))
        .collect();
    let schema = Schema::from_fields(&specs, false).expect("schema");
    let err = schema
        .validate_instance(&m)
        .expect_err("a shared subtree hiding an Ident is not a value subtree");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field has the wrong type"),
        "{err}"
    );
}

#[test]
fn open_table_fields_sharing_a_subtree_validate() {
    // R2-INF-SCH-03 covers open-`Table` fields too: they walk the same
    // `is_value_subtree` path as `Any`. Sixty-four open-table fields
    // sharing one 64-leaf value table validate, and the same shape with a
    // hidden `Ident` is refused.
    let mut m = InfinityModule::new();
    let mut shared_fields = Vec::with_capacity(64);
    for i in 0..64 {
        let leaf = m.push(Inode::Str(format!("leaf-{i}")));
        shared_fields.push((format!("l{i}"), leaf));
    }
    let shared = m.push(Inode::Table {
        fields: shared_fields,
    });
    let mut root_fields = Vec::with_capacity(64);
    for i in 0..64 {
        root_fields.push((format!("f{i}"), shared));
    }
    let root = m.push(Inode::Table {
        fields: root_fields,
    });
    m.set_root(Some(root));
    let names: Vec<String> = (0..64).map(|i| format!("f{i}")).collect();
    let specs: Vec<(&str, TypeSpec)> = names
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Table { closed: false }))
        .collect();
    let schema = Schema::from_fields(&specs, false).expect("schema");
    schema
        .validate_instance(&m)
        .expect("open-table fields over a shared value subtree validate");
    // Same shape, one hidden program node: refused.
    let mut m2 = InfinityModule::new();
    let ident = m2.push(Inode::Ident("smuggled".to_string()));
    let shared2 = m2.push(Inode::Table {
        fields: vec![("bad".to_string(), ident)],
    });
    let mut root_fields2 = Vec::with_capacity(8);
    for i in 0..8 {
        root_fields2.push((format!("f{i}"), shared2));
    }
    let root2 = m2.push(Inode::Table {
        fields: root_fields2,
    });
    m2.set_root(Some(root2));
    let names2: Vec<String> = (0..8).map(|i| format!("f{i}")).collect();
    let specs2: Vec<(&str, TypeSpec)> = names2
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Table { closed: false }))
        .collect();
    let schema2 = Schema::from_fields(&specs2, false).expect("schema");
    let err = schema2
        .validate_instance(&m2)
        .expect_err("an open-table field over a subtree hiding an Ident is refused");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field has the wrong type"),
        "{err}"
    );
}

#[test]
fn mixed_field_types_validate_with_shared_proofs() {
    // The shared proof is about value-plane membership only: scalar
    // fields keep their own type checks, and a wrong-typed value is
    // still refused even when its neighbours share proofs. Sixty-four
    // `Any` fields share one 64-leaf table; an `Int` field and a `Str`
    // field carry scalars alongside them.
    let mut m = InfinityModule::new();
    let mut shared_fields = Vec::with_capacity(64);
    for i in 0..64 {
        let leaf = m.push(Inode::Str(format!("leaf-{i}")));
        shared_fields.push((format!("l{i}"), leaf));
    }
    let shared = m.push(Inode::Table {
        fields: shared_fields,
    });
    let int_val = m.push(Inode::Int(7));
    let str_val = m.push(Inode::Str("ok".to_string()));
    let mut root_fields = Vec::with_capacity(66);
    for i in 0..64 {
        root_fields.push((format!("f{i}"), shared));
    }
    root_fields.push(("count".to_string(), int_val));
    root_fields.push(("label".to_string(), str_val));
    let root = m.push(Inode::Table {
        fields: root_fields,
    });
    m.set_root(Some(root));
    let names: Vec<String> = (0..64)
        .map(|i| format!("f{i}"))
        .chain(["count".to_string(), "label".to_string()])
        .collect();
    let mut specs: Vec<(&str, TypeSpec)> = names[..64]
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Any))
        .collect();
    specs.push(("count", TypeSpec::Int));
    specs.push(("label", TypeSpec::String));
    let schema = Schema::from_fields(&specs, false).expect("schema");
    schema
        .validate_instance(&m)
        .expect("mixed scalar and shared-Any fields validate");
    // Wrong-typed scalar alongside the shared proofs: still refused.
    let mut m2 = InfinityModule::new();
    let shared2 = {
        let mut shared_fields2 = Vec::with_capacity(64);
        for i in 0..64 {
            let leaf = m2.push(Inode::Str(format!("leaf-{i}")));
            shared_fields2.push((format!("l{i}"), leaf));
        }
        m2.push(Inode::Table {
            fields: shared_fields2,
        })
    };
    let wrong = m2.push(Inode::Str("not-an-int".to_string()));
    let mut root_fields2 = Vec::with_capacity(65);
    for i in 0..64 {
        root_fields2.push((format!("f{i}"), shared2));
    }
    root_fields2.push(("count".to_string(), wrong));
    let root2 = m2.push(Inode::Table {
        fields: root_fields2,
    });
    m2.set_root(Some(root2));
    let names2: Vec<String> = (0..64).map(|i| format!("f{i}")).collect();
    let mut specs2: Vec<(&str, TypeSpec)> = names2
        .iter()
        .map(|name| (name.as_str(), TypeSpec::Any))
        .collect();
    specs2.push(("count", TypeSpec::Int));
    let schema2 = Schema::from_fields(&specs2, false).expect("schema");
    let err = schema2
        .validate_instance(&m2)
        .expect_err("a Str where an Int is declared is refused");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field has the wrong type"),
        "{err}"
    );
}
