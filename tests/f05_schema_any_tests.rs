//! F-05 (DeepSeek fix pack): `Any` and an open table keep the whole cone on the
//! value plane.
//!
//! `is_value_node` used to accept an array or table without looking inside, so a
//! nested `Ident` (program plane) passed a schema that documents itself as a
//! data description. These tests drive the shipped `validate_instance`.

use active_infinity::schema::Schema;
use active_infinity::{InfinityModule, Inode, TypeSpec};

fn any_schema() -> Schema {
    Schema::from_fields(&[("payload", TypeSpec::Any)], false).expect("schema")
}

#[test]
fn a_nested_program_node_under_any_is_refused() {
    let schema = any_schema();
    let mut instance = InfinityModule::new();
    let ident = instance.push(Inode::Ident("outside".to_string()));
    let table = instance.push(Inode::Table {
        fields: vec![("ref".to_string(), ident)],
    });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), table)],
    });
    instance.set_root(Some(root));
    let error = schema
        .validate_instance(&instance)
        .expect_err("an Ident is program plane, even in a table");
    assert_eq!(error.code(), "infinity/schema", "{error}");
}

#[test]
fn a_nested_program_node_in_an_array_is_refused() {
    let schema = any_schema();
    let mut instance = InfinityModule::new();
    let ident = instance.push(Inode::Ident("outside".to_string()));
    let array = instance.push(Inode::Array {
        elements: vec![ident],
    });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), array)],
    });
    instance.set_root(Some(root));
    let error = schema
        .validate_instance(&instance)
        .expect_err("an Ident is program plane, even in an array");
    assert_eq!(error.code(), "infinity/schema", "{error}");
}

#[test]
fn a_pure_data_table_under_any_is_accepted() {
    let schema = any_schema();
    let mut instance = InfinityModule::new();
    let number = instance.push(Inode::Int(7));
    let text = instance.push(Inode::Str("blue".to_string()));
    let table = instance.push(Inode::Table {
        fields: vec![("n".to_string(), number), ("c".to_string(), text)],
    });
    let array = instance.push(Inode::Array {
        elements: vec![table],
    });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), array)],
    });
    instance.set_root(Some(root));
    schema
        .validate_instance(&instance)
        .expect("a data cone is accepted");
}

#[test]
fn a_table_field_also_keeps_its_cone_on_the_value_plane() {
    let schema = Schema::from_fields(&[("payload", TypeSpec::Table { closed: false })], false)
        .expect("schema");
    let mut instance = InfinityModule::new();
    let ident = instance.push(Inode::Ident("outside".to_string()));
    let table = instance.push(Inode::Table {
        fields: vec![("ref".to_string(), ident)],
    });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), table)],
    });
    instance.set_root(Some(root));
    let error = schema
        .validate_instance(&instance)
        .expect_err("an open table is data, not a program");
    assert_eq!(error.code(), "infinity/schema", "{error}");
}

#[test]
fn probe_schema_any_shared_subtree() {
    // INF-SCHEMA-01: a table with 100 fields all pointing at the same `Str`
    // under `Any` is a valid deduplicated value (the shape the canonical
    // encoder itself produces via interning). Before the fix the walk
    // charged the shared node once per parent reference and exhausted its
    // visit budget, so the instance was refused.
    let schema = any_schema();
    let mut instance = InfinityModule::new();
    let shared = instance.push(Inode::Str("shared".to_string()));
    let fields: Vec<(String, _)> = (0..100).map(|i| (format!("f{i}"), shared)).collect();
    let table = instance.push(Inode::Table { fields });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), table)],
    });
    instance.set_root(Some(root));
    schema
        .validate_instance(&instance)
        .expect("a shared subtree is a valid value under Any");
}

#[test]
fn probe_schema_any_distinct_strings_control() {
    // Control for `probe_schema_any_shared_subtree`: the same shape with 100
    // distinct strings passes with and without the fix, so the rejection
    // depended on sharing, not size.
    let schema = any_schema();
    let mut instance = InfinityModule::new();
    let mut fields = Vec::new();
    for i in 0..100 {
        let s = instance.push(Inode::Str(format!("s{i}")));
        fields.push((format!("f{i}"), s));
    }
    let table = instance.push(Inode::Table { fields });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), table)],
    });
    instance.set_root(Some(root));
    schema
        .validate_instance(&instance)
        .expect("distinct strings are accepted under Any");
}

#[test]
fn probe_schema_shared_subtree_under_open_table() {
    // INF-SCHEMA-01 via the other `is_value_subtree` caller: an open-table
    // field holding the same shared shape is a valid value too.
    let schema = Schema::from_fields(&[("payload", TypeSpec::Table { closed: false })], false)
        .expect("schema");
    let mut instance = InfinityModule::new();
    let shared = instance.push(Inode::Str("shared".to_string()));
    let fields: Vec<(String, _)> = (0..100).map(|i| (format!("f{i}"), shared)).collect();
    let table = instance.push(Inode::Table { fields });
    let root = instance.push(Inode::Table {
        fields: vec![("payload".to_string(), table)],
    });
    instance.set_root(Some(root));
    schema
        .validate_instance(&instance)
        .expect("a shared subtree is a valid value under an open table");
}

#[test]
fn probe_schema_shared_table_hiding_ident_still_refused() {
    // The visited set must not let a program node slip through on a second
    // reference: a table holding an `Ident`, shared by two `Any` fields, is
    // still refused.
    let schema =
        Schema::from_fields(&[("a", TypeSpec::Any), ("b", TypeSpec::Any)], false).expect("schema");
    let mut instance = InfinityModule::new();
    let ident = instance.push(Inode::Ident("outside".to_string()));
    let table = instance.push(Inode::Table {
        fields: vec![("ref".to_string(), ident)],
    });
    let root = instance.push(Inode::Table {
        fields: vec![("a".to_string(), table), ("b".to_string(), table)],
    });
    instance.set_root(Some(root));
    let error = schema
        .validate_instance(&instance)
        .expect_err("a shared table hiding an Ident is program plane");
    assert_eq!(error.code(), "infinity/schema", "{error}");
}
