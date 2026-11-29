//! Regression tests for R2-INF-SCH-01 (High): the broader schema kind check.
//!
//! Before the fix, a schema whose constraints could never apply meaningfully
//! to its field type was accepted at load and only failed later, at validate
//! time, per instance -- or never failed loudly at all. These tests pin the
//! FIXED behaviour: the schema itself is refused at load
//! (`check_enforceable`, with the same check kept in `check_constraints` as
//! the fail-closed backstop), following the SCH-02 pattern. The bound-kind
//! half of this finding (unit-confused bounds) was fixed by SCH-02 and is
//! pinned by `r2_inf_sch_02_tests.rs`; this suite pins the REST:
//!
//! (a) kind-compatibility: a plain numeric bound on a field whose values
//!     are never numeric, and a length bound on a field whose values are
//!     never strings, are refused at load. A length bound DOES apply to
//!     Enum values (they are strings) and to Any values that are strings,
//!     and a numeric bound DOES apply to Any values that are numeric --
//!     those stay loadable, pinned by the controls below.
//! (b) non-numeric bound nodes (Str, Table, Ident, an Array length bound,
//!     a quantity whose inner value is not a number) are refused at load.
//!     Non-finite Float bounds and Int/Float length bounds stay load-OK
//!     and fail at validate time, as the existing marathon tests pin.
//! (c) satisfiability: inverted bounds (same-variant only -- a mixed
//!     int/float pair stays load-OK, pinned by the SCH-02 mixed test) and
//!     an enum with no values are refused at load, Duration pairs included:
//!     an inverted Duration pair can never validate any instance, exactly
//!     like an inverted Int/Float pair (for Int quantities the decision is
//!     exact integer math; for Float pairs the tie corollary proves
//!     exactness). The SCH-02 audit-shape fixture that used to pin load-OK
//!     for an inverted Duration pair was split into min-only and max-only
//!     schemas. The float product-tie corollary fires for Duration pairs:
//!     a tie with unequal exact products is refused at load, and a tie
//!     with equal exact products still loads.
//!
//! (d) defaults: a default of the wrong type for its field, or one that
//!     violates its own field's bounds, is refused at load -- a bad default
//!     would otherwise load and fail only when the field goes missing. The
//!     validate-time default check stays as the backstop, and a valid
//!     default (right type, within bounds) still loads and validates. The
//!     three tests that used to pin load-OK for bad defaults (marathon
//!     `a_default_of_the_wrong_type_is_refused`,
//!     `a_default_is_held_to_the_declared_bounds`, sch02
//!     `a_default_is_held_to_the_duration_bounds`) now pin load refusal.
//!
//! (e) SCH-01-F1 (round 2): shared container defaults must load in linear
//!     total work. Before the fix, every `Any` / open-`Table` default check
//!     re-walked its whole subtree with a fresh visited set, so N fields
//!     sharing one N-node default table cost N x N visits at load. The load
//!     now shares successful subtree proofs across the fields of one load
//!     (`is_value_subtree`'s `proven` set): the shared table is walked once.
//!     The two timing tests below pin the linear scaling (a 4x schema loads
//!     ~4x slower, not ~13-16x), and the refusal test pins that a shared
//!     default hiding a program-plane node is still refused at load.

use active_infinity::ir::{SchemaFieldSpec, TypeSpec};
use active_infinity::{encode, InfinityModule, Inode, NodeId, Schema, SecretBytes, UnitTag};
use std::time::Instant;

/// Build a schema module whose single field "value" carries `spec`.
fn schema_module_build(
    build: impl FnOnce(&mut InfinityModule) -> SchemaFieldSpec,
) -> InfinityModule {
    let mut m = InfinityModule::new();
    let spec = build(&mut m);
    let field = m.push(Inode::SchemaField(spec));
    let root = m.push(Inode::SchemaTable {
        fields: vec![("value".to_string(), field)],
        closed: false,
    });
    m.set_root(Some(root));
    m
}

fn instance(fields: Vec<(&str, Inode)>) -> InfinityModule {
    let mut m = InfinityModule::new();
    let mut table = Vec::new();
    for (name, node) in fields {
        let id = m.push(node);
        table.push((name.to_string(), id));
    }
    let root = m.push(Inode::Table { fields: table });
    m.set_root(Some(root));
    m
}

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

fn load_schema(module: &InfinityModule) -> Schema {
    let bytes = encode(module).expect("hand-built schema module must encode");
    Schema::from_bytes(&bytes).expect("schema must load")
}

fn load_schema_err(module: &InfinityModule) -> active_infinity::Error {
    let bytes = encode(module).expect("hand-built schema module must encode");
    Schema::from_bytes(&bytes).expect_err("schema must be refused at load")
}

fn quantity(module: &mut InfinityModule, value: i64, unit: UnitTag) -> NodeId {
    let inner = module.push(Inode::Int(value));
    module.push(Inode::Quantity { value: inner, unit })
}

fn quantity_float(module: &mut InfinityModule, value: f64, unit: UnitTag) -> NodeId {
    let inner = module.push(Inode::Float(value));
    module.push(Inode::Quantity { value: inner, unit })
}

fn blob_value() -> Inode {
    Inode::Blob {
        hash: *blake3::hash(b"sch01").as_bytes(),
        size: 5,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    }
}

fn float_quantity_value(value: f64, unit: UnitTag) -> InfinityModule {
    let mut m = InfinityModule::new();
    let inner = m.push(Inode::Float(value));
    let qty = m.push(Inode::Quantity { value: inner, unit });
    let root = m.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    m.set_root(Some(root));
    m
}

fn numeric_bound_refused_on(typ: TypeSpec) -> active_infinity::Error {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(typ)
        }
    });
    load_schema_err(&module)
}

// ---------- (a) a plain numeric bound on a field that is never numeric ----------

#[test]
fn plain_min_on_a_string_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::String);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_a_bool_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Bool);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_an_enum_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Enum(vec!["a".into(), "b".into()]));
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_a_table_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Table { closed: false });
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_a_bytes_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Bytes);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_a_secret_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Secret);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_min_on_a_null_field_is_refused_at_load() {
    let err = numeric_bound_refused_on(TypeSpec::Null);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn plain_max_on_a_string_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let max = m.push(Inode::Int(10));
        SchemaFieldSpec {
            max: Some(max),
            ..bare(TypeSpec::String)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
}

// ---------- (a) a length bound on a field that is never a string ----------

fn length_bound_refused_on(typ: TypeSpec) -> active_infinity::Error {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(3));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(typ)
        }
    });
    load_schema_err(&module)
}

#[test]
fn min_len_on_an_int_field_is_refused_at_load() {
    let err = length_bound_refused_on(TypeSpec::Int);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a length bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn min_len_on_a_bool_field_is_refused_at_load() {
    let err = length_bound_refused_on(TypeSpec::Bool);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a length bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn min_len_on_a_duration_field_is_refused_at_load() {
    let err = length_bound_refused_on(TypeSpec::Duration);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a length bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn min_len_on_a_table_field_is_refused_at_load() {
    let err = length_bound_refused_on(TypeSpec::Table { closed: false });
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a length bound cannot apply to this field type"),
        "{err}"
    );
}

#[test]
fn max_len_on_an_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let max = m.push(Inode::Int(5));
        SchemaFieldSpec {
            max_len: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a length bound cannot apply to this field type"),
        "{err}"
    );
}

// ---------- (a) controls: bounds that DO apply stay loadable ----------

#[test]
fn min_len_on_an_enum_field_still_applies() {
    // Enum values are strings, so a length bound is meaningful here.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(2));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(TypeSpec::Enum(vec!["a".into(), "bb".into()]))
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("a".into()))]))
        .expect_err("length 1 is below a min_len of 2");
    assert!(
        format!("{err}").contains("instance field is shorter than its minimum"),
        "{err}"
    );
    schema
        .validate_instance(&instance(vec![("value", Inode::Str("bb".into()))]))
        .expect("length 2 clears a min_len of 2");
}

#[test]
fn min_len_on_an_any_field_still_applies_when_the_value_is_a_string() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(2));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(TypeSpec::Any)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("a".into()))]))
        .expect_err("length 1 is below a min_len of 2");
    assert!(
        format!("{err}").contains("instance field is shorter than its minimum"),
        "{err}"
    );
    schema
        .validate_instance(&instance(vec![("value", Inode::Str("abcd".into()))]))
        .expect("length 4 clears a min_len of 2");
}

#[test]
fn plain_min_on_an_any_field_still_applies_when_the_value_is_numeric() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Any)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(15))]))
        .expect("15 clears a min of 10 on an Any field");
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(5))]))
        .expect_err("5 is below a min of 10 on an Any field");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

#[test]
fn plain_bounds_on_int_and_float_fields_still_work() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Int(20));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(15))]))
        .expect("15 is inside 10..=20");
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(5))]))
        .expect_err("5 is below the minimum");
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(1.5));
        let max = m.push(Inode::Float(2.5));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Float)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Float(2.0))]))
        .expect("2.0 is inside 1.5..=2.5");
    schema
        .validate_instance(&instance(vec![("value", Inode::Float(3.0))]))
        .expect_err("3.0 is above the maximum");
}

#[test]
fn length_bounds_on_a_string_field_still_work() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(3));
        let max = m.push(Inode::Int(5));
        SchemaFieldSpec {
            min_len: Some(min),
            max_len: Some(max),
            ..bare(TypeSpec::String)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Str("abcd".into()))]))
        .expect("length 4 is inside 3..=5");
    schema
        .validate_instance(&instance(vec![("value", Inode::Str("ab".into()))]))
        .expect_err("length 2 is below the minimum");
    schema
        .validate_instance(&instance(vec![("value", Inode::Str("abcdef".into()))]))
        .expect_err("length 6 is above the maximum");
}

// ---------- (b) non-numeric bound nodes are decided at load ----------

#[test]
fn str_min_on_an_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Str("x".into()));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound must be a plain number or a duration"),
        "{err}"
    );
}

#[test]
fn table_max_on_an_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let max = m.push(Inode::Table { fields: vec![] });
        SchemaFieldSpec {
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound must be a plain number or a duration"),
        "{err}"
    );
}

#[test]
fn ident_min_on_an_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Ident("x".into()));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound must be a plain number or a duration"),
        "{err}"
    );
}

#[test]
fn str_min_len_on_a_string_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Str("x".into()));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(TypeSpec::String)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("length bound must be a plain non-negative integer"),
        "{err}"
    );
}

#[test]
fn bool_max_len_on_a_string_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let max = m.push(Inode::Bool(true));
        SchemaFieldSpec {
            max_len: Some(max),
            ..bare(TypeSpec::String)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("length bound must be a plain non-negative integer"),
        "{err}"
    );
}

#[test]
fn array_max_len_on_a_string_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let max = m.push(Inode::Array { elements: vec![] });
        SchemaFieldSpec {
            max_len: Some(max),
            ..bare(TypeSpec::String)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("length bound must be a plain non-negative integer"),
        "{err}"
    );
}

#[test]
fn quantity_with_a_string_inner_as_a_duration_bound_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let text = m.push(Inode::Str("five".into()));
        let min = m.push(Inode::Quantity {
            value: text,
            unit: UnitTag::Seconds,
        });
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound quantity must hold a number"),
        "{err}"
    );
}

// ---------- (b) pinned carve-outs: these still load, failing at validate ----------

#[test]
fn nan_float_bound_still_loads_and_fails_at_validate() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(f64::NAN));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Float)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Float(1.0))]))
        .expect_err("a NaN bound is not enforceable");
    assert!(
        format!("{err}").contains("schema minimum is not a finite number"),
        "{err}"
    );
}

#[test]
fn float_min_len_still_loads_and_fails_at_validate() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(2.5));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(TypeSpec::String)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("abc".into()))]))
        .expect_err("a float length bound is not a count");
    assert!(
        format!("{err}").contains("length bound must be a non-negative integer"),
        "{err}"
    );
}

#[test]
fn negative_int_min_len_still_loads_and_fails_at_validate() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(-1));
        SchemaFieldSpec {
            min_len: Some(min),
            ..bare(TypeSpec::String)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("abc".into()))]))
        .expect_err("a negative length bound is not a count");
    assert!(
        format!("{err}").contains("length bound must be a non-negative integer"),
        "{err}"
    );
}

// ---------- (c) satisfiability ----------

#[test]
fn inverted_int_bounds_are_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(20));
        let max = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum is above its maximum"),
        "{err}"
    );
}

#[test]
fn inverted_length_bounds_are_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(5));
        let max = m.push(Inode::Int(3));
        SchemaFieldSpec {
            min_len: Some(min),
            max_len: Some(max),
            ..bare(TypeSpec::String)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum length is above its maximum length"),
        "{err}"
    );
}

#[test]
fn inverted_duration_bounds_are_refused_at_load() {
    // R2-INF-SCH-01 (c), carve-out LIFTED (coordinator decision 2026-11-29):
    // an inverted Duration pair can never validate any instance, exactly
    // like an inverted Int/Float pair -- for Int quantities the decision is
    // exact integer math (20 s min = 20,000,000,000 ns > 10 s max =
    // 10,000,000,000 ns). The SCH-02 audit-shape fixture that used to pin
    // load-OK for one was split into min-only and max-only schemas.
    let module = schema_module_build(|m| {
        let min = quantity(m, 20, UnitTag::Seconds);
        let max = quantity(m, 10, UnitTag::Seconds);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum is above its maximum"),
        "{err}"
    );
}

#[test]
fn inverted_float_bounds_are_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(2.5));
        let max = m.push(Inode::Float(1.5));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Float)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum is above its maximum"),
        "{err}"
    );
}

#[test]
fn empty_enum_is_refused_at_load() {
    // from_bytes is unreachable for an empty enum (encode refuses it), so
    // the load refusal is pinned via from_fields, the live path.
    let err = Schema::from_fields(&[("value", TypeSpec::Enum(vec![]))], false)
        .expect_err("an enum with no values can never match an instance");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("an enum with no values can never match an instance"),
        "{err}"
    );
    Schema::from_fields(&[("value", TypeSpec::Enum(vec!["a".into()]))], false)
        .expect("a non-empty enum still loads");
}

#[test]
fn float_ulp_tie_with_unequal_exact_products_is_refused_at_load() {
    // R2-INF-SCH-01 (c), carve-out LIFTED: this Duration pair IS
    // unsatisfiable -- min 5.1234567890000005 s, max 5.123456789 s: the exact
    // products differ (min > max exactly) but the normalized f64 products
    // tie, so no value can clear both -- and the tie corollary refuses it
    // at load.
    let bound_lo = 5.123456789f64;
    let bound_hi = 5.1234567890000005f64;
    assert_eq!(
        bound_lo.to_bits() + 1,
        bound_hi.to_bits(),
        "fixture: 1 ULP apart"
    );
    assert_eq!(bound_lo * 1e9, bound_hi * 1e9, "fixture: products tie");
    let module = schema_module_build(|m| {
        let min = quantity_float(m, bound_hi, UnitTag::Seconds);
        let max = quantity_float(m, bound_lo, UnitTag::Seconds);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum is above its maximum"),
        "{err}"
    );
}

#[test]
fn float_ulp_tie_with_unequal_exact_products_is_refused_at_load_even_when_not_inverted() {
    // R2-INF-SCH-01 (c), carve-out LIFTED: min 5.123456789 s, max
    // 5.1234567890000005 s is NOT inverted exactly (min < max), yet no
    // value can validate: a value strictly between the bounds would need
    // a normalized product strictly between two equal products, and the
    // tie-break refuses both ends. The tie corollary refuses it at load.
    let bound_lo = 5.123456789f64;
    let bound_hi = 5.1234567890000005f64;
    assert_eq!(
        bound_lo.to_bits() + 1,
        bound_hi.to_bits(),
        "fixture: 1 ULP apart"
    );
    assert_eq!(bound_lo * 1e9, bound_hi * 1e9, "fixture: products tie");
    let module = schema_module_build(|m| {
        let min = quantity_float(m, bound_lo, UnitTag::Seconds);
        let max = quantity_float(m, bound_hi, UnitTag::Seconds);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema minimum is above its maximum"),
        "{err}"
    );
}

#[test]
fn float_bounds_with_equal_exact_products_still_load() {
    // A tie whose exact products AGREE (the minimum IS the maximum) is
    // satisfiable: the value at the bound validates at both ends.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(2.0));
        let max = m.push(Inode::Float(2.0));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Float)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Float(2.0))]))
        .expect("2.0 is exactly at both bounds");
    schema
        .validate_instance(&instance(vec![("value", Inode::Float(1.9))]))
        .expect_err("1.9 is below the minimum");
    // Cross-unit exact equality: 0.5 hours IS 30 minutes, exactly.
    let module = schema_module_build(|m| {
        let min = quantity_float(m, 0.5, UnitTag::Hours);
        let max = quantity_float(m, 30.0, UnitTag::Minutes);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&float_quantity_value(30.0, UnitTag::Minutes))
        .expect("30 minutes equals a 0.5-hour minimum and a 30-minute maximum");
    schema
        .validate_instance(&float_quantity_value(29.0, UnitTag::Minutes))
        .expect_err("29 minutes is below a 0.5-hour minimum");
}

#[test]
fn satisfiable_bounds_still_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Int(20));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(15))]))
        .expect("15 is inside 10..=20");
    // min == max is satisfiable: the value at the bound validates.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(10))]))
        .expect("10 is exactly at both bounds");
}

#[test]
fn mixed_int_float_pair_still_loads_and_fails_mixed_at_validate() {
    // PIN (SCH-02 mixed test): a mixed pair stays load-OK; the mixed
    // refusal lives at validate time, so (c) covers same-variant pairs only.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Float(20.5));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(15))]))
        .expect_err("an int value against a float max is mixed");
    assert!(
        format!("{err}").contains("mixed integer/float bounds are not enforceable"),
        "{err}"
    );
}

// ---------- (a) remaining field types, plus value-side controls ----------

#[test]
fn numeric_bound_on_blob_and_secret_fields_is_refused_at_load() {
    // These schemas cannot load, so the load error is the proof; the value
    // side is unchanged (a Blob/Secret value is not numeric). The
    // validate-time backstop in `check_constraints` cannot be reached via
    // the public API -- both constructors call `check_enforceable` -- and
    // is defense-in-depth only, exactly as in SCH-02.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Blob)
        }
    });
    let err = load_schema_err(&module);
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Secret)
        }
    });
    let err = load_schema_err(&module);
    assert!(
        format!("{err}").contains("a numeric bound cannot apply to this field type"),
        "{err}"
    );
    // Controls: a Blob field without bounds still validates an untainted blob,
    // and a Secret field without bounds still validates a secret.
    let schema = load_schema(&schema_module_build(|_| bare(TypeSpec::Blob)));
    schema
        .validate_instance(&instance(vec![("value", blob_value())]))
        .expect("an untainted blob is a Blob value");
    let schema = load_schema(&schema_module_build(|_| bare(TypeSpec::Secret)));
    schema
        .validate_instance(&instance(vec![(
            "value",
            Inode::Secret(SecretBytes::from("sch01-secret")),
        )]))
        .expect("a secret is a Secret value");
}

// ---------- (d) defaults are checked at load ----------

#[test]
fn wrong_type_default_is_refused_at_load() {
    // d01: a Str default on an Int field is refused at load, not when the
    // field goes missing at validate time.
    let module = schema_module_build(|m| {
        let default = m.push(Inode::Str("not-a-port".into()));
        SchemaFieldSpec {
            default: Some(default),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema default has the wrong type"),
        "{err}"
    );
}

#[test]
fn out_of_bounds_default_is_refused_at_load() {
    // d02: an Int(999) default against 10..=20 is refused at load.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Int(20));
        let default = m.push(Inode::Int(999));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            default: Some(default),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is above its maximum"),
        "{err}"
    );
}

#[test]
fn out_of_bounds_duration_default_is_refused_at_load() {
    // d03: a DurationMs(5_000) default against a 10 s minimum is refused
    // at load.
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Seconds);
        let default = m.push(Inode::DurationMs(5_000));
        SchemaFieldSpec {
            min: Some(min),
            default: Some(default),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

#[test]
fn valid_default_still_loads_and_validates() {
    // d04 control: a default of the right type within bounds still loads,
    // is read for a missing field, and is NOT consulted when the field is
    // present (a present value is checked against the bounds instead).
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        let max = m.push(Inode::Int(20));
        let default = m.push(Inode::Int(15));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            default: Some(default),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![]))
        .expect("a missing field reads its valid default");
    schema
        .validate_instance(&instance(vec![("value", Inode::Int(17))]))
        .expect("a present value inside the bounds validates");
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(5))]))
        .expect_err("a present value below the minimum is refused");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

// ---------- SCH-01-F1 (round 2): shared container defaults load linearly ----------

/// Build a schema module with `n_fields` `Any` fields whose defaults all point
/// at ONE shared table of `table_size` Int leaves, and return its encoded bytes.
/// Node count is Theta(n_fields + table_size); pre-fix load work was
/// Theta(n_fields * table_size) because every default check re-walked the
/// shared table with a fresh visited set.
fn shared_default_schema_bytes(n_fields: usize, table_size: usize) -> Vec<u8> {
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
    encode(&m).expect("hand-built schema module must encode")
}

/// Like `shared_default_schema_bytes`, but each field's default is a DISTINCT
/// 1-entry table wrapping the SAME big shared table (nested sharing): pre-fix
/// every default check re-walked the shared subtable too, so this was
/// quadratic as well.
fn nested_shared_default_schema_bytes(n_fields: usize, table_size: usize) -> Vec<u8> {
    let mut m = InfinityModule::new();
    let mut entries = Vec::with_capacity(table_size);
    for i in 0..table_size {
        let id = m.push(Inode::Int(i as i64));
        entries.push((format!("k{i}"), id));
    }
    let shared = m.push(Inode::Table { fields: entries });
    let mut fields = Vec::with_capacity(n_fields);
    for i in 0..n_fields {
        let wrapper = m.push(Inode::Table {
            fields: vec![("inner".to_string(), shared)],
        });
        let spec = SchemaFieldSpec {
            default: Some(wrapper),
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
    encode(&m).expect("hand-built schema module must encode")
}

/// Min of `reps` `Schema::from_bytes` loads, in milliseconds. The minimum
/// (not the mean) filters scheduling noise on a loaded machine; a systematic
/// slowdown -- the quadratic term -- survives the minimum.
fn load_ms_min(bytes: &[u8], reps: usize) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..reps {
        let start = Instant::now();
        let schema = Schema::from_bytes(bytes).expect("shared-default schema must load");
        drop(schema);
        best = best.min(start.elapsed().as_secs_f64() * 1000.0);
    }
    best
}

#[test]
fn many_fields_sharing_one_default_table_load_in_linear_time() {
    // SCH-01-F1: a 4x schema (400 -> 1600 fields sharing a 400 -> 1600-node
    // table) must take ~4x as long (linear), not ~13-16x (quadratic: the
    // pre-fix probe measured 13.43x). The 8.0 bound sits at the geometric
    // middle of linear (4.0) and quadratic (16.0).
    let small = shared_default_schema_bytes(400, 400);
    let big = shared_default_schema_bytes(1600, 1600);
    let small_ms = load_ms_min(&small, 3);
    let big_ms = load_ms_min(&big, 3);
    let ratio = big_ms / small_ms;
    assert!(
        ratio < 8.0,
        "shared-default load is super-linear: the 1600-field schema took {big_ms:.2}ms vs {small_ms:.2}ms for the 400-field schema (ratio x{ratio:.2}; linear predicts x4.0, quadratic x16.0)"
    );
}

#[test]
fn many_fields_with_nested_shared_default_subtables_load_in_linear_time() {
    // SCH-01-F1, nested shape: each field's default is a distinct wrapper
    // around the SAME big shared table. Pre-fix probe: 12.47x for the 4x
    // step; post-fix it must be ~4x, same bound as the shared shape.
    let small = nested_shared_default_schema_bytes(400, 400);
    let big = nested_shared_default_schema_bytes(1600, 1600);
    let small_ms = load_ms_min(&small, 3);
    let big_ms = load_ms_min(&big, 3);
    let ratio = big_ms / small_ms;
    assert!(
        ratio < 8.0,
        "nested shared-default load is super-linear: the 1600-field schema took {big_ms:.2}ms vs {small_ms:.2}ms for the 400-field schema (ratio x{ratio:.2}; linear predicts x4.0, quadratic x16.0)"
    );
}

#[test]
fn a_shared_default_containing_a_program_node_is_still_refused_at_load() {
    // SCH-01-F1 correctness pin for the sharing: a shared default that hides
    // a program-plane node must STILL be refused at load. The memoized proof
    // must never bless a subtree it did not fully walk: eight `Any` fields
    // share one table holding a single `Ident` node, and the load must fail
    // with the wrong-type default error.
    let mut m = InfinityModule::new();
    let ident = m.push(Inode::Ident("smuggled".to_string()));
    let shared = m.push(Inode::Table {
        fields: vec![("bad".to_string(), ident)],
    });
    let mut fields = Vec::with_capacity(8);
    for i in 0..8 {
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
    let err = load_schema_err(&m);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema default has the wrong type"),
        "{err}"
    );
}
