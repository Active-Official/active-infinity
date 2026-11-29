//! Regression tests for R2-INF-SCH-02 (High): numeric bounds compared in a
//! unitless, kindless number space.
//!
//! Before the fix, `numeric()` reduced every numeric node to a bare
//! `i128`/`f64` -- a `Quantity` lost its unit, a `DurationMs` lost its
//! milliseconds -- and `check_constraints` compared the bare numbers, so a
//! 15-second value passed a 10-hour minimum and a metres bound passed as
//! the number 10. These tests pin the FIXED behaviour: durations normalize
//! to nanoseconds at resolution, and a bound whose kind does not match its
//! field is refused at load time (with the validate-time check as the
//! backstop). The pre-fix probes (`r2_schema_probes.rs`,
//! `r2_schema_probes_b.rs`) asserted the buggy behaviour and were removed
//! after reproducing it; this suite replaces them.
//!
//! Round 2 (SCH-02-F1): the normalized products alone cannot decide a
//! bound check -- two distinct floats can round to the same product, so a
//! tie is resolved with exact significand/exponent arithmetic and fails
//! closed unless exact equality is proven. The ULP tests below pin both
//! sides of that tie-break, and the exact-equality tests pin that it does
//! not refuse values that really are the bound.

use active_infinity::ir::{SchemaFieldSpec, TypeSpec};
use active_infinity::{encode, InfinityModule, Inode, Schema, UnitTag};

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

fn quantity(module: &mut InfinityModule, value: i64, unit: UnitTag) -> active_infinity::NodeId {
    let inner = module.push(Inode::Int(value));
    module.push(Inode::Quantity { value: inner, unit })
}

fn quantity_float(
    module: &mut InfinityModule,
    value: f64,
    unit: UnitTag,
) -> active_infinity::NodeId {
    let inner = module.push(Inode::Float(value));
    module.push(Inode::Quantity { value: inner, unit })
}

/// Duration field bounded below by min = 10 Hours (no maximum).
///
/// The SCH-02 audit shape used to be one inverted schema (min 10 Hours,
/// max 20 Seconds); R2-INF-SCH-01 now refuses inverted Duration pairs at
/// load, so the fixture is split: the per-side minimum violations are
/// pinned against this min-only schema, the maximum violation against
/// `seconds_maximum_schema` below. The three tests' assertions are verbatim.
fn hours_minimum_schema() -> Schema {
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Hours);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    load_schema(&module)
}

/// Duration field bounded above by max = 20 Seconds (no minimum).
fn seconds_maximum_schema() -> Schema {
    let module = schema_module_build(|m| {
        let max = quantity(m, 20, UnitTag::Seconds);
        SchemaFieldSpec {
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    load_schema(&module)
}

fn seconds_value(seconds: i64) -> InfinityModule {
    let mut m = InfinityModule::new();
    let inner = m.push(Inode::Int(seconds));
    let qty = m.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Seconds,
    });
    let root = m.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    m.set_root(Some(root));
    m
}

fn hours_value(hours: i64) -> InfinityModule {
    let mut m = InfinityModule::new();
    let inner = m.push(Inode::Int(hours));
    let qty = m.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Hours,
    });
    let root = m.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    m.set_root(Some(root));
    m
}

#[test]
fn fifteen_seconds_is_below_a_ten_hour_minimum() {
    let schema = hours_minimum_schema();
    let err = schema
        .validate_instance(&seconds_value(15))
        .expect_err("15 seconds is below a 10-hour minimum");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

#[test]
fn fifteen_milliseconds_is_below_a_ten_hour_minimum() {
    let schema = hours_minimum_schema();
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::DurationMs(15))]))
        .expect_err("15 milliseconds is below a 10-hour minimum");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

#[test]
fn fifteen_hours_is_above_a_twenty_second_maximum() {
    let schema = seconds_maximum_schema();
    let err = schema
        .validate_instance(&hours_value(15))
        .expect_err("15 hours is above a 20-second maximum");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is above its maximum"),
        "{err}"
    );
}

#[test]
fn metres_bound_on_a_duration_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Meters);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound unit is not a time unit"),
        "{err}"
    );
}

#[test]
fn hours_bound_on_a_plain_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Hours);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound on a non-duration field must be a plain number"),
        "{err}"
    );
}

#[test]
fn durationms_bound_on_a_plain_int_field_is_refused_at_load() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::DurationMs(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Int)
        }
    });
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("schema bound on a non-duration field must be a plain number"),
        "{err}"
    );
}

#[test]
fn hours_bound_as_a_length_bound_is_refused_at_load() {
    for slot in ["min_len", "max_len"] {
        let module = schema_module_build(|m| {
            let bound = quantity(m, 3, UnitTag::Hours);
            let mut spec = bare(TypeSpec::String);
            if slot == "min_len" {
                spec.min_len = Some(bound);
            } else {
                spec.max_len = Some(bound);
            }
            spec
        });
        let err = load_schema_err(&module);
        assert_eq!(err.code(), "infinity/schema", "{err}");
        assert!(
            format!("{err}").contains("length bound must be a plain non-negative integer"),
            "{slot}: {err}"
        );
    }
}

#[test]
fn unitless_bound_on_a_duration_field_is_refused_at_load() {
    // A bare number on a duration field has no defined unit: 10 of what?
    // It must be refused, not silently read as 10 nanoseconds.
    for bound in [Inode::Int(10), Inode::Float(10.0)] {
        let module = schema_module_build(|m| {
            let min = m.push(bound.clone());
            SchemaFieldSpec {
                min: Some(min),
                ..bare(TypeSpec::Duration)
            }
        });
        let err = load_schema_err(&module);
        assert_eq!(err.code(), "infinity/schema", "{err}");
        assert!(
            format!("{err}").contains("schema bound on a duration field must be a duration"),
            "{bound:?}: {err}"
        );
    }
}

#[test]
fn int_below_min_still_refused_with_the_same_message() {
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
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(5))]))
        .expect_err("5 is below the minimum");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(25))]))
        .expect_err("25 is above the maximum");
    assert!(
        format!("{err}").contains("instance field is above its maximum"),
        "{err}"
    );
}

#[test]
fn string_shorter_than_min_len_still_refused_with_the_same_message() {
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
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("ab".into()))]))
        .expect_err("length 2 is below the minimum");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is shorter than its minimum"),
        "{err}"
    );
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Str("abcdef".into()))]))
        .expect_err("length 6 is above the maximum");
    assert!(
        format!("{err}").contains("instance field is longer than its maximum"),
        "{err}"
    );
}

#[test]
fn same_unit_durations_still_compare() {
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Hours);
        let max = quantity(m, 20, UnitTag::Hours);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&hours_value(15))
        .expect("15h is inside 10h..=20h");
    schema
        .validate_instance(&hours_value(9))
        .expect_err("9h is below 10h");
    schema
        .validate_instance(&hours_value(21))
        .expect_err("21h is above 20h");
}

#[test]
fn cross_unit_durations_compare_in_nanoseconds() {
    let module = schema_module_build(|m| {
        let min = quantity(m, 1, UnitTag::Minutes);
        let max = quantity(m, 1, UnitTag::Days);
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    // 90 seconds clears a 1-minute minimum; 30 seconds does not.
    schema
        .validate_instance(&seconds_value(90))
        .expect("90s is above a 1-minute minimum");
    schema
        .validate_instance(&seconds_value(30))
        .expect_err("30s is below a 1-minute minimum");
    // DurationMs is the same scale: 90_000 ms is 90 s, 30_000 ms is 30 s.
    schema
        .validate_instance(&instance(vec![("value", Inode::DurationMs(90_000))]))
        .expect("90_000 ms is above a 1-minute minimum");
    schema
        .validate_instance(&instance(vec![("value", Inode::DurationMs(30_000))]))
        .expect_err("30_000 ms is below a 1-minute minimum");
    // 23 hours is inside a 1-day maximum; 25 hours is not.
    schema
        .validate_instance(&hours_value(23))
        .expect("23h is inside a 1-day maximum");
    schema
        .validate_instance(&hours_value(25))
        .expect_err("25h is above a 1-day maximum");
}

#[test]
fn durationms_bounds_compare_in_milliseconds() {
    let module = schema_module_build(|m| {
        let min = m.push(Inode::DurationMs(10_000));
        let max = m.push(Inode::DurationMs(20_000));
        SchemaFieldSpec {
            min: Some(min),
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&seconds_value(15))
        .expect("15s is inside 10_000..=20_000 ms");
    schema
        .validate_instance(&instance(vec![("value", Inode::DurationMs(5_000))]))
        .expect_err("5_000 ms is below 10_000 ms");
    schema
        .validate_instance(&seconds_value(25))
        .expect_err("25s is above 20_000 ms");
}

#[test]
fn float_durations_normalize_too() {
    let module = schema_module_build(|m| {
        let min = quantity_float(m, 0.5, UnitTag::Hours);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    // 0.5 hours is 30 minutes: exactly at the minimum, not below it.
    // The value is a Float quantity, like the bound: an Int value against
    // a Float bound is refused as mixed int/float (see the mixed test),
    // so the float-normalization leg needs Float on both sides.
    let mut thirty = InfinityModule::new();
    let inner = thirty.push(Inode::Float(30.0));
    let qty = thirty.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Minutes,
    });
    let root = thirty.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    thirty.set_root(Some(root));
    schema
        .validate_instance(&thirty)
        .expect("30 minutes equals a 0.5-hour minimum");
    let mut twenty_nine = InfinityModule::new();
    let inner = twenty_nine.push(Inode::Float(29.0));
    let qty = twenty_nine.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Minutes,
    });
    let root = twenty_nine.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    twenty_nine.set_root(Some(root));
    schema
        .validate_instance(&twenty_nine)
        .expect_err("29 minutes is below a 0.5-hour minimum");
}

#[test]
fn plain_int_and_float_bounds_are_unchanged() {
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
        .validate_instance(&instance(vec![("value", Inode::Float(1.0))]))
        .expect_err("1.0 is below 1.5");
    schema
        .validate_instance(&instance(vec![("value", Inode::Float(3.0))]))
        .expect_err("3.0 is above 2.5");
}

#[test]
fn mixed_int_float_bounds_are_still_refused_with_the_same_message() {
    // Int value against a Float bound: the existing mixed-kind refusal.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Float(1.5));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Int)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&instance(vec![("value", Inode::Int(2))]))
        .expect_err("mixed int/float bounds are not enforceable");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("mixed integer/float bounds are not enforceable"),
        "{err}"
    );
    // Same refusal after normalization: Int seconds against Float seconds.
    let module = schema_module_build(|m| {
        let min = quantity_float(m, 10.5, UnitTag::Seconds);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&seconds_value(15))
        .expect_err("mixed int/float duration bounds are not enforceable");
    assert!(
        format!("{err}").contains("mixed integer/float bounds are not enforceable"),
        "{err}"
    );
}

#[test]
fn non_time_quantity_value_on_an_any_field_is_refused() {
    // A mass quantity is not a number for bounds purposes, even on an
    // `Any` field: the value side refuses it instead of comparing 15.
    let module = schema_module_build(|m| {
        let min = m.push(Inode::Int(10));
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Any)
        }
    });
    let schema = load_schema(&module);
    let mut mass = InfinityModule::new();
    let inner = mass.push(Inode::Int(15));
    let qty = mass.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Meters,
    });
    let root = mass.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    mass.set_root(Some(root));
    let err = schema
        .validate_instance(&mass)
        .expect_err("a metres value is not a number for bounds");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("a bounded field must hold a numeric value"),
        "{err}"
    );
}

#[test]
fn nanosecond_and_week_bounds_normalize() {
    let module = schema_module_build(|m| {
        let min = quantity(m, 1, UnitTag::Weeks);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    let mut seven_days = InfinityModule::new();
    let inner = seven_days.push(Inode::Int(7));
    let qty = seven_days.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Days,
    });
    let root = seven_days.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    seven_days.set_root(Some(root));
    schema
        .validate_instance(&seven_days)
        .expect("7 days equals a 1-week minimum");
    let mut six_days = InfinityModule::new();
    let inner = six_days.push(Inode::Int(6));
    let qty = six_days.push(Inode::Quantity {
        value: inner,
        unit: UnitTag::Days,
    });
    let root = six_days.push(Inode::Table {
        fields: vec![("value".to_string(), qty)],
    });
    six_days.set_root(Some(root));
    schema
        .validate_instance(&six_days)
        .expect_err("6 days is below a 1-week minimum");
    // The other end of the table: 1 ms is 1,000,000 ns.
    let module = schema_module_build(|m| {
        let min = quantity(m, 500, UnitTag::Nanoseconds);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&instance(vec![("value", Inode::DurationMs(1))]))
        .expect("1 ms clears a 500 ns minimum");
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

#[test]
fn float_one_ulp_above_a_same_unit_maximum_is_refused() {
    // SCH-02-F1 (round 2): the value is exactly 1 ULP above the maximum,
    // but both normalize to exactly 5_123_456_789.0 ns, so comparing the
    // normalized products alone accepts it. The tie must resolve exactly.
    let bound = 5.123456789f64;
    let value = 5.1234567890000005f64;
    assert_eq!(
        value.to_bits(),
        bound.to_bits() + 1,
        "fixture: value must be exactly 1 ULP above the bound"
    );
    assert_eq!(
        bound * 1e9,
        value * 1e9,
        "fixture: the normalized products must tie"
    );
    let module = schema_module_build(|m| {
        let max = quantity_float(m, bound, UnitTag::Seconds);
        SchemaFieldSpec {
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&float_quantity_value(value, UnitTag::Seconds))
        .expect_err("a value 1 ULP above the float maximum is above it");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is above its maximum"),
        "{err}"
    );
}

#[test]
fn float_one_ulp_below_a_same_unit_minimum_is_refused() {
    // SCH-02-F1 (round 2), mirror side: the minimum is the upper of the
    // pair and the value is exactly 1 ULP below it; both normalize to
    // exactly 5_123_456_789.0 ns, so the tie must resolve exactly here too.
    let bound = 5.1234567890000005f64;
    let value = 5.123456789f64;
    assert_eq!(
        value.to_bits() + 1,
        bound.to_bits(),
        "fixture: value must be exactly 1 ULP below the bound"
    );
    assert_eq!(
        bound * 1e9,
        value * 1e9,
        "fixture: the normalized products must tie"
    );
    let module = schema_module_build(|m| {
        let min = quantity_float(m, bound, UnitTag::Seconds);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    let err = schema
        .validate_instance(&float_quantity_value(value, UnitTag::Seconds))
        .expect_err("a value 1 ULP below the float minimum is below it");
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}

#[test]
fn float_value_exactly_at_a_bound_still_validates() {
    // The fail-closed tie-break must not refuse exact equality: a value
    // that IS the bound, in the same unit, validates at both bounds.
    for slot in ["min", "max"] {
        let module = schema_module_build(|m| {
            let bound = quantity_float(m, 5.123456789, UnitTag::Seconds);
            let mut spec = bare(TypeSpec::Duration);
            if slot == "min" {
                spec.min = Some(bound);
            } else {
                spec.max = Some(bound);
            }
            spec
        });
        let schema = load_schema(&module);
        schema
            .validate_instance(&float_quantity_value(5.123456789, UnitTag::Seconds))
            .expect("a value exactly at its bound validates");
    }
}

#[test]
fn cross_unit_float_equality_still_validates_at_both_bounds() {
    // The fail-closed tie-break must not refuse exact cross-unit equality
    // either: 0.5 hours IS 30 minutes, exactly, so it validates against a
    // 30-minute minimum and against a 0.5-hour maximum alike. The
    // normalized products tie (both 1_800_000_000_000.0 ns) and the exact
    // products agree, so the tie resolves to equal, not to refusal.
    let module = schema_module_build(|m| {
        let max = quantity_float(m, 0.5, UnitTag::Hours);
        SchemaFieldSpec {
            max: Some(max),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&float_quantity_value(30.0, UnitTag::Minutes))
        .expect("30 minutes equals a 0.5-hour maximum");
    let module = schema_module_build(|m| {
        let min = quantity_float(m, 30.0, UnitTag::Minutes);
        SchemaFieldSpec {
            min: Some(min),
            ..bare(TypeSpec::Duration)
        }
    });
    let schema = load_schema(&module);
    schema
        .validate_instance(&float_quantity_value(0.5, UnitTag::Hours))
        .expect("0.5 hours equals a 30-minute minimum");
}

#[test]
fn a_default_is_held_to_the_duration_bounds() {
    // A default is what a consumer reads for a missing field, so it must
    // satisfy the same (now unit-aware) bounds a present value would.
    let module = schema_module_build(|m| {
        let min = quantity(m, 10, UnitTag::Seconds);
        let default = m.push(Inode::DurationMs(5_000));
        SchemaFieldSpec {
            min: Some(min),
            default: Some(default),
            ..bare(TypeSpec::Duration)
        }
    });
    // R2-INF-SCH-01 (d): the bad default is refused AT LOAD now, not when
    // the field goes missing at validate time. Same message, earlier.
    let err = load_schema_err(&module);
    assert_eq!(err.code(), "infinity/schema", "{err}");
    assert!(
        format!("{err}").contains("instance field is below its minimum"),
        "{err}"
    );
}
