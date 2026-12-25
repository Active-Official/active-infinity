//! L-P63 Item 12: the active-core bridge refuses `clock.now`, Instant
//! values, and the Instant schema type.
//!
//! Active Infinity has no Instant value and no Clock node. The bridge must
//! refuse an active-core module that carries one instead of silently
//! dropping the read or lossy-encoding the epoch.

#![cfg(feature = "active-core")]

use active_core::ir::{Module as CoreModule, Node as CoreNode, SchemaField as CoreSchemaField};
use active_core::types::ActiveType;
use active_infinity::interop::from_active_core;
use active_infinity::Error;

fn core_root(node: CoreNode) -> CoreModule {
    let mut core = CoreModule::new("clock-refusal");
    let id = core.add_node(node);
    core.root = Some(id);
    core
}

#[test]
fn active_core_clock_node_is_refused_by_the_bridge() {
    let core = core_root(CoreNode::Clock);
    let error = from_active_core(&core).expect_err("a Clock node must be refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry clock.now; keep the module in active-core",
        "{error}"
    );
    assert!(matches!(error, Error::Encode(_)), "{error:?}");
}

#[test]
fn active_core_instant_value_is_refused_by_the_bridge() {
    let core = core_root(CoreNode::Literal(active_core::Value::Instant(
        1_796_688_000,
    )));
    let error = from_active_core(&core).expect_err("an Instant value must be refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry Instant values; keep the module in active-core",
        "{error}"
    );
    assert!(matches!(error, Error::Encode(_)), "{error:?}");
}

#[test]
fn active_core_instant_schema_type_is_refused_by_the_bridge() {
    let field = CoreSchemaField::bare(ActiveType::Instant, None);
    let core = core_root(CoreNode::SchemaField { field });
    let error = from_active_core(&core).expect_err("an Instant schema type must be refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry Instant schema types; keep the module in active-core",
        "{error}"
    );
    assert!(matches!(error, Error::Encode(_)), "{error:?}");
}

#[test]
fn plain_active_core_module_still_crosses_after_clock_refusal() {
    let core = core_root(CoreNode::Literal(active_core::Value::Bool(true)));
    assert!(from_active_core(&core).is_ok());
}
