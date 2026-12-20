//! L-P23 Item 9: the active-core bridge refuses exhaustive `Match` nodes.
//!
//! Active Infinity's binary format has no Match construct. The bridge must
//! refuse an active-core module that carries one instead of silently
//! dropping the expression and changing the document's meaning.

#![cfg(feature = "active-core")]

use active_infinity::interop::from_active_core;
use active_infinity::Error;

const MATCH_REFUSAL: &str = "cannot encode module: the active-core bridge does not carry exhaustive matches; keep the module in active-core";

#[test]
fn active_core_match_is_refused_by_the_bridge() {
    let mut module = active_core::Module::new("match-refusal");
    let leaf = module.add_node(active_core::Node::Literal(active_core::Value::Bool(true)));
    let match_node = module.add_node(active_core::Node::Match {
        path: vec!["state".to_string()],
        scrutinee: leaf,
        arms: vec![active_core::ir::MatchArm {
            member: Some("idle".to_string()),
            body: leaf,
            span: None,
        }],
    });
    module.root = Some(match_node);
    let error = from_active_core(&module).expect_err("a Match node must be refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(error.to_string(), MATCH_REFUSAL, "{error}");
    assert!(matches!(error, Error::Encode(_)), "{error:?}");
}

#[test]
fn plain_active_core_module_still_crosses_after_match_refusal() {
    let mut module = active_core::Module::new("match-refusal-control");
    let leaf = module.add_node(active_core::Node::Literal(active_core::Value::Bool(true)));
    module.root = Some(leaf);
    assert!(from_active_core(&module).is_ok());
}
