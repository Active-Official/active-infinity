//! Regression tests for R2-INF-IOP-05: `from_active_core` silently
//! dropped patches, profiles and the schema pointer.
//!
//! Before the fix `from_active_core` read only the arena, bindings, root
//! and annotations from a `CoreModule`. A document-level `@patch`
//! directive, a `profile` block, or a `schema` block therefore vanished
//! while every call returned `Ok`: in the audit's probe `server.port`
//! evaluated to 9090 natively and 1 through the bridge, and a round trip
//! left `patches` empty and `schema` `None` (proven by the pre-fix probe
//! run: all three probe tests passed against the buggy behaviour).
//!
//! The fix is fail-closed, following the bridge's existing refusal policy
//! for blobs, secrets and `ContentAddressed` nodes: `from_active_core`
//! returns `Error::Encode` naming the dropped construct when
//! `module.patches`, `module.profiles`, `module.schema` or
//! `module.schemas` is non-empty. The full fix -- carrying the semantics
//! across -- is a format-level change for the spec owners and is
//! deliberately NOT done here. `to_active_core` needs no change: it
//! builds its `CoreModule` with `CoreModule::new`, which leaves all four
//! empty, and `InfinityModule` has nowhere to carry them, so there is
//! nothing to rebuild.
//!
//! The `schemas` limb is hand-built, not parsed: the active-core 1.4.0
//! parser never populates `Module::schemas` (only `convert/gen.rs` does),
//! so a parsed source cannot carry one; a caller-built module can, and
//! the guard must refuse it too.

#![cfg(feature = "active-core")]

use active_core::ir::{
    Module as CoreModule, Node as CoreNode, NodeId as CoreNodeId, Value as CoreValue,
};
use active_infinity::interop::{evaluate, from_active_core, from_active_source};

const PATCH_SOURCE: &str = "server = { port = 1 }\n@patch(\"server.port\", 9090)\n";
const SCHEMA_SOURCE: &str = "schema = { port = Int }\nport = 8080\n";
const PROFILE_SOURCE: &str = "profile \"prod\" { port = 9090 }\nport = 1\n";
const PLAIN_SOURCE: &str = "server = { port = 1 }\n";

/// Read `server.port` out of an evaluated root table.
fn server_port(value: &CoreValue) -> i64 {
    match value {
        CoreValue::Table(fields) => match fields.get("server") {
            Some(CoreValue::Table(server)) => match server.get("port") {
                Some(CoreValue::Int(port)) => *port,
                other => panic!("expected server.port to be an Int, got {other:?}"),
            },
            other => panic!("expected a server table, got {other:?}"),
        },
        other => panic!("expected the root value to be a table, got {other:?}"),
    }
}

fn native_port(source: &str) -> i64 {
    let core = active_core::parse(source, "probe.active").expect("probe source must parse");
    let mut engine = active_core::Engine::new();
    engine.budget = active_core::Budget::default();
    let (value, _) = engine
        .evaluate(&core)
        .expect("native evaluation must succeed");
    server_port(&value)
}

/// A patch source is refused, naming patches: the directive would
/// otherwise change the evaluated value silently (native 9090, bridged
/// 1 before the fix).
#[test]
fn patch_source_is_refused_naming_patches() {
    let core = active_core::parse(PATCH_SOURCE, "probe.active").expect("patch source must parse");
    assert_eq!(
        core.patches.len(),
        1,
        "the fixture must carry exactly one patch directive"
    );
    assert_eq!(
        native_port(PATCH_SOURCE),
        9090,
        "the fixture's patch really changes the native value"
    );
    let error = from_active_source(PATCH_SOURCE, "probe.active")
        .expect_err("a patch-carrying source must be refused by the bridge");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry patch directives; keep the module in active-core",
        "the refusal must name the dropped construct; got {error}"
    );
}

/// A profile source is refused, naming profiles: profiles merge into
/// the root value before patches apply, so dropping one changes the
/// evaluated value the same way a dropped patch does.
#[test]
fn profile_source_is_refused_naming_profiles() {
    let core =
        active_core::parse(PROFILE_SOURCE, "probe.active").expect("profile source must parse");
    assert_eq!(
        core.profiles.len(),
        1,
        "the fixture must carry exactly one profile"
    );
    let error = from_active_source(PROFILE_SOURCE, "probe.active")
        .expect_err("a profile-carrying source must be refused by the bridge");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry profiles; keep the module in active-core",
        "the refusal must name the dropped construct; got {error}"
    );
}

/// A schema source is refused, naming the schema pointer: the pointer
/// is the knowledge of which subtree is the document's schema, and
/// schema-aware tooling downstream of a bridge round trip cannot find
/// it once it is dropped.
#[test]
fn schema_source_is_refused_naming_the_schema_pointer() {
    let core = active_core::parse(SCHEMA_SOURCE, "probe.active").expect("schema source must parse");
    assert!(
        core.schema.is_some(),
        "the fixture must carry a schema pointer"
    );
    let error = from_active_source(SCHEMA_SOURCE, "probe.active")
        .expect_err("a schema-carrying source must be refused by the bridge");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry the schema pointer; keep the module in active-core",
        "the refusal must name the dropped construct; got {error}"
    );
}

/// A caller-built module with a non-empty `schemas` map is refused,
/// naming schemas. The parser never populates `schemas`, so this limb
/// is hand-built: one table node, named in the map.
#[test]
fn schemas_map_is_refused_naming_schemas() {
    let mut core = CoreModule::new("schemas.active");
    let table = core.add_node(CoreNode::Table {
        fields: Default::default(),
    });
    core.root = Some(table);
    core.schemas.insert("app".to_string(), table);
    assert_eq!(
        core.schemas.len(),
        1,
        "the fixture must carry exactly one schemas entry"
    );
    let error = from_active_core(&core)
        .expect_err("a schemas-carrying module must be refused by the bridge");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert_eq!(
        error.to_string(),
        "cannot encode module: the active-core bridge does not carry schemas; keep the module in active-core",
        "the refusal must name the dropped construct; got {error}"
    );
}

/// The refusal runs before any lowering: a patch-carrying module with
/// an additional dangling binding reports the patch refusal, not the
/// dangling-node refusal the binding arm would otherwise return.
#[test]
fn patch_refusal_precedes_lowering() {
    let mut core =
        active_core::parse(PATCH_SOURCE, "probe.active").expect("patch source must parse");
    core.bindings.insert("ghost".to_string(), CoreNodeId(9999));
    let error = from_active_core(&core)
        .expect_err("a patch-carrying module must be refused before lowering");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(
        error.to_string().contains("patch directives"),
        "the patch refusal must win over the dangling binding; got {error}"
    );
}

/// The currently-working path is unchanged: a plain source without
/// patches, profiles or a schema still bridges, and native and bridged
/// evaluation still agree.
#[test]
fn plain_source_still_bridges_and_evaluates_unchanged() {
    let core = active_core::parse(PLAIN_SOURCE, "probe.active").expect("plain source must parse");
    assert!(
        core.patches.is_empty()
            && core.profiles.is_empty()
            && core.schema.is_none()
            && core.schemas.is_empty(),
        "the fixture must carry none of the refused constructs"
    );
    assert_eq!(
        native_port(PLAIN_SOURCE),
        1,
        "native value is the unpatched 1"
    );
    let bridged =
        from_active_source(PLAIN_SOURCE, "probe.active").expect("a plain source must still bridge");
    let (value, _) = evaluate(&bridged, active_core::Budget::default())
        .expect("bridged evaluation must succeed");
    assert_eq!(
        server_port(&value),
        1,
        "bridged evaluation still yields the same value as native"
    );
}
