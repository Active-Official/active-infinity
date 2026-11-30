//! Regression tests for R2-INF-IOP-01 (Medium): `to_redacted_json` dropped
//! bindings, annotations and provenance — a module whose whole content lived
//! in bindings rendered as the JSON literal `null` — while `to_protobuf`
//! kept all three. The fix extends `to_redacted_json` (and the pretty
//! variant, same projection) to emit a top-level envelope object with the
//! four keys `value`, `bindings`, `annotations`, `provenance`, redacted
//! with the same rules `to_protobuf` already applies. Extensions are NOT
//! carried (out of scope for the fix).

#![cfg(feature = "json")]

use active_infinity::interop::{to_redacted_json, to_redacted_json_pretty, SECRET_MARKER};
use active_infinity::{
    AnnotationKind, InfinityModule, Inode, ProvEntry, ProvValue, Provenance, SecretBytes,
};

/// Parse the projection and hand back its JSON value.
fn projected(module: &InfinityModule) -> serde_json::Value {
    let json = to_redacted_json(module).expect("a legal module must project");
    serde_json::from_str(&json).expect("the projection must be valid JSON")
}

/// The audit module: root table `{a: 1}`, binding `cfg -> 2`,
/// `Intent("do-not-lose-me")` on the root, provenance producer `"acme"`.
fn audit_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("a".to_string(), value)],
    });
    module.set_root(Some(root));
    let bound = module.push(Inode::Int(2));
    module.bind("cfg", bound);
    module.annotate(root, AnnotationKind::Intent("do-not-lose-me".to_string()));
    module.set_provenance(Some(Provenance {
        producer: Some("acme".to_string()),
        ..Default::default()
    }));
    module
}

/// (a) The audit module: the envelope carries all four parts, in order.
#[test]
fn audit_module_projects_value_bindings_annotations_provenance() {
    let module = audit_module();
    let json = to_redacted_json(&module).expect("a legal module must project");
    assert_eq!(
        json,
        r#"{"value":{"a":1},"bindings":{"cfg":2},"annotations":[{"node":"","kind":"intent","text":"do-not-lose-me"}],"provenance":{"producer":"acme","entries":{}}}"#,
        "the envelope must carry every part: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    let keys: Vec<&str> = value
        .as_object()
        .expect("the envelope is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["value", "bindings", "annotations", "provenance"],
        "the four keys, in audit order: {json}"
    );
    assert_eq!(value["value"], serde_json::json!({ "a": 1 }));
    assert_eq!(value["bindings"]["cfg"], serde_json::json!(2));
    assert!(
        value["annotations"]
            .as_array()
            .expect("annotations is an array")
            .iter()
            .any(|annotation| annotation["text"] == "do-not-lose-me"),
        "the Intent text must survive: {json}"
    );
    assert!(
        value["provenance"]["producer"] == "acme",
        "the provenance producer must survive: {json}"
    );
}

/// (b) A bindings-only module (no root) is not the literal `null`.
#[test]
fn bindings_only_module_is_not_null() {
    let mut module = InfinityModule::new();
    let bound = module.push(Inode::Int(7));
    module.bind("only", bound);
    let json = to_redacted_json(&module).expect("a legal module must project");
    assert_eq!(
        json, r#"{"value":null,"bindings":{"only":7},"annotations":[],"provenance":null}"#,
        "a bindings-only module must keep its binding: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    assert!(
        value["value"].is_null(),
        "no root means a null value: {json}"
    );
    assert_eq!(value["bindings"], serde_json::json!({ "only": 7 }));
}

/// (c) An empty module renders the stable empty envelope.
#[test]
fn empty_module_renders_the_stable_empty_envelope() {
    let json = to_redacted_json(&InfinityModule::new()).expect("an empty module must project");
    assert_eq!(
        json, r#"{"value":null,"bindings":{},"annotations":[],"provenance":null}"#,
        "all four keys are always present: {json}"
    );
}

/// (d) A secret-bearing Intent text becomes the marker, never plaintext.
#[test]
fn secret_annotation_text_becomes_the_marker() {
    const SECRET: &str = "annotation-secret-canary";
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(SECRET)));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret)],
    });
    module.set_root(Some(root));
    module.annotate(root, AnnotationKind::Intent(SECRET.to_string()));
    let json = to_redacted_json(&module).expect("a legal module must project");
    assert!(
        !json.contains(SECRET),
        "a secret must never reach the projection: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    let annotations = value["annotations"]
        .as_array()
        .expect("annotations is an array");
    assert_eq!(
        annotations.len(),
        1,
        "the one annotation must survive: {json}"
    );
    assert_eq!(
        annotations[0]["text"],
        serde_json::Value::String(SECRET_MARKER.to_string()),
        "a secret Intent text must project as the marker: {json}"
    );
}

/// (e) A secret-bearing binding name redacts in place, and two names that
/// redact to one key stay distinct.
///
/// The collision half asserts the PROVEN behaviour, not the `Err` the
/// brief first prescribed: `canonical_redacted` disambiguates a colliding
/// pair with a `~2` suffix before either projection runs (proven by the
/// temp probe in the checks log — `to_protobuf` returns `Ok` with both
/// `a***SECRET***` and `a***SECRET***~2`), so the envelope's dup-name
/// refusal is defense-in-depth, unreachable through the public API — the
/// same as the identical check in `to_protobuf`. See BLOCKS.md
/// (ADJUDICATION-01); the coordinator decides the final form.
#[test]
fn secret_binding_name_redacts_and_collisions_stay_distinct() {
    const SECRET: &str = "name-secret-canary";
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(SECRET)));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret)],
    });
    module.set_root(Some(root));
    let named = module.push(Inode::Int(1));
    module.bind(format!("cfg-{SECRET}"), named);
    let json = to_redacted_json(&module).expect("a legal module must project");
    assert!(
        !json.contains(SECRET),
        "a secret must never reach the projection: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    assert_eq!(
        value["bindings"]["cfg-***SECRET***"],
        serde_json::json!(1),
        "the binding must stay present under its redacted key: {json}"
    );

    // Collision: two different names that redact to one key. The secret
    // node must stay reachable (it is a root-table field) or `encode`
    // refuses the module for an unreachable node.
    let mut colliding = InfinityModule::new();
    let kept = colliding.push(Inode::Secret(SecretBytes::from("s3cr3t")));
    let one = colliding.push(Inode::Int(1));
    let two = colliding.push(Inode::Int(2));
    let root = colliding.push(Inode::Table {
        fields: vec![("s".to_string(), kept)],
    });
    colliding.set_root(Some(root));
    colliding.bind("as3cr3t", two);
    colliding.bind("a***SECRET***", one);
    let json = to_redacted_json(&colliding).expect("a legal module must project");
    assert!(
        !json.contains("s3cr3t"),
        "a secret must never reach the projection: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    assert_eq!(
        value["bindings"]["a***SECRET***"],
        serde_json::json!(2),
        "the first binding keeps its redacted key: {json}"
    );
    assert_eq!(
        value["bindings"]["a***SECRET***~2"],
        serde_json::json!(1),
        "the colliding binding is disambiguated, not merged or dropped: {json}"
    );
}

/// (f) A secret-bearing provenance field is the marker; provenance stays present.
#[test]
fn secret_provenance_field_becomes_the_marker() {
    const SECRET: &str = "provenance-secret-canary";
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(SECRET)));
    let root = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret)],
    });
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some(SECRET.to_string()),
        entries: vec![ProvEntry {
            key: "k".to_string(),
            value: ProvValue::Text(SECRET.to_string()),
        }],
        ..Default::default()
    }));
    let json = to_redacted_json(&module).expect("a legal module must project");
    assert!(
        !json.contains(SECRET),
        "a secret must never reach the projection: {json}"
    );
    assert!(
        json.contains(SECRET_MARKER),
        "the marker must stand in: {json}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&json).expect("valid JSON");
    assert!(
        !value["provenance"].is_null(),
        "provenance must stay present: {json}"
    );
    assert_eq!(
        value["provenance"]["producer"],
        serde_json::Value::String(SECRET_MARKER.to_string()),
        "a secret producer must project as the marker: {json}"
    );
    assert_eq!(
        value["provenance"]["entries"]["k"],
        serde_json::Value::String(SECRET_MARKER.to_string()),
        "a secret provenance entry must project as the marker: {json}"
    );
}

/// (g) A 4095-deep module renders `Ok` through the new path: no recursion
/// was reintroduced by the envelope assembly.
#[test]
fn deepest_legal_module_renders_through_the_envelope() {
    let mut module = InfinityModule::new();
    let mut current = module.push(Inode::Int(1));
    for _ in 0..4095 {
        current = module.push(Inode::Table {
            fields: vec![("n".to_string(), current)],
        });
    }
    module.set_root(Some(current));
    let json = to_redacted_json(&module).expect("4095-deep must project");
    assert!(
        json.starts_with(r#"{"value":"#),
        "the envelope wraps the value: {json:.80}"
    );
    assert!(
        json.contains(r#"{"n":1}"#),
        "the leaf Int(1) is innermost: {json:.80}..."
    );
}

/// (h) The pretty variant of the audit module: same values, two-space indent.
#[test]
fn pretty_variant_of_the_audit_module() {
    let module = audit_module();
    let pretty = to_redacted_json_pretty(&module).expect("a legal module must project");
    let compact = to_redacted_json(&module).expect("a legal module must project");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&pretty).expect("valid JSON"),
        serde_json::from_str::<serde_json::Value>(&compact).expect("valid JSON"),
        "pretty and compact must parse to the same value"
    );
    assert!(
        pretty.contains("\n  \"value\": {"),
        "pretty must use a two-space indent: {pretty}"
    );
    let value = serde_json::from_str::<serde_json::Value>(&pretty).expect("valid JSON");
    let keys: Vec<&str> = value
        .as_object()
        .expect("the envelope is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["value", "bindings", "annotations", "provenance"]);
    assert_eq!(value["value"], serde_json::json!({ "a": 1 }));
    assert_eq!(value["bindings"]["cfg"], serde_json::json!(2));
}

/// (i) An Env root nests under `"value"` — the old doctest shapes, enveloped.
#[test]
fn env_root_nests_under_value() {
    let mut module = InfinityModule::new();
    let default = module.push(Inode::Str("/home/dave".into()));
    let env = module.push(Inode::Env {
        name: "HOME".into(),
        default: Some(default),
    });
    module.set_root(Some(env));
    assert_eq!(
        projected(&module)["value"],
        serde_json::json!({ "$env": "HOME", "default": "/home/dave" }),
        "an Env with a default nests under value"
    );

    let mut plain = InfinityModule::new();
    let env = plain.push(Inode::Env {
        name: "HOME".into(),
        default: None,
    });
    plain.set_root(Some(env));
    assert_eq!(
        projected(&plain)["value"],
        serde_json::json!({ "$env": "HOME" }),
        "an Env without a default nests under value"
    );
}

/// (j) A Constraint renders with subject path + expr path; AiImmutable with its flag.
#[test]
fn constraint_and_ai_immutable_render_with_paths_and_flag() {
    let mut module = InfinityModule::new();
    let port = module.push(Inode::Int(8080));
    let limit = module.push(Inode::Int(65535));
    let root = module.push(Inode::Table {
        fields: vec![("port".to_string(), port), ("limit".to_string(), limit)],
    });
    module.set_root(Some(root));
    // The expr must be a different node from the subject: an expr that is
    // its own subject is a cycle and the projection refuses it.
    module.annotate(
        port,
        AnnotationKind::Constraint {
            source: "port in 1..65535".to_string(),
            expr: limit,
        },
    );
    module.annotate(root, AnnotationKind::AiImmutable(true));
    let value = projected(&module);
    let annotations = value["annotations"]
        .as_array()
        .expect("annotations is an array");
    assert_eq!(
        annotations.len(),
        2,
        "both annotations must survive: {value}"
    );
    // The canonical module sorts its annotations (root path "" first), so
    // the envelope order is the canonical order, not insertion order.
    let constraint = annotations
        .iter()
        .find(|annotation| annotation["kind"] == "constraint")
        .expect("the Constraint must survive: {value}");
    assert_eq!(
        *constraint,
        serde_json::json!({
            "node": "port",
            "kind": "constraint",
            "source": "port in 1..65535",
            "expr": 1,
            "expr_path": "limit",
        }),
        "a Constraint carries its subject path and its expr path: {value}"
    );
    let immutable = annotations
        .iter()
        .find(|annotation| annotation["kind"] == "ai_immutable")
        .expect("the AiImmutable must survive: {value}");
    assert_eq!(
        *immutable,
        serde_json::json!({
            "node": "",
            "kind": "ai_immutable",
            "flag": true,
        }),
        "an AiImmutable on the root carries the empty root path and its flag: {value}"
    );
}
