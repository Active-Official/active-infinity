//! Marathon I-12: the interop bridge and the projections must not publish a
//! secret through a surface that cannot be redacted.
//!
//! A text surface replaces an occurrence with the marker. A hash field, an
//! opaque extension payload, and the `active-core` bridge (which models a
//! secret as a plain string) have no such substitution, so the codec refuses
//! the module or the projection instead.

use active_infinity::{
    encode, InfinityModule, Inode, ProvEntry, ProvValue, Provenance, SecretBytes,
};
#[cfg(feature = "json")]
use active_infinity::{Constraint, InterpPart};

/// Exactly 32 bytes, so its bytes can be confused with a content hash.
const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn plain(secret: Option<&str>) -> InfinityModule {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str("root".into()));
    let mut fields = vec![("value".into(), value)];
    if let Some(secret) = secret {
        let node = module.push(Inode::Secret(SecretBytes::from(secret)));
        fields.push(("secret".into(), node));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    module
}

fn secret_bytes() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(SECRET.as_bytes());
    bytes
}

#[cfg(feature = "active-core")]
#[test]
fn the_bridge_refuses_a_secret_bearing_module() {
    let module = plain(Some("bridge-canary"));
    let error = active_infinity::interop::to_active_core(&module)
        .expect_err("the bridge must not export a structural secret");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(
        active_infinity::interop::to_active_core(&plain(None)).is_ok(),
        "a module without secrets still bridges"
    );
}

#[test]
fn a_provenance_parent_equal_to_a_secret_is_refused_at_encode() {
    let mut module = plain(Some(SECRET));
    module.set_provenance(Some(Provenance {
        parent: Some(secret_bytes()),
        ..Provenance::default()
    }));
    let error = encode(&module).expect_err("a secret copy in parent is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("parent"), "{error}");
}

#[test]
fn a_provenance_hash_entry_equal_to_a_secret_is_refused_at_encode() {
    let mut module = plain(Some(SECRET));
    module.set_provenance(Some(Provenance {
        entries: vec![ProvEntry {
            key: "hash".into(),
            value: ProvValue::Hash(secret_bytes()),
        }],
        ..Provenance::default()
    }));
    let error = encode(&module).expect_err("a secret copy in a hash entry is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("hash"), "{error}");
}

#[test]
fn an_extension_payload_copying_a_secret_is_refused_at_encode() {
    let mut module = plain(Some("ext-canary"));
    module.set_extensions(vec![(7, b"prefix ext-canary suffix".to_vec())]);
    let error = encode(&module).expect_err("a secret copy in an extension is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("extension"), "{error}");
}

#[cfg(feature = "json")]
#[test]
fn a_provenance_hash_equal_to_a_secret_is_redacted_in_json() {
    use active_infinity::interop::{provenance_json_for, SECRET_MARKER};

    // A hand-built module that was never encoded: the projection must still
    // refuse to publish the copy.
    let mut module = plain(Some(SECRET));
    module.set_provenance(Some(Provenance {
        parent: Some(secret_bytes()),
        entries: vec![ProvEntry {
            key: "hash".into(),
            value: ProvValue::Hash(secret_bytes()),
        }],
        ..Provenance::default()
    }));
    let json = provenance_json_for(&module).expect("provenance");
    assert_eq!(json["parent"], serde_json::Value::from(SECRET_MARKER));
    assert_eq!(
        json["entries"]["hash"],
        serde_json::Value::from(SECRET_MARKER)
    );
}

#[test]
fn provenance_lines_redacts_a_hash_equal_to_a_secret() {
    let mut module = plain(Some(SECRET));
    module.set_provenance(Some(Provenance {
        parent: Some(secret_bytes()),
        entries: vec![ProvEntry {
            key: "hash".into(),
            value: ProvValue::Hash(secret_bytes()),
        }],
        ..Provenance::default()
    }));
    let lines = active_infinity::interop::provenance_lines(&module);
    let joined = lines.join("\n");
    assert!(joined.contains("***SECRET***"), "{joined}");
    assert!(!joined.contains(&hex(&secret_bytes())), "{joined}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A blob hash is published verbatim by every projection, so a hash that
/// copies a 32-byte secret is refused at encode, like a provenance hash.
#[test]
fn a_blob_hash_that_copies_a_secret_is_refused() {
    let mut module = plain(Some(SECRET));
    let blob = module.push(Inode::Blob {
        hash: secret_bytes(),
        size: 32,
        tainted: false,
        media_type: "application/octet-stream".into(),
        payload: None,
    });
    let root = module.root().expect("root");
    if let Ok(Inode::Table { fields }) = module.node_mut(root) {
        fields.push(("blob".into(), blob));
    }
    let error = encode(&module).expect_err("the copy is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("blob hash"), "{error}");
}

/// The marker itself contains a secret when a secret is a substring of it.
/// Inserting it would publish the secret, so the projection replaces with the
/// empty string instead.
#[cfg(feature = "json")]
#[test]
fn a_secret_inside_the_marker_is_never_published() {
    use active_infinity::interop::{to_redacted_json, SECRET_MARKER};

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("SECRET")));
    let text = module.push(Inode::Str("the SECRET value".into()));
    let root = module.push(Inode::Table {
        fields: vec![("text".into(), text), ("secret".into(), secret)],
    });
    module.set_root(Some(root));

    let json = to_redacted_json(&module).expect("project");
    assert!(!json.contains("SECRET"), "{json}");
    assert!(!json.contains(SECRET_MARKER), "{json}");
}

/// The projection is deterministic over content, not over the in-memory field
/// order: two modules that encode to the same image project to the same bytes.
#[cfg(feature = "json")]
#[test]
fn projection_order_follows_the_content_not_the_construction() {
    use active_infinity::interop::to_redacted_json;

    let build = |fields: &[(&str, i64)]| -> InfinityModule {
        let mut module = InfinityModule::new();
        let mut entries = Vec::new();
        for (name, value) in fields {
            let node = module.push(Inode::Int(*value));
            entries.push(((*name).to_string(), node));
        }
        let root = module.push(Inode::Table { fields: entries });
        module.set_root(Some(root));
        module
    };
    let one = build(&[("b", 2), ("a", 1)]);
    let two = build(&[("a", 1), ("b", 2)]);
    assert_eq!(
        to_redacted_json(&one).expect("json"),
        to_redacted_json(&two).expect("json")
    );
    // The emitted order is the sorted one.
    let json = to_redacted_json(&one).expect("json");
    assert!(
        json.find("\"a\"").expect("a") < json.find("\"b\"").expect("b"),
        "{json}"
    );
}

/// One projection draws every redaction from a single scan budget: a module
/// with many secrets and many strings is refused instead of spending unbounded
/// CPU.
#[cfg(feature = "json")]
#[test]
fn the_projection_redaction_budget_is_shared() {
    use active_infinity::interop::to_redacted_json;

    let mut module = InfinityModule::new();
    let mut fields = Vec::new();
    for index in 0..400 {
        let secret = module.push(Inode::Secret(SecretBytes::from(format!(
            "secret-{index:03}"
        ))));
        fields.push((format!("secret-{index:03}"), secret));
    }
    let text = "y".repeat(8 << 10);
    for index in 0..12 {
        let value = module.push(Inode::Str(text.clone()));
        fields.push((format!("text-{index:03}"), value));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));

    let error = to_redacted_json(&module).expect_err("the shared budget trips");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(
        error.to_string().contains("projection redaction"),
        "{error}"
    );
}

/// A newline or `=` in provenance text must not forge a field for a
/// line-oriented consumer.
#[test]
fn provenance_lines_escape_free_text() {
    use active_infinity::interop::provenance_lines;

    let mut module = plain(None);
    module.set_provenance(Some(Provenance {
        producer: Some("agent\nparent=forged".into()),
        ..Provenance::default()
    }));
    let lines = provenance_lines(&module);
    for line in &lines {
        assert!(
            !line.starts_with("parent="),
            "a forged field appeared: {lines:?}"
        );
        assert!(!line.contains('\n'), "a newline appeared: {lines:?}");
    }
    assert!(
        lines.iter().any(|line| line.contains("\\n")),
        "the newline is escaped: {lines:?}"
    );
}

/// Taint follows transparent wrappers: a secret reached through a `Ref` of a
/// `Constrained` node must redact the interpolation, not print its shape.
#[cfg(feature = "json")]
#[test]
fn a_secret_behind_a_wrapper_taints_the_interpolation() {
    use active_infinity::interop::{to_redacted_json, SECRET_MARKER};

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("wrapper-canary")));
    let constrained = module.push(Inode::Constrained {
        target: secret,
        constraint: Constraint::MinMax {
            min: None,
            max: None,
        },
    });
    let reference = module.push(Inode::Ref(constrained));
    let text = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("value=".into()),
            InterpPart::Expr(reference),
        ],
    });
    module.set_root(Some(text));

    let json = to_redacted_json(&module).expect("project");
    assert!(!json.contains("wrapper-canary"), "{json}");
    assert!(json.contains(SECRET_MARKER), "{json}");
}

/// A tainted interpolation must not publish a marker that contains the secret.
#[cfg(feature = "json")]
#[test]
fn a_tainted_interpolation_never_publishes_the_marker_collision() {
    use active_infinity::interop::to_redacted_json;

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("SECRET")));
    let text = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("value=".into()),
            InterpPart::Expr(secret),
        ],
    });
    module.set_root(Some(text));
    let json = to_redacted_json(&module).expect("project");
    assert!(!json.contains("SECRET"), "{json}");
}

/// Projected text is bounded by bytes, not only by node visits: a DAG can
/// reference one large string from many fields.
#[cfg(feature = "json")]
#[test]
fn the_projection_byte_budget_bounds_a_shared_value() {
    use active_infinity::interop::to_redacted_json;

    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str("y".repeat(2 << 20)));
    let mut fields = Vec::new();
    for index in 0..200 {
        fields.push((format!("f{index:03}"), text));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    let error = to_redacted_json(&module).expect_err("the byte budget trips");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(error.to_string().contains("projection bytes"), "{error}");
}

/// Agent queries must not panic on an id outside the module.
#[test]
fn graph_queries_refuse_an_out_of_range_id() {
    let module = {
        let mut module = InfinityModule::new();
        let value = module.push(Inode::Int(1));
        module.set_root(Some(value));
        module
    };
    let missing = active_infinity::NodeId(9999);
    assert!(active_infinity::interop::impact(&module, missing).is_empty());
    assert!(active_infinity::interop::why(&module, missing).is_empty());
}

/// `intents` is a display surface: it must not insert a marker that contains
/// the secret.
#[test]
fn intents_never_publish_the_marker_collision() {
    use active_infinity::interop::intents;

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("SECRET")));
    module.annotate(
        secret,
        active_infinity::AnnotationKind::Intent("my SECRET note".into()),
    );
    module.set_root(Some(secret));
    let text = intents(&module, secret).join(" ");
    assert!(!text.contains("SECRET"), "{text}");
}

/// The hash comparisons in the module-based provenance exports use raw secret
/// bytes, so a non-UTF-8 32-byte secret is not published as hex.
#[cfg(feature = "json")]
#[test]
fn a_non_utf8_secret_hash_is_marked_in_provenance_exports() {
    use active_infinity::interop::{provenance_json_for, provenance_lines};

    let mut module = InfinityModule::new();
    let secret = [0xFFu8; 32];
    // A raw-byte secret: the text table cannot represent this value.
    let node = module.push(Inode::Secret(active_infinity::SecretBytes::new(
        secret.to_vec(),
    )));
    module.set_root(Some(node));
    module.set_provenance(Some(Provenance {
        parent: Some(secret),
        ..Provenance::default()
    }));

    let json = provenance_json_for(&module).expect("provenance");
    let text = json.to_string();
    assert!(!text.contains(&"ff".repeat(32)), "{text}");

    let lines = provenance_lines(&module).join("\\n");
    assert!(!lines.contains(&"ff".repeat(32)), "{lines}");
}

/// A data key may not impersonate a projection marker: `$env` in a table is
/// escaped to `$$env`.
#[cfg(feature = "json")]
#[test]
fn a_data_key_cannot_impersonate_a_projection_marker() {
    use active_infinity::interop::to_redacted_json;

    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str("PATH".into()));
    let root = module.push(Inode::Table {
        fields: vec![("$env".into(), value)],
    });
    module.set_root(Some(root));
    let json = to_redacted_json(&module).expect("project");
    assert!(json.contains("$$env"), "{json}");
    assert!(!json.contains("\"$env\""), "{json}");
}

/// Protobuf metadata redaction draws the same budget as the value tree: many
/// long binding names with many secrets must be refused, not scanned for free.
#[test]
fn protobuf_metadata_redaction_draws_the_shared_budget() {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(1));
    module.set_root(Some(value));
    for index in 0..400 {
        let secret = module.push(Inode::Secret(SecretBytes::from(format!(
            "secret-{index:03}"
        ))));
        module.bind(format!("meta-{index:03}"), secret);
    }
    let long = "y".repeat(8 << 10);
    for index in 0..12 {
        module.bind(format!("{long}-{index:02}"), value);
    }
    let error = active_infinity::to_protobuf(&module).expect_err("the budget trips");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(
        error.to_string().contains("projection redaction"),
        "{error}"
    );
}

/// Two bindings that redact to one name are disambiguated, not merged
/// and not refused: the first keeps the marker, the second gains a `~2`
/// suffix, so the projection carries both values under distinct keys
/// (R2-INF-CANON-02 rework 3 F5). Refusing would make the documented
/// recovery fail on exactly the sixth no-migration class; the projection
/// inherits the disambiguation from `canonical_redacted`, which it
/// starts from.
#[test]
fn duplicate_redacted_binding_names_are_disambiguated() {
    use active_infinity::interop::SECRET_MARKER;

    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(1));
    let secret = module.push(Inode::Secret(SecretBytes::from("canary")));
    module.set_root(Some(value));
    module.bind("canary", secret);
    module.bind(SECRET_MARKER.to_string(), value);
    let bytes = active_infinity::to_protobuf(&module).expect("the collision disambiguates");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains(SECRET_MARKER),
        "the first binding keeps the marker"
    );
    assert!(
        text.contains(&format!("{SECRET_MARKER}~2")),
        "the second binding gains the ~2 suffix"
    );
    assert!(!text.contains("canary"), "the secret must not leak");
}

/// A skewed-depth diamond: the shallow path reaches the secret first, so a
/// single reverse BFS pass would report the deep branch clean.
#[test]
fn every_path_to_a_secret_is_reported() {
    use active_infinity::interop::secret_tainted_paths;

    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("taint-canary")));
    let shallow = module.push(Inode::Ref(secret));
    let mid = module.push(Inode::Ref(secret));
    let up = module.push(Inode::Ref(mid));
    let top = module.push(Inode::Ref(up));
    let root = module.push(Inode::Table {
        fields: vec![("a".into(), shallow), ("b".into(), top)],
    });
    module.set_root(Some(root));
    let paths = secret_tainted_paths(&module);
    assert!(paths.contains(&"a".to_string()), "{paths:?}");
    assert!(paths.contains(&"b".to_string()), "{paths:?}");
}

/// The authoring path (`secret("x")` / `let` + `secret(pw)`) produces a
/// `SecretRef` whose literal is a `Str`; the secret table must resolve it or
/// every non-projection export publishes the literal.
#[test]
fn a_secret_ref_locator_is_in_the_secret_table() {
    use active_infinity::interop::{intents, provenance_lines, value_paths};

    let mut module = InfinityModule::new();
    let locator = module.push(Inode::Str("authoring-canary".into()));
    let secret = module.push(Inode::SecretRef { locator });
    module.annotate(
        secret,
        active_infinity::AnnotationKind::Intent("note authoring-canary".into()),
    );
    module.set_provenance(Some(Provenance {
        producer: Some("agent authoring-canary".into()),
        ..Provenance::default()
    }));
    module.set_root(Some(secret));

    let text = intents(&module, secret).join(" ");
    assert!(!text.contains("authoring-canary"), "{text}");
    let lines = provenance_lines(&module).join("\\n");
    assert!(!lines.contains("authoring-canary"), "{lines}");
    let paths = value_paths(&module);
    assert!(
        paths
            .values()
            .all(|path| !path.contains("authoring-canary")),
        "{paths:?}"
    );
}

/// The public redaction helper never returns text that contains a secret, even
/// when the marker itself does.
#[test]
fn redact_text_never_returns_a_marker_collision() {
    use active_infinity::interop::redact_text;

    let text = redact_text("the SECRET value", &["SECRET".to_string()]);
    assert!(!text.contains("SECRET"), "{text}");
}

/// Canonical metadata redaction draws one cumulative budget: many secrets and
/// many provenance entries must be refused, not scanned one string at a time.
#[test]
fn canonical_metadata_redaction_draws_one_budget() {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(1));
    module.set_root(Some(value));
    for index in 0..400 {
        let secret = module.push(Inode::Secret(SecretBytes::from(format!(
            "secret-{index:03}"
        ))));
        module.bind(format!("meta-{index:03}"), secret);
    }
    let text = "y".repeat(8 << 10);
    let entries: Vec<ProvEntry> = (0..12)
        .map(|index| ProvEntry {
            key: format!("k{index:02}"),
            value: ProvValue::Text(text.clone()),
        })
        .collect();
    module.set_provenance(Some(Provenance {
        entries,
        ..Provenance::default()
    }));
    let error = active_infinity::encode(&module).expect_err("the budget trips");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    assert!(error.to_string().contains("redaction"), "{error}");
}

/// A `let`-bound literal (`let pw = "..."` then `secret(pw)`) is locator
/// material: the binding names it, but it must not stay a public `Str`.
#[cfg(feature = "json")]
#[test]
fn a_let_bound_locator_does_not_stay_public() {
    use active_infinity::interop::to_redacted_json;

    let literal = "hunter2-canary";
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str(literal.into()));
    let reference = module.push(Inode::Ref(value));
    let secret = module.push(Inode::SecretRef { locator: reference });
    module.bind("pw", value);
    let root = module.push(Inode::Table {
        fields: vec![("password".into(), secret)],
    });
    module.set_root(Some(root));

    let image = active_infinity::encode(&module).expect("encode");
    let decoded = active_infinity::decode(&image).expect("decode");
    for node in decoded.nodes() {
        if let Inode::Str(text) = node {
            assert_ne!(text, literal, "the literal is still a public string");
        }
    }
    let json = to_redacted_json(&module).expect("project");
    assert!(!json.contains(literal), "{json}");
}

/// `secret("prefix-${name}")` is an interpolated locator: its literal parts are
/// locator material and must move out of the public string heap.
#[cfg(feature = "json")]
#[test]
fn an_interpolated_secret_locator_is_promoted() {
    use active_infinity::interop::to_redacted_json;

    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("svc".into()));
    let interp = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("hunter-prefix-".into()),
            InterpPart::Expr(name),
        ],
    });
    let secret = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Table {
        fields: vec![("s".into(), secret)],
    });
    module.set_root(Some(root));

    let image = active_infinity::encode(&module).expect("encode");
    let decoded = active_infinity::decode(&image).expect("decode");
    for node in decoded.nodes() {
        match node {
            Inode::Str(text) => assert_ne!(text, "hunter-prefix-"),
            Inode::Interpolate { parts } => {
                for part in parts {
                    if let InterpPart::Literal(text) = part {
                        assert_ne!(text, "hunter-prefix-");
                    }
                }
            }
            _ => {}
        }
    }
    let json = to_redacted_json(&module).expect("project");
    assert!(!json.contains("hunter-prefix-"), "{json}");
}
