//! C-1 invariant gate: a secret canary never appears in any Infinity
//! diagnostic or projection, and the canonical hash still covers the instance.

#[cfg(feature = "json")]
use active_infinity::interop::to_redacted_json;
use active_infinity::{content_hash, encode, validate, InfinityModule, Inode, SecretBytes};

const CANARY: &str = "maturity-secret-canary-4d19";

fn fixture() -> InfinityModule {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(CANARY)));
    let copy = module.push(Inode::Str(CANARY.into()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![
            (CANARY.into(), secret),
            ("copy".into(), copy),
            ("port".into(), port),
        ],
    });
    module.set_root(Some(root));
    module
}

/// A module that encodes: its copies CONTAIN the canary rather than equal
/// it, so no whole-secret label vetoes the encode. The byte path
/// (encode -> validate -> content hash) is pinned here, on this fixture --
/// never on the whole-secret fixture above, which must be refused.
fn encodable_fixture() -> InfinityModule {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(CANARY)));
    let copy = module.push(Inode::Str(format!("copy-{CANARY}")));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![
            (format!("field-{CANARY}"), secret),
            ("copy".into(), copy),
            ("port".into(), port),
        ],
    });
    module.set_root(Some(root));
    module
}

#[test]
fn canary_never_reaches_debug_display_json_or_protobuf() {
    // R2-INF-CANON-02 rework 3 F2: the fixture's table field is named with
    // the whole canary, so the raw module no longer encodes -- but the
    // projections redact in memory first, so they still succeed and still
    // must not leak it, and neither must Debug. The encode refusal is
    // asserted here, at the gate: a whole secret used as a label is
    // refused with `infinity/encode` (AGENTS.md forbids weakening this
    // gate). The equality-refusal cases live in
    // `tests/r2_inf_canon_02_tests.rs`.
    let module = fixture();
    let print = format!("{module:?}");
    #[cfg(feature = "json")]
    let json = to_redacted_json(&module).expect("json projection");
    let proto = active_infinity::to_protobuf(&module).expect("protobuf");
    assert!(!print.contains(CANARY), "Debug leaked the canary");
    #[cfg(feature = "json")]
    assert!(!json.contains(CANARY), "JSON projection leaked the canary");
    assert!(
        !String::from_utf8_lossy(&proto).contains(CANARY),
        "Protobuf projection leaked the canary"
    );

    let error = encode(&module).expect_err("a whole secret used as a label is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("secret"), "{error}");
}

#[test]
fn encodable_fixture_reaches_validated_canonical_bytes() {
    // R2-INF-CANON-02 rework 3 F2: the byte path (encode -> validate ->
    // content hash) lives on its own fixture, whose copies only CONTAIN
    // the canary -- the whole-secret fixture above must be refused, so
    // it can never prove that a canary reaches validated canonical bytes.
    let module = encodable_fixture();
    let bytes = encode(&module).expect("encode");
    validate(&bytes).expect("validate");
    assert_eq!(content_hash(&bytes).expect("hash").len(), 32);
}

#[test]
fn secret_values_are_never_equal() {
    // The anti-oracle rule lives at the SecretBytes (value) level: a secret
    // value never equals anything, including itself, so no comparison can
    // confirm a guess (INF-07 keeps this exactly as it was).
    let first = SecretBytes::from(CANARY);
    let second = SecretBytes::from(CANARY);
    assert_ne!(first, second);
    assert_ne!(first, first.clone());
}

#[test]
fn secret_nodes_compare_by_presence_only() {
    // One level up, Inode equality is presence-only (INF-07): a secret node
    // equals any other secret node regardless of content -- the bytes are
    // never read -- so node equality and module equality agree. This is not
    // an oracle: the result is independent of the contents, and the answer
    // ("both are secrets") is already public via the node kind.
    let first = Inode::Secret(SecretBytes::from(CANARY));
    let second = Inode::Secret(SecretBytes::from(CANARY));
    assert_eq!(first, second);
    let different = Inode::Secret(SecretBytes::from("a-completely-different-secret"));
    assert_eq!(first, different);
    assert_ne!(first, Inode::Str(CANARY.into()));
}
